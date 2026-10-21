package trivy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
)

const (
	defaultTimeout     = 10 * time.Minute
	defaultMaxStdout   = 32 << 20
	defaultMaxStderr   = 256 << 10
	defaultConcurrency = 2
)

var sha256Digest = regexp.MustCompile(`(?i)^sha256:[0-9a-f]{64}$`)
var versionLine = regexp.MustCompile(`(?m)^Version:\s*v?([^\s]+)`)
var databaseVersionLine = regexp.MustCompile(`(?m)^Vulnerability DB:\s*\n\s*Version:\s*(\d+)`)
var databaseUpdatedLine = regexp.MustCompile(`(?m)^\s*UpdatedAt:\s*([^\r\n]+)`)

// Config fixes the Trivy invocation to the image vulnerability scanner.
// Executable must identify a local, trusted Trivy binary; no shell is used.
type Config struct {
	Executable     string
	CacheDir       string
	Timeout        time.Duration
	MaxStdout      int64
	MaxStderr      int64
	MaxConcurrency int
}

type Adapter struct {
	cfg Config
	sem chan struct{}
}

func New(cfg Config) (*Adapter, error) {
	if strings.TrimSpace(cfg.Executable) == "" || strings.ContainsRune(cfg.Executable, '\x00') || strings.ContainsRune(cfg.CacheDir, '\x00') {
		return nil, errors.New("trivy adapter: executable is required")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.MaxStdout == 0 {
		cfg.MaxStdout = defaultMaxStdout
	}
	if cfg.MaxStderr == 0 {
		cfg.MaxStderr = defaultMaxStderr
	}
	if cfg.MaxConcurrency == 0 {
		cfg.MaxConcurrency = defaultConcurrency
	}
	if cfg.Timeout < time.Second || cfg.MaxStdout < 1024 || cfg.MaxStderr < 1024 || cfg.MaxConcurrency < 1 {
		return nil, errors.New("trivy adapter: invalid resource limits")
	}
	return &Adapter{cfg: cfg, sem: make(chan struct{}, cfg.MaxConcurrency)}, nil
}

func (a *Adapter) Metadata(ctx context.Context) (q1.ScannerMetadata, error) {
	var metadata q1.ScannerMetadata
	if a == nil || ctx == nil {
		return metadata, q1.NewFailure(q1.DiagnosticScannerUnavailable, nil)
	}
	operationCtx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	if err := a.acquire(operationCtx); err != nil {
		return metadata, q1.NewFailure(contextFailureCode(operationCtx), nil)
	}
	defer a.release()
	stdout, _, err := a.run(operationCtx, a.cfg.Timeout, a.cfg.MaxStdout, a.cfg.MaxStderr, a.commandArgs("--version")...)
	if err != nil {
		code := contextFailureCode(operationCtx)
		if operationCtx.Err() == nil {
			if errors.Is(err, errOutputTooLarge) {
				code = q1.DiagnosticScanOutputTooLarge
			} else {
				code = q1.DiagnosticScannerUnavailable
			}
		}
		return metadata, q1.NewFailure(code, nil)
	}
	text := string(stdout)
	version := versionLine.FindStringSubmatch(text)
	if len(version) != 2 || version[1] == "" {
		return metadata, q1.NewFailure(q1.DiagnosticScannerUnavailable, nil)
	}
	metadata.Version = strings.TrimPrefix(version[1], "v")
	if match := databaseVersionLine.FindStringSubmatch(text); len(match) == 2 {
		metadata.DatabaseVersion = match[1]
	}
	if match := databaseUpdatedLine.FindStringSubmatch(text); len(match) == 2 {
		metadata.DatabaseUpdatedAt = strings.TrimSpace(match[1])
	}
	return metadata, nil
}

func (a *Adapter) ScanImage(ctx context.Context, image domain.ImageRef) (q1.ImageScanReport, error) {
	if a == nil || ctx == nil {
		return q1.ImageScanReport{}, q1.NewFailure(q1.DiagnosticScannerUnavailable, nil)
	}
	target, ok := digestTarget(image)
	if !ok {
		return q1.ImageScanReport{}, q1.NewFailure(q1.DiagnosticIdentityUnresolved, nil)
	}
	operationCtx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	if err := a.acquire(operationCtx); err != nil {
		return q1.ImageScanReport{}, q1.NewFailure(contextFailureCode(operationCtx), nil)
	}
	defer a.release()
	stdout, stderr, err := a.run(operationCtx, a.cfg.Timeout, a.cfg.MaxStdout, a.cfg.MaxStderr,
		a.commandArgs("image", "--format", "json", "--scanners", "vuln", "--skip-db-update",
			"--timeout", a.cfg.Timeout.String(), "--image-src", "remote", target)...)
	if err != nil {
		code := classifyError(operationCtx, err, stderr)
		return q1.ImageScanReport{}, q1.NewFailure(code, nil)
	}
	report, err := decodeReport(stdout)
	if err != nil {
		return q1.ImageScanReport{}, q1.NewFailure(q1.DiagnosticScanFailed, nil)
	}
	if report.SchemaVersion != 2 || !reportMatchesTarget(report, target, image.Digest) {
		return q1.ImageScanReport{}, q1.NewFailure("TRIVY_IDENTITY_MISMATCH", nil)
	}
	return report, nil
}

func (a *Adapter) acquire(ctx context.Context) error {
	select {
	case a.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *Adapter) release() { <-a.sem }

func (a *Adapter) commandArgs(args ...string) []string {
	if strings.TrimSpace(a.cfg.CacheDir) == "" {
		return args
	}
	withCache := make([]string, 0, len(args)+2)
	withCache = append(withCache, "--cache-dir", a.cfg.CacheDir)
	return append(withCache, args...)
}

func contextFailureCode(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return q1.DiagnosticScanTimeout
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return "TRIVY_CANCELLED"
	}
	return q1.DiagnosticScannerUnavailable
}

func digestTarget(image domain.ImageRef) (string, bool) {
	if image.Registry == "" || image.Repository == "" || !sha256Digest.MatchString(image.Digest) {
		return "", false
	}
	// Tag is intentionally discarded: only immutable content identities may be scanned.
	target := image.Registry + "/" + image.Repository + "@" + strings.ToLower(image.Digest)
	// Workload image strings are untrusted input. Keep the positional target from
	// being interpreted as a CLI flag and reject control/space characters.
	if strings.HasPrefix(target, "-") || strings.ContainsAny(target, "\x00\r\n\t ") {
		return "", false
	}
	return target, true
}

func (a *Adapter) run(parent context.Context, timeout time.Duration, stdoutLimit, stderrLimit int64, args ...string) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, a.cfg.Executable, args...)
	cmd.Env = safeEnvironment(os.Environ())
	// 不设置 Cmd.Dir，也不把原始进程错误透传给调用方。
	out := &limitedBuffer{limit: stdoutLimit}
	errOut := &limitedBuffer{limit: stderrLimit}
	cmd.Stdout, cmd.Stderr = out, errOut
	err := cmd.Run()
	if out.exceeded || errOut.exceeded {
		return out.Bytes(), errOut.Bytes(), errOutputLimit{}
	}
	if ctx.Err() != nil {
		return out.Bytes(), errOut.Bytes(), ctx.Err()
	}
	return out.Bytes(), errOut.Bytes(), err
}

func safeEnvironment(source []string) []string {
	allowed := map[string]bool{
		"PATH": true, "SYSTEMROOT": true, "WINDIR": true, "USERPROFILE": true,
		"HOMEDRIVE": true, "HOMEPATH": true, "HOME": true, "APPDATA": true,
		"LOCALAPPDATA": true, "TEMP": true, "TMP": true,
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true,
	}
	if runtime.GOOS != "windows" {
		allowed["TMPDIR"] = true
	}
	selected := make(map[string]string, len(allowed))
	for _, pair := range source {
		key, _, ok := strings.Cut(pair, "=")
		canonical := strings.ToUpper(key)
		if !ok || !allowed[canonical] {
			continue
		}
		previous, exists := selected[canonical]
		previousKey, _, _ := strings.Cut(previous, "=")
		// Windows environment names are case-insensitive. Collapse aliases on
		// every platform and prefer the canonical spelling if both are present.
		if !exists || (key == canonical && previousKey != canonical) {
			selected[canonical] = pair
		}
	}
	keys := make([]string, 0, len(selected))
	for key := range selected {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		out = append(out, selected[key])
	}
	return out
}

func classifyError(ctx context.Context, err error, stderr []byte) string {
	if errors.Is(err, errOutputTooLarge) {
		return q1.DiagnosticScanOutputTooLarge
	}
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return q1.DiagnosticScanTimeout
		}
		return "TRIVY_CANCELLED"
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return q1.DiagnosticScannerUnavailable
	}
	message := strings.ToLower(string(stderr))
	if strings.Contains(message, "database") || strings.Contains(message, "vulnerability db") || strings.Contains(message, "cache") {
		return q1.DiagnosticDatabaseUnavailable
	}
	for _, marker := range []string{"unauthorized", "denied", "manifest unknown", "no such host", "connection refused", "i/o timeout", "tls handshake", "registry"} {
		if strings.Contains(message, marker) {
			return q1.DiagnosticRegistryUnavailable
		}
	}
	return q1.DiagnosticScanFailed
}

type errOutputLimit struct{}

func (errOutputLimit) Error() string { return "output limit exceeded" }

var errOutputTooLarge error = errOutputLimit{}

type limitedBuffer struct {
	mu       sync.Mutex
	limit    int64
	data     bytes.Buffer
	exceeded bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remaining := b.limit - int64(b.data.Len())
	if remaining > 0 {
		count := len(p)
		if int64(count) > remaining {
			count = int(remaining)
		}
		_, _ = b.data.Write(p[:count])
	}
	if int64(len(p)) > remaining {
		b.exceeded = true
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.data.Bytes()...)
}

func decodeReport(data []byte) (q1.ImageScanReport, error) {
	var source trivyReport
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&source); err != nil {
		return q1.ImageScanReport{}, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return q1.ImageScanReport{}, fmt.Errorf("trivy: trailing JSON data")
	}
	report := q1.ImageScanReport{SchemaVersion: source.SchemaVersion, ArtifactName: source.ArtifactName, ArtifactType: source.ArtifactType,
		ResultCount: len(source.Results)}
	if source.Metadata != nil {
		report.RepoDigests = append(report.RepoDigests, source.Metadata.RepoDigests...)
	}
	for _, result := range source.Results {
		if strings.TrimSpace(result.Target) != "" && strings.TrimSpace(result.Type) != "" && isVulnerabilityResultClass(result.Class) {
			report.VulnerabilityTargetCount++
		}
		for _, vuln := range result.Vulnerabilities {
			if strings.TrimSpace(vuln.VulnerabilityID) == "" || strings.TrimSpace(vuln.PkgName) == "" {
				return q1.ImageScanReport{}, fmt.Errorf("trivy: incomplete vulnerability entry")
			}
			if !q1.IsValidSeverity(vuln.Severity) {
				return q1.ImageScanReport{}, fmt.Errorf("trivy: invalid vulnerability severity")
			}
			report.Vulnerabilities = append(report.Vulnerabilities, q1.Vulnerability{
				ID: vuln.VulnerabilityID, Severity: strings.ToUpper(strings.TrimSpace(vuln.Severity)),
				Package: vuln.PkgName, InstalledVersion: vuln.InstalledVersion,
				FixedVersion: vuln.FixedVersion, Title: vuln.Title, PrimaryURL: vuln.PrimaryURL,
			})
		}
	}
	return report, nil
}

func reportMatchesTarget(report q1.ImageScanReport, target, digest string) bool {
	needle := strings.ToLower(digest)
	for _, candidate := range append([]string{report.ArtifactName}, report.RepoDigests...) {
		if strings.EqualFold(strings.TrimSpace(candidate), target) || hasDigestSuffix(candidate, needle) {
			return true
		}
	}
	return false
}

func hasDigestSuffix(reference, digest string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(reference)), "@"+strings.ToLower(digest))
}

type trivyReport struct {
	SchemaVersion int    `json:"SchemaVersion"`
	ArtifactName  string `json:"ArtifactName"`
	ArtifactType  string `json:"ArtifactType"`
	Metadata      *struct {
		RepoDigests []string `json:"RepoDigests"`
	} `json:"Metadata"`
	Results []struct {
		Target          string `json:"Target"`
		Class           string `json:"Class"`
		Type            string `json:"Type"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
			PrimaryURL       string `json:"PrimaryURL"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

func isVulnerabilityResultClass(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "os-pkgs", "lang-pkgs":
		return true
	default:
		return false
	}
}

// ResolveExecutable converts a configured executable name to its absolute path
// without printing it. An explicit relative path is resolved against the process directory.
func ResolveExecutable(value string) (string, error) {
	resolved, err := exec.LookPath(value)
	if err != nil {
		return "", errors.New("trivy adapter: executable is unavailable")
	}
	absolute, err := filepath.Abs(resolved)
	if err != nil {
		return "", errors.New("trivy adapter: executable is unavailable")
	}
	return absolute, nil
}

var _ q1.ImageScanner = (*Adapter)(nil)
