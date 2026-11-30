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
	defaultTimeout          = 10 * time.Minute
	defaultDBUpdateTimeout  = 5 * time.Minute
	defaultDBUpdateAttempts = 2
	defaultDBUpdateWait     = 30 * time.Second
	defaultDBCheckInterval  = 12 * time.Hour
	defaultMaxStdout        = 32 << 20
	defaultMaxStderr        = 256 << 10
	defaultConcurrency      = 2
)

var sha256Digest = regexp.MustCompile(`(?i)^sha256:[0-9a-f]{64}$`)
var versionLine = regexp.MustCompile(`(?m)^Version:\s*v?([^\s]+)`)
var databaseVersionLine = regexp.MustCompile(`(?m)^Vulnerability DB:\s*\n\s*Version:\s*(\d+)`)
var databaseUpdatedLine = regexp.MustCompile(`(?m)^\s*UpdatedAt:\s*([^\r\n]+)`)
var databaseNextUpdateLine = regexp.MustCompile(`(?m)^\s*NextUpdate:\s*([^\r\n]+)`)
var databaseDownloadedAtLine = regexp.MustCompile(`(?m)^\s*DownloadedAt:\s*([^\r\n]+)`)

// Config fixes the Trivy invocation to the image vulnerability scanner.
// Executable must identify a local, trusted Trivy binary; no shell is used.
type Config struct {
	Executable     string
	CacheDir       string
	DBRepositories []string
	Timeout        time.Duration
	MaxStdout      int64
	MaxStderr      int64
	MaxConcurrency int
}

type Adapter struct {
	cfg            Config
	sem            chan struct{}
	cacheProcess   chan struct{}
	cacheOperation chan struct{}
	maintenance    sync.RWMutex
	statusMu       sync.RWMutex
	status         DatabaseMaintenanceSnapshot
}

type DatabaseMaintenanceStatus string

const (
	DatabaseMaintenanceReady   DatabaseMaintenanceStatus = "READY"
	DatabaseMaintenanceUpdated DatabaseMaintenanceStatus = "UPDATED"
)

type DatabaseMaintenanceState string

const (
	DatabaseStateUnknown      DatabaseMaintenanceState = "UNKNOWN"
	DatabaseStateChecking     DatabaseMaintenanceState = "CHECKING"
	DatabaseStateUpdating     DatabaseMaintenanceState = "UPDATING"
	DatabaseStateReady        DatabaseMaintenanceState = "READY"
	DatabaseStateStale        DatabaseMaintenanceState = "STALE"
	DatabaseStateUpdateFailed DatabaseMaintenanceState = "UPDATE_FAILED"
	DatabaseStateUnavailable  DatabaseMaintenanceState = "UNAVAILABLE"
)

// DatabaseMaintenanceSnapshot contains only non-sensitive DB status fields.
type DatabaseMaintenanceSnapshot struct {
	State                  DatabaseMaintenanceState `json:"state"`
	DatabaseVersion        string                   `json:"database_version,omitempty"`
	UpdatedAt              string                   `json:"updated_at,omitempty"`
	NextUpdate             string                   `json:"next_update,omitempty"`
	LastCheckedAt          string                   `json:"last_checked_at,omitempty"`
	LastMaintenanceAt      string                   `json:"last_maintenance_at,omitempty"`
	LastSuccessfulUpdateAt string                   `json:"last_successful_update_at,omitempty"`
	DiagnosticCode         string                   `json:"diagnostic_code,omitempty"`
}

type databaseMetadata struct {
	version      string
	updatedAt    string
	nextUpdate   string
	downloadedAt string
}

func New(cfg Config) (*Adapter, error) {
	if strings.TrimSpace(cfg.Executable) == "" || strings.ContainsRune(cfg.Executable, '\x00') || strings.ContainsRune(cfg.CacheDir, '\x00') {
		return nil, errors.New("trivy adapter: executable is required")
	}
	if len(cfg.DBRepositories) > 8 {
		return nil, errors.New("trivy adapter: too many DB repositories")
	}
	seenRepositories := make(map[string]struct{}, len(cfg.DBRepositories))
	for _, repository := range cfg.DBRepositories {
		if !validDBRepository(repository) {
			return nil, errors.New("trivy adapter: invalid DB repository configuration")
		}
		if _, duplicate := seenRepositories[repository]; duplicate {
			return nil, errors.New("trivy adapter: duplicate DB repository configuration")
		}
		seenRepositories[repository] = struct{}{}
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
	cfg.DBRepositories = append([]string(nil), cfg.DBRepositories...)
	return &Adapter{cfg: cfg, sem: make(chan struct{}, cfg.MaxConcurrency), cacheProcess: make(chan struct{}, 1), cacheOperation: make(chan struct{}, 1), status: DatabaseMaintenanceSnapshot{State: DatabaseStateUnknown}}, nil
}

func validDBRepository(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 256 ||
		strings.Contains(value, "://") || strings.ContainsAny(value, "@,*?[]\\\x00\r\n\t ") {
		return false
	}
	parts := strings.Split(value, "/")
	if len(parts) < 2 || parts[0] == "" || strings.HasPrefix(value, "-") {
		return false
	}
	for _, part := range parts[1:] {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (a *Adapter) Metadata(ctx context.Context) (q1.ScannerMetadata, error) {
	if a == nil || ctx == nil {
		return q1.ScannerMetadata{}, q1.NewFailure(q1.DiagnosticScannerUnavailable, nil)
	}
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	if err := a.acquireCacheOperation(ctx); err != nil {
		return q1.ScannerMetadata{}, err
	}
	defer func() { <-a.cacheOperation }()
	release, err := a.acquireFreshDatabase(ctx)
	if err != nil {
		return q1.ScannerMetadata{}, err
	}
	defer release()
	return a.metadata(ctx)
}

func (a *Adapter) metadata(ctx context.Context) (q1.ScannerMetadata, error) {
	metadata, _, err := a.inspectMetadata(ctx)
	return metadata, err
}

func (a *Adapter) inspectMetadata(ctx context.Context) (q1.ScannerMetadata, databaseMetadata, error) {
	var metadata q1.ScannerMetadata
	var database databaseMetadata
	operationCtx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	if err := a.acquire(operationCtx); err != nil {
		return metadata, database, q1.NewFailure(contextFailureCode(operationCtx), nil)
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
		return metadata, database, q1.NewFailure(code, nil)
	}
	text := string(stdout)
	version := versionLine.FindStringSubmatch(text)
	if len(version) != 2 || version[1] == "" {
		return metadata, database, q1.NewFailure(q1.DiagnosticScannerUnavailable, nil)
	}
	metadata.Version = strings.TrimPrefix(version[1], "v")
	if match := databaseVersionLine.FindStringSubmatch(text); len(match) == 2 {
		metadata.DatabaseVersion = match[1]
		database.version = match[1]
	}
	if match := databaseUpdatedLine.FindStringSubmatch(text); len(match) == 2 {
		metadata.DatabaseUpdatedAt = strings.TrimSpace(match[1])
		database.updatedAt = metadata.DatabaseUpdatedAt
	}
	if match := databaseNextUpdateLine.FindStringSubmatch(text); len(match) == 2 {
		database.nextUpdate = strings.TrimSpace(match[1])
	}
	if match := databaseDownloadedAtLine.FindStringSubmatch(text); len(match) == 2 {
		database.downloadedAt = strings.TrimSpace(match[1])
	}
	return metadata, database, nil
}

// EnsureDatabase checks the configured Trivy cache and updates it only when
// metadata is missing or outside Q1's approved freshness window. The exclusive
// lock prevents scans using this Adapter from sharing the cache during update.
func (a *Adapter) EnsureDatabase(ctx context.Context) (DatabaseMaintenanceStatus, error) {
	if a == nil || ctx == nil {
		return "", q1.NewFailure(q1.DiagnosticScannerUnavailable, nil)
	}
	if !a.maintenance.TryRLock() {
		return "", q1.NewFailure(q1.DiagnosticDatabaseUpdateInProgress, nil)
	}

	metadata, database, err := a.inspectMetadata(ctx)
	if err != nil {
		a.setMaintenanceSnapshot(DatabaseStateUnavailable, q1.FailureCode(err), database, true, false)
		a.maintenance.RUnlock()
		return "", err
	}
	code := q1.DatabaseFreshnessDiagnostic(metadata, time.Now().UTC())
	if code == "" {
		a.setMaintenanceSnapshot(DatabaseStateReady, "", database, true, false)
		a.maintenance.RUnlock()
		return DatabaseMaintenanceReady, nil
	}
	if !databaseNeedsUpdate(code) {
		a.setMaintenanceSnapshot(DatabaseStateUnavailable, code, database, true, false)
		a.maintenance.RUnlock()
		return "", q1.NewFailure(code, nil)
	}
	if code == q1.DiagnosticDatabaseStale {
		a.setMaintenanceSnapshot(DatabaseStateStale, code, database, true, false)
	}
	a.maintenance.RUnlock()
	if !a.maintenance.TryLock() {
		return "", q1.NewFailure(q1.DiagnosticDatabaseUpdateInProgress, nil)
	}
	defer a.maintenance.Unlock()
	a.setMaintenanceSnapshot(DatabaseStateChecking, "", database, false, false)

	// A second maintainer may have refreshed the cache between the read and
	// exclusive-lock attempts. Recheck before downloading.
	metadata, database, err = a.inspectMetadata(ctx)
	if err != nil {
		a.setMaintenanceSnapshot(DatabaseStateUnavailable, q1.FailureCode(err), database, true, false)
		return "", err
	}
	code = q1.DatabaseFreshnessDiagnostic(metadata, time.Now().UTC())
	if code == "" {
		a.setMaintenanceSnapshot(DatabaseStateReady, "", database, true, false)
		return DatabaseMaintenanceReady, nil
	}
	if !databaseNeedsUpdate(code) {
		a.setMaintenanceSnapshot(DatabaseStateUnavailable, code, database, true, false)
		return "", q1.NewFailure(code, nil)
	}
	a.setMaintenanceSnapshot(DatabaseStateUpdating, code, database, true, false)

	lastCode := code
	for attempt := 0; attempt < defaultDBUpdateAttempts; attempt++ {
		if attempt > 0 {
			if err := waitForRetry(ctx); err != nil {
				lastCode = databaseUpdateContextCode(err)
				a.setMaintenanceSnapshot(DatabaseStateUpdateFailed, lastCode, database, true, false)
				return "", q1.NewFailure(lastCode, nil)
			}
		}
		if err := a.downloadDatabase(ctx); err != nil {
			lastCode = q1.FailureCode(err)
			if ctx.Err() != nil || attempt+1 == defaultDBUpdateAttempts {
				a.setMaintenanceSnapshot(DatabaseStateUpdateFailed, lastCode, database, true, false)
				return "", err
			}
			continue
		}

		metadata, database, err = a.inspectMetadata(ctx)
		if err != nil {
			a.setMaintenanceSnapshot(DatabaseStateUnavailable, q1.FailureCode(err), database, true, false)
			return "", err
		}
		lastCode = q1.DatabaseFreshnessDiagnostic(metadata, time.Now().UTC())
		if lastCode == "" {
			a.setMaintenanceSnapshot(DatabaseStateReady, "", database, true, true)
			return DatabaseMaintenanceUpdated, nil
		}
		if !databaseNeedsUpdate(lastCode) {
			a.setMaintenanceSnapshot(DatabaseStateUpdateFailed, lastCode, database, true, false)
			return "", q1.NewFailure(lastCode, nil)
		}
	}
	a.setMaintenanceSnapshot(DatabaseStateUpdateFailed, lastCode, database, true, false)
	return "", q1.NewFailure(lastCode, nil)
}

func (a *Adapter) Snapshot() DatabaseMaintenanceSnapshot {
	if a == nil {
		return DatabaseMaintenanceSnapshot{State: DatabaseStateUnavailable, DiagnosticCode: q1.DiagnosticScannerUnavailable}
	}
	a.statusMu.RLock()
	defer a.statusMu.RUnlock()
	return a.status
}

func (a *Adapter) setMaintenanceSnapshot(state DatabaseMaintenanceState, diagnostic string, metadata databaseMetadata, checked, successfulUpdate bool) {
	if a == nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	a.status.State = state
	a.status.DiagnosticCode = diagnostic
	if checked {
		a.status.LastCheckedAt = now
	}
	if state == DatabaseStateUpdating {
		a.status.LastMaintenanceAt = now
	}
	if metadata.version != "" {
		a.status.DatabaseVersion = metadata.version
	}
	if updated := normalizedTrivyTimestamp(metadata.updatedAt); updated != "" {
		a.status.UpdatedAt = updated
	}
	if next := normalizedTrivyTimestamp(metadata.nextUpdate); next != "" {
		a.status.NextUpdate = next
	}
	if downloaded := normalizedTrivyTimestamp(metadata.downloadedAt); downloaded != "" {
		a.status.LastSuccessfulUpdateAt = downloaded
	} else if successfulUpdate {
		a.status.LastSuccessfulUpdateAt = now
	}
}

func normalizedTrivyTimestamp(value string) string {
	parsed, ok := parseTrivyTimestamp(value)
	if !ok {
		return ""
	}
	return parsed.UTC().Format(time.RFC3339Nano)
}

func parseTrivyTimestamp(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return parsed.UTC(), true
	}
	for _, layout := range []string{"2006-01-02 15:04:05.999999999 -0700 MST", "2006-01-02 15:04:05 -0700 MST"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC(), true
		}
	}
	return time.Time{}, false
}

// RunMaintenanceLoop checks immediately and then at a bounded cadence. The
// report callback receives fixed diagnostics only; process output is not exposed.
func (a *Adapter) RunMaintenanceLoop(ctx context.Context, interval time.Duration, report func(error)) {
	if a == nil || ctx == nil {
		return
	}
	if interval <= 0 {
		interval = defaultDBCheckInterval
	}
	check := func() bool {
		_, err := a.EnsureDatabase(ctx)
		if report != nil {
			report(err)
		}
		return ctx.Err() == nil
	}
	if !check() {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !check() {
				return
			}
		}
	}
}

func databaseNeedsUpdate(code string) bool {
	return code == q1.DiagnosticDatabaseMetadataMissing || code == q1.DiagnosticDatabaseStale || code == q1.DiagnosticDatabaseVersionUnsupported
}

func (a *Adapter) downloadDatabase(ctx context.Context) error {
	updateTimeout := min(a.cfg.Timeout, defaultDBUpdateTimeout)
	operationCtx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()
	if err := a.acquire(operationCtx); err != nil {
		return q1.NewFailure(databaseUpdateContextCode(err), nil)
	}
	defer a.release()
	args := []string{"image", "--download-db-only", "--timeout", updateTimeout.String()}
	if len(a.cfg.DBRepositories) > 0 {
		args = append(args, "--db-repository", strings.Join(a.cfg.DBRepositories, ","))
	}
	_, stderr, err := a.run(operationCtx, updateTimeout, a.cfg.MaxStdout, a.cfg.MaxStderr, a.commandArgs(args...)...)
	if err == nil {
		return nil
	}
	if errors.Is(err, errOutputTooLarge) {
		return q1.NewFailure(q1.DiagnosticScanOutputTooLarge, nil)
	}
	if operationCtx.Err() != nil {
		return q1.NewFailure(databaseUpdateContextCode(operationCtx.Err()), nil)
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return q1.NewFailure(q1.DiagnosticScannerUnavailable, nil)
	}
	message := strings.ToLower(string(stderr))
	for _, marker := range []string{"no such host", "connection refused", "network is unreachable", "i/o timeout", "tls handshake", "lookup ", "unauthorized", "denied", "connection reset"} {
		if strings.Contains(message, marker) {
			return q1.NewFailure(q1.DiagnosticDatabaseDownloadUnavailable, nil)
		}
	}
	return q1.NewFailure(q1.DiagnosticDatabaseUpdateFailed, nil)
}

func databaseUpdateContextCode(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return q1.DiagnosticDatabaseUpdateTimeout
	}
	if errors.Is(err, context.Canceled) {
		return "TRIVY_CANCELLED"
	}
	return q1.DiagnosticDatabaseUpdateFailed
}

func waitForRetry(ctx context.Context) error {
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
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
	if err := a.acquireCacheOperation(operationCtx); err != nil {
		return q1.ImageScanReport{}, err
	}
	defer func() { <-a.cacheOperation }()
	release, err := a.acquireFreshDatabase(operationCtx)
	if err != nil {
		return q1.ImageScanReport{}, err
	}
	defer release()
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

// acquireFreshDatabase returns with the shared maintenance lock held. A scan
// therefore uses the exact cache state whose metadata it just validated.
func (a *Adapter) acquireFreshDatabase(ctx context.Context) (func(), error) {
	deadline := time.Now().Add(defaultDBUpdateWait)
	for {
		if !a.maintenance.TryRLock() {
			if err := waitForMaintenanceRetry(ctx, time.Until(deadline)); err != nil {
				return nil, err
			}
			continue
		}
		metadata, database, err := a.inspectMetadata(ctx)
		if err != nil {
			a.setMaintenanceSnapshot(DatabaseStateUnavailable, q1.FailureCode(err), database, true, false)
			a.maintenance.RUnlock()
			return nil, err
		}
		code := q1.DatabaseFreshnessDiagnostic(metadata, time.Now().UTC())
		if code == "" {
			a.setMaintenanceSnapshot(DatabaseStateReady, "", database, true, false)
			return a.maintenance.RUnlock, nil
		}
		state := DatabaseStateUnavailable
		if code == q1.DiagnosticDatabaseStale {
			state = DatabaseStateStale
		}
		a.setMaintenanceSnapshot(state, code, database, true, false)
		a.maintenance.RUnlock()
		if _, err := a.EnsureDatabase(ctx); err != nil {
			if q1.FailureCode(err) != q1.DiagnosticDatabaseUpdateInProgress {
				return nil, err
			}
			if err := waitForMaintenanceRetry(ctx, time.Until(deadline)); err != nil {
				return nil, err
			}
		}
	}
}

func waitForMaintenanceRetry(ctx context.Context, remaining time.Duration) error {
	if ctx == nil {
		return q1.NewFailure(q1.DiagnosticScannerUnavailable, nil)
	}
	if ctx.Err() != nil {
		return q1.NewFailure(contextFailureCode(ctx), nil)
	}
	if remaining <= 0 {
		return q1.NewFailure(q1.DiagnosticDatabaseUpdateInProgress, nil)
	}
	step := min(remaining, 25*time.Millisecond)
	timer := time.NewTimer(step)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return q1.NewFailure(contextFailureCode(ctx), nil)
	case <-timer.C:
		if step == remaining {
			return q1.NewFailure(q1.DiagnosticDatabaseUpdateInProgress, nil)
		}
		return nil
	}
}

// Queue complete scan/metadata operations before taking maintenance read locks.
// Otherwise parallel stale-cache readers can starve the update's TryLock.
func (a *Adapter) acquireCacheOperation(ctx context.Context) error {
	select {
	case a.cacheOperation <- struct{}{}:
		return nil
	case <-ctx.Done():
		return q1.NewFailure(contextFailureCode(ctx), nil)
	}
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
	// Trivy processes take an exclusive lock on the shared local cache. Even
	// read-only image scans can conflict, so serialize commands for this
	// Adapter while keeping queue waits cancellable and within the deadline.
	select {
	case a.cacheProcess <- struct{}{}:
		defer func() { <-a.cacheProcess }()
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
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
