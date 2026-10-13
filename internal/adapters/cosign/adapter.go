package cosign

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
)

const (
	defaultTimeout   = 2 * time.Minute
	defaultMaxOutput = 256 << 10
)

// Config contains a fixed Cosign executable and one explicit trust mechanism.
// A public key OR an exact certificate identity plus issuer is required.
type Config struct {
	Executable string
	Timeout    time.Duration
	MaxStdout  int64
	MaxStderr  int64
	Policy     q1.TrustPolicy
}

type Verifier struct{ cfg Config }

func New(cfg Config) (*Verifier, error) {
	if strings.TrimSpace(cfg.Executable) == "" || strings.ContainsRune(cfg.Executable, '\x00') {
		return nil, errors.New("cosign adapter: executable is required")
	}
	keyConfigured := strings.TrimSpace(cfg.Policy.PublicKeyPath) != ""
	identityConfigured := strings.TrimSpace(cfg.Policy.CertificateIdentity) != "" && strings.TrimSpace(cfg.Policy.OIDCIssuer) != ""
	if keyConfigured == identityConfigured || (cfg.Policy.CertificateIdentity == "") != (cfg.Policy.OIDCIssuer == "") {
		return nil, errors.New("cosign adapter: exactly one explicit trust policy is required")
	}
	if identityConfigured && strings.ContainsAny(cfg.Policy.CertificateIdentity, "*?[]") {
		return nil, errors.New("cosign adapter: certificate identity must be exact")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.MaxStdout == 0 {
		cfg.MaxStdout = defaultMaxOutput
	}
	if cfg.MaxStderr == 0 {
		cfg.MaxStderr = defaultMaxOutput
	}
	if cfg.Timeout < time.Second || cfg.MaxStdout < 1024 || cfg.MaxStderr < 1024 {
		return nil, errors.New("cosign adapter: invalid resource limits")
	}
	return &Verifier{cfg: cfg}, nil
}

func (v *Verifier) Verify(ctx context.Context, image domain.ImageRef, policy q1.TrustPolicy) q1.SignatureResult {
	if v == nil || ctx == nil || !samePolicy(v.cfg.Policy, policy) {
		return q1.SignatureResult{Status: q1.SignatureToolError, ReasonCode: q1.DiagnosticCosignToolError}
	}
	target, ok := digestTarget(image)
	if !ok {
		return q1.SignatureResult{Status: q1.SignatureToolError, ReasonCode: q1.DiagnosticIdentityUnresolved}
	}
	args := []string{"verify"}
	policyType := "PUBLIC_KEY"
	if strings.TrimSpace(policy.PublicKeyPath) != "" {
		args = append(args, "--key", policy.PublicKeyPath)
	} else {
		policyType = "KEYLESS_CERTIFICATE_IDENTITY"
		args = append(args, "--certificate-identity", policy.CertificateIdentity, "--certificate-oidc-issuer", policy.OIDCIssuer)
	}
	args = append(args, target)
	_, stderr, err := v.run(ctx, args...)
	if err == nil {
		return q1.SignatureResult{Status: q1.SignatureVerified, Identity: policy.CertificateIdentity, Issuer: policy.OIDCIssuer, PolicyType: policyType}
	}
	if errors.Is(err, errOutputLimit) {
		return q1.SignatureResult{Status: q1.SignatureToolError, ReasonCode: q1.DiagnosticCosignToolError, PolicyType: policyType}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return q1.SignatureResult{Status: q1.SignatureToolError, ReasonCode: "COSIGN_TIMEOUT", PolicyType: policyType}
	}
	if errors.Is(err, context.Canceled) {
		return q1.SignatureResult{Status: q1.SignatureToolError, ReasonCode: "COSIGN_CANCELLED", PolicyType: policyType}
	}
	if !isExitError(err) || isRegistryError(stderr) {
		code := q1.DiagnosticCosignToolError
		if isRegistryError(stderr) {
			code = q1.DiagnosticRegistryUnavailable
		}
		return q1.SignatureResult{Status: q1.SignatureToolError, ReasonCode: code, PolicyType: policyType}
	}
	return q1.SignatureResult{Status: q1.SignatureVerifyFailed, ReasonCode: q1.DiagnosticSignatureFailed, Identity: policy.CertificateIdentity, Issuer: policy.OIDCIssuer, PolicyType: policyType}
}

func samePolicy(a, b q1.TrustPolicy) bool {
	return a.PublicKeyPath == b.PublicKeyPath && a.CertificateIdentity == b.CertificateIdentity && a.OIDCIssuer == b.OIDCIssuer
}

func digestTarget(image domain.ImageRef) (string, bool) {
	if image.Registry == "" || image.Repository == "" || !sha256Digest.MatchString(image.Digest) {
		return "", false
	}
	target := image.Registry + "/" + image.Repository + "@" + strings.ToLower(image.Digest)
	// Image references originate in Kubernetes objects and must not become
	// unexpected CLI options or contain argument-breaking characters.
	if strings.HasPrefix(target, "-") || strings.ContainsAny(target, "\x00\r\n\t ") {
		return "", false
	}
	return target, true
}

var sha256Digest = regexp.MustCompile(`(?i)^sha256:[0-9a-f]{64}$`)

func (v *Verifier) run(parent context.Context, args ...string) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(parent, v.cfg.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, v.cfg.Executable, args...)
	cmd.Env = safeEnvironment(os.Environ())
	stdout, stderr := &limitedBuffer{limit: v.cfg.MaxStdout}, &limitedBuffer{limit: v.cfg.MaxStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	if stdout.exceeded || stderr.exceeded {
		return stdout.Bytes(), stderr.Bytes(), errOutputLimit
	}
	if ctx.Err() != nil {
		return stdout.Bytes(), stderr.Bytes(), ctx.Err()
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

func safeEnvironment(source []string) []string {
	allowed := map[string]bool{"PATH": true, "SYSTEMROOT": true, "WINDIR": true, "USERPROFILE": true, "HOMEDRIVE": true,
		"HOMEPATH": true, "HOME": true, "APPDATA": true, "LOCALAPPDATA": true, "TEMP": true, "TMP": true}
	if runtime.GOOS != "windows" {
		allowed["TMPDIR"] = true
	}
	out := make([]string, 0, len(allowed))
	for _, pair := range source {
		key, _, ok := strings.Cut(pair, "=")
		if ok && allowed[strings.ToUpper(key)] {
			out = append(out, pair)
		}
	}
	return out
}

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
		n := len(p)
		if int64(n) > remaining {
			n = int(remaining)
		}
		_, _ = b.data.Write(p[:n])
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

var errOutputLimit = errors.New("output limit exceeded")

func isExitError(err error) bool { var exit *exec.ExitError; return errors.As(err, &exit) }
func isRegistryError(stderr []byte) bool {
	text := strings.ToLower(string(stderr))
	for _, marker := range []string{"unauthorized", "denied", "no such host", "connection refused", "i/o timeout", "tls handshake", "manifest unknown", "registry", "not found"} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

var _ q1.SignatureVerifier = (*Verifier)(nil)
