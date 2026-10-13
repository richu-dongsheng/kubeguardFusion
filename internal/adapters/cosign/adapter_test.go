package cosign

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
)

var helperExecutable string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "fusion-cosign-helper-")
	if err != nil {
		panic(err)
	}
	name := "fake-cosign"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	helperExecutable = filepath.Join(dir, name)
	build := exec.Command("go", "build", "-o", helperExecutable, filepath.Join("testdata", "fake_cosign", "main.go"))
	if output, err := build.CombinedOutput(); err != nil {
		_ = os.Remove(helperExecutable)
		_ = os.Remove(dir)
		panic("build fake Cosign helper: " + string(output))
	}
	code := m.Run()
	_ = os.Remove(helperExecutable)
	_ = os.Remove(dir)
	os.Exit(code)
}

const testDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func testImage(repository string) domain.ImageRef {
	return domain.ImageRef{Registry: "registry.example", Repository: repository, Tag: "mutable", Digest: testDigest}
}

func TestTrustPolicyMustBeExplicitAndExact(t *testing.T) {
	if _, err := New(Config{Executable: helperExecutable}); err == nil {
		t.Fatal("New() accepted a missing trust policy")
	}
	if _, err := New(Config{Executable: helperExecutable, Policy: q1.TrustPolicy{CertificateIdentity: "release@.*", OIDCIssuer: "https://issuer.example.invalid"}}); err == nil {
		t.Fatal("New() accepted a wildcard certificate identity")
	}
	if _, err := New(Config{Executable: helperExecutable, Policy: q1.TrustPolicy{CertificateIdentity: "release@example.invalid", OIDCIssuer: "https://issuer.example.invalid"}}); err != nil {
		t.Fatalf("exact certificate identity policy should be accepted: %v", err)
	}
	if _, err := New(Config{Executable: helperExecutable, Policy: q1.TrustPolicy{PublicKeyPath: "test.pub", CertificateIdentity: "release@example.invalid", OIDCIssuer: "https://issuer.example.invalid"}}); err == nil {
		t.Fatal("New() accepted two trust policies at once")
	}
}

func TestVerifierDistinguishesVerificationAndExecutionResults(t *testing.T) {
	policy := q1.TrustPolicy{CertificateIdentity: "release@example.invalid", OIDCIssuer: "https://issuer.example.invalid"}
	verifier, err := New(Config{Executable: helperExecutable, Policy: policy, Timeout: 3 * time.Second, MaxStdout: 1024, MaxStderr: 1024})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	if got := verifier.Verify(context.Background(), testImage("verified"), policy); got.Status != q1.SignatureVerified || got.PolicyType != "KEYLESS_CERTIFICATE_IDENTITY" {
		t.Fatalf("verified result = %+v", got)
	}
	if got := verifier.Verify(context.Background(), testImage("failed"), policy); got.Status != q1.SignatureVerifyFailed || got.ReasonCode != q1.DiagnosticSignatureFailed {
		t.Fatalf("verification failure = %+v", got)
	}
	if got := verifier.Verify(context.Background(), testImage("registry"), policy); got.Status != q1.SignatureToolError || got.ReasonCode != q1.DiagnosticRegistryUnavailable {
		t.Fatalf("registry failure = %+v", got)
	}
	if got := verifier.Verify(context.Background(), testImage("large"), policy); got.Status != q1.SignatureToolError {
		t.Fatalf("output-limit result = %+v", got)
	}
	if got := verifier.Verify(context.Background(), testImage("verified"), q1.TrustPolicy{}); got.Status != q1.SignatureToolError {
		t.Fatalf("policy mismatch result = %+v", got)
	}
}

func TestVerifierTimeoutStopsSubprocessAndNeverReturnsRawDiagnostics(t *testing.T) {
	policy := q1.TrustPolicy{PublicKeyPath: "test.pub"}
	verifier, err := New(Config{Executable: helperExecutable, Policy: policy, Timeout: time.Second})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	started := time.Now()
	got := verifier.Verify(context.Background(), testImage("sleep"), policy)
	if got.Status != q1.SignatureToolError || got.ReasonCode != "COSIGN_TIMEOUT" || time.Since(started) > 2*time.Second {
		t.Fatalf("timeout result = %+v after %v", got, time.Since(started))
	}
}

func TestDigestTargetRejectsMutableTag(t *testing.T) {
	target, ok := digestTarget(testImage("api"))
	if !ok || target != "registry.example/api@"+testDigest {
		t.Fatalf("digestTarget() = %q, %v", target, ok)
	}
	image := testImage("api")
	image.Digest = ""
	if _, ok := digestTarget(image); ok {
		t.Fatal("digestTarget accepted a tag without digest")
	}
}

func TestDigestTargetRejectsCLIOptionAndWhitespaceInjection(t *testing.T) {
	image := testImage("safe")
	image.Registry = "--key"
	if _, ok := digestTarget(image); ok {
		t.Fatal("digestTarget accepted an image reference that begins with a CLI option")
	}
	image = testImage("unsafe repository")
	if _, ok := digestTarget(image); ok {
		t.Fatal("digestTarget accepted whitespace in an image argument")
	}
}
