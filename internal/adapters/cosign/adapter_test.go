package cosign

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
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

var testRepositories = []string{"registry.example/verified", "registry.example/failed", "registry.example/registry", "registry.example/large", "registry.example/sleep", "registry.example/wrongidentity", "registry.example/envprobe", "registry.example/proxyfail"}

func testPolicy() q1.TrustPolicy {
	return q1.TrustPolicy{CertificateIdentity: "release@example.invalid", OIDCIssuer: "https://issuer.example.invalid",
		CosignRepository: "ghcr.io/kyverno/signatures", TrustedImageRepositories: append([]string(nil), testRepositories...)}
}

func testImage(repository string) domain.ImageRef {
	return domain.ImageRef{Registry: "registry.example", Repository: repository, Tag: "mutable", Digest: testDigest}
}

func TestTrustPolicyMustBeExplicitAndExact(t *testing.T) {
	if _, err := New(Config{Executable: helperExecutable}); err == nil {
		t.Fatal("New() accepted a missing trust policy")
	}
	if _, err := New(Config{Executable: helperExecutable, Policy: q1.TrustPolicy{CertificateIdentity: "release@.*", OIDCIssuer: "https://issuer.example.invalid", TrustedImageRepositories: testRepositories}}); err == nil {
		t.Fatal("New() accepted a wildcard certificate identity")
	}
	if _, err := New(Config{Executable: helperExecutable, Policy: q1.TrustPolicy{CertificateIdentity: "release@example.invalid", OIDCIssuer: "https://issuer.example.invalid", TrustedImageRepositories: testRepositories}}); err != nil {
		t.Fatalf("exact certificate identity policy should be accepted: %v", err)
	}
	if _, err := New(Config{Executable: helperExecutable, Policy: q1.TrustPolicy{CertificateIdentity: "release@example.invalid", OIDCIssuer: "https://issuer.example.invalid"}}); err == nil {
		t.Fatal("New() accepted a trust policy without an explicit image repository scope")
	}
	if _, err := New(Config{Executable: helperExecutable, Policy: q1.TrustPolicy{PublicKeyPath: "test.pub", CertificateIdentity: "release@example.invalid", OIDCIssuer: "https://issuer.example.invalid", TrustedImageRepositories: testRepositories}}); err == nil {
		t.Fatal("New() accepted two trust policies at once")
	}
}

func TestVerifierDistinguishesVerificationAndExecutionResults(t *testing.T) {
	policy := testPolicy()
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
	if got := verifier.Verify(context.Background(), testImage("wrongidentity"), policy); got.Status != q1.SignatureVerifyFailed || got.ReasonCode != q1.DiagnosticSignatureFailed {
		t.Fatalf("wrong certificate identity = %+v", got)
	}
	if got := verifier.Verify(context.Background(), testImage("registry"), policy); got.Status != q1.SignatureToolError || got.ReasonCode != q1.DiagnosticRegistryUnavailable {
		t.Fatalf("registry failure = %+v", got)
	}
	if got := verifier.Verify(context.Background(), testImage("proxyfail"), policy); got.Status != q1.SignatureToolError || got.ReasonCode != q1.DiagnosticRegistryUnavailable {
		t.Fatalf("proxy failure = %+v", got)
	}
	if got := verifier.Verify(context.Background(), testImage("large"), policy); got.Status != q1.SignatureToolError {
		t.Fatalf("output-limit result = %+v", got)
	}
	if got := verifier.Verify(context.Background(), testImage("verified"), q1.TrustPolicy{}); got.Status != q1.SignatureToolError {
		t.Fatalf("policy mismatch result = %+v", got)
	}
	if got := verifier.Verify(context.Background(), testImage("outside-scope"), policy); got.Status != q1.SignatureNotConfigured || got.ReasonCode != q1.DiagnosticTrustScopeMismatch {
		t.Fatalf("out-of-scope image was evaluated under Kyverno policy: %+v", got)
	}
}

func TestCosignSubprocessReceivesExplicitRepositoryAndSafeProxyEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://http-proxy.example:8080")
	t.Setenv("HTTPS_PROXY", "http://proxy-user:proxy-password@proxy.example:8443")
	t.Setenv("NO_PROXY", ".cluster.local,localhost")
	t.Setenv("KGF_AGENT_API_TOKEN", "agent-secret-fixture")
	t.Setenv("KGF_AGENT_PROVIDER_API_KEY", "provider-secret-fixture")
	t.Setenv("KUBECONFIG", `C:\private\kubeconfig`)
	t.Setenv("COSIGN_REPOSITORY", "attacker.example/ignored")
	policy := testPolicy()
	verifier, err := New(Config{Executable: helperExecutable, Policy: policy, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	if got := verifier.Verify(context.Background(), testImage("envprobe"), policy); got.Status != q1.SignatureVerified {
		t.Fatalf("environment probe result = %+v", got)
	}
}

func TestSafeEnvironmentCollapsesProxyAliasesAndFiltersCredentials(t *testing.T) {
	env := safeEnvironment([]string{
		"http_proxy=http://lower.example:8080", "HTTP_PROXY=http://upper.example:8080",
		"https_proxy=http://secure.example:8443", "no_proxy=.cluster.local",
		"COSIGN_REPOSITORY=attacker.example/ignored", "KGF_AGENT_API_TOKEN=secret", "KUBECONFIG=private",
	}, "ghcr.io/kyverno/signatures")
	values := make(map[string]string)
	for _, pair := range env {
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			t.Fatalf("malformed environment entry %q", pair)
		}
		canonical := strings.ToUpper(key)
		if _, exists := values[canonical]; exists {
			t.Fatalf("duplicate environment name %q", canonical)
		}
		values[canonical] = value
	}
	if values["HTTP_PROXY"] != "http://upper.example:8080" || values["HTTPS_PROXY"] != "http://secure.example:8443" ||
		values["NO_PROXY"] != ".cluster.local" || values["COSIGN_REPOSITORY"] != "ghcr.io/kyverno/signatures" {
		t.Fatalf("approved environment mismatch: %#v", values)
	}
	for _, forbidden := range []string{"KGF_AGENT_API_TOKEN", "KUBECONFIG"} {
		if _, ok := values[forbidden]; ok {
			t.Errorf("sensitive environment variable %s was passed", forbidden)
		}
	}
}

func TestVerifierTimeoutStopsSubprocessAndNeverReturnsRawDiagnostics(t *testing.T) {
	policy := q1.TrustPolicy{PublicKeyPath: "test.pub", TrustedImageRepositories: testRepositories}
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
