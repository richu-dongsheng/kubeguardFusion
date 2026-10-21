package trivy

import (
	"context"
	"errors"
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
	dir, err := os.MkdirTemp("", "fusion-trivy-helper-")
	if err != nil {
		panic(err)
	}
	name := "fake-trivy"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	helperExecutable = filepath.Join(dir, name)
	build := exec.Command("go", "build", "-o", helperExecutable, filepath.Join("testdata", "fake_trivy", "main.go"))
	if output, err := build.CombinedOutput(); err != nil {
		_ = os.Remove(helperExecutable)
		_ = os.Remove(dir)
		panic("build fake Trivy helper: " + strings.TrimSpace(string(output)))
	}
	code := m.Run()
	_ = os.Remove(helperExecutable)
	_ = os.Remove(dir)
	os.Exit(code)
}

const testDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func testImage(repository string) domain.ImageRef {
	return domain.ImageRef{Registry: "registry.example", Repository: repository, Tag: "mutable-tag", Digest: testDigest}
}

func newTestAdapter(t *testing.T, timeout time.Duration) *Adapter {
	t.Helper()
	adapter, err := New(Config{Executable: helperExecutable, Timeout: timeout, MaxStdout: 1024, MaxStderr: 1024, MaxConcurrency: 1})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	return adapter
}

func TestDigestTargetDiscardsTagAndRejectsMutableIdentity(t *testing.T) {
	target, ok := digestTarget(testImage("safe"))
	if !ok || target != "registry.example/safe@"+testDigest {
		t.Fatalf("digestTarget() = %q, %v", target, ok)
	}
	image := testImage("safe")
	image.Digest = ""
	if _, ok := digestTarget(image); ok {
		t.Fatal("digestTarget accepted a mutable Tag without a digest")
	}
}

func TestDigestTargetRejectsCLIOptionAndWhitespaceInjection(t *testing.T) {
	image := testImage("safe")
	image.Registry = "--cache-dir"
	if _, ok := digestTarget(image); ok {
		t.Fatal("digestTarget accepted an image reference that begins with a CLI option")
	}
	image = testImage("unsafe repository")
	if _, ok := digestTarget(image); ok {
		t.Fatal("digestTarget accepted whitespace in an image argument")
	}
}

func TestReportIdentityRequiresDigestBoundary(t *testing.T) {
	target, _ := digestTarget(testImage("api"))
	if !reportMatchesTarget(q1.ImageScanReport{ArtifactName: target}, target, testDigest) {
		t.Fatal("exact report target was rejected")
	}
	if reportMatchesTarget(q1.ImageScanReport{ArtifactName: "prefix-" + testDigest}, target, testDigest) {
		t.Fatal("report with an embedded but unbound digest was accepted")
	}
	if reportMatchesTarget(q1.ImageScanReport{RepoDigests: []string{"registry.example/api@sha256:1111" + strings.Repeat("1", 59)}}, target, testDigest) {
		t.Fatal("report with a non-exact digest was accepted")
	}
}

func TestCommandArgsPassCachePathAsOneArgumentBeforeFixedCommand(t *testing.T) {
	adapter := &Adapter{cfg: Config{CacheDir: filepath.Join(t.TempDir(), "cache with spaces")}}
	args := adapter.commandArgs("image", "--skip-db-update")
	if len(args) != 4 || args[0] != "--cache-dir" || args[1] != adapter.cfg.CacheDir || args[2] != "image" || args[3] != "--skip-db-update" {
		t.Fatalf("commandArgs() = %#v", args)
	}
}

func TestSafeEnvironmentPassesProxyAliasesAndFiltersSecrets(t *testing.T) {
	got := safeEnvironment([]string{
		"PATH=C:\\tools",
		"http_proxy=http://lower.example:8080",
		"HTTP_PROXY=http://upper.example:8080",
		"https_proxy=http://secure.example:8443",
		"no_proxy=.cluster.local",
		"KGF_AGENT_API_TOKEN=agent-secret",
		"KGF_AGENT_PROVIDER_API_KEY=provider-secret",
		"KUBECONFIG=C:\\private\\kubeconfig",
		"OTHER_API_KEY=other-secret",
	})
	values := make(map[string]string, len(got))
	for _, pair := range got {
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			t.Fatalf("malformed environment entry: %q", pair)
		}
		canonical := strings.ToUpper(key)
		if _, exists := values[canonical]; exists {
			t.Fatalf("duplicate case-insensitive environment name %q", canonical)
		}
		values[canonical] = value
	}
	if values["HTTP_PROXY"] != "http://upper.example:8080" || values["HTTPS_PROXY"] != "http://secure.example:8443" || values["NO_PROXY"] != ".cluster.local" {
		t.Fatalf("proxy environment was not preserved deterministically: %#v", values)
	}
	for _, forbidden := range []string{"KGF_AGENT_API_TOKEN", "KGF_AGENT_PROVIDER_API_KEY", "KUBECONFIG", "OTHER_API_KEY"} {
		if _, ok := values[forbidden]; ok {
			t.Errorf("sensitive environment variable %s was passed", forbidden)
		}
	}
}

func TestAdapterSubprocessReceivesProxyWithoutLeakingEnvironmentValues(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://http-proxy.example:8080")
	t.Setenv("HTTPS_PROXY", "http://proxy-user:proxy-password@proxy.example:8443")
	t.Setenv("NO_PROXY", ".cluster.local,localhost")
	t.Setenv("KGF_AGENT_API_TOKEN", "agent-secret-fixture")
	t.Setenv("KGF_AGENT_PROVIDER_API_KEY", "provider-secret-fixture")
	t.Setenv("KUBECONFIG", `C:\private\kubeconfig`)
	adapter := newTestAdapter(t, 3*time.Second)
	if _, err := adapter.ScanImage(context.Background(), testImage("envprobe")); err != nil {
		t.Fatalf("fake Trivy subprocess did not receive the approved proxy variables or received a filtered secret: %v", err)
	}
}

func TestDecodeReportProjectsTrivyFieldsAndRejectsInvalidJSON(t *testing.T) {
	data := []byte(`{"SchemaVersion":2,"ArtifactName":"registry.example/vuln@` + testDigest + `","ArtifactType":"container_image","Metadata":{"RepoDigests":["registry.example/vuln@` + testDigest + `"]},"Results":[{"Target":"alpine:3.20","Class":"os-pkgs","Type":"alpine","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1234","PkgName":"demo","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"HIGH"}]}]}`)
	report, err := decodeReport(data)
	if err != nil {
		t.Fatalf("decodeReport(): %v", err)
	}
	if report.SchemaVersion != 2 || report.ResultCount != 1 || report.VulnerabilityTargetCount != 1 || len(report.Vulnerabilities) != 1 || report.Vulnerabilities[0].ID != "CVE-2026-1234" ||
		report.Vulnerabilities[0].Package != "demo" || report.Vulnerabilities[0].FixedVersion != "1.1" {
		t.Fatalf("unexpected report projection: %+v", report)
	}
	if _, err := decodeReport([]byte(`{"SchemaVersion":2} {}`)); err == nil {
		t.Fatal("decodeReport accepted trailing JSON")
	}
	if _, err := decodeReport([]byte(`{`)); err == nil {
		t.Fatal("decodeReport accepted invalid JSON")
	}
}

func TestDecodeReportAcceptsUnknownAndRejectsInvalidSeverity(t *testing.T) {
	unknown := []byte(`{"SchemaVersion":2,"ArtifactName":"registry.example/vuln@` + testDigest + `","Metadata":{"RepoDigests":["registry.example/vuln@` + testDigest + `"]},"Results":[{"Target":"alpine:3.20","Class":"os-pkgs","Type":"alpine","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1234","PkgName":"demo","Severity":"UNKNOWN"}]}]}`)
	report, err := decodeReport(unknown)
	if err != nil || len(report.Vulnerabilities) != 1 || report.Vulnerabilities[0].Severity != "UNKNOWN" {
		t.Fatalf("decodeReport rejected legal UNKNOWN: %+v, %v", report, err)
	}
	invalid := []byte(strings.Replace(string(unknown), `"UNKNOWN"`, `"SEVERE"`, 1))
	if _, err := decodeReport(invalid); err == nil {
		t.Fatal("decodeReport accepted severity outside Trivy's supported enum")
	}
}

func TestDecodeReportProjectsStructuredVulnerabilityCoverage(t *testing.T) {
	base := `"SchemaVersion":2,"ArtifactName":"registry.example/safe@` + testDigest + `","Metadata":{"RepoDigests":["registry.example/safe@` + testDigest + `"]}`
	tests := []struct {
		name                     string
		results                  string
		wantResults, wantTargets int
	}{
		{name: "empty Results", results: `[]`, wantResults: 0, wantTargets: 0},
		{name: "non vulnerability target", results: `[{"Target":"config","Class":"config","Type":"kubernetes"}]`, wantResults: 1, wantTargets: 0},
		{name: "valid target without vulnerabilities", results: `[{"Target":"alpine:3.20","Class":"os-pkgs","Type":"alpine"}]`, wantResults: 1, wantTargets: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report, err := decodeReport([]byte(`{` + base + `,"Results":` + tt.results + `}`))
			if err != nil {
				t.Fatal(err)
			}
			if report.ResultCount != tt.wantResults || report.VulnerabilityTargetCount != tt.wantTargets || len(report.Vulnerabilities) != 0 {
				t.Fatalf("unexpected coverage projection: %+v", report)
			}
		})
	}
}

func TestAdapterScansThroughBoundedSubprocess(t *testing.T) {
	adapter := newTestAdapter(t, 3*time.Second)
	metadata, err := adapter.Metadata(context.Background())
	if err != nil || metadata.Version != "0.75.0" || metadata.DatabaseVersion != "2" {
		t.Fatalf("Metadata() = %+v, %v", metadata, err)
	}
	safe, err := adapter.ScanImage(context.Background(), testImage("safe"))
	if err != nil || len(safe.Vulnerabilities) != 0 {
		t.Fatalf("safe ScanImage() = %+v, %v", safe, err)
	}
	vuln, err := adapter.ScanImage(context.Background(), testImage("vuln"))
	if err != nil || len(vuln.Vulnerabilities) != 1 || vuln.Vulnerabilities[0].Severity != "HIGH" {
		t.Fatalf("vulnerable ScanImage() = %+v, %v", vuln, err)
	}
	unknown, err := adapter.ScanImage(context.Background(), testImage("unknown"))
	if err != nil || len(unknown.Vulnerabilities) != 1 || unknown.Vulnerabilities[0].Severity != "UNKNOWN" {
		t.Fatalf("UNKNOWN ScanImage() = %+v, %v", unknown, err)
	}
	if _, err := adapter.ScanImage(context.Background(), testImage("badseverity")); q1.FailureCode(err) != q1.DiagnosticScanFailed {
		t.Fatalf("invalid severity FailureCode() = %q, want %q", q1.FailureCode(err), q1.DiagnosticScanFailed)
	}
}

func TestAdapterReturnsStructuredTargetCoverageForAnalyzer(t *testing.T) {
	adapter := newTestAdapter(t, 3*time.Second)
	empty, err := adapter.ScanImage(context.Background(), testImage("safe"))
	if err != nil || empty.ResultCount != 0 || empty.VulnerabilityTargetCount != 0 {
		t.Fatalf("empty report coverage = results:%d targets:%d err:%v", empty.ResultCount, empty.VulnerabilityTargetCount, err)
	}
	nontarget, err := adapter.ScanImage(context.Background(), testImage("notarget"))
	if err != nil || nontarget.ResultCount != 1 || nontarget.VulnerabilityTargetCount != 0 {
		t.Fatalf("non-vulnerability report coverage = results:%d targets:%d err:%v", nontarget.ResultCount, nontarget.VulnerabilityTargetCount, err)
	}
	valid, err := adapter.ScanImage(context.Background(), testImage("vuln"))
	if err != nil || valid.VulnerabilityTargetCount != 1 || len(valid.Vulnerabilities) != 1 {
		t.Fatalf("valid vulnerability target projection = %+v err:%v", valid, err)
	}
}

func TestAdapterClassifiesFailuresWithoutLeakingProcessOutput(t *testing.T) {
	adapter := newTestAdapter(t, 3*time.Second)
	for _, test := range []struct {
		repository string
		want       string
	}{
		{repository: "invalid", want: q1.DiagnosticScanFailed},
		{repository: "exit", want: q1.DiagnosticRegistryUnavailable},
		{repository: "stdoutlarge", want: q1.DiagnosticScanOutputTooLarge},
		{repository: "stderrlarge", want: q1.DiagnosticScanOutputTooLarge},
	} {
		t.Run(test.repository, func(t *testing.T) {
			_, err := adapter.ScanImage(context.Background(), testImage(test.repository))
			if got := q1.FailureCode(err); got != test.want {
				t.Fatalf("FailureCode() = %q, want %q (err=%v)", got, test.want, err)
			}
			if strings.Contains(err.Error(), "registry denied") || strings.Contains(err.Error(), testDigest) {
				t.Fatalf("error leaked subprocess output or image identity: %v", err)
			}
		})
	}
	missing, err := New(Config{Executable: filepath.Join(t.TempDir(), "missing-trivy.exe")})
	if err != nil {
		t.Fatalf("New(missing executable) should defer availability to execution: %v", err)
	}
	_, err = missing.ScanImage(context.Background(), testImage("safe"))
	if got := q1.FailureCode(err); got != q1.DiagnosticScannerUnavailable {
		t.Fatalf("missing scanner FailureCode() = %q", got)
	}
}

func TestAdapterTimeoutCancellationAndSemaphoreWaitAreBounded(t *testing.T) {
	adapter := newTestAdapter(t, time.Second)
	_, err := adapter.ScanImage(context.Background(), testImage("sleep"))
	if got := q1.FailureCode(err); got != q1.DiagnosticScanTimeout {
		t.Fatalf("timeout FailureCode() = %q, err=%v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = adapter.ScanImage(ctx, testImage("safe"))
	if got := q1.FailureCode(err); got != "TRIVY_CANCELLED" {
		t.Fatalf("cancel FailureCode() = %q, err=%v", got, err)
	}

	adapter = newTestAdapter(t, time.Second)
	if err := adapter.acquire(context.Background()); err != nil {
		t.Fatalf("occupy semaphore: %v", err)
	}
	started := time.Now()
	_, err = adapter.ScanImage(context.Background(), testImage("safe"))
	if got := q1.FailureCode(err); got != q1.DiagnosticScanTimeout {
		t.Fatalf("semaphore wait FailureCode() = %q, err=%v", got, err)
	}
	if time.Since(started) > 2*time.Second {
		t.Fatalf("semaphore wait exceeded operation timeout: %v", time.Since(started))
	}
	adapter.release()
}

func TestLimitedBufferRetainsOnlyConfiguredBytes(t *testing.T) {
	buffer := &limitedBuffer{limit: 5}
	if _, err := buffer.Write([]byte("0123456789")); err != nil {
		t.Fatalf("Write(): %v", err)
	}
	if got := string(buffer.Bytes()); got != "01234" || !buffer.exceeded {
		t.Fatalf("limited buffer = %q, exceeded=%v", got, buffer.exceeded)
	}
}

func TestFailureCodeForCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(ctx.Err(), context.Canceled) || contextFailureCode(ctx) != "TRIVY_CANCELLED" {
		t.Fatalf("unexpected canceled context classification: %v / %s", ctx.Err(), contextFailureCode(ctx))
	}
}
