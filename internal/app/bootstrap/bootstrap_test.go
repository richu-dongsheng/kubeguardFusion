package bootstrap_test

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/bootstrap"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/config"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/sourcehealth"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

// testConfig builds a validated configuration rooted in a temp directory.
func testConfig(t *testing.T) config.Config {
	t.Helper()

	base := t.TempDir()
	cfg := config.Default()
	cfg.Storage.SQLitePath = filepath.Join(base, "kubeguard-fusion.db")
	cfg.Storage.EvidenceDir = filepath.Join(base, "evidence")
	cfg.EvidenceStore.MaxBytes = 1 << 20

	resolved, err := cfg.ResolvePaths(base)
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	if err := resolved.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return resolved
}

// quietLogger discards log output so tests stay readable.
func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestNewWiresInfrastructureWithoutACluster verifies the degraded startup path
// required by 05 §47: no cluster configured must still produce a usable app.
func TestNewWiresInfrastructureWithoutACluster(t *testing.T) {
	app, err := bootstrap.New(context.Background(), bootstrap.Options{
		Config: testConfig(t),
		Logger: quietLogger(),
		Clock:  clock.NewFixed("2026-10-04T10:00:00Z"),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		if err := app.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})

	if app.PersistenceAvailable() != true {
		t.Error("persistence should be available with a valid config")
	}
	if app.Repos == nil {
		t.Error("repositories must be wired")
	}
	if app.ReadPlaneConfigured() {
		// Read plane is NOT configured in this fixture.
		t.Error("read plane must not be configured when no kubeconfig is configured")
	}
	// 未配置 = UNAVAILABLE，不是 UNKNOWN：这是"没有能力"，不是"无法判定"。
	if got := app.KubernetesHealth(); got.State != domain.SourceHealthUnavailable {
		t.Errorf("kubernetes health = %s, want UNAVAILABLE", got.State)
	}
	if got := app.KubernetesHealth(); got.Configured {
		t.Error("KubernetesHealth.Configured must be false when no kubeconfig is configured")
	}
	if app.Evidence == nil {
		t.Error("evidence store must be wired")
	}
	if app.IDs == nil {
		t.Error("id generator must be wired")
	}
	if app.SourceHealth == nil {
		t.Error("source health registry must be wired")
	}
	if app.AgentDiagnostic != "AGENT_DISABLED" {
		t.Errorf("AgentDiagnostic = %q, want AGENT_DISABLED", app.AgentDiagnostic)
	}

	// The database file and evidence directory must exist on disk.
	if _, err := os.Stat(filepath.Join(filepath.Dir(app.Config.Storage.SQLitePath), "kubeguard-fusion.db")); err != nil {
		t.Errorf("sqlite file was not created: %v", err)
	}
	if _, err := os.Stat(app.Config.Storage.EvidenceDir); err != nil {
		t.Errorf("evidence directory was not created: %v", err)
	}
}

func TestBootstrapStartsAndStopsTrivyDatabaseMaintenance(t *testing.T) {
	base := t.TempDir()
	executable := filepath.Join(base, "fake-trivy")
	if runtime.GOOS == "windows" {
		executable += ".exe"
	}
	build := exec.Command("go", "build", "-o", executable, filepath.Join("..", "..", "adapters", "trivy", "testdata", "fake_trivy", "main.go"))
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake Trivy: %v: %s", err, strings.TrimSpace(string(output)))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cfg := testConfig(t)
	cfg.Q1.TrivyExecutable = executable
	cfg.Q1.TrivyCacheDir = filepath.Join(base, "trivy-cache")
	cfg.Q1.TrivyDBCheckIntervalSeconds = 1
	if err := os.MkdirAll(cfg.Q1.TrivyCacheDir, 0700); err != nil {
		t.Fatalf("create fake Trivy cache: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cfg.Q1.TrivyCacheDir, "fake-db-state"), []byte("stale"), 0600); err != nil {
		t.Fatalf("seed stale fake Trivy cache: %v", err)
	}
	app, err := bootstrap.New(ctx, bootstrap.Options{Config: cfg, Logger: quietLogger()})
	if err != nil {
		cancel()
		t.Fatalf("bootstrap.New: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		status := app.TrivyDatabaseMaintenanceStatus()
		if status != nil && status.State == "READY" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	status := app.TrivyDatabaseMaintenanceStatus()
	if status == nil || status.State != "READY" || status.DatabaseVersion != "2" {
		cancel()
		_ = app.Close()
		t.Fatalf("startup maintenance did not report ready metadata: %+v", status)
	}
	updates, err := os.ReadFile(filepath.Join(cfg.Q1.TrivyCacheDir, "update-count"))
	if err != nil || strings.TrimSpace(string(updates)) != "1" {
		cancel()
		_ = app.Close()
		t.Fatalf("startup maintenance update count = %q, err=%v; want one update", updates, err)
	}
	cancel()
	if err := app.Close(); err != nil {
		t.Fatalf("App.Close after maintenance cancellation: %v", err)
	}
}

func TestInvalidOptionalAgentConfigurationDoesNotBlockCoreBootstrap(t *testing.T) {
	cfg := testConfig(t)
	cfg.Agent.Enabled = true
	cfg.Agent.ProviderURL = "http://localhost/v1"
	app, err := bootstrap.New(context.Background(), bootstrap.Options{Config: cfg, Logger: quietLogger()})
	if err != nil {
		t.Fatalf("invalid optional Agent config blocked core startup: %v", err)
	}
	t.Cleanup(func() {
		if err := app.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	if !app.PersistenceAvailable() {
		t.Fatal("Agent configuration failure disabled core persistence")
	}
	if app.Agent != nil {
		t.Fatal("invalid optional Agent configuration must leave Agent unavailable")
	}
	if app.AgentDiagnostic != "AGENT_CONFIG_INVALID" {
		t.Fatalf("AgentDiagnostic = %q, want AGENT_CONFIG_INVALID", app.AgentDiagnostic)
	}
}

// TestReadPlaneUnavailableIsNotReportedAsClean verifies that with no cluster
// configured, the Kubernetes source is marked unavailable and never healthy.
func TestReadPlaneUnavailableIsNotReportedAsClean(t *testing.T) {
	app, err := bootstrap.New(context.Background(), bootstrap.Options{
		Config: testConfig(t),
		Logger: quietLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	health, err := app.SourceHealth.Get(sourcehealth.SourceKubernetesAPI)
	if err != nil {
		t.Fatalf("Get source health: %v", err)
	}
	if health.Health == domain.SourceHealthHealthy {
		t.Error("an unconfigured read plane must not be reported HEALTHY: no alert != no risk")
	}
	if sourcehealth.IsUsable(health) {
		t.Error("an unavailable read plane must not be usable for a clean conclusion")
	}
}

// TestProbeReadPlaneWithoutReaderReportsUnknown verifies the probe degrades
// honestly instead of claiming reachability.
func TestProbeReadPlaneWithoutReaderReportsUnknown(t *testing.T) {
	app, err := bootstrap.New(context.Background(), bootstrap.Options{
		Config: testConfig(t),
		Logger: quietLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	info := app.ProbeReadPlane(context.Background())
	if info.Status != "UNKNOWN" {
		t.Errorf("status = %s, want UNKNOWN", info.Status)
	}
	if info.Error == "" {
		t.Error("expected an explanatory error summary")
	}
}

// TestIDsAreIssuedThroughTheWiredupGenerator verifies the composition root
// provides a working centralized generator.
func TestIDsAreIssuedThroughTheWiredupGenerator(t *testing.T) {
	app, err := bootstrap.New(context.Background(), bootstrap.Options{
		Config: testConfig(t),
		Logger: quietLogger(),
		Clock:  clock.NewFixed("2026-10-04T10:00:00Z"),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	id, err := app.IDs.NewID(domain.PrefixAnalysisRun)
	if err != nil {
		t.Fatalf("NewID: %v", err)
	}
	if len(id) <= len(domain.PrefixAnalysisRun) {
		t.Errorf("generated id %q is too short", id)
	}
}

// TestStrictModeFailsWithoutReadPlane verifies the strict switch used by tests
// and CI makes a missing read plane fatal instead of degraded.
func TestStrictModeFailsWithoutReadPlane(t *testing.T) {
	_, err := bootstrap.New(context.Background(), bootstrap.Options{
		Config: testConfig(t),
		Logger: quietLogger(),
		Strict: true,
	})
	if err == nil {
		t.Fatal("strict mode must fail when the read plane is not configured")
	}
}

// TestStrictModeFailsOnUnusableStoragePath verifies strict mode surfaces a
// persistence failure rather than silently disabling persistence.
func TestStrictModeFailsOnUnusableStoragePath(t *testing.T) {
	cfg := testConfig(t)
	// Point SQLite at a path whose parent is a file, which cannot be a directory.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	cfg.Storage.SQLitePath = filepath.Join(blocker, "nested", "db.sqlite")

	if _, err := bootstrap.New(context.Background(), bootstrap.Options{
		Config: cfg,
		Logger: quietLogger(),
		Strict: true,
	}); err == nil {
		t.Fatal("strict mode must fail when the database cannot be opened")
	}
}

// TestDegradedModeSurvivesUnusableStoragePath verifies the competition default:
// a database problem disables persistence but does not stop the server.
func TestDegradedModeSurvivesUnusableStoragePath(t *testing.T) {
	cfg := testConfig(t)
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	cfg.Storage.SQLitePath = filepath.Join(blocker, "nested", "db.sqlite")

	app, err := bootstrap.New(context.Background(), bootstrap.Options{
		Config: cfg,
		Logger: quietLogger(),
	})
	if err != nil {
		t.Fatalf("degraded startup must not fail: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	if app.PersistenceAvailable() {
		t.Error("persistence must report unavailable when the database cannot be opened")
	}
	if app.Repos != nil {
		t.Error("repositories must not be wired without a store")
	}
	// Evidence store still works, so the rest of the platform is usable.
	if app.Evidence == nil {
		t.Error("evidence store must still be wired in degraded mode")
	}
}

// TestCloseIsIdempotent verifies cleanup can be called twice.
func TestCloseIsIdempotent(t *testing.T) {
	app, err := bootstrap.New(context.Background(), bootstrap.Options{
		Config: testConfig(t),
		Logger: quietLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := app.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := app.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if app.PersistenceAvailable() {
		t.Error("persistence must report unavailable after Close")
	}
}

// TestCloseOnNilAppIsSafe verifies the zero value is handled.
func TestCloseOnNilAppIsSafe(t *testing.T) {
	var app *bootstrap.App

	if err := app.Close(); err != nil {
		t.Errorf("nil App Close: %v", err)
	}
	if app.PersistenceAvailable() || app.ReadPlaneConfigured() {
		t.Error("nil App must report no capabilities")
	}
	// nil App 的 health 必须安全返回 UNAVAILABLE，而不是 panic 或 UNKNOWN。
	if got := app.KubernetesHealth(); got.State != domain.SourceHealthUnavailable {
		t.Errorf("nil App health = %s, want UNAVAILABLE", got.State)
	}
	if app.KubernetesHealth().Healthy() {
		t.Error("nil App must never report a healthy read plane")
	}
}

// TestEvidenceStoreIsUsableThroughBootstrap verifies the wired evidence store
// actually stores and returns artifacts.
func TestEvidenceStoreIsUsableThroughBootstrap(t *testing.T) {
	app, err := bootstrap.New(context.Background(), bootstrap.Options{
		Config: testConfig(t),
		Logger: quietLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	ref, err := app.Evidence.Put("trivy/2026-10-04/payment-api", []byte(`{"ok":true}`))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	got, err := app.Evidence.Get(ref)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != `{"ok":true}` {
		t.Errorf("Get = %q", got)
	}
}
