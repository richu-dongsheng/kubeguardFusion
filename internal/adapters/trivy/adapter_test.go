package trivy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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
	return newTestAdapterWithState(t, timeout, "")
}

func newTestAdapterWithState(t *testing.T, timeout time.Duration, state string) *Adapter {
	return newTestAdapterWithStateAndConcurrency(t, timeout, state, 1)
}

func newTestAdapterWithStateAndConcurrency(t *testing.T, timeout time.Duration, state string, concurrency int) *Adapter {
	t.Helper()
	cacheDir := filepath.Join(t.TempDir(), "cache with spaces")
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	if state != "" {
		if err := os.WriteFile(filepath.Join(cacheDir, "fake-db-state"), []byte(state), 0600); err != nil {
			t.Fatal(err)
		}
	}
	adapter, err := New(Config{Executable: helperExecutable, CacheDir: cacheDir, Timeout: timeout, MaxStdout: 1024, MaxStderr: 1024, MaxConcurrency: concurrency})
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

func TestEnsureDatabaseFreshCacheDoesNotUpdate(t *testing.T) {
	adapter := newTestAdapter(t, 3*time.Second)
	status, err := adapter.EnsureDatabase(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status != DatabaseMaintenanceReady || updateCount(t, adapter.cfg.CacheDir) != 0 {
		t.Fatalf("EnsureDatabase() = %s, update count = %d; want READY without update", status, updateCount(t, adapter.cfg.CacheDir))
	}
	snapshot := adapter.Snapshot()
	if snapshot.State != DatabaseStateReady || snapshot.DatabaseVersion != "2" || snapshot.UpdatedAt == "" || snapshot.NextUpdate == "" || snapshot.LastCheckedAt == "" {
		t.Fatalf("fresh cache status is incomplete: %+v", snapshot)
	}
}

func TestEnsureDatabaseUpdatesMissingAndStaleCaches(t *testing.T) {
	for _, state := range []string{"missing", "stale"} {
		t.Run(state, func(t *testing.T) {
			adapter := newTestAdapterWithState(t, 3*time.Second, state)
			status, err := adapter.EnsureDatabase(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if status != DatabaseMaintenanceUpdated || updateCount(t, adapter.cfg.CacheDir) != 1 {
				t.Fatalf("EnsureDatabase() = %s, update count = %d; want UPDATED once", status, updateCount(t, adapter.cfg.CacheDir))
			}
			metadata, err := adapter.Metadata(context.Background())
			if err != nil || q1.DatabaseFreshnessDiagnostic(metadata, time.Now().UTC()) != "" {
				t.Fatalf("updated DB did not pass freshness verification: metadata=%+v err=%v", metadata, err)
			}
		})
	}
}

func TestEnsureDatabaseUpdatesIncompatibleSchemaAndRejectsUnsupportedUpdate(t *testing.T) {
	tests := []struct {
		state string
		want  string
	}{
		{state: "unsupported", want: ""},
		{state: "unsupported-after-update", want: q1.DiagnosticDatabaseVersionUnsupported},
	}
	for _, test := range tests {
		t.Run(test.state, func(t *testing.T) {
			adapter := newTestAdapterWithState(t, 3*time.Second, test.state)
			status, err := adapter.EnsureDatabase(context.Background())
			if test.want != "" {
				if err == nil || status != "" || q1.FailureCode(err) != test.want {
					t.Fatalf("EnsureDatabase() = %s, %v; want %s", status, err, test.want)
				}
			} else if err != nil || status != DatabaseMaintenanceUpdated {
				t.Fatalf("compatible update result = %s, %v; want UPDATED", status, err)
			}
		})
	}
}

func TestEnsureDatabaseUpdateFailureAndStillStaleRemainFailures(t *testing.T) {
	tests := []struct {
		state string
		want  string
	}{
		{state: "update-failure", want: q1.DiagnosticDatabaseUpdateFailed},
		{state: "network-failure", want: q1.DiagnosticDatabaseDownloadUnavailable},
		{state: "stale-after-update", want: q1.DiagnosticDatabaseStale},
	}
	for _, test := range tests {
		t.Run(test.state, func(t *testing.T) {
			adapter := newTestAdapterWithState(t, 4*time.Second, test.state)
			status, err := adapter.EnsureDatabase(context.Background())
			if err == nil || status != "" || q1.FailureCode(err) != test.want {
				t.Fatalf("EnsureDatabase() = %s, %v; want diagnostic %s", status, err, test.want)
			}
			if strings.Contains(strings.ToLower(err.Error()), "no such host") || strings.Contains(strings.ToLower(err.Error()), "failed to connect") {
				t.Fatalf("database update error leaked raw stderr: %v", err)
			}
			if updateCount(t, adapter.cfg.CacheDir) != defaultDBUpdateAttempts {
				t.Fatalf("update attempts = %d, want %d", updateCount(t, adapter.cfg.CacheDir), defaultDBUpdateAttempts)
			}
			cachedState, readErr := os.ReadFile(filepath.Join(adapter.cfg.CacheDir, "fake-db-state"))
			if readErr != nil || string(cachedState) != test.state {
				t.Fatalf("failed update changed existing cache state: state=%q err=%v", cachedState, readErr)
			}
		})
	}
}

func TestEnsureDatabaseUpdateTimeoutHasFixedDiagnostic(t *testing.T) {
	adapter := newTestAdapterWithState(t, time.Second, "update-timeout")
	status, err := adapter.EnsureDatabase(context.Background())
	if err == nil || status != "" || q1.FailureCode(err) != q1.DiagnosticDatabaseUpdateTimeout {
		t.Fatalf("EnsureDatabase() = %s, %v; want %s", status, err, q1.DiagnosticDatabaseUpdateTimeout)
	}
}

func TestEnsureDatabaseSerializesConcurrentMaintenance(t *testing.T) {
	adapter := newTestAdapterWithState(t, 4*time.Second, "stale")
	const workers = 4
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	statuses := make(chan DatabaseMaintenanceStatus, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, err := adapter.EnsureDatabase(context.Background())
			statuses <- status
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	close(statuses)
	inProgress := 0
	for err := range errs {
		if err != nil {
			if q1.FailureCode(err) != q1.DiagnosticDatabaseUpdateInProgress {
				t.Fatal(err)
			}
			inProgress++
		}
	}
	updated := 0
	for status := range statuses {
		if status == DatabaseMaintenanceUpdated {
			updated++
		} else if status != DatabaseMaintenanceReady && status != "" {
			t.Fatalf("unexpected maintenance status %q", status)
		}
	}
	if updated != 1 || updateCount(t, adapter.cfg.CacheDir) != 1 {
		t.Fatalf("updated status count=%d, database updates=%d; want one update", updated, updateCount(t, adapter.cfg.CacheDir))
	}
	if updated+inProgress > workers {
		t.Fatalf("maintenance outcomes exceed worker count: updated=%d in_progress=%d", updated, inProgress)
	}
}

func TestDatabaseMaintenanceExcludesConcurrentImageScan(t *testing.T) {
	adapter := newTestAdapterWithState(t, 3*time.Second, "update-slow")
	maintenanceDone := make(chan error, 1)
	go func() {
		_, err := adapter.EnsureDatabase(context.Background())
		maintenanceDone <- err
	}()

	deadline := time.Now().Add(time.Second)
	for updateCount(t, adapter.cfg.CacheDir) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if updateCount(t, adapter.cfg.CacheDir) == 0 {
		t.Fatal("database update did not start")
	}
	scanDone := make(chan error, 1)
	go func() {
		_, err := adapter.ScanImage(context.Background(), testImage("safe"))
		scanDone <- err
	}()
	if err := <-maintenanceDone; err != nil {
		t.Fatal(err)
	}
	if err := <-scanDone; err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(filepath.Join(adapter.cfg.CacheDir, "calls.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
	updateIndex, scanIndex := -1, -1
	for i, line := range lines {
		if strings.Contains(line, "--download-db-only") {
			updateIndex = i
		}
		if strings.Contains(line, "--skip-db-update") {
			scanIndex = i
		}
	}
	if updateIndex < 0 || scanIndex <= updateIndex {
		t.Fatalf("scan was not serialized behind database update: %q", calls)
	}
}

func TestDatabaseUpdateAndImageScanUseSameCacheDirectory(t *testing.T) {
	adapter := newTestAdapterWithState(t, 4*time.Second, "stale")
	if _, err := adapter.EnsureDatabase(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.ScanImage(context.Background(), testImage("safe")); err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(filepath.Join(adapter.cfg.CacheDir, "calls.log"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(calls)
	if !strings.Contains(text, "image --download-db-only") || !strings.Contains(text, "image --format json --scanners vuln --skip-db-update") {
		t.Fatalf("maintenance and scan commands were not both recorded: %s", text)
	}
}

func TestScanImageChecksDatabaseAndRunsAfterSuccessfulUpdate(t *testing.T) {
	adapter := newTestAdapterWithState(t, 3*time.Second, "stale")
	if _, err := adapter.ScanImage(context.Background(), testImage("safe")); err != nil {
		t.Fatalf("ScanImage() after controlled update: %v", err)
	}
	if got := updateCount(t, adapter.cfg.CacheDir); got != 1 {
		t.Fatalf("database update count = %d, want one", got)
	}
	calls, err := os.ReadFile(filepath.Join(adapter.cfg.CacheDir, "calls.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
	updateIndex, scanIndex := -1, -1
	for i, line := range lines {
		if strings.Contains(line, "--download-db-only") {
			updateIndex = i
		}
		if strings.Contains(line, "--skip-db-update") {
			scanIndex = i
		}
	}
	if updateIndex < 0 || scanIndex <= updateIndex {
		t.Fatalf("Q1 scan did not run after DB update: %q", calls)
	}
	if got := adapter.Snapshot(); got.State != DatabaseStateReady || got.LastMaintenanceAt == "" || got.LastSuccessfulUpdateAt == "" {
		t.Fatalf("successful maintenance status is incomplete: %+v", got)
	}
}

func TestScanImageRefusesStaleOfflineDatabaseBeforeScannerInvocation(t *testing.T) {
	adapter := newTestAdapterWithState(t, 5*time.Second, "network-failure")
	_, err := adapter.ScanImage(context.Background(), testImage("safe"))
	if got := q1.FailureCode(err); got != q1.DiagnosticDatabaseDownloadUnavailable {
		t.Fatalf("ScanImage failure code = %q, want %q (err=%v)", got, q1.DiagnosticDatabaseDownloadUnavailable, err)
	}
	calls, readErr := os.ReadFile(filepath.Join(adapter.cfg.CacheDir, "calls.log"))
	if readErr != nil {
		t.Fatal(readErr)
	}
	if strings.Contains(string(calls), "--skip-db-update") {
		t.Fatalf("scan ran with stale DB after failed update: %q", calls)
	}
	if got := adapter.Snapshot(); got.State != DatabaseStateUpdateFailed || got.DiagnosticCode != q1.DiagnosticDatabaseDownloadUnavailable {
		t.Fatalf("failed update status = %+v", got)
	}
}

func TestConfiguredDBRepositoryPriorityIsPassedToUpdate(t *testing.T) {
	adapter := newTestAdapterWithState(t, 3*time.Second, "stale")
	adapter.cfg.DBRepositories = []string{"ghcr.io/aquasecurity/trivy-db:2", "mirror.gcr.io/aquasec/trivy-db:2"}
	if _, err := adapter.EnsureDatabase(context.Background()); err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(filepath.Join(adapter.cfg.CacheDir, "calls.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(calls), "--db-repository ghcr.io/aquasecurity/trivy-db:2,mirror.gcr.io/aquasec/trivy-db:2") {
		t.Fatalf("configured repository priority was not passed to Trivy: %s", calls)
	}
}

func TestMaintenanceLoopChecksOnStartupAndAtConfiguredInterval(t *testing.T) {
	t.Run("fresh startup and periodic check do not update", func(t *testing.T) {
		adapter := newTestAdapter(t, 4*time.Second)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			adapter.RunMaintenanceLoop(ctx, 25*time.Millisecond, nil)
		}()
		waitForMaintenanceState(t, adapter, DatabaseStateReady)
		firstChecked := adapter.Snapshot().LastCheckedAt
		waitFor(t, time.Second, func() bool { return adapter.Snapshot().LastCheckedAt != firstChecked })
		if got := updateCount(t, adapter.cfg.CacheDir); got != 0 {
			t.Fatalf("fresh DB was needlessly updated %d times", got)
		}
		cancel()
		<-done
	})

	t.Run("expired startup and periodic recovery", func(t *testing.T) {
		adapter := newTestAdapterWithState(t, 5*time.Second, "stale")
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			adapter.RunMaintenanceLoop(ctx, 35*time.Millisecond, nil)
		}()
		waitForMaintenanceState(t, adapter, DatabaseStateReady)
		if got := updateCount(t, adapter.cfg.CacheDir); got != 1 {
			t.Fatalf("expired startup update count = %d, want 1", got)
		}
		if err := os.WriteFile(filepath.Join(adapter.cfg.CacheDir, "fake-db-state"), []byte("stale"), 0600); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 5*time.Second, func() bool {
			return updateCount(t, adapter.cfg.CacheDir) >= 2 && adapter.Snapshot().State == DatabaseStateReady
		})
		cancel()
		<-done
	})
}

func TestMaintenanceLoopCancellationAndFailureRecovery(t *testing.T) {
	t.Run("cancel update during shutdown", func(t *testing.T) {
		adapter := newTestAdapterWithState(t, 8*time.Second, "update-timeout")
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			adapter.RunMaintenanceLoop(ctx, time.Hour, nil)
		}()
		waitFor(t, time.Second, func() bool { return updateCount(t, adapter.cfg.CacheDir) > 0 })
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("maintenance loop did not stop after context cancellation")
		}
		if got := adapter.Snapshot(); got.State != DatabaseStateUpdateFailed || got.DiagnosticCode != "TRIVY_CANCELLED" {
			t.Fatalf("cancelled update status = %+v", got)
		}
	})

	t.Run("network failure recovers on later check", func(t *testing.T) {
		adapter := newTestAdapterWithState(t, 5*time.Second, "network-failure")
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			adapter.RunMaintenanceLoop(ctx, 35*time.Millisecond, nil)
		}()
		waitFor(t, 5*time.Second, func() bool { return adapter.Snapshot().State == DatabaseStateUpdateFailed })
		if got := adapter.Snapshot().DiagnosticCode; got != q1.DiagnosticDatabaseDownloadUnavailable {
			t.Fatalf("network failure diagnostic = %q", got)
		}
		if err := os.WriteFile(filepath.Join(adapter.cfg.CacheDir, "fake-db-state"), []byte("fresh"), 0600); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 5*time.Second, func() bool { return adapter.Snapshot().State == DatabaseStateReady })
		cancel()
		<-done
	})
}

func TestConcurrentScansShareOneDatabaseUpdate(t *testing.T) {
	const workers = 5
	adapter := newTestAdapterWithStateAndConcurrency(t, 15*time.Second, "stale", workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := adapter.ScanImage(context.Background(), testImage("safe"))
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := updateCount(t, adapter.cfg.CacheDir); got != 1 {
		t.Fatalf("concurrent scan DB update count = %d, want one", got)
	}
	calls, err := os.ReadFile(filepath.Join(adapter.cfg.CacheDir, "calls.log"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(calls), "--skip-db-update"); got != workers {
		t.Fatalf("successful Q1 scan count = %d, want %d: %s", got, workers, calls)
	}
}

func TestConcurrentScansAndMetadataDoNotShareLockedTrivyCache(t *testing.T) {
	adapter := newTestAdapterWithStateAndConcurrency(t, 5*time.Second, "fresh", 3)
	first := make(chan error, 1)
	go func() {
		_, err := adapter.ScanImage(context.Background(), testImage("cachelock"))
		first <- err
	}()
	waitFor(t, time.Second, func() bool {
		_, err := os.Stat(filepath.Join(adapter.cfg.CacheDir, "scan-cache-lock"))
		return err == nil
	})
	// A queued caller must be able to cancel without launching another process.
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, err := adapter.Metadata(ctx); q1.FailureCode(err) != q1.DiagnosticScanTimeout {
		t.Fatalf("queued metadata cancellation = %v, want timeout", err)
	}
	second := make(chan error, 1)
	go func() {
		_, err := adapter.ScanImage(context.Background(), testImage("cachelock"))
		second <- err
	}()
	if _, err := adapter.Metadata(context.Background()); err != nil {
		t.Fatalf("metadata raced a cache lock: %v", err)
	}
	if err := <-first; err != nil {
		t.Fatalf("first scan failed: %v", err)
	}
	if err := <-second; err != nil {
		t.Fatalf("second scan raced a cache lock: %v", err)
	}
}

func waitForMaintenanceState(t *testing.T, adapter *Adapter, state DatabaseMaintenanceState) {
	t.Helper()
	waitFor(t, 5*time.Second, func() bool { return adapter.Snapshot().State == state })
}

func waitFor(t *testing.T, timeout time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition was not met before timeout")
}

func updateCount(t *testing.T, cacheDir string) int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(cacheDir, "update-count"))
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if _, err := fmt.Sscan(string(data), &count); err != nil {
		t.Fatal(err)
	}
	return count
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
