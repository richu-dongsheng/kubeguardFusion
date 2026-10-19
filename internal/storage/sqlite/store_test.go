package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

// testTime is a fixed instant so round trips are exactly comparable.
var testTime = time.Date(2026, 10, 4, 10, 0, 0, 123456789, time.UTC)

// newStore opens a migrated store in a temp directory.
func newStore(t *testing.T) *sqlite.Store {
	t.Helper()

	store, err := sqlite.Open(context.Background(), sqlite.Options{
		Path: filepath.Join(t.TempDir(), "kubeguard-fusion.db"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	return store
}

// paymentWorkload is the frozen demo workload from 04 §1.
func paymentWorkload() domain.WorkloadRef {
	return domain.WorkloadRef{
		Cluster:    "demo-cluster",
		Namespace:  "payment",
		Kind:       "Deployment",
		Name:       "payment-api",
		UID:        "5f0c1c1e-aaaa-bbbb-cccc-1234567890ab",
		APIVersion: "apps/v1",
		Labels:     map[string]string{"app": "payment-api"},
	}
}

// TestMigrationsAreIdempotent verifies Migrate runs safely on every startup.
func TestMigrationsAreIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "repeat.db")
	ctx := context.Background()

	first, err := sqlite.Open(ctx, sqlite.Options{Path: path})
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	if err := first.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate on same handle: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Reopening the same file must re-apply nothing and still work.
	second, err := sqlite.Open(ctx, sqlite.Options{Path: path})
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer func() { _ = second.Close() }()

	if err := second.Migrate(ctx); err != nil {
		t.Fatalf("Migrate after reopen: %v", err)
	}
	if err := second.Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if sqlite.SchemaVersion() < 1 {
		t.Errorf("SchemaVersion() = %d, want >= 1", sqlite.SchemaVersion())
	}
}

// TestMigrationUpgradeFromV3PreservesExistingData exercises every migration
// after v3 against populated, temporary data. It never opens or mutates a
// project-owner database.
func TestMigrationUpgradeFromV3PreservesExistingData(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	runID := "run_01J8ZN00000000000000000094"
	saveRunFor(t, store, runID)

	evidence := domain.Evidence{
		SchemaVersion:  domain.SchemaVersion,
		EvidenceID:     "evd_01J8ZN00000000000000000094",
		Source:         "TRIVY",
		EvidenceType:   "SCAN_RESULT",
		SubjectRef:     domain.Subject{Kind: domain.SubjectKindImage, Image: &domain.ImageRef{Registry: "ghcr.io", Repository: "demo/api", Digest: "sha256:abc"}},
		AssertionLevel: domain.AssertionObserved,
		Summary:        "existing sanitized scan evidence",
		CollectedAt:    testTime,
		Producer:       "trivy-adapter",
		AnalysisRunID:  runID,
	}
	if err := store.Repositories().Evidence.Save(ctx, evidence); err != nil {
		t.Fatalf("save pre-upgrade evidence: %v", err)
	}

	// Recreate the v6 upgrade boundary while preserving existing evidence data.
	if _, err := store.DB().ExecContext(ctx, `DROP INDEX IF EXISTS idx_q2_kubeguard_scan_run`); err != nil {
		t.Fatalf("remove v4 index from test database: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, `DROP INDEX IF EXISTS idx_q1_trivy_scan_run`); err != nil {
		t.Fatalf("remove v5 index from test database: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, `DROP INDEX IF EXISTS idx_q3_rbac_analysis_run`); err != nil {
		t.Fatalf("remove v6 index from test database: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, `DROP INDEX IF EXISTS idx_q3_network_analysis_run`); err != nil {
		t.Fatalf("remove v7 index from test database: %v", err)
	}
	for _, table := range []string{"risk_decisions", "q4_incident_events", "q4_incident_analysis_links", "q4_incident_analyses", "q4_runtime_incidents", "q4_runtime_attribution_attempts"} {
		if _, err := store.DB().ExecContext(ctx, `DROP TABLE IF EXISTS `+table); err != nil {
			t.Fatalf("drop %s for v3 fixture: %v", table, err)
		}
	}
	if _, err := store.DB().ExecContext(ctx, `DROP TABLE IF EXISTS q4_runtime_import_events`); err != nil {
		t.Fatalf("drop Q4 import links for v3 fixture: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, `DROP TABLE IF EXISTS q4_runtime_events`); err != nil {
		t.Fatalf("drop Q4 events for v3 fixture: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, `DROP TABLE IF EXISTS q4_runtime_imports`); err != nil {
		t.Fatalf("drop Q4 imports for v3 fixture: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, `DROP TABLE IF EXISTS agent_runs`); err != nil {
		t.Fatalf("drop Agent table for v3 fixture: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, `DELETE FROM schema_migrations WHERE version IN (4, 5, 6, 7, 8, 9, 10, 11, 12)`); err != nil {
		t.Fatalf("remove v4-v7 markers from test database: %v", err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("upgrade populated v3 test database: %v", err)
	}

	got, err := store.Repositories().Evidence.GetByID(ctx, evidence.EvidenceID)
	if err != nil {
		t.Fatalf("read evidence after upgrade: %v", err)
	}
	assertEvidenceEqual(t, got, evidence)

	var version int
	if err := store.DB().QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatalf("read migration version: %v", err)
	}
	if version != sqlite.SchemaVersion() {
		t.Fatalf("schema migration version = %d, want %d", version, sqlite.SchemaVersion())
	}
	var agentTable int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='agent_runs'`).Scan(&agentTable); err != nil || agentTable != 1 {
		t.Fatalf("read-only Agent audit migration missing: count=%d err=%v", agentTable, err)
	}
	var unique int
	if err := store.DB().QueryRowContext(ctx, `
		SELECT "unique" FROM pragma_index_list('evidence') WHERE name = 'idx_q2_kubeguard_scan_run'`).Scan(&unique); err != nil {
		t.Fatalf("read Q2 uniqueness index: %v", err)
	}
	if unique != 1 {
		t.Fatalf("Q2 migration index unique = %d, want 1", unique)
	}
	if err := store.DB().QueryRowContext(ctx, `
		SELECT "unique" FROM pragma_index_list('evidence') WHERE name = 'idx_q1_trivy_scan_run'`).Scan(&unique); err != nil {
		t.Fatalf("read Q1 uniqueness index: %v", err)
	}
	if unique != 1 {
		t.Fatalf("Q1 migration index unique = %d, want 1", unique)
	}
	if err := store.DB().QueryRowContext(ctx, `SELECT "unique" FROM pragma_index_list('evidence') WHERE name = 'idx_q3_network_analysis_run'`).Scan(&unique); err != nil {
		t.Fatalf("read Q3 network uniqueness index: %v", err)
	}
	if unique != 1 {
		t.Fatalf("Q3 network index unique = %d, want 1", unique)
	}
}

func TestMigrationV8ToV10UpgradePreservesCanonicalEvidence(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	ref := paymentWorkload()
	evidence := domain.Evidence{SchemaVersion: domain.SchemaVersion, EvidenceID: "evd_01J8ZN000000000000000000A1", Source: "Q2_TEST", EvidenceType: "CONFIG_FRAGMENT", SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &ref}, AssertionLevel: domain.AssertionObserved, Summary: "preserved pre-Q4 evidence", Redacted: true, CollectedAt: testTime, Producer: "test", ProducerVersion: "1"}
	if err := store.Repositories().Evidence.Save(ctx, evidence); err != nil {
		t.Fatal(err)
	}
	runtimeEvent, _, runtimeImport := persistedFalcoFixture(ref, "migration-v8-event")
	if _, err := store.RuntimeEvents().SaveImport(ctx, runtimeImport, []q4runtime.RuntimeEvent{runtimeEvent}); err != nil {
		t.Fatalf("save pre-v9 Q4 runtime event: %v", err)
	}
	for _, table := range []string{"q4_incident_events", "q4_incident_analysis_links", "q4_incident_analyses", "q4_runtime_incidents", "q4_runtime_attribution_attempts"} {
		if _, err := store.DB().ExecContext(ctx, `DROP TABLE `+table); err != nil {
			t.Fatalf("drop %s: %v", table, err)
		}
	}
	if _, err := store.DB().ExecContext(ctx, `DELETE FROM schema_migrations WHERE version IN (9,10)`); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("upgrade v8 fixture: %v", err)
	}
	if _, err := store.Repositories().Evidence.GetByID(ctx, evidence.EvidenceID); err != nil {
		t.Fatalf("canonical Evidence lost during v8 migration: %v", err)
	}
	var count int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM q4_runtime_imports`).Scan(&count); err != nil {
		t.Fatalf("Q4 table unavailable after v8 migration: %v", err)
	}
	if count != 1 {
		t.Fatalf("preserved Q4 runtime import row count = %d, want 1", count)
	}
	var attributionTable int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='q4_runtime_attribution_attempts'`).Scan(&attributionTable); err != nil {
		t.Fatalf("check Q4 attribution audit migration: %v", err)
	}
	if attributionTable != 1 {
		t.Fatal("Q4 attribution audit table was not created while upgrading the existing runtime database")
	}
	events, err := store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{WorkloadKey: ref.LogicalKey(), Limit: 10})
	if err != nil || len(events) != 1 || events[0].EventKey != runtimeEvent.EventKey {
		t.Fatalf("v8 RuntimeEvent was not preserved: events=%d err=%v", len(events), err)
	}
}

func TestMigrationV7PreservesRBACEvidenceAndAllowsNetworkEvidenceOnSameRun(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	runID := "run_01J8ZN00000000000000000095"
	saveRunFor(t, store, runID)
	ref := paymentWorkload()
	rbac := domain.Evidence{SchemaVersion: domain.SchemaVersion, EvidenceID: "evd_01J8ZN00000000000000000095", Source: "RBAC_ANALYZER", EvidenceType: "CONFIG_FRAGMENT", SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &ref}, AssertionLevel: domain.AssertionDerived, Summary: "existing Q3 RBAC evidence", Redacted: true, CollectedAt: testTime, Producer: "KUBEGUARD_FUSION_Q3", ProducerVersion: "1", AnalysisRunID: runID}
	if err := store.Repositories().Evidence.Save(ctx, rbac); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `DROP INDEX IF EXISTS idx_q3_network_analysis_run`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `DELETE FROM schema_migrations WHERE version=7`); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("upgrade from v6: %v", err)
	}
	if _, err := store.Repositories().Evidence.GetByID(ctx, rbac.EvidenceID); err != nil {
		t.Fatalf("v6 RBAC evidence lost: %v", err)
	}
	network := domain.Evidence{SchemaVersion: domain.SchemaVersion, EvidenceID: "evd_01J8ZN00000000000000000096", Source: "NETWORK_ANALYZER", EvidenceType: "CONFIG_FRAGMENT", SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &ref}, AssertionLevel: domain.AssertionDerived, Summary: "network evidence", Redacted: true, CollectedAt: testTime, Producer: "KUBEGUARD_FUSION_Q3", ProducerVersion: "1", AnalysisRunID: runID}
	if err := store.Repositories().Evidence.Save(ctx, network); err != nil {
		t.Fatalf("Q3 network evidence could not coexist with RBAC evidence: %v", err)
	}
	duplicate := network
	duplicate.EvidenceID = "evd_01J8ZN00000000000000000097"
	if err := store.Repositories().Evidence.Save(ctx, duplicate); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("second network result error=%v, want controlled conflict", err)
	}
	rows, err := store.Repositories().Evidence.ListByAnalysisRun(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("same AnalysisRun retained %d Evidence rows, want RBAC + Network", len(rows))
	}
}

// TestOpenRejectsEmptyPath verifies construction validation.
func TestOpenRejectsEmptyPath(t *testing.T) {
	if _, err := sqlite.Open(context.Background(), sqlite.Options{Path: "  "}); err == nil {
		t.Error("Open accepted an empty path")
	}
}

// TestAnalysisRunRoundTrip is the mandatory AnalysisRun persistence test.
func TestAnalysisRunRoundTrip(t *testing.T) {
	store := newStore(t)
	repos := store.Repositories()
	ctx := context.Background()

	completed := testTime.Add(3 * time.Second)
	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN00000000000000000001",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   paymentWorkload(),
		StartedAt:     testTime,
		CompletedAt:   &completed,
		Status:        domain.RunStatusSucceeded,
		RequestedBy:   "USER",
		StageStatuses: []domain.StageRunStatus{
			{Stage: domain.StageQ1, Status: domain.StageStatusSucceeded, Freshness: domain.FreshnessFresh},
			{Stage: domain.StageQ2, Status: domain.StageStatusSucceeded, Freshness: domain.FreshnessFresh},
			{Stage: domain.StageQ3, Status: domain.StageStatusSkipped, Freshness: domain.FreshnessUnknown},
			{Stage: domain.StageQ4, Status: domain.StageStatusSucceeded, Freshness: domain.FreshnessFresh},
		},
		InputBasis: &domain.AnalysisBasis{
			WorkloadUID:             "5f0c1c1e-aaaa-bbbb-cccc-1234567890ab",
			WorkloadGeneration:      7,
			WorkloadResourceVersion: "918273645",
			ImageDigests: []string{
				"sha256:1111111111111111111111111111111111111111111111111111111111111111",
				"sha256:2222222222222222222222222222222222222222222222222222222222222222",
			},
			ServiceAccount: &domain.ResourceVersion{
				Ref:             &domain.K8sResourceRef{Cluster: "demo-cluster", Namespace: "payment", APIVersion: "v1", Kind: "ServiceAccount", Name: "payment-sa"},
				UID:             "sa-uid-1",
				ResourceVersion: "4242",
			},
			NetworkPolicies: []domain.ResourceVersion{
				{Ref: &domain.K8sResourceRef{Cluster: "demo-cluster", Namespace: "payment", APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Name: "normal"}, ResourceVersion: "777"},
			},
			CollectedAt: testTime,
		},
		OutputRefs: []domain.ObjectRef{
			{Type: domain.RefTypeFinding, ID: "fnd_01J8ZN00000000000000000002"},
		},
	}

	if err := repos.AnalysisRuns.Save(ctx, run); err != nil {
		t.Fatalf("Save analysis run: %v", err)
	}

	got, err := repos.AnalysisRuns.GetByID(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}

	assertAnalysisRunEqual(t, got, run)

	// ListByWorkload must find it via the logical identity.
	listed, err := repos.AnalysisRuns.ListByWorkload(ctx, paymentWorkload(), 10)
	if err != nil {
		t.Fatalf("ListByWorkload: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("ListByWorkload returned %d runs, want 1", len(listed))
	}
	assertAnalysisRunEqual(t, listed[0], run)

	// ListByStatus must find it as well.
	byStatus, err := repos.AnalysisRuns.ListByStatus(ctx, domain.RunStatusSucceeded, 10)
	if err != nil {
		t.Fatalf("ListByStatus: %v", err)
	}
	if len(byStatus) != 1 {
		t.Fatalf("ListByStatus returned %d runs, want 1", len(byStatus))
	}
}

// TestAnalysisRunDuplicateIsRejected verifies a run is inserted once.
func TestAnalysisRunDuplicateIsRejected(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()

	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN00000000000000000010",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   paymentWorkload(),
		StartedAt:     testTime,
		Status:        domain.RunStatusRunning,
	}

	if err := store.Repositories().AnalysisRuns.Save(ctx, run); err != nil {
		t.Fatalf("first Save: %v", err)
	}
	if err := store.Repositories().AnalysisRuns.Save(ctx, run); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("second Save error = %v, want ErrAlreadyExists", err)
	}
}

// TestAnalysisRunStatusTransitionUpdates verifies the RUNNING -> terminal
// transition path used by the in-process job worker (05 §5.1).
func TestAnalysisRunStatusTransitionUpdates(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	repo := store.Repositories().AnalysisRuns

	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN00000000000000000011",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   paymentWorkload(),
		StartedAt:     testTime,
		Status:        domain.RunStatusRunning,
	}
	if err := repo.Save(ctx, run); err != nil {
		t.Fatalf("Save: %v", err)
	}

	completed := testTime.Add(5 * time.Second)
	run.Status = domain.RunStatusPartial
	run.CompletedAt = &completed
	run.Error = "Q1 scanner unavailable"

	if err := repo.Update(ctx, run); err != nil {
		t.Fatalf("Update: %v", err)
	}

	got, err := repo.GetByID(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.Status != domain.RunStatusPartial {
		t.Errorf("status = %s, want PARTIAL", got.Status)
	}
	if got.CompletedAt == nil || !got.CompletedAt.Equal(completed) {
		t.Errorf("completed_at = %v, want %v", got.CompletedAt, completed)
	}
	if got.Error != "Q1 scanner unavailable" {
		t.Errorf("error = %q", got.Error)
	}
}

// TestAnalysisRunCannotChangeTerminalState enforces the lifecycle guard from
// 03 §20: once terminal, a run cannot be reopened or downgraded after a
// transaction's commit outcome is uncertain.
func TestAnalysisRunCannotChangeTerminalState(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	repo := store.Repositories().AnalysisRuns

	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN00000000000000000012",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   paymentWorkload(),
		StartedAt:     testTime,
		Status:        domain.RunStatusInvalidated,
	}
	if err := repo.Save(ctx, run); err != nil {
		t.Fatalf("Save: %v", err)
	}

	run.Status = domain.RunStatusRunning
	if err := repo.Update(ctx, run); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("Update error = %v, want ErrConflict", err)
	}
	run.Status = domain.RunStatusFailed
	if err := repo.Update(ctx, run); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("terminal state downgrade error = %v, want ErrConflict", err)
	}
}

// TestAnalysisRunGetByIDNotFound verifies the sentinel error.
func TestAnalysisRunGetByIDNotFound(t *testing.T) {
	store := newStore(t)

	_, err := store.Repositories().AnalysisRuns.GetByID(context.Background(), "run_missing")
	if !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
}

// TestEvidenceMetadataRoundTrip is the mandatory Evidence persistence test.
//
// It also verifies the raw_ref linkage and that no raw payload is stored in
// SQLite: raw bytes belong to the evidence filesystem store (05 §28).
func TestEvidenceMetadataRoundTrip(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	repo := store.Repositories().Evidence

	observed := testTime.Add(-time.Minute)
	evidence := domain.Evidence{
		SchemaVersion: domain.SchemaVersion,
		EvidenceID:    "evd_01J8ZN00000000000000000020",
		Source:        "KUBEGUARD",
		EvidenceType:  "CONFIG_FRAGMENT",
		SubjectRef: domain.Subject{
			Kind:     domain.SubjectKindWorkload,
			Workload: ptr(paymentWorkload()),
		},
		AssertionLevel:  domain.AssertionDerived,
		Summary:         "container payment-api sets privileged=true",
		RawRef:          "kubeguard/2026-10-04T10-00-00Z/payment-api",
		Sensitive:       false,
		Redacted:        true,
		ObservedAt:      &observed,
		CollectedAt:     testTime,
		Producer:        "kubeguard-adapter",
		ProducerVersion: "0.1.0",
		AnalysisRunID:   "run_01J8ZN00000000000000000001",
		Attributes:      map[string]any{"container": "payment-api", "field": "securityContext.privileged"},
	}

	// The FK requires the referenced analysis run to exist.
	saveRunFor(t, store, "run_01J8ZN00000000000000000001")

	if err := repo.Save(ctx, evidence); err != nil {
		t.Fatalf("Save evidence: %v", err)
	}

	got, err := repo.GetByID(ctx, evidence.EvidenceID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	assertEvidenceEqual(t, got, evidence)

	byRun, err := repo.ListByAnalysisRun(ctx, evidence.AnalysisRunID)
	if err != nil {
		t.Fatalf("ListByAnalysisRun: %v", err)
	}
	if len(byRun) != 1 {
		t.Fatalf("ListByAnalysisRun returned %d records, want 1", len(byRun))
	}

	byWorkload, err := repo.ListByWorkload(ctx, paymentWorkload(), 10)
	if err != nil {
		t.Fatalf("ListByWorkload: %v", err)
	}
	if len(byWorkload) != 1 {
		t.Fatalf("ListByWorkload returned %d records, want 1", len(byWorkload))
	}

	byIDs, err := repo.ListByIDs(ctx, []string{evidence.EvidenceID, "evd_absent"})
	if err != nil {
		t.Fatalf("ListByIDs: %v", err)
	}
	if len(byIDs) != 1 {
		t.Errorf("ListByIDs returned %d records, want 1 (missing IDs must be omitted)", len(byIDs))
	}
}

// TestEvidenceIsImmutable verifies a repeated Save is a conflict.
func TestEvidenceIsImmutable(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	repo := store.Repositories().Evidence

	evidence := domain.Evidence{
		SchemaVersion:  domain.SchemaVersion,
		EvidenceID:     "evd_01J8ZN00000000000000000021",
		Source:         "TRIVY",
		EvidenceType:   "SCAN_RESULT",
		SubjectRef:     domain.Subject{Kind: domain.SubjectKindImage, Image: &domain.ImageRef{Registry: "ghcr.io", Repository: "demo/api", Digest: "sha256:abc"}},
		AssertionLevel: domain.AssertionObserved,
		Summary:        "scan result",
		CollectedAt:    testTime,
		Producer:       "trivy-adapter",
	}

	if err := repo.Save(ctx, evidence); err != nil {
		t.Fatalf("first Save: %v", err)
	}
	if err := repo.Save(ctx, evidence); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("second Save error = %v, want ErrAlreadyExists", err)
	}
}

// TestEvidenceRejectsInvalidAssertionLevel verifies the persistence-boundary enum
// guard, so a state the contract does not define cannot be stored.
func TestEvidenceRejectsInvalidAssertionLevel(t *testing.T) {
	store := newStore(t)

	evidence := domain.Evidence{
		SchemaVersion:  domain.SchemaVersion,
		EvidenceID:     "evd_01J8ZN00000000000000000022",
		Source:         "TRIVY",
		EvidenceType:   "SCAN_RESULT",
		SubjectRef:     domain.Subject{Kind: domain.SubjectKindImage, Image: &domain.ImageRef{Repository: "demo/api", Digest: "sha256:abc"}},
		AssertionLevel: domain.AssertionLevel("ACTIVE"), // belongs to RiskEffectState
		Summary:        "bad",
		CollectedAt:    testTime,
		Producer:       "trivy-adapter",
	}

	err := store.Repositories().Evidence.Save(context.Background(), evidence)
	if !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("error = %v, want ErrInvalidArgument", err)
	}
}

// TestFindingRoundTrip is the mandatory Finding persistence test.
func TestFindingRoundTrip(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	repo := store.Repositories().Findings

	firstSeen := testTime.Add(-time.Hour)
	lastSeen := testTime
	finding := domain.Finding{
		SchemaVersion:  domain.SchemaVersion,
		FindingID:      "fnd_01J8ZN00000000000000000030",
		Stage:          domain.StageQ2,
		Scope:          domain.ScopeWorkload,
		SubjectRef:     domain.Subject{Kind: domain.SubjectKindWorkload, Workload: ptr(paymentWorkload())},
		RuleID:         "KG.WORKLOAD.PRIVILEGED",
		SourceRuleID:   "KSV017",
		CanonicalKey:   "Q2.WORKLOAD.PRIVILEGED_CONTAINER",
		Category:       "deployment",
		Title:          "Privileged container",
		Description:    "container payment-api runs with privileged=true",
		Severity:       domain.RiskLevelHigh,
		EffectState:    domain.RiskEffectActive,
		AssertionLevel: domain.AssertionDerived,
		Confidence:     domain.ConfidenceHigh,
		EvidenceRefs: []domain.EvidenceRef{
			{EvidenceID: "evd_01J8ZN00000000000000000020"},
		},
		ControlDecisionRefs: []domain.ControlDecisionRef{
			{ControlDecisionID: "ctl_01J8ZN00000000000000000040"},
		},
		Fixable:         true,
		FirstSeenAt:     &firstSeen,
		LastSeenAt:      &lastSeen,
		Producer:        "q2-analyzer",
		ProducerVersion: "0.1.0",
		AnalysisRunID:   "run_01J8ZN00000000000000000001",
		Attributes:      map[string]any{"container": "payment-api"},
	}

	saveRunFor(t, store, "run_01J8ZN00000000000000000001")

	if err := repo.Save(ctx, finding); err != nil {
		t.Fatalf("Save finding: %v", err)
	}

	got, err := repo.GetByID(ctx, finding.FindingID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	assertFindingEqual(t, got, finding)

	byWorkload, err := repo.ListByWorkload(ctx, paymentWorkload(), 10)
	if err != nil {
		t.Fatalf("ListByWorkload: %v", err)
	}
	if len(byWorkload) != 1 {
		t.Fatalf("ListByWorkload returned %d findings, want 1", len(byWorkload))
	}

	byRun, err := repo.ListByAnalysisRun(ctx, finding.AnalysisRunID)
	if err != nil {
		t.Fatalf("ListByAnalysisRun: %v", err)
	}
	if len(byRun) != 1 {
		t.Fatalf("ListByAnalysisRun returned %d findings, want 1", len(byRun))
	}

	// The canonical_key lookup is what prevents double-counting one risk essence.
	byKey, err := repo.ListByCanonicalKey(ctx, finding.CanonicalKey, 10)
	if err != nil {
		t.Fatalf("ListByCanonicalKey: %v", err)
	}
	if len(byKey) != 1 {
		t.Fatalf("ListByCanonicalKey returned %d findings, want 1", len(byKey))
	}
}

// TestFindingEffectStateUpdate verifies the ACTIVE -> REMEDIATED transition and
// that the semantic de-duplication key is immutable.
func TestFindingEffectStateUpdate(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	repo := store.Repositories().Findings

	finding := domain.Finding{
		SchemaVersion:  domain.SchemaVersion,
		FindingID:      "fnd_01J8ZN00000000000000000031",
		Stage:          domain.StageQ2,
		Scope:          domain.ScopeWorkload,
		SubjectRef:     domain.Subject{Kind: domain.SubjectKindWorkload, Workload: ptr(paymentWorkload())},
		RuleID:         "KG.WORKLOAD.PRIVILEGED",
		CanonicalKey:   "Q2.WORKLOAD.PRIVILEGED_CONTAINER",
		Category:       "deployment",
		Title:          "Privileged container",
		Description:    "privileged=true",
		Severity:       domain.RiskLevelHigh,
		EffectState:    domain.RiskEffectActive,
		AssertionLevel: domain.AssertionDerived,
		Confidence:     domain.ConfidenceHigh,
		EvidenceRefs:   []domain.EvidenceRef{{EvidenceID: "evd_1"}},
		Producer:       "q2-analyzer",
	}
	if err := repo.Save(ctx, finding); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// A control outcome must not silently rewrite the finding into REMEDIATED;
	// PREVENTED/BLOCKED are expressed with ControlDecision references instead
	// (02 §1.2, §12.1). Only a verified fix produces REMEDIATED.
	finding.EffectState = domain.RiskEffectRemediated
	if err := repo.Update(ctx, finding); err != nil {
		t.Fatalf("Update: %v", err)
	}

	got, err := repo.GetByID(ctx, finding.FindingID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.EffectState != domain.RiskEffectRemediated {
		t.Errorf("effect_state = %s, want REMEDIATED", got.EffectState)
	}

	// canonical_key identifies the risk essence and must not be repointed.
	finding.CanonicalKey = "Q2.WORKLOAD.SOMETHING_ELSE"
	if err := repo.Update(ctx, finding); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("Update with changed canonical_key error = %v, want ErrConflict", err)
	}
}

// TestFindingRejectsInvalidEnums verifies the persistence-boundary enum guard.
func TestFindingRejectsInvalidEnums(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()

	base := domain.Finding{
		SchemaVersion:  domain.SchemaVersion,
		FindingID:      "fnd_01J8ZN00000000000000000032",
		Stage:          domain.StageQ2,
		Scope:          domain.ScopeWorkload,
		SubjectRef:     domain.Subject{Kind: domain.SubjectKindWorkload, Workload: ptr(paymentWorkload())},
		RuleID:         "KG.RULE",
		CanonicalKey:   "Q2.WORKLOAD.PRIVILEGED_CONTAINER",
		Severity:       domain.RiskLevelHigh,
		EffectState:    domain.RiskEffectActive,
		AssertionLevel: domain.AssertionDerived,
		Confidence:     domain.ConfidenceHigh,
		EvidenceRefs:   []domain.EvidenceRef{{EvidenceID: "evd_1"}},
		Producer:       "q2-analyzer",
	}

	cases := []struct {
		name   string
		mutate func(*domain.Finding)
	}{
		{"invalid stage", func(f *domain.Finding) { f.Stage = domain.FindingStage("Q5") }},
		{"invalid scope", func(f *domain.Finding) { f.Scope = domain.FindingScope("GALAXY") }},
		{"invalid severity", func(f *domain.Finding) { f.Severity = domain.RiskLevel("SEVERE") }},
		{"invalid effect state", func(f *domain.Finding) { f.EffectState = domain.RiskEffectState("OBSERVED") }},
		{"invalid assertion level", func(f *domain.Finding) { f.AssertionLevel = domain.AssertionLevel("ACTIVE") }},
		{"invalid confidence", func(f *domain.Finding) { f.Confidence = domain.Confidence("CERTAIN") }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			finding := base
			tc.mutate(&finding)

			err := store.Repositories().Findings.Save(ctx, finding)
			if !errors.Is(err, storage.ErrInvalidArgument) {
				t.Fatalf("error = %v, want ErrInvalidArgument", err)
			}
		})
	}
}

// TestFindingReferencingMissingRunIsRejected verifies the foreign key guard, so a
// finding cannot claim an analysis run that does not exist.
func TestFindingReferencingMissingRunIsRejected(t *testing.T) {
	store := newStore(t)

	finding := domain.Finding{
		SchemaVersion:  domain.SchemaVersion,
		FindingID:      "fnd_01J8ZN00000000000000000033",
		Stage:          domain.StageQ2,
		Scope:          domain.ScopeWorkload,
		SubjectRef:     domain.Subject{Kind: domain.SubjectKindWorkload, Workload: ptr(paymentWorkload())},
		RuleID:         "KG.RULE",
		CanonicalKey:   "Q2.WORKLOAD.X",
		Severity:       domain.RiskLevelHigh,
		EffectState:    domain.RiskEffectActive,
		AssertionLevel: domain.AssertionDerived,
		Confidence:     domain.ConfidenceHigh,
		EvidenceRefs:   []domain.EvidenceRef{{EvidenceID: "evd_1"}},
		Producer:       "q2-analyzer",
		AnalysisRunID:  "run_does_not_exist",
	}

	err := store.Repositories().Findings.Save(context.Background(), finding)
	if !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("error = %v, want ErrInvalidArgument for a dangling analysis run reference", err)
	}
}

// TestListByWorkloadIsScopedToTheWorkload verifies the logical key filter, which
// is what keeps one workload's findings out of another's profile.
func TestListByWorkloadIsScopedToTheWorkload(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	repo := store.Repositories().Findings

	other := domain.WorkloadRef{Cluster: "demo-cluster", Namespace: "payment", Kind: "Deployment", Name: "other-api"}

	payment := domain.Finding{
		SchemaVersion: domain.SchemaVersion, FindingID: "fnd_01J8ZN00000000000000000040",
		Stage: domain.StageQ2, Scope: domain.ScopeWorkload,
		SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: ptr(paymentWorkload())},
		RuleID:     "KG.RULE.A", CanonicalKey: "Q2.WORKLOAD.A",
		Severity: domain.RiskLevelHigh, EffectState: domain.RiskEffectActive,
		AssertionLevel: domain.AssertionDerived, Confidence: domain.ConfidenceHigh,
		EvidenceRefs: []domain.EvidenceRef{{EvidenceID: "evd_1"}}, Producer: "q2-analyzer",
	}
	otherFinding := payment
	otherFinding.FindingID = "fnd_01J8ZN00000000000000000041"
	otherFinding.SubjectRef = domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &other}
	otherFinding.CanonicalKey = "Q2.WORKLOAD.B"

	for _, f := range []domain.Finding{payment, otherFinding} {
		if err := repo.Save(ctx, f); err != nil {
			t.Fatalf("Save %s: %v", f.FindingID, err)
		}
	}

	got, err := repo.ListByWorkload(ctx, paymentWorkload(), 10)
	if err != nil {
		t.Fatalf("ListByWorkload: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("ListByWorkload returned %d findings, want 1", len(got))
	}
	if got[0].FindingID != payment.FindingID {
		t.Errorf("ListByWorkload returned %s, want %s", got[0].FindingID, payment.FindingID)
	}
}

// saveRunFor inserts a minimal AnalysisRun so foreign keys resolve.
func saveRunFor(t *testing.T, store *sqlite.Store, runID string) {
	t.Helper()
	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: runID,
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   paymentWorkload(),
		StartedAt:     testTime,
		Status:        domain.RunStatusRunning,
	}
	if err := store.Repositories().AnalysisRuns.Save(context.Background(), run); err != nil {
		t.Fatalf("save prerequisite run %s: %v", runID, err)
	}
}

// TestSchemaStoresNoRawPayloadColumns documents the SQLite/filesystem split by
// asserting the evidence table has no blob payload column.
func TestSchemaStoresNoRawPayloadColumns(t *testing.T) {
	store := newStore(t)

	rows, err := store.DB().QueryContext(context.Background(),
		`SELECT name, type FROM pragma_table_info('evidence')`)
	if err != nil {
		t.Fatalf("read evidence columns: %v", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var name, columnType string
		if err := rows.Scan(&name, &columnType); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		switch name {
		case "payload", "content", "blob", "raw", "body":
			t.Errorf("evidence table has a raw payload column %q; raw artifacts belong in the evidence store (05 §28)", name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate columns: %v", err)
	}
}

// helpers -------------------------------------------------------------------

// ptr returns a pointer to a copy of v.
func ptr[T any](v T) *T { return &v }

// assertResourceVersionEqual compares a ResourceVersion including its ref.
//
// It compares field by field rather than comparing the structs directly, because
// ResourceVersion.Ref is a pointer and the JSON round trip necessarily produces a
// different pointer address.
func assertResourceVersionEqual(t *testing.T, got, want domain.ResourceVersion) {
	t.Helper()

	if got.UID != want.UID {
		t.Errorf("resource version uid = %q, want %q", got.UID, want.UID)
	}
	if got.Generation != want.Generation {
		t.Errorf("resource version generation = %d, want %d", got.Generation, want.Generation)
	}
	if got.ResourceVersion != want.ResourceVersion {
		t.Errorf("resource version token = %q, want %q", got.ResourceVersion, want.ResourceVersion)
	}
	if (got.Ref == nil) != (want.Ref == nil) {
		t.Fatalf("resource version ref presence mismatch")
	}
	if got.Ref != nil && *got.Ref != *want.Ref {
		t.Errorf("resource version ref = %+v, want %+v", *got.Ref, *want.Ref)
	}
}

// assertAnalysisRunEqual compares every field the platform persists.
func assertAnalysisRunEqual(t *testing.T, got, want domain.AnalysisRun) {
	t.Helper()

	if got.AnalysisRunID != want.AnalysisRunID {
		t.Errorf("analysis_run_id = %q, want %q", got.AnalysisRunID, want.AnalysisRunID)
	}
	if got.SchemaVersion != want.SchemaVersion {
		t.Errorf("schema_version = %q, want %q", got.SchemaVersion, want.SchemaVersion)
	}
	if got.RunType != want.RunType {
		t.Errorf("run_type = %s, want %s", got.RunType, want.RunType)
	}
	if got.Status != want.Status {
		t.Errorf("status = %s, want %s", got.Status, want.Status)
	}
	if got.WorkloadRef.LogicalKey() != want.WorkloadRef.LogicalKey() {
		t.Errorf("workload key = %q, want %q", got.WorkloadRef.LogicalKey(), want.WorkloadRef.LogicalKey())
	}
	if got.WorkloadRef.UID != want.WorkloadRef.UID {
		t.Errorf("workload uid = %q, want %q", got.WorkloadRef.UID, want.WorkloadRef.UID)
	}
	if !got.StartedAt.Equal(want.StartedAt) {
		t.Errorf("started_at = %v, want %v", got.StartedAt, want.StartedAt)
	}
	if (got.CompletedAt == nil) != (want.CompletedAt == nil) {
		t.Fatalf("completed_at presence mismatch: got %v want %v", got.CompletedAt, want.CompletedAt)
	}
	if got.CompletedAt != nil && !got.CompletedAt.Equal(*want.CompletedAt) {
		t.Errorf("completed_at = %v, want %v", got.CompletedAt, *want.CompletedAt)
	}
	if len(got.StageStatuses) != len(want.StageStatuses) {
		t.Fatalf("stage_statuses length = %d, want %d", len(got.StageStatuses), len(want.StageStatuses))
	}
	for i := range got.StageStatuses {
		if got.StageStatuses[i] != want.StageStatuses[i] {
			t.Errorf("stage_statuses[%d] = %+v, want %+v", i, got.StageStatuses[i], want.StageStatuses[i])
		}
	}
	if len(got.OutputRefs) != len(want.OutputRefs) {
		t.Fatalf("output_refs length = %d, want %d", len(got.OutputRefs), len(want.OutputRefs))
	}
	for i := range got.OutputRefs {
		if got.OutputRefs[i] != want.OutputRefs[i] {
			t.Errorf("output_refs[%d] = %+v, want %+v", i, got.OutputRefs[i], want.OutputRefs[i])
		}
	}

	// AnalysisBasis must survive exactly: it is what makes a decision auditable.
	if (got.InputBasis == nil) != (want.InputBasis == nil) {
		t.Fatalf("input_basis presence mismatch")
	}
	if got.InputBasis == nil {
		return
	}
	if got.InputBasis.WorkloadUID != want.InputBasis.WorkloadUID {
		t.Errorf("basis workload uid = %q, want %q", got.InputBasis.WorkloadUID, want.InputBasis.WorkloadUID)
	}
	if got.InputBasis.WorkloadGeneration != want.InputBasis.WorkloadGeneration {
		t.Errorf("basis generation = %d, want %d", got.InputBasis.WorkloadGeneration, want.InputBasis.WorkloadGeneration)
	}
	if got.InputBasis.WorkloadResourceVersion != want.InputBasis.WorkloadResourceVersion {
		t.Errorf("basis resource version = %q, want %q", got.InputBasis.WorkloadResourceVersion, want.InputBasis.WorkloadResourceVersion)
	}
	if len(got.InputBasis.ImageDigests) != len(want.InputBasis.ImageDigests) {
		t.Fatalf("basis digest count = %d, want %d", len(got.InputBasis.ImageDigests), len(want.InputBasis.ImageDigests))
	}
	for i := range got.InputBasis.ImageDigests {
		if got.InputBasis.ImageDigests[i] != want.InputBasis.ImageDigests[i] {
			t.Errorf("basis digest[%d] = %q, want %q", i, got.InputBasis.ImageDigests[i], want.InputBasis.ImageDigests[i])
		}
	}
	if !got.InputBasis.CollectedAt.Equal(want.InputBasis.CollectedAt) {
		t.Errorf("basis collected_at = %v, want %v", got.InputBasis.CollectedAt, want.InputBasis.CollectedAt)
	}
	if (got.InputBasis.ServiceAccount == nil) != (want.InputBasis.ServiceAccount == nil) {
		t.Fatalf("basis service_account presence mismatch")
	}
	if got.InputBasis.ServiceAccount != nil {
		assertResourceVersionEqual(t, *got.InputBasis.ServiceAccount, *want.InputBasis.ServiceAccount)
	}
	if len(got.InputBasis.NetworkPolicies) != len(want.InputBasis.NetworkPolicies) {
		t.Fatalf("basis network policy count = %d, want %d", len(got.InputBasis.NetworkPolicies), len(want.InputBasis.NetworkPolicies))
	}
}

// assertEvidenceEqual compares every persisted Evidence field.
func assertEvidenceEqual(t *testing.T, got, want domain.Evidence) {
	t.Helper()

	if got.EvidenceID != want.EvidenceID {
		t.Errorf("evidence_id = %q, want %q", got.EvidenceID, want.EvidenceID)
	}
	if got.SchemaVersion != want.SchemaVersion {
		t.Errorf("schema_version = %q, want %q", got.SchemaVersion, want.SchemaVersion)
	}
	if got.Source != want.Source || got.EvidenceType != want.EvidenceType {
		t.Errorf("source/type = %q/%q, want %q/%q", got.Source, got.EvidenceType, want.Source, want.EvidenceType)
	}
	if got.AssertionLevel != want.AssertionLevel {
		t.Errorf("assertion_level = %s, want %s", got.AssertionLevel, want.AssertionLevel)
	}
	if got.Summary != want.Summary {
		t.Errorf("summary = %q, want %q", got.Summary, want.Summary)
	}
	if got.RawRef != want.RawRef {
		t.Errorf("raw_ref = %q, want %q", got.RawRef, want.RawRef)
	}
	if got.Sensitive != want.Sensitive || got.Redacted != want.Redacted {
		t.Errorf("sensitive/redacted = %v/%v, want %v/%v", got.Sensitive, got.Redacted, want.Sensitive, want.Redacted)
	}
	if !got.CollectedAt.Equal(want.CollectedAt) {
		t.Errorf("collected_at = %v, want %v", got.CollectedAt, want.CollectedAt)
	}
	if (got.ObservedAt == nil) != (want.ObservedAt == nil) {
		t.Fatalf("observed_at presence mismatch")
	}
	if got.ObservedAt != nil && !got.ObservedAt.Equal(*want.ObservedAt) {
		t.Errorf("observed_at = %v, want %v", got.ObservedAt, *want.ObservedAt)
	}
	if got.Producer != want.Producer || got.ProducerVersion != want.ProducerVersion {
		t.Errorf("producer = %q/%q, want %q/%q", got.Producer, got.ProducerVersion, want.Producer, want.ProducerVersion)
	}
	if got.AnalysisRunID != want.AnalysisRunID {
		t.Errorf("analysis_run_id = %q, want %q", got.AnalysisRunID, want.AnalysisRunID)
	}
	if got.SubjectRef.Kind != want.SubjectRef.Kind {
		t.Errorf("subject kind = %q, want %q", got.SubjectRef.Kind, want.SubjectRef.Kind)
	}
	if (got.SubjectRef.Workload == nil) != (want.SubjectRef.Workload == nil) {
		t.Fatalf("subject workload presence mismatch")
	}
	if got.SubjectRef.Workload != nil && got.SubjectRef.Workload.LogicalKey() != want.SubjectRef.Workload.LogicalKey() {
		t.Errorf("subject workload = %q, want %q", got.SubjectRef.Workload.LogicalKey(), want.SubjectRef.Workload.LogicalKey())
	}
	if len(got.Attributes) != len(want.Attributes) {
		t.Fatalf("attributes length = %d, want %d", len(got.Attributes), len(want.Attributes))
	}
	for k, v := range want.Attributes {
		if got.Attributes[k] != v {
			t.Errorf("attributes[%q] = %v, want %v", k, got.Attributes[k], v)
		}
	}
}

// assertFindingEqual compares every persisted Finding field.
func assertFindingEqual(t *testing.T, got, want domain.Finding) {
	t.Helper()

	if got.FindingID != want.FindingID {
		t.Errorf("finding_id = %q, want %q", got.FindingID, want.FindingID)
	}
	if got.SchemaVersion != want.SchemaVersion {
		t.Errorf("schema_version = %q, want %q", got.SchemaVersion, want.SchemaVersion)
	}
	if got.Stage != want.Stage || got.Scope != want.Scope {
		t.Errorf("stage/scope = %s/%s, want %s/%s", got.Stage, got.Scope, want.Stage, want.Scope)
	}
	if got.RuleID != want.RuleID || got.SourceRuleID != want.SourceRuleID {
		t.Errorf("rule ids = %q/%q, want %q/%q", got.RuleID, got.SourceRuleID, want.RuleID, want.SourceRuleID)
	}
	if got.CanonicalKey != want.CanonicalKey {
		t.Errorf("canonical_key = %q, want %q", got.CanonicalKey, want.CanonicalKey)
	}
	if got.Category != want.Category || got.Title != want.Title || got.Description != want.Description {
		t.Errorf("category/title/description mismatch: %+v", got)
	}
	if got.Severity != want.Severity {
		t.Errorf("severity = %s, want %s", got.Severity, want.Severity)
	}
	if got.EffectState != want.EffectState {
		t.Errorf("effect_state = %s, want %s", got.EffectState, want.EffectState)
	}
	if got.AssertionLevel != want.AssertionLevel {
		t.Errorf("assertion_level = %s, want %s", got.AssertionLevel, want.AssertionLevel)
	}
	if got.Confidence != want.Confidence {
		t.Errorf("confidence = %s, want %s", got.Confidence, want.Confidence)
	}
	if got.Fixable != want.Fixable {
		t.Errorf("fixable = %v, want %v", got.Fixable, want.Fixable)
	}
	if len(got.EvidenceRefs) != len(want.EvidenceRefs) {
		t.Fatalf("evidence_refs length = %d, want %d", len(got.EvidenceRefs), len(want.EvidenceRefs))
	}
	for i := range got.EvidenceRefs {
		if got.EvidenceRefs[i] != want.EvidenceRefs[i] {
			t.Errorf("evidence_refs[%d] = %+v, want %+v", i, got.EvidenceRefs[i], want.EvidenceRefs[i])
		}
	}
	if len(got.ControlDecisionRefs) != len(want.ControlDecisionRefs) {
		t.Fatalf("control_decision_refs length = %d, want %d", len(got.ControlDecisionRefs), len(want.ControlDecisionRefs))
	}
	if (got.FirstSeenAt == nil) != (want.FirstSeenAt == nil) {
		t.Fatalf("first_seen_at presence mismatch")
	}
	if got.FirstSeenAt != nil && !got.FirstSeenAt.Equal(*want.FirstSeenAt) {
		t.Errorf("first_seen_at = %v, want %v", got.FirstSeenAt, *want.FirstSeenAt)
	}
	if (got.LastSeenAt == nil) != (want.LastSeenAt == nil) {
		t.Fatalf("last_seen_at presence mismatch")
	}
	if got.LastSeenAt != nil && !got.LastSeenAt.Equal(*want.LastSeenAt) {
		t.Errorf("last_seen_at = %v, want %v", got.LastSeenAt, *want.LastSeenAt)
	}
	if got.AnalysisRunID != want.AnalysisRunID {
		t.Errorf("analysis_run_id = %q, want %q", got.AnalysisRunID, want.AnalysisRunID)
	}
	if got.SubjectRef.Kind != want.SubjectRef.Kind {
		t.Errorf("subject kind = %q, want %q", got.SubjectRef.Kind, want.SubjectRef.Kind)
	}
	if (got.SubjectRef.Workload == nil) != (want.SubjectRef.Workload == nil) {
		t.Fatalf("subject workload presence mismatch")
	}
	if got.SubjectRef.Workload != nil && got.SubjectRef.Workload.LogicalKey() != want.SubjectRef.Workload.LogicalKey() {
		t.Errorf("subject workload = %q, want %q", got.SubjectRef.Workload.LogicalKey(), want.SubjectRef.Workload.LogicalKey())
	}
}
