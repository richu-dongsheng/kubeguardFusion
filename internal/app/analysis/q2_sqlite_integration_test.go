package analysis_test

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	rawEvidence "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/freshness"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/sourcehealth"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q2"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

// This integration test combines the existing AnalysisRun Worker, a fake
// read-only ClusterReader, a controlled Q2 scanner, the real ResultService,
// temporary EvidenceFS, and temporary SQLite. It never contacts Kubernetes.
func TestAnalysisRunWorkerCommitsQ2ResultWithSQLite(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "analysis.db")})
	if err != nil {
		t.Fatalf("open SQLite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	fs, err := rawEvidence.New(rawEvidence.Options{Root: filepath.Join(t.TempDir(), "evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatalf("open EvidenceFS: %v", err)
	}
	clk := clock.System{}
	mapper, err := q2.NewResultMapper(idgen.New(clk), clk)
	if err != nil {
		t.Fatalf("create Q2 mapper: %v", err)
	}
	resultService, err := q2.NewResultService(mapper, fs, store)
	if err != nil {
		t.Fatalf("create Q2 ResultService: %v", err)
	}

	reader := &fakeReader{generation: 3, resVersion: "918273", pods: []cluster.PodSnapshot{paymentPod()}}
	discovery, err := workload.NewDiscoveryService(reader)
	if err != nil {
		t.Fatalf("create DiscoveryService: %v", err)
	}
	resolver, err := workload.NewOwnerResolver(reader, workload.NewPodOwnerCache(clk, time.Minute, 64))
	if err != nil {
		t.Fatalf("create OwnerResolver: %v", err)
	}
	collector, err := workloadcontext.NewCollector(workloadcontext.Options{Reader: reader, Resolver: resolver, Clock: clk})
	if err != nil {
		t.Fatalf("create WorkloadContext collector: %v", err)
	}
	checker, err := freshness.NewBasisChecker(reader, clk)
	if err != nil {
		t.Fatalf("create BasisChecker: %v", err)
	}

	runs := store.Repositories().AnalysisRuns
	profiles := newMemoryProfiles()
	contexts := newMemoryContexts()
	service, err := analysis.NewService(analysis.Options{
		Discovery: discovery, Collector: collector, BasisBuilder: freshness.NewBuilder(clk), BasisChecker: checker,
		Runs: runs, Profiles: profiles, Contexts: contexts,
		Q2Scanner: sqliteBackedQ2Scanner{}, Q2Results: sqliteBackedQ2Processor{service: resultService},
		SourceHealth: sourcehealth.NewRegistry(clk), IDs: idgen.New(clk), Clock: clk,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Workers: 1, QueueSize: 4,
	})
	if err != nil {
		t.Fatalf("create AnalysisService: %v", err)
	}
	t.Cleanup(service.Close)

	created, err := service.Create(ctx, analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatalf("Create(): %v", err)
	}
	run, _ := waitForRunStatus(t, service, created.AnalysisRunID, domain.RunStatusPartial)
	if stageStatus(run, domain.StageQ2) != domain.StageStatusSucceeded || len(run.OutputRefs) != 2 {
		t.Fatalf("terminal Run did not reference Q2 Evidence/Finding: stage=%s refs=%#v", stageStatus(run, domain.StageQ2), run.OutputRefs)
	}
	evidenceRows, err := store.Repositories().Evidence.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil || len(evidenceRows) != 1 {
		t.Fatalf("persisted Evidence rows = %d, err=%v; want one", len(evidenceRows), err)
	}
	findingRows, err := store.Repositories().Findings.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil || len(findingRows) != 1 {
		t.Fatalf("persisted Finding rows = %d, err=%v; want one", len(findingRows), err)
	}
	if findingRows[0].EvidenceRefs[0].EvidenceID != evidenceRows[0].EvidenceID {
		t.Fatalf("Finding Evidence relation = %q, want %q", findingRows[0].EvidenceRefs[0].EvidenceID, evidenceRows[0].EvidenceID)
	}
}

type sqliteBackedQ2Scanner struct{}

func (sqliteBackedQ2Scanner) Scan(_ context.Context, request analysis.Q2ScanRequest) analysis.Q2ScanOutcome {
	ref := request.Ref
	return analysis.Q2ScanOutcome{ScannerStatus: string(kubeguard.StatusCompleted), ResultHandle: q2.LiveScanOutcome{
		Result: &kubeguard.Result{
			SchemaVersion: kubeguard.ContractSchemaVersion, ScannerVersion: kubeguard.ScannerVersion,
			Status: kubeguard.StatusCompleted, ResourceCounts: kubeguard.ResourceCounts{Total: 1, Scanned: 1},
			FindingCounts: kubeguard.FindingCounts{High: 1, Total: 1},
			Findings: []kubeguard.Finding{{
				RuleID: "KGL-SEC-001", Severity: "HIGH", Category: "Workload",
				Message: "Privileged container", Reason: "privileged is enabled", Suggestion: "disable privileged mode",
				Resource: kubeguard.ResourceIdentity{Kind: stringPointer("Deployment"), Namespace: stringPointer(ref.Namespace), Name: stringPointer(ref.Name)},
				Path:     stringPointer("spec.template.spec.containers[0].securityContext.privileged"),
			}}, SkippedResources: []kubeguard.SkippedResource{}, Diagnostics: []kubeguard.Diagnostic{},
		}, Source: &q2.SourceMetadata{
			Ref: ref, UID: request.Basis.WorkloadUID, Generation: request.Basis.WorkloadGeneration,
			ResourceVersion: request.Basis.WorkloadResourceVersion,
		}},
	}
}

type sqliteBackedQ2Processor struct{ service *q2.ResultService }

func (p sqliteBackedQ2Processor) Process(ctx context.Context, run domain.AnalysisRun, outcome analysis.Q2ScanOutcome) (analysis.Q2PersistedResult, error) {
	live, ok := outcome.ResultHandle.(q2.LiveScanOutcome)
	if !ok {
		return analysis.Q2PersistedResult{}, analysis.NewQ2ProcessingError("INVALID_SCANNER_RESULT_HANDLE", nil)
	}
	persisted, err := p.service.Process(ctx, run, live)
	return analysis.Q2PersistedResult{
		Evidence: persisted.Evidence, Findings: persisted.Findings, ScannerStatus: string(persisted.ScannerStatus),
		CompleteCoverage: persisted.CompleteCoverage, MetadataPersisted: persisted.MetadataPersisted,
	}, err
}

func stringPointer(value string) *string { return &value }

func waitForRunStatus(t *testing.T, service *analysis.Service, id string, wanted domain.AnalysisRunStatus) (domain.AnalysisRun, domain.AnalysisRunStatus) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		run, err := service.Get(context.Background(), id)
		if err != nil {
			t.Fatalf("Get(%q): %v", id, err)
		}
		if run.Status == wanted {
			return run, run.Status
		}
		time.Sleep(5 * time.Millisecond)
	}
	got, err := service.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	t.Fatalf("AnalysisRun status = %s, want %s (error=%q)", got.Status, wanted, got.Error)
	return domain.AnalysisRun{}, ""
}
