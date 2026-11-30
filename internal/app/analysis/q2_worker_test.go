package analysis_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q1module "github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
)

type controlledLiveQ2 struct {
	mu        sync.Mutex
	outcome   analysis.Q2ScanOutcome
	started   chan struct{}
	waitClose bool
	calls     int
}

func (s *controlledLiveQ2) Scan(ctx context.Context, _ analysis.Q2ScanRequest) analysis.Q2ScanOutcome {
	s.mu.Lock()
	s.calls++
	started := s.started
	waitClose := s.waitClose
	outcome := s.outcome
	s.mu.Unlock()
	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if waitClose {
		<-ctx.Done()
		return analysis.Q2ScanOutcome{Failure: &analysis.Q2ScanFailure{
			Stage: "SCANNER_EXECUTION", Code: "CONTEXT_CANCELLED",
		}}
	}
	return outcome
}

type controlledQ2Results struct {
	mu        sync.Mutex
	result    analysis.Q2PersistedResult
	err       error
	calls     int
	lastRunID string
	basisSeen bool
}

type failTerminalUpdateOnce struct {
	*memoryRuns
	mu     sync.Mutex
	failed bool
}

func (r *failTerminalUpdateOnce) Update(ctx context.Context, run domain.AnalysisRun) error {
	if run.Status.IsTerminal() {
		r.mu.Lock()
		if !r.failed {
			r.failed = true
			r.mu.Unlock()
			return errors.New("simulated terminal write failure")
		}
		r.mu.Unlock()
	}
	return r.memoryRuns.Update(ctx, run)
}

func (r *controlledQ2Results) Process(_ context.Context, run domain.AnalysisRun, _ analysis.Q2ScanOutcome) (analysis.Q2PersistedResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.lastRunID = run.AnalysisRunID
	r.basisSeen = run.InputBasis != nil && run.InputBasis.WorkloadUID == deploymentUID
	result := r.result
	result.Evidence.AnalysisRunID = run.AnalysisRunID
	result.Evidence.SchemaVersion = domain.SchemaVersion
	result.Evidence.EvidenceType = "SCAN_RESULT"
	result.Evidence.SubjectRef = domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &run.WorkloadRef}
	result.Evidence.CollectedAt = run.StartedAt.Add(time.Second)
	result.Evidence.ProducerVersion = "1"
	if result.Evidence.Attributes == nil {
		result.Evidence.Attributes = map[string]any{}
	}
	result.Evidence.Attributes["analysis_basis"] = run.InputBasis
	return result, r.err
}

func (r *controlledQ2Results) snapshot() (calls int, runID string, basisSeen bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls, r.lastRunID, r.basisSeen
}

func (s *controlledLiveQ2) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

type controlledQ1Scanner struct {
	mu                   sync.Mutex
	calls                int
	status               string
	unknownSeverityCount int
	diagnostics          []q1module.Diagnostic
}

func (s *controlledQ1Scanner) Scan(_ context.Context, request analysis.Q1ScanRequest) q1module.Outcome {
	s.mu.Lock()
	s.calls++
	status := s.status
	s.mu.Unlock()
	complete := status == q1module.ScanStatusCompleted
	return q1module.Outcome{AnalysisRunID: request.Run.AnalysisRunID, WorkloadRef: request.Run.WorkloadRef,
		Basis: *request.Run.InputBasis, Status: status, CompleteCoverage: complete,
		Scanner: q1module.ScannerMetadata{Version: "0.75.0", DatabaseVersion: "2"}, Images: []q1module.ImageAssessment{},
		UnknownSeverityCount: s.unknownSeverityCount, Diagnostics: append([]q1module.Diagnostic{}, s.diagnostics...)}
}

type controlledQ1Results struct {
	mu    sync.Mutex
	calls int
}

func (r *controlledQ1Results) Process(_ context.Context, _ domain.AnalysisRun, outcome q1module.Outcome) (analysis.Q1PersistedResult, error) {
	r.mu.Lock()
	r.calls++
	r.mu.Unlock()
	return analysis.Q1PersistedResult{Evidence: domain.Evidence{EvidenceID: "evi_q1_test"}, Outcome: outcome,
		MetadataPersisted: true, CompleteCoverage: outcome.CompleteCoverage}, nil
}

func (s *controlledQ1Scanner) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (r *controlledQ1Results) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func newControlledQ2(status kubeguard.Status, findingIDs ...string) (*controlledLiveQ2, *controlledQ2Results) {
	found := make([]domain.Finding, 0, len(findingIDs))
	for _, id := range findingIDs {
		found = append(found, domain.Finding{FindingID: id})
	}
	scanner := &controlledLiveQ2{outcome: analysis.Q2ScanOutcome{
		ScannerStatus: string(status), ResultHandle: true,
	}}
	results := &controlledQ2Results{result: analysis.Q2PersistedResult{
		Evidence:          domain.Evidence{EvidenceID: "evi_q2_test"},
		Findings:          found,
		ScannerStatus:     string(status),
		CompleteCoverage:  status == kubeguard.StatusCompleted,
		MetadataPersisted: true,
	}}
	return scanner, results
}

func TestAnalysisRunWorkerPersistsQ2OutcomeAndKeepsRunPartial(t *testing.T) {
	cases := []struct {
		name       string
		status     kubeguard.Status
		findingIDs []string
		wantNote   string
	}{
		{name: "completed with finding", status: kubeguard.StatusCompleted, findingIDs: []string{"fnd_q2_test"}},
		{name: "completed with zero findings", status: kubeguard.StatusCompleted},
		{name: "partial with finding", status: kubeguard.StatusPartial, findingIDs: []string{"fnd_q2_partial"}, wantNote: "PARTIAL"},
		{name: "partial with zero findings", status: kubeguard.StatusPartial, wantNote: "PARTIAL"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			scanner, results := newControlledQ2(test.status, test.findingIDs...)
			h := newHarnessWithQ2(t, 1, 8, scanner, results)
			created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
			if err != nil {
				t.Fatalf("Create(): %v", err)
			}
			run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusPartial)
			if got := stageStatus(run, domain.StageQ2); got != domain.StageStatusSucceeded {
				t.Errorf("Q2 run-stage status = %s, want SUCCEEDED (KGL status remains separately recorded)", got)
			}
			for _, stage := range []domain.FindingStage{domain.StageQ1, domain.StageQ3, domain.StageQ4} {
				if got := stageStatus(run, stage); got != domain.StageStatusSkipped {
					t.Errorf("unimplemented stage %s status = %s, want SKIPPED", stage, got)
				}
			}
			if got := len(run.OutputRefs); got != 1+len(test.findingIDs) {
				t.Errorf("run output refs = %d, want evidence plus %d finding(s)", got, len(test.findingIDs))
			}
			profile, err := h.service.ProfileByRun(context.Background(), created.AnalysisRunID)
			if err != nil {
				t.Fatalf("ProfileByRun(): %v", err)
			}
			if profile.RunStatus != domain.RunStatusPartial || profile.Profile.UnifiedRiskLevel != nil || profile.HasRiskConclusion() {
				t.Errorf("profile must remain partial and without a risk conclusion: status=%s profile=%+v", profile.RunStatus, profile.Profile)
			}
			state := profileStage(profile, "Q2")
			if state.State != analysis.StageAnalysisSucceeded {
				t.Errorf("Q2 profile state = %s, want SUCCEEDED with coverage independently represented", state.State)
			}
			if test.wantNote != "" && !strings.Contains(state.Note, test.wantNote) {
				t.Errorf("Q2 partial note = %q, want it to contain %q", state.Note, test.wantNote)
			}
			calls, runID, basisSeen := results.snapshot()
			if calls != 1 || runID != created.AnalysisRunID {
				t.Errorf("ResultService calls/run = %d/%q", calls, runID)
			}
			if !basisSeen {
				t.Error("ResultService was called without the collected AnalysisBasis")
			}
		})
	}
}

func TestAnalysisRunWorkerExecutesQ1AndQ2TogetherWithoutMarkingOtherStagesSuccessful(t *testing.T) {
	for _, both := range []bool{false, true} {
		name := "Q1 only"
		if both {
			name = "Q1 and Q2"
		}
		t.Run(name, func(t *testing.T) {
			q1Scanner := &controlledQ1Scanner{status: q1module.ScanStatusCompleted}
			q1Results := &controlledQ1Results{}
			var h *harness
			if both {
				q2Scanner, q2Results := newControlledQ2(kubeguard.StatusCompleted)
				h = newHarnessWithQ1AndQ2(t, 1, 8, q1Scanner, q1Results, q2Scanner, q2Results)
			} else {
				h = newHarnessWithQ1(t, 1, 8, q1Scanner, q1Results)
			}
			created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
			if err != nil {
				t.Fatalf("Create(): %v", err)
			}
			run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusPartial)
			if got := stageStatus(run, domain.StageQ1); got != domain.StageStatusSucceeded {
				t.Errorf("Q1 stage status = %s, want SUCCEEDED", got)
			}
			wantQ2 := domain.StageStatusSkipped
			wantRefs := 1
			if both {
				wantQ2 = domain.StageStatusSucceeded
				wantRefs = 2
			}
			if got := stageStatus(run, domain.StageQ2); got != wantQ2 {
				t.Errorf("Q2 stage status = %s, want %s", got, wantQ2)
			}
			for _, stage := range []domain.FindingStage{domain.StageQ3, domain.StageQ4} {
				if got := stageStatus(run, stage); got != domain.StageStatusSkipped {
					t.Errorf("unimplemented stage %s status = %s, want SKIPPED", stage, got)
				}
			}
			if len(run.OutputRefs) != wantRefs {
				t.Errorf("OutputRefs = %d, want %d", len(run.OutputRefs), wantRefs)
			}
			if q1Scanner.callCount() != 1 || q1Results.callCount() != 1 {
				t.Errorf("Q1 scanner/result calls = %d/%d, want 1/1", q1Scanner.callCount(), q1Results.callCount())
			}
			profile, err := h.service.ProfileByRun(context.Background(), created.AnalysisRunID)
			if err != nil {
				t.Fatalf("ProfileByRun(): %v", err)
			}
			if profile.Profile.UnifiedRiskLevel != nil || profile.HasRiskConclusion() || profile.RunStatus != domain.RunStatusPartial {
				t.Errorf("Q1 completion must not create a RiskDecision or complete the whole run: %+v", profile.Profile)
			}
			if got := profileStage(profile, "Q1").State; got != analysis.StageAnalysisSucceeded {
				t.Errorf("Q1 Profile state = %s, want SUCCEEDED", got)
			}
		})
	}
}

func TestAnalysisRunWorkerKeepsUnknownSeverityAsSuccessfulPartialCoverage(t *testing.T) {
	scanner := &controlledQ1Scanner{status: q1module.ScanStatusPartial, unknownSeverityCount: 22,
		diagnostics: []q1module.Diagnostic{{Code: q1module.DiagnosticUnknownSeverity, Count: 22}}}
	results := &controlledQ1Results{}
	h := newHarnessWithQ1(t, 1, 8, scanner, results)
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatalf("Create(): %v", err)
	}
	run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusPartial)
	if got := stageStatus(run, domain.StageQ1); got != domain.StageStatusSucceeded {
		t.Fatalf("Q1 stage status = %s, want SUCCEEDED for persisted partial coverage", got)
	}
	if run.Status != domain.RunStatusPartial || strings.Contains(run.Error, "Q1 result mapping failed") || strings.Contains(run.Error, "UNKNOWN_SEVERITY") {
		t.Fatalf("legal UNKNOWN severity incorrectly failed the AnalysisRun: status=%s error=%q", run.Status, run.Error)
	}
	if got := len(run.OutputRefs); got != 1 {
		t.Fatalf("Q1 output refs = %d, want persisted Evidence", got)
	}
	profile, err := h.service.ProfileByRun(context.Background(), created.AnalysisRunID)
	if err != nil {
		t.Fatalf("ProfileByRun(): %v", err)
	}
	if profileStage(profile, "Q1").State != analysis.StageAnalysisSucceeded || profile.Profile.UnifiedRiskLevel != nil || profile.HasRiskConclusion() {
		t.Fatalf("Q1 partial scan state or risk-decision boundary is wrong: %+v", profile.Profile)
	}
	if scanner.callCount() != 1 || results.callCount() != 1 {
		t.Fatalf("scanner/result calls = %d/%d, want 1/1", scanner.callCount(), results.callCount())
	}
}

func TestAnalysisRunWorkerPreservesQ2FailuresAndDiagnostics(t *testing.T) {
	tests := []struct {
		name       string
		status     kubeguard.Status
		failure    *analysis.Q2ScanFailure
		processErr error
		persisted  bool
		wantCalls  int
		wantRef    bool
	}{
		{
			name:   "structured KGL failed",
			status: kubeguard.StatusFailed, processErr: errors.New("structured scanner failure"),
			persisted: true, wantCalls: 1, wantRef: true,
		},
		{
			name:   "unknown severity mapper error",
			status: kubeguard.StatusCompleted, processErr: analysis.NewQ2ProcessingError("UNKNOWN_SEVERITY", errors.New("unknown severity")),
			persisted: true, wantCalls: 1, wantRef: true,
		},
		{
			name:      "basis mismatch",
			failure:   &analysis.Q2ScanFailure{Stage: "IDENTITY_VALIDATION", Code: "WORKLOAD_UID_MISMATCH"},
			wantCalls: 0,
		},
		{
			name:      "read plane forbidden",
			failure:   &analysis.Q2ScanFailure{Stage: "KUBERNETES_READ", Code: "KUBERNETES_READ_FORBIDDEN"},
			wantCalls: 0,
		},
		{
			name:   "evidence or sqlite persistence failure",
			status: kubeguard.StatusCompleted, processErr: analysis.NewQ2ProcessingError("SQLITE_TRANSACTION_FAILED", errors.New("metadata write")),
			persisted: false, wantCalls: 1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scanner, results := newControlledQ2(test.status)
			if test.failure != nil {
				scanner.outcome = analysis.Q2ScanOutcome{Failure: test.failure}
			}
			results.err = test.processErr
			results.result.MetadataPersisted = test.persisted
			if !test.persisted {
				results.result.Evidence = domain.Evidence{}
				results.result.Findings = nil
			}
			h := newHarnessWithQ2(t, 1, 8, scanner, results)
			created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
			if err != nil {
				t.Fatalf("Create(): %v", err)
			}
			run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusFailed)
			if test.name == "unknown severity mapper error" && !strings.Contains(run.Error, "UNKNOWN_SEVERITY") {
				t.Errorf("run failure summary = %q, want explicit UNKNOWN_SEVERITY", run.Error)
			}
			if got := stageStatus(run, domain.StageQ2); got != domain.StageStatusFailed {
				t.Errorf("Q2 run-stage status = %s, want FAILED", got)
			}
			if (len(run.OutputRefs) > 0) != test.wantRef {
				t.Errorf("output refs = %#v, want evidence persisted %v", run.OutputRefs, test.wantRef)
			}
			calls, _, _ := results.snapshot()
			if calls != test.wantCalls {
				t.Errorf("ResultService calls = %d, want %d", calls, test.wantCalls)
			}
			profile, err := h.service.ProfileByRun(context.Background(), created.AnalysisRunID)
			if err != nil {
				t.Fatalf("failed Q2 stage should be visible in Profile: %v", err)
			}
			if got := profileStage(profile, "Q2").State; got != analysis.StageAnalysisFailed {
				t.Errorf("Q2 profile state = %s, want FAILED", got)
			}
		})
	}
}

func TestAnalysisRunWorkerWithoutScannerLeavesQ2Unanalyzed(t *testing.T) {
	h := newHarness(t, 1, 8)
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatalf("Create(): %v", err)
	}
	run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusSucceeded)
	if got := stageStatus(run, domain.StageQ2); got != domain.StageStatusSkipped {
		t.Errorf("Q2 run-stage status = %s, want SKIPPED", got)
	}
	profile, err := h.service.ProfileByRun(context.Background(), created.AnalysisRunID)
	if err != nil {
		t.Fatalf("ProfileByRun(): %v", err)
	}
	if got := profileStage(profile, "Q2").State; got != analysis.StageAnalysisNotAnalyzed {
		t.Errorf("Q2 profile state = %s, want NOT_ANALYZED", got)
	}
}

func TestAnalysisRunExposesOnlyAllowlistedQ1FailureDiagnostic(t *testing.T) {
	for _, test := range []struct {
		name        string
		diagnostics []q1module.Diagnostic
		want        string
	}{
		{name: "specific safe diagnostic", diagnostics: []q1module.Diagnostic{{Code: q1module.DiagnosticRegistryUnavailable}}, want: "Q1 scan failed: REGISTRY_UNAVAILABLE"},
		{name: "database metadata missing diagnostic", diagnostics: []q1module.Diagnostic{{Code: q1module.DiagnosticDatabaseMetadataMissing}}, want: "Q1 scan failed: TRIVY_DB_METADATA_MISSING"},
		{name: "stale database diagnostic", diagnostics: []q1module.Diagnostic{{Code: q1module.DiagnosticDatabaseStale}}, want: "Q1 scan failed: TRIVY_DB_STALE"},
		{name: "database update in progress diagnostic", diagnostics: []q1module.Diagnostic{{Code: q1module.DiagnosticDatabaseUpdateInProgress}}, want: "Q1 scan failed: TRIVY_DB_UPDATE_IN_PROGRESS"},
		{name: "unknown diagnostic falls back", diagnostics: []q1module.Diagnostic{{Code: "proxy=http://user:password@private.invalid"}}, want: "Trivy scan returned FAILED"},
	} {
		t.Run(test.name, func(t *testing.T) {
			scanner := &controlledQ1Scanner{status: q1module.ScanStatusFailed, diagnostics: test.diagnostics}
			results := &controlledQ1Results{}
			h := newHarnessWithQ1(t, 1, 8, scanner, results)
			created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
			if err != nil {
				t.Fatalf("Create(): %v", err)
			}
			run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusFailed)
			if !strings.Contains(run.Error, test.want) {
				t.Fatalf("AnalysisRun error = %q, want %q", run.Error, test.want)
			}
			for _, forbidden := range []string{"user:password", "private.invalid", "proxy="} {
				if strings.Contains(run.Error, forbidden) {
					t.Fatalf("AnalysisRun error leaked untrusted diagnostic content: %q", run.Error)
				}
			}
		})
	}
}

func TestAnalysisRunWorkerCancellationSettlesRun(t *testing.T) {
	started := make(chan struct{}, 1)
	scanner, results := newControlledQ2(kubeguard.StatusCompleted)
	scanner.started = started
	scanner.waitClose = true
	h := newHarnessWithQ2(t, 1, 8, scanner, results)
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatalf("Create(): %v", err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("Q2 scanner did not start")
	}
	running, err := h.service.Get(context.Background(), created.AnalysisRunID)
	if err != nil {
		t.Fatalf("Get running AnalysisRun: %v", err)
	}
	if running.Status != domain.RunStatusRunning || stageStatus(running, domain.StageQ2) != domain.StageStatusRunning {
		t.Fatalf("running statuses = %s/%s, want RUNNING/RUNNING", running.Status, stageStatus(running, domain.StageQ2))
	}
	h.service.Close()
	run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusFailed)
	if got := stageStatus(run, domain.StageQ2); got != domain.StageStatusFailed {
		t.Errorf("cancelled Q2 stage = %s, want FAILED", got)
	}
	calls, _, _ := results.snapshot()
	if calls != 0 {
		t.Errorf("cancelled scan reached ResultService %d times", calls)
	}
}

func TestReconcileDoesNotResumeHistoricalQ2Run(t *testing.T) {
	scanner, results := newControlledQ2(kubeguard.StatusCompleted)
	h := newHarnessWithQ2(t, 1, 8, scanner, results)
	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN00000000000000000092",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   testRef(),
		StartedAt:     time.Now().UTC(),
		Status:        domain.RunStatusRunning,
		StageStatuses: []domain.StageRunStatus{{
			Stage: domain.StageQ2, Status: domain.StageStatusRunning, Freshness: domain.FreshnessFresh,
		}},
		InputBasis: &domain.AnalysisBasis{
			WorkloadUID:             deploymentUID,
			WorkloadGeneration:      3,
			WorkloadResourceVersion: "918273",
		},
	}
	if err := h.runs.Save(context.Background(), run); err != nil {
		t.Fatalf("Save interrupted run: %v", err)
	}
	count, err := h.service.Reconcile(context.Background())
	if err != nil || count != 1 {
		t.Fatalf("Reconcile() = (%d, %v), want one reconciled run", count, err)
	}
	got, err := h.service.Get(context.Background(), run.AnalysisRunID)
	if err != nil {
		t.Fatalf("Get reconciled run: %v", err)
	}
	if got.Status != domain.RunStatusFailed || stageStatus(got, domain.StageQ2) != domain.StageStatusFailed {
		t.Fatalf("reconciled statuses = %s/%s, want FAILED/FAILED", got.Status, stageStatus(got, domain.StageQ2))
	}
	resultCalls, _, _ := results.snapshot()
	if scanner.callCount() != 0 || resultCalls != 0 {
		t.Fatalf("reconciliation reran Q2: scanner=%d results=%d", scanner.callCount(), resultCalls)
	}
}

func TestTerminalWriteFailureSettlesClaimedRunWithoutRescanning(t *testing.T) {
	memory := newMemoryRuns()
	repo := &failTerminalUpdateOnce{memoryRuns: memory}
	scanner, results := newControlledQ2(kubeguard.StatusCompleted, "fnd_q2_committed")
	h := newHarnessWithQ2AndRunRepository(t, 1, 8, scanner, results, memory, repo)

	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatalf("Create(): %v", err)
	}
	run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusFailed)
	if !strings.Contains(run.Error, "terminal state persistence failed") {
		t.Errorf("fallback failure summary = %q", run.Error)
	}
	if got := stageStatus(run, domain.StageQ2); got != domain.StageStatusSucceeded {
		t.Errorf("Q2 stage status = %s, want SUCCEEDED because its result was committed", got)
	}
	if scanner.callCount() != 1 {
		t.Errorf("scanner calls = %d, want one; terminal status retry must not rescan", scanner.callCount())
	}
	if calls, _, _ := results.snapshot(); calls != 1 {
		t.Errorf("result persistence calls = %d, want one", calls)
	}
}

func stageStatus(run domain.AnalysisRun, stage domain.FindingStage) domain.StageStatus {
	for _, item := range run.StageStatuses {
		if item.Stage == stage {
			return item.Status
		}
	}
	return ""
}

func profileStage(profile analysis.ProfileSkeleton, stage string) analysis.StageAnalysis {
	for _, item := range profile.StageAnalysis {
		if item.Stage == stage {
			return item
		}
	}
	return analysis.StageAnalysis{}
}
