package analysis_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

type controlledQ3Scanner struct {
	outcome   analysis.Q3ScanOutcome
	freshness domain.FreshnessAssessment
	calls     int
	mu        sync.Mutex
}

func (s *controlledQ3Scanner) CheckQ3Freshness(context.Context, analysis.Q3ScanRequest, analysis.Q3ScanOutcome) domain.FreshnessAssessment {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.freshness.State == "" {
		return domain.FreshnessAssessment{State: domain.FreshnessFresh}
	}
	return s.freshness
}

func (s *controlledQ3Scanner) ScanQ3(_ context.Context, _ analysis.Q3ScanRequest) analysis.Q3ScanOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return s.outcome
}

type controlledQ3Processor struct {
	complete           bool
	additionalEvidence []domain.Evidence
	outputOnlyEvidence []domain.Evidence
	calls              int
	basisSeen          bool
	mu                 sync.Mutex
}

func (p *controlledQ3Processor) ProcessQ3(_ context.Context, run domain.AnalysisRun, _ analysis.Q3ScanOutcome) (analysis.Q3PersistedResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	p.basisSeen = run.InputBasis != nil && run.InputBasis.ServiceAccount != nil && len(run.InputBasis.RBACResources) == 1 && len(run.InputBasis.NetworkPolicies) == 1 && len(run.InputBasis.Services) == 1 && len(run.InputBasis.EndpointSlices) == 1 && len(run.InputBasis.Namespaces) == 1
	finding := domain.Finding{FindingID: "fnd_q3_test", AnalysisRunID: run.AnalysisRunID, EvidenceRefs: []domain.EvidenceRef{{EvidenceID: "evd_q3_test"}}}
	additional := append([]domain.Evidence(nil), p.additionalEvidence...)
	for i := range additional {
		additional[i].AnalysisRunID = run.AnalysisRunID
		additional[i].SubjectRef = domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &run.WorkloadRef}
	}
	outputOnly := append([]domain.Evidence(nil), p.outputOnlyEvidence...)
	for i := range outputOnly {
		outputOnly[i].AnalysisRunID = run.AnalysisRunID
		if outputOnly[i].Source == "HUBBLE" {
			outputOnly[i].SubjectRef = domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &run.WorkloadRef}
			outputOnly[i].RawRef = "q3-hubble/" + run.AnalysisRunID + "/" + outputOnly[i].EvidenceID + ".json"
		}
	}
	return analysis.Q3PersistedResult{Evidence: domain.Evidence{EvidenceID: "evd_q3_test", Source: "RBAC_ANALYZER", AnalysisRunID: run.AnalysisRunID, SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &run.WorkloadRef}}, AdditionalEvidence: additional, OutputOnlyEvidence: outputOnly, Findings: []domain.Finding{finding}, MetadataPersisted: true, CompleteCoverage: p.complete}, nil
}

func TestAnalysisRunWorkerRunsQ3AndPersistsBasisBeforeResult(t *testing.T) {
	scanner, processor := newQ3WorkerFakes(true)
	scanner.outcome.NetworkPolicyBasis = []domain.ResourceVersion{{Ref: &domain.K8sResourceRef{Cluster: testCluster, Namespace: testNamespace, Kind: "NetworkPolicy", Name: "deny", UID: "np-uid", APIVersion: "networking.k8s.io/v1"}, UID: "np-uid", ResourceVersion: "np-rv"}}
	scanner.outcome.ServiceBasis = []domain.ResourceVersion{{Ref: &domain.K8sResourceRef{Cluster: testCluster, Namespace: testNamespace, Kind: "Service", Name: "api", UID: "svc-uid", APIVersion: "v1"}, UID: "svc-uid", ResourceVersion: "svc-rv"}}
	scanner.outcome.EndpointSliceBasis = []domain.ResourceVersion{{Ref: &domain.K8sResourceRef{Cluster: testCluster, Namespace: testNamespace, Kind: "EndpointSlice", Name: "api-abc", UID: "slice-uid", APIVersion: "discovery.k8s.io/v1"}, UID: "slice-uid", ResourceVersion: "slice-rv"}}
	scanner.outcome.NamespaceBasis = []domain.ResourceVersion{{Ref: &domain.K8sResourceRef{Cluster: testCluster, Kind: "Namespace", Name: testNamespace, UID: "ns-uid", APIVersion: "v1"}, UID: "ns-uid", ResourceVersion: "ns-rv"}}
	processor.additionalEvidence = []domain.Evidence{{EvidenceID: "evd_q3_network_test", Source: "NETWORK_ANALYZER", AnalysisRunID: "placeholder"}}
	h := newHarnessWithQ3(t, 1, 8, scanner, processor)
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatal(err)
	}
	run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusPartial, domain.RunStatusFailed)
	if run.Status != domain.RunStatusPartial {
		t.Fatalf("run status=%s error=%s", run.Status, run.Error)
	}
	if got := stageStatus(run, domain.StageQ3); got != domain.StageStatusSucceeded {
		t.Fatalf("Q3 status=%s", got)
	}
	evidenceRefCount := 0
	for _, outputRef := range run.OutputRefs {
		if outputRef.Type == domain.RefTypeEvidence {
			evidenceRefCount++
		}
	}
	if len(run.OutputRefs) != 3 || evidenceRefCount != 2 {
		t.Fatalf("Q3 output refs=%+v", run.OutputRefs)
	}
	if run.InputBasis.ServiceAccount == nil || len(run.InputBasis.RBACResources) != 1 || len(run.InputBasis.NetworkPolicies) != 1 || len(run.InputBasis.Services) != 1 || len(run.InputBasis.EndpointSlices) != 1 || len(run.InputBasis.Namespaces) != 1 {
		t.Fatalf("Q3 resource versions missing from basis: %+v", run.InputBasis)
	}
	profile, err := h.service.ProfileByRun(context.Background(), created.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	q3Stage := profileStage(profile, "Q3")
	if profile.Profile.UnifiedRiskLevel != nil || q3Stage.State != analysis.StageAnalysisSucceeded {
		t.Fatalf("Q3 must not create RiskDecision and stage should be successful: %+v", profile)
	}
	if !strings.Contains(q3Stage.Note, "覆盖满足") || strings.Contains(q3Stage.Note, "analyzer not implemented") {
		t.Fatalf("Q3 successful Profile note does not reflect the completed result: %q", q3Stage.Note)
	}
	processor.mu.Lock()
	calls, basisSeen := processor.calls, processor.basisSeen
	processor.mu.Unlock()
	if calls != 1 || !basisSeen {
		t.Fatalf("processor calls=%d basisSeen=%v", calls, basisSeen)
	}
}

func TestAnalysisRunWorkerKeepsQ3CoverageGapExplicit(t *testing.T) {
	scanner, processor := newQ3WorkerFakes(false)
	h := newHarnessWithQ3(t, 1, 8, scanner, processor)
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatal(err)
	}
	run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusPartial, domain.RunStatusFailed)
	if run.Status != domain.RunStatusPartial || stageStatus(run, domain.StageQ3) != domain.StageStatusSucceeded {
		t.Fatalf("coverage gap must retain completed Q3 execution and partial run: %+v", run)
	}
	profile, err := h.service.ProfileByRun(context.Background(), created.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	if profileStage(profile, "Q3").Note == "" {
		t.Fatal("Q3 coverage gap missing from safe profile note")
	}
}

func TestAnalysisRunLinksHubbleOutputEvidenceWithoutPassingItToQ5(t *testing.T) {
	scanner, processor := newQ3WorkerFakes(true)
	networkEvidenceID := "evd_q3_network_hubble_test"
	hubbleEvidenceID := "evd_q3_hubble_test"
	workload := testRef()
	processor.additionalEvidence = []domain.Evidence{{EvidenceID: networkEvidenceID, Source: "NETWORK_ANALYZER", AnalysisRunID: "placeholder", SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &workload}}}
	processor.outputOnlyEvidence = []domain.Evidence{{
		SchemaVersion: domain.SchemaVersion, EvidenceID: hubbleEvidenceID, Source: "HUBBLE", EvidenceType: "NETWORK_FLOW",
		SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &workload}, AssertionLevel: domain.AssertionObserved,
		Redacted: true, CollectedAt: time.Now().UTC(), Producer: "KUBEGUARD_FUSION_Q3_HUBBLE", ProducerVersion: "1",
		Attributes: map[string]any{"hubble_evidence_id": hubbleEvidenceID, "network_evidence_id": networkEvidenceID},
	}}
	runs := newMemoryRuns()
	finalizer := &capturingQ5Finalizer{runs: runs}
	h := newHarnessWithScannersAndRunRepository(t, 1, 8, nil, nil, nil, nil, scanner, processor, runs, runs,
		harnessExtras{q5RuntimeEvidence: emptyQ5RuntimeEvidence{}, q5Finalizer: finalizer})
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatal(err)
	}
	run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusPartial, domain.RunStatusFailed)
	if stageStatus(run, domain.StageQ3) != domain.StageStatusSucceeded {
		t.Fatalf("Hubble output evidence must not fail Q3 result assembly: %+v", run)
	}
	linked := false
	for _, output := range run.OutputRefs {
		if output.Type == domain.RefTypeEvidence && output.ID == hubbleEvidenceID {
			linked = true
		}
	}
	if !linked {
		t.Fatalf("Hubble Evidence was not linked from AnalysisRun.OutputRefs: %+v", run.OutputRefs)
	}
	finalizer.mu.Lock()
	defer finalizer.mu.Unlock()
	if !finalizer.called || finalizer.profile.Q5Risk == nil || !finalizer.profile.Q5Risk.Evaluated {
		t.Fatalf("Q5 evaluation was not completed: called=%v risk=%+v", finalizer.called, finalizer.profile.Q5Risk)
	}
	if hasQ5Blocker(finalizer.profile.Q5Risk.Blockers, "EVIDENCE_SOURCE_UNSUPPORTED") {
		t.Fatalf("Hubble Evidence leaked into the frozen Q5 Evidence source contract: %+v", finalizer.profile.Q5Risk.Blockers)
	}
}

func TestAnalysisRunWorkerFailsQ3ReadWithoutClaimingEmptyPermissions(t *testing.T) {
	scanner := &controlledQ3Scanner{outcome: analysis.Q3ScanOutcome{Failure: &analysis.Q3ScanFailure{Code: "RBAC_READ_FORBIDDEN"}}}
	processor := &controlledQ3Processor{}
	h := newHarnessWithQ3(t, 1, 8, scanner, processor)
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatal(err)
	}
	run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusFailed)
	if stageStatus(run, domain.StageQ3) != domain.StageStatusFailed || len(run.OutputRefs) != 0 {
		t.Fatalf("RBAC read failure should be explicit, got %+v", run)
	}
}

func TestAnalysisRunWorkerRejectsQ3BasisMismatchBeforePersistence(t *testing.T) {
	scanner, processor := newQ3WorkerFakes(true)
	bad := *scanner.outcome.ServiceAccountBasis
	bad.Ref.Namespace = "other"
	scanner.outcome.ServiceAccountBasis = &bad
	h := newHarnessWithQ3(t, 1, 8, scanner, processor)
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatal(err)
	}
	run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusFailed)
	if stageStatus(run, domain.StageQ3) != domain.StageStatusFailed {
		t.Fatalf("basis mismatch stage status=%s", stageStatus(run, domain.StageQ3))
	}
	processor.mu.Lock()
	calls := processor.calls
	processor.mu.Unlock()
	if calls != 0 {
		t.Fatalf("result processor called %d times after basis mismatch", calls)
	}
}

func TestAnalysisRunWorkerMarksPersistedQ3ResultHistoricalWhenRBACBasisChanges(t *testing.T) {
	scanner, processor := newQ3WorkerFakes(true)
	scanner.freshness = domain.FreshnessAssessment{State: domain.FreshnessStale, Reasons: []domain.FreshnessReason{domain.FreshnessReasonResourceChanged}, Detail: "Q3 RBAC resources changed during analysis"}
	h := newHarnessWithQ3(t, 1, 8, scanner, processor)
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatal(err)
	}
	run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusPartial)
	if stageStatus(run, domain.StageQ3) != domain.StageStatusStale {
		t.Fatalf("Q3 status=%s, want STALE while preserving its persisted historical result", stageStatus(run, domain.StageQ3))
	}
	if len(run.OutputRefs) != 2 {
		t.Fatalf("historical Q3 Evidence/Finding refs were discarded: %+v", run.OutputRefs)
	}
}

func newQ3WorkerFakes(complete bool) (*controlledQ3Scanner, *controlledQ3Processor) {
	scanner := &controlledQ3Scanner{outcome: analysis.Q3ScanOutcome{ResultHandle: true, ServiceAccountBasis: &domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: testCluster, Namespace: testNamespace, Kind: "ServiceAccount", Name: "payment-sa", UID: "sa-uid", APIVersion: "v1"}, UID: "sa-uid", ResourceVersion: "sa-rv"}, RBACBasis: []domain.ResourceVersion{{Ref: &domain.K8sResourceRef{Cluster: testCluster, Namespace: testNamespace, Kind: "RoleBinding", Name: "rb", UID: "rb-uid", APIVersion: "rbac.authorization.k8s.io/v1"}, UID: "rb-uid", ResourceVersion: "rb-rv"}}}}
	return scanner, &controlledQ3Processor{complete: complete}
}
