package incident

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
)

var testNow = time.Date(2026, 10, 14, 10, 0, 0, 0, time.UTC)

type fakeEvents struct {
	events  []q4runtime.RuntimeEvent
	imports []q4runtime.ImportRecord
	err     error
}

func (f fakeEvents) ListEvents(context.Context, q4runtime.ImportFilter) ([]q4runtime.RuntimeEvent, error) {
	return append([]q4runtime.RuntimeEvent(nil), f.events...), f.err
}
func (f fakeEvents) ListImports(context.Context, string, int) ([]q4runtime.ImportRecord, error) {
	return append([]q4runtime.ImportRecord(nil), f.imports...), f.err
}

type fakeRepository struct {
	saved map[string]Analysis
	fail  bool
}

func (f *fakeRepository) SaveAnalysis(_ context.Context, value Analysis) (Analysis, error) {
	if f.fail {
		return Analysis{}, errors.New("write failed")
	}
	if f.saved == nil {
		f.saved = map[string]Analysis{}
	}
	if old, ok := f.saved[value.AnalysisRunID]; ok {
		if old.InputHash != value.InputHash {
			return Analysis{}, ErrStoreConflict
		}
		return old, nil
	}
	f.saved[value.AnalysisRunID] = value
	return value, nil
}
func (f *fakeRepository) GetAnalysis(_ context.Context, runID string) (Analysis, bool, error) {
	value, ok := f.saved[runID]
	return value, ok, nil
}

func TestFalcoOnlyIncidentRetainsPotentialAssertionAndSourceEvidence(t *testing.T) {
	request := testRequest()
	falco := testEvent(q4runtime.SourceFalco, "FALCO_ALERT", "falco-1", "pod-uid-a", testNow.Add(-time.Minute), "Warning")
	got, err := correlate(request, Window{Start: testNow.Add(-time.Hour), End: testNow}, []q4runtime.RuntimeEvent{falco}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("incidents=%d, want 1", len(got))
	}
	incident := got[0]
	if incident.AssertionLevel != domain.AssertionPotential || incident.Incident.Confidence != domain.ConfidenceLow || incident.Incident.IncidentState != domain.IncidentStateOpen {
		t.Fatalf("unexpected assertion semantics: %#v", incident)
	}
	if len(incident.Incident.EvidenceRefs) != 1 || incident.Incident.EvidenceRefs[0].EvidenceID != falco.Evidence.EvidenceID {
		t.Fatalf("Evidence reference not retained: %#v", incident.Incident.EvidenceRefs)
	}
	if incident.Incident.RuntimeThreatSeverity != domain.RiskLevelLow {
		t.Fatalf("Warning priority mapped to %q", incident.Incident.RuntimeThreatSeverity)
	}
	if incident.WorkloadVersionRelation != "UNKNOWN" || !contains(incident.Diagnostics, "SOURCE_AUTHENTICITY_UNVERIFIED") {
		t.Fatalf("historical/provenance uncertainty missing: %#v", incident)
	}
	if !contains(incident.Diagnostics, "TETRAGON_SUPPORTING_EVIDENCE_NOT_MATCHED") {
		t.Fatalf("Falco-only Incident lacks supporting-source diagnostic: %#v", incident.Diagnostics)
	}
}

func TestIncidentCoverageSummaryDoesNotReplicateAnalysisWideImportLists(t *testing.T) {
	window := Window{Start: testNow.Add(-time.Hour), End: testNow}
	coverage := []SourceCoverage{{
		Source: q4runtime.SourceFalco, ImportCount: 2, EventCount: 4,
		SourceFileSHA256:   []string{strings.Repeat("a", 64)},
		DeclaredCollectors: []string{"falco-json-export"},
		CollectionWindows:  []Window{window}, DeclaredAnalysisWindows: []Window{window},
		WindowCovered: true, AuthenticityVerified: false, Complete: false,
		ProvenanceKinds: []string{q4runtime.ProvenanceManual}, Diagnostics: []string{"SOURCE_AUTHENTICITY_UNVERIFIED"},
	}}
	summary := incidentCoverage(coverage)
	if len(summary) != 1 || summary[0].ImportCount != 2 || summary[0].EventCount != 4 || summary[0].AuthenticityVerified || summary[0].Complete {
		t.Fatalf("coverage summary lost source semantics: %#v", summary)
	}
	if len(summary[0].SourceFileSHA256) != 0 || len(summary[0].CollectionWindows) != 0 || len(summary[0].DeclaredAnalysisWindows) != 0 || len(summary[0].DeclaredCollectors) != 0 {
		t.Fatalf("analysis-wide import metadata was replicated into Incident: %#v", summary[0])
	}
	if !contains(summary[0].Diagnostics, "SOURCE_AUTHENTICITY_UNVERIFIED") || len(summary[0].ProvenanceKinds) != 1 {
		t.Fatalf("coverage diagnostics/provenance were lost: %#v", summary[0])
	}
}

func TestTetragonOnlyAndEventsWithoutPodUIDDoNotCreateIncidents(t *testing.T) {
	request := testRequest()
	window := Window{Start: testNow.Add(-time.Hour), End: testNow}
	tetragon := testEvent(q4runtime.SourceTetragon, "TETRAGON_PROCESS_EXEC", "exec", "pod-uid", testNow.Add(-time.Minute), "")
	falco := testEvent(q4runtime.SourceFalco, "FALCO_ALERT", "falco", "pod-uid", testNow.Add(-time.Minute), "Error")
	noUID := falco
	noUID.PodUID = ""
	for name, events := range map[string][]q4runtime.RuntimeEvent{"tetragon only": {tetragon}, "Falco without Pod UID": {noUID}} {
		t.Run(name, func(t *testing.T) {
			selected, _, _ := selectEvents(events, request.WorkloadRef, window)
			incidents, err := correlate(request, window, selected, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(incidents) != 0 {
				t.Fatalf("created Incident without a reliable Falco/Pod identity: %#v", incidents)
			}
		})
	}
}

func TestSelectEventsAcceptsReattributedImmutablePodEvidenceOnlyWithExactIdentity(t *testing.T) {
	request := testRequest()
	window := Window{Start: testNow.Add(-time.Hour), End: testNow}
	reattributed := testEvent(q4runtime.SourceTetragon, "TETRAGON_PROCESS_EXEC", "reattributed", "pod-uid-a", testNow.Add(-time.Minute), "")
	reattributed.Evidence.SubjectRef = domain.Subject{Kind: domain.SubjectKindK8sResource, Resource: &domain.K8sResourceRef{
		Cluster: reattributed.Cluster, Namespace: reattributed.Namespace, APIVersion: "v1", Kind: "Pod",
		Name: reattributed.PodName, UID: reattributed.PodUID,
	}}

	selected, _, _ := selectEvents([]q4runtime.RuntimeEvent{reattributed}, request.WorkloadRef, window)
	if len(selected) != 1 {
		t.Fatal("a resolved event with immutable, exact Pod Evidence was dropped")
	}

	tests := map[string]func(*q4runtime.RuntimeEvent, *domain.K8sResourceRef){
		"pod uid mismatch":   func(event *q4runtime.RuntimeEvent, pod *domain.K8sResourceRef) { pod.UID = "different-pod-uid" },
		"pod name mismatch":  func(event *q4runtime.RuntimeEvent, pod *domain.K8sResourceRef) { pod.Name = "reused-name" },
		"namespace mismatch": func(event *q4runtime.RuntimeEvent, pod *domain.K8sResourceRef) { pod.Namespace = "other-namespace" },
		"cluster mismatch":   func(event *q4runtime.RuntimeEvent, pod *domain.K8sResourceRef) { pod.Cluster = "other-cluster" },
		"workload uid mismatch": func(event *q4runtime.RuntimeEvent, _ *domain.K8sResourceRef) {
			ref := *event.WorkloadRef
			ref.UID = "different-deployment-uid"
			event.WorkloadRef = &ref
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			event := reattributed
			evidence := *reattributed.Evidence
			pod := *reattributed.Evidence.SubjectRef.Resource
			evidence.SubjectRef.Resource = &pod
			event.Evidence = &evidence
			mutate(&event, &pod)
			selected, _, _ := selectEvents([]q4runtime.RuntimeEvent{event}, request.WorkloadRef, window)
			if len(selected) != 0 {
				t.Fatal("mismatched immutable Pod Evidence was accepted for a Workload")
			}
		})
	}
}

func TestServiceCorrelatesReattributedTetragonEvidenceWithoutChangingIncidentSemantics(t *testing.T) {
	request := testRequest()
	falco := testEvent(q4runtime.SourceFalco, "FALCO_ALERT", "falco-anchor", "pod-uid-a", testNow.Add(-time.Minute), "Warning")
	tetragon := testEvent(q4runtime.SourceTetragon, "TETRAGON_PROCESS_EXEC", "reattributed-exec", "pod-uid-a", testNow.Add(-30*time.Second), "")
	tetragon.Evidence.SubjectRef = domain.Subject{Kind: domain.SubjectKindK8sResource, Resource: &domain.K8sResourceRef{
		Cluster: tetragon.Cluster, Namespace: tetragon.Namespace, APIVersion: "v1", Kind: "Pod",
		Name: tetragon.PodName, UID: tetragon.PodUID,
	}}
	tetragon.Process = falco.Process
	tetragon.ContainerID = falco.ContainerID
	service, err := NewService(fakeEvents{events: []q4runtime.RuntimeEvent{falco, tetragon}}, &fakeRepository{}, DefaultLookback, idgen.New(nil))
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.AnalyzeAndPersist(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Incidents) != 1 || len(result.Incidents[0].Timeline) != 2 {
		t.Fatalf("reattributed Tetragon event was not included in the existing Falco-anchored correlation: %#v", result.Incidents)
	}
	if result.Incidents[0].AssertionLevel != domain.AssertionPotential || result.Incidents[0].Incident.Confidence != domain.ConfidenceLow {
		t.Fatal("unverified imported evidence was promoted by reattribution")
	}
	if result.CompleteCoverage {
		t.Fatal("manual fixture data was reported as complete source coverage")
	}
}

func TestFalcoTetragonCorrelationRequiresExactIdentityAndBoundedEventTime(t *testing.T) {
	request := testRequest()
	window := Window{Start: testNow.Add(-time.Hour), End: testNow}
	falco := testEvent(q4runtime.SourceFalco, "FALCO_ALERT", "falco-1", "pod-uid-a", testNow.Add(-time.Minute), "Critical")
	tetragon := testEvent(q4runtime.SourceTetragon, "TETRAGON_PROCESS_EXEC", "tetro-1", "pod-uid-a", testNow.Add(-30*time.Second), "")
	tetragon.ContainerID = falco.ContainerID
	tetragon.Process = falco.Process
	got, err := correlate(request, window, []q4runtime.RuntimeEvent{falco, tetragon}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0].Timeline) != 2 || len(got[0].Incident.EvidenceRefs) != 2 {
		t.Fatalf("corroborating timeline lost: %#v", got)
	}
	if got[0].Incident.RuntimeThreatSeverity == domain.RiskLevelCritical {
		t.Fatal("Falco Critical priority must not map directly to Fusion CRITICAL")
	}
	if got[0].Incident.Confidence != domain.ConfidenceLow || got[0].AssertionLevel != domain.AssertionPotential {
		t.Fatal("unverified imports were elevated to corroborated confidence")
	}

	for name, mutate := range map[string]func(*q4runtime.RuntimeEvent){
		"different pod UID":   func(e *q4runtime.RuntimeEvent) { e.PodUID = "pod-uid-b" },
		"different container": func(e *q4runtime.RuntimeEvent) { e.ContainerID = "containerd://container-b" },
		"different process":   func(e *q4runtime.RuntimeEvent) { e.Process.PID++ },
		"outside time window": func(e *q4runtime.RuntimeEvent) { e.ObservedAt = testNow.Add(-10 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			copy := tetragon
			mutate(&copy)
			incidents, err := correlate(request, window, []q4runtime.RuntimeEvent{falco, copy}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(incidents) != 1 || len(incidents[0].Timeline) != 1 {
				t.Fatalf("incompatible Tetragon event was linked: %#v", incidents)
			}
		})
	}
}

func TestFalcoContainerIDConflictPreventsPIDBasedCorrelation(t *testing.T) {
	request := testRequest()
	window := Window{Start: testNow.Add(-time.Hour), End: testNow}
	falco := testEvent(q4runtime.SourceFalco, "FALCO_ALERT", "conflicting-falco", "pod-a", testNow.Add(-time.Minute), "Notice")
	falco.ContainerID = ""
	falco.DiagnosticCodes = []string{q4runtime.DiagnosticContainerIDConflict}
	tetragon := testEvent(q4runtime.SourceTetragon, "TETRAGON_PROCESS_EXEC", "matching-process", falco.PodUID, falco.ObservedAt, "")
	incidents, err := correlate(request, window, []q4runtime.RuntimeEvent{falco, tetragon}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 1 || len(incidents[0].Timeline) != 1 ||
		!contains(incidents[0].Timeline[0].AttributionDiagnostics, q4runtime.DiagnosticContainerIDConflict) ||
		!contains(incidents[0].Diagnostics, "TETRAGON_SUPPORTING_EVIDENCE_NOT_MATCHED") {
		t.Fatalf("conflicting Falco identity did not remain a single-source observation: %#v", incidents)
	}
}

func TestFalcoAggregationDoesNotMergeDifferentPodsOrRules(t *testing.T) {
	request := testRequest()
	window := Window{Start: testNow.Add(-time.Hour), End: testNow}
	a := testEvent(q4runtime.SourceFalco, "FALCO_ALERT", "a", "pod-a", testNow.Add(-time.Minute), "Error")
	b := testEvent(q4runtime.SourceFalco, "FALCO_ALERT", "b", "pod-b", testNow.Add(-30*time.Second), "Error")
	c := testEvent(q4runtime.SourceFalco, "FALCO_ALERT", "c", "pod-a", testNow.Add(-20*time.Second), "Error")
	c.RuleName = "Different Rule"
	got, err := correlate(request, window, []q4runtime.RuntimeEvent{a, b, c}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("incidents=%d, want 3", len(got))
	}
}

func TestServiceKeepsNoEventAndUnresolvedCoverageExplicitAndIdempotent(t *testing.T) {
	request := testRequest()
	unresolved := testEvent(q4runtime.SourceFalco, "FALCO_ALERT", "unresolved", "pod-unresolved", testNow.Add(-time.Minute), "Error")
	unresolved.Assignment = q4runtime.AssignmentUnresolved
	unresolved.WorkloadRef = nil
	unresolved.Evidence = nil
	repo := &fakeRepository{}
	service, err := NewService(fakeEvents{events: []q4runtime.RuntimeEvent{unresolved}}, repo, DefaultLookback, idgen.New(nil))
	if err != nil {
		t.Fatal(err)
	}
	first, err := service.AnalyzeAndPersist(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Incidents) != 0 || first.CompleteCoverage {
		t.Fatalf("unresolved/no source data became a clean result: %#v", first)
	}
	if !contains(first.Diagnostics, "UNRESOLVED_EVENTS_PRESENT") || len(first.SourceCoverage) != 2 {
		t.Fatalf("coverage diagnostics missing: %#v", first)
	}
	retry := request
	retry.AnalysisAt = testNow.Add(time.Hour)
	second, err := service.AnalyzeAndPersist(context.Background(), retry)
	if err != nil {
		t.Fatal(err)
	}
	if second.InputHash != first.InputHash || !second.AnalysisAt.Equal(first.AnalysisAt) || !second.AnalysisWindow.End.Equal(first.AnalysisWindow.End) || len(repo.saved) != 1 {
		t.Fatal("duplicate AnalysisRun did not reuse the persisted result")
	}
	retry.AnalysisBasis.WorkloadGeneration++
	if _, err := service.AnalyzeAndPersist(context.Background(), retry); !errors.Is(err, ErrStoreConflict) {
		t.Fatalf("retry with a different AnalysisBasis was not rejected: %v", err)
	}
}

func TestServiceDoesNotBindEventsAcrossWorkloadUIDOrCluster(t *testing.T) {
	request := testRequest()
	event := testEvent(q4runtime.SourceFalco, "FALCO_ALERT", "stale", "pod-old", testNow.Add(-time.Minute), "Error")
	old := *event.WorkloadRef
	old.UID = "deleted-deployment-uid"
	event.WorkloadRef = &old
	reader := fakeEvents{events: []q4runtime.RuntimeEvent{event}}
	service, _ := NewService(reader, &fakeRepository{}, DefaultLookback, idgen.New(nil))
	got, err := service.AnalyzeAndPersist(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Incidents) != 0 || !contains(got.Diagnostics, "WORKLOAD_UID_MISMATCH") {
		t.Fatalf("stale Workload identity was bound: %#v", got)
	}
}

func TestAnalysisWindowIsHalfOpenAndIngestDelayStaysExplicit(t *testing.T) {
	request := testRequest()
	window := Window{Start: testNow.Add(-time.Hour), End: testNow}
	boundary := testEvent(q4runtime.SourceFalco, "FALCO_ALERT", "boundary", "pod-uid", testNow, "Error")
	selected, _, _ := selectEvents([]q4runtime.RuntimeEvent{boundary}, request.WorkloadRef, window)
	incidents, err := correlate(request, window, selected, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 0 {
		t.Fatal("event exactly at the exclusive analysis end entered the window")
	}
	if !contains(eventTimingDiagnostics([]q4runtime.RuntimeEvent{boundary}, request.WorkloadRef, window), "EVENT_TIME_AFTER_ANALYSIS_WINDOW") {
		t.Fatal("window-boundary event lacks a diagnostic")
	}

	inside := testEvent(q4runtime.SourceFalco, "FALCO_ALERT", "delayed", "pod-uid", testNow.Add(-10*time.Minute), "Error")
	inside.IngestedAt = testNow
	if !contains(eventTimingDiagnostics([]q4runtime.RuntimeEvent{inside}, request.WorkloadRef, window), "EVENT_TIME_INGEST_DELAY_EXCEEDS_WINDOW") {
		t.Fatal("large event/ingest time gap was not reported")
	}
}

func TestReadFailureCancellationAndPersistenceFailureRemainFailures(t *testing.T) {
	for _, mode := range []string{"read", "cancel", "persistence"} {
		t.Run(mode, func(t *testing.T) {
			reader := fakeEvents{}
			repo := &fakeRepository{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "read":
				reader.err = errors.New("read denied")
			case "cancel":
				cancel()
			case "persistence":
				repo.fail = true
			}
			service, _ := NewService(reader, repo, DefaultLookback, idgen.New(nil))
			if _, err := service.AnalyzeAndPersist(ctx, testRequest()); err == nil {
				t.Fatal("failure became a successful empty analysis")
			}
			if len(repo.saved) != 0 {
				t.Fatal("failure left a persisted analysis")
			}
		})
	}
}

func testRequest() Request {
	ref := domain.WorkloadRef{Cluster: "test-cluster", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "deployment-uid", APIVersion: "apps/v1"}
	return Request{AnalysisRunID: "run_01J8ZN00000000000000000001", WorkloadRef: ref, AnalysisBasis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 3, WorkloadResourceVersion: "workload-rv"}, AnalysisAt: testNow}
}

func testEvent(source, eventType, key, podUID string, observed time.Time, priority string) q4runtime.RuntimeEvent {
	ref := testRequest().WorkloadRef
	keyHash := sha256.Sum256([]byte(key))
	eventKey := hex.EncodeToString(keyHash[:])
	evidenceID := "evd_" + eventKey[:26]
	evidence := &domain.Evidence{SchemaVersion: domain.SchemaVersion, EvidenceID: evidenceID, Source: source, EvidenceType: "RUNTIME_EVENT", SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &ref}, AssertionLevel: domain.AssertionPotential, Summary: "redacted runtime observation", Redacted: true, CollectedAt: testNow, Producer: "KUBEGUARD_FUSION_Q4_RUNTIME", ProducerVersion: "1"}
	return q4runtime.RuntimeEvent{SchemaVersion: q4runtime.SchemaVersion, Source: source, EventKey: eventKey, EventType: eventType, ObservedAt: observed, IngestedAt: testNow, EventTimeExact: true, Cluster: ref.Cluster, Namespace: ref.Namespace, PodName: "api-abc", PodUID: podUID, ContainerID: "containerd://container-a", RuleName: "Terminal shell in container", Priority: priority, Process: q4runtime.ProcessSummary{Binary: "bash", PID: 42, ExecID: "sha256:abc"}, Assignment: q4runtime.AssignmentResolved, WorkloadRef: &ref, Evidence: evidence, Provenance: q4runtime.Provenance{Kind: q4runtime.ProvenanceManual, SourceFileSHA256: hex.EncodeToString(keyHash[:]), FormatVersion: q4runtime.SchemaVersion}}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
