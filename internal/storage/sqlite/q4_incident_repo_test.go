package sqlite_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

func TestQ4IncidentPersistenceIsTransactionalIdempotentAndRestartSafe(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "q4-incidents.db")
	store, err := sqlite.Open(ctx, sqlite.Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ref := paymentWorkload()
	runID := "run_01J8ZN000000000000000000A2"
	saveRunFor(t, store, runID)
	event, evidence, record := persistedFalcoFixture(ref, "q4-falco-event-a")
	if _, err := store.RuntimeEvents().SaveImport(ctx, record, []q4runtime.RuntimeEvent{event}); err != nil {
		t.Fatalf("save runtime source evidence: %v", err)
	}
	analysis := persistedAnalysis(t, runID, ref, event, evidence)
	pinQ4RunBasis(t, store, analysis)
	repo := store.RuntimeIncidents()
	saved, err := repo.SaveAnalysis(ctx, analysis)
	if err != nil {
		t.Fatalf("persist Q4 incident analysis: %v", err)
	}
	if len(saved.Incidents) != 1 || saved.Incidents[0].Incident.IncidentID != analysis.Incidents[0].Incident.IncidentID {
		t.Fatalf("incident not persisted: %#v", saved.Incidents)
	}
	second, err := repo.SaveAnalysis(ctx, analysis)
	if err != nil || second.InputHash != analysis.InputHash {
		t.Fatalf("same-run retry not idempotent: %v", err)
	}
	var count int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM q4_runtime_incidents`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("incident rows=%d err=%v", count, err)
	}
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM q4_incident_events`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("incident event links=%d err=%v", count, err)
	}
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM q4_incident_analysis_links`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("analysis links=%d err=%v", count, err)
	}

	// A later AnalysisRun reuses the natural correlation key and the persisted
	// canonical Incident ID instead of duplicating the same event cluster.
	runID2 := "run_01J8ZN000000000000000000A3"
	saveRunFor(t, store, runID2)
	analysis2 := analysis
	analysis2.AnalysisRunID = runID2
	analysis2.CreatedAt = analysis2.AnalysisAt
	analysis2.Incidents = append([]q4incident.IncidentRecord(nil), analysis.Incidents...)
	analysis2.Incidents[0].Incident.AnalysisRunID = runID2
	analysis2.Incidents[0].Incident.IncidentID = "inc_01J8ZN000000000000000000A4"
	analysis2.InputHash = strings.Repeat("b", 64)
	pinQ4RunBasis(t, store, analysis2)
	saved2, err := repo.SaveAnalysis(ctx, analysis2)
	if err != nil {
		t.Fatalf("reuse incident across AnalysisRuns: %v", err)
	}
	if saved2.Incidents[0].Incident.IncidentID != analysis.Incidents[0].Incident.IncidentID {
		t.Fatalf("cross-run Incident ID changed: got %s want %s", saved2.Incidents[0].Incident.IncidentID, analysis.Incidents[0].Incident.IncidentID)
	}
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM q4_runtime_incidents`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("duplicate canonical incident rows=%d err=%v", count, err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = sqlite.Open(ctx, sqlite.Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := store.RuntimeIncidents().GetAnalysis(ctx, runID)
	if err != nil || !found {
		t.Fatalf("restart query found=%v err=%v", found, err)
	}
	if got.Incidents[0].Incident.IncidentID != analysis.Incidents[0].Incident.IncidentID || len(got.Incidents[0].Timeline) != 1 || got.Incidents[0].Timeline[0].EvidenceID != evidence.EvidenceID {
		t.Fatalf("restart relation changed: %#v", got.Incidents)
	}
}

func TestQ4IncidentPersistenceRollsBackBrokenEvidenceLink(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	ref := paymentWorkload()
	runID := "run_01J8ZN000000000000000000A5"
	saveRunFor(t, store, runID)
	event, evidence, _ := persistedFalcoFixture(ref, "q4-missing-event")
	analysis := persistedAnalysis(t, runID, ref, event, evidence)
	pinQ4RunBasis(t, store, analysis)
	analysis.Incidents[0].Timeline[0].EventKey = strings.Repeat("c", 64) // syntactically valid but absent from Q4 runtime storage.
	analysis.Incidents[0].IncidentKey = strings.Repeat("d", 64)
	analysis.Incidents[0].Incident.IncidentID = "inc_01J8ZN000000000000000000A6"
	analysis.InputHash = strings.Repeat("e", 64)
	if _, err := store.RuntimeIncidents().SaveAnalysis(ctx, analysis); err == nil {
		t.Fatal("missing runtime Evidence link was accepted")
	}
	for _, table := range []string{"q4_incident_analyses", "q4_runtime_incidents", "q4_incident_analysis_links", "q4_incident_events"} {
		var count int
		if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("rollback left %d rows in %s", count, table)
		}
	}
}

func TestQ4IncidentServiceCorrelatesPersistedRuntimeEventEndToEnd(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	ref := paymentWorkload()
	runID := "run_01J8ZN000000000000000000A9"
	saveRunFor(t, store, runID)
	event, _, record := persistedFalcoFixture(ref, "q4-e2e-falco")
	if _, err := store.RuntimeEvents().SaveImport(ctx, record, []q4runtime.RuntimeEvent{event}); err != nil {
		t.Fatal(err)
	}
	service, err := q4incident.NewService(store.RuntimeEvents(), store.RuntimeIncidents(), q4incident.DefaultLookback, idgen.New(nil))
	if err != nil {
		t.Fatal(err)
	}
	pinQ4RunBasis(t, store, q4incident.Analysis{AnalysisRunID: runID, AnalysisBasis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 3, WorkloadResourceVersion: "deployment-rv"}})
	result, err := service.AnalyzeAndPersist(ctx, q4incident.Request{AnalysisRunID: runID, WorkloadRef: ref, AnalysisBasis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 3, WorkloadResourceVersion: "deployment-rv"}, AnalysisAt: testTime})
	if err != nil {
		t.Fatalf("correlate persisted Q4 event: %v", err)
	}
	if len(result.Incidents) != 1 || result.Incidents[0].Incident.IncidentID == "" || result.Incidents[0].AssertionLevel != domain.AssertionPotential {
		t.Fatalf("unexpected RuntimeIncident result: %#v", result.Incidents)
	}
	if result.CompleteCoverage || len(result.SourceCoverage) != 2 {
		t.Fatalf("manual Falco-only import became complete: %#v", result.SourceCoverage)
	}
	loaded, found, err := service.GetAnalysis(ctx, runID)
	if err != nil || !found {
		t.Fatalf("read Q4 analysis: found=%v err=%v", found, err)
	}
	if len(loaded.Incidents) != 1 || loaded.Incidents[0].Timeline[0].EvidenceID != event.Evidence.EvidenceID {
		t.Fatalf("persisted timeline lost runtime Evidence relation: %#v", loaded.Incidents)
	}
}

func persistedAnalysis(t *testing.T, runID string, ref domain.WorkloadRef, event q4runtime.RuntimeEvent, evidence domain.Evidence) q4incident.Analysis {
	t.Helper()
	id, err := idgen.New(nil).NewID(domain.PrefixIncident)
	if err != nil {
		t.Fatal(err)
	}
	end := event.ObservedAt
	key := strings.Repeat("1", 64)
	incident := domain.RuntimeIncident{SchemaVersion: domain.SchemaVersion, IncidentID: id, WorkloadRef: ref, IncidentType: "FALCO_RULE_ALERT", Title: "Runtime alert", RuntimeThreatSeverity: domain.RiskLevelHigh, IncidentState: domain.IncidentStateOpen, Confidence: domain.ConfidenceLow, StartAt: event.ObservedAt, EndAt: &end, BehaviorCategories: []domain.BehaviorCategory{domain.BehaviorShellExecution}, EvidenceRefs: []domain.EvidenceRef{{EvidenceID: evidence.EvidenceID}}, CorrelationReasons: []domain.CorrelationReason{{Type: domain.CorrelationSamePodUID}}, CreatedAt: testTime, UpdatedAt: testTime, Producer: "KUBEGUARD_FUSION_Q4_INCIDENT", ProducerVersion: q4incident.ProducerVersion, AnalysisRunID: runID}
	return q4incident.Analysis{SchemaVersion: q4incident.SchemaVersion, AnalysisRunID: runID, WorkloadRef: ref, AnalysisBasis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 2, WorkloadResourceVersion: "deployment-rv"}, AnalysisAt: testTime, AnalysisWindow: q4incident.Window{Start: testTime.Add(-time.Hour), End: testTime}, CompleteCoverage: false, SourceCoverage: []q4incident.SourceCoverage{{Source: "FALCO"}, {Source: "TETRAGON"}}, Diagnostics: []string{"SOURCE_AUTHENTICITY_UNVERIFIED"}, Incidents: []q4incident.IncidentRecord{{IncidentKey: key, Incident: incident, PodUID: event.PodUID, AssertionLevel: domain.AssertionPotential, SourceCoverage: []q4incident.SourceCoverage{{Source: "FALCO"}, {Source: "TETRAGON"}}, Timeline: []q4incident.TimelineEntry{{Source: event.Source, EventKey: event.EventKey, EventType: event.EventType, ObservedAt: event.ObservedAt, IngestedAt: event.IngestedAt, RuleName: event.RuleName, Priority: event.Priority, ContainerID: event.ContainerID, Process: event.Process, EvidenceID: evidence.EvidenceID}}, WorkloadVersionRelation: "UNKNOWN", Diagnostics: []string{"SOURCE_AUTHENTICITY_UNVERIFIED"}}}, InputHash: strings.Repeat("a", 64), CreatedAt: testTime}
}

func persistedFalcoFixture(ref domain.WorkloadRef, key string) (q4runtime.RuntimeEvent, domain.Evidence, q4runtime.ImportRecord) {
	keyDigest := sha256.Sum256([]byte(key))
	eventKey := hex.EncodeToString(keyDigest[:])
	fileDigest := strings.Repeat("a", 64)
	artifactDigest := strings.Repeat("b", 64)
	rawRef := "q4/falco/" + fileDigest + ".json"
	collection := &q4runtime.CollectionWindow{Start: testTime.Add(-2 * time.Hour), End: testTime.Add(time.Hour)}
	evidence := domain.Evidence{SchemaVersion: domain.SchemaVersion, EvidenceID: "evd_01J8ZN000000000000000000A7", Source: q4runtime.SourceFalco, EvidenceType: "RUNTIME_EVENT", SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &ref}, AssertionLevel: domain.AssertionPotential, Summary: "sanitized Falco rule alert", RawRef: rawRef, Redacted: true, ObservedAt: timePtr(testTime.Add(-time.Minute)), CollectedAt: testTime, Producer: "KUBEGUARD_FUSION_Q4_RUNTIME", ProducerVersion: q4runtime.ProducerVersion, Attributes: map[string]any{"artifact_sha256": artifactDigest}}
	provenance := q4runtime.Provenance{Kind: q4runtime.ProvenanceManual, DeclaredCollector: "FALCO", DeclaredCluster: ref.Cluster, AuthenticityVerified: false, SourceFileSHA256: fileDigest, FormatVersion: q4runtime.SchemaVersion, CollectionWindow: collection}
	event := q4runtime.RuntimeEvent{SchemaVersion: q4runtime.SchemaVersion, Source: q4runtime.SourceFalco, EventKey: eventKey, EventType: "FALCO_ALERT", ObservedAt: testTime.Add(-time.Minute), IngestedAt: testTime, EventTimeExact: true, Cluster: ref.Cluster, Namespace: ref.Namespace, PodName: "api-pod", PodUID: "pod-uid-a", ContainerID: "containerd://container-a", RuleName: "Shell in container", Priority: "Critical", Process: q4runtime.ProcessSummary{Binary: "bash", PID: 42}, Assignment: q4runtime.AssignmentResolved, WorkloadRef: &ref, Evidence: &evidence, Provenance: provenance}
	record := q4runtime.ImportRecord{ImportKey: "falco:" + fileDigest, Source: q4runtime.SourceFalco, SourceFileSHA256: fileDigest, ArtifactSHA256: artifactDigest, RawRef: rawRef, ImportedAt: testTime, CollectedAt: timePtr(testTime), AnalysisWindow: collection, FileSize: 100, EventCount: 1, ResolvedCount: 1, NewEventCount: 1, Provenance: provenance}
	return event, evidence, record
}

func timePtr(value time.Time) *time.Time { return &value }

func pinQ4RunBasis(t *testing.T, store *sqlite.Store, result q4incident.Analysis) {
	t.Helper()
	run, err := store.Repositories().AnalysisRuns.GetByID(context.Background(), result.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	run.InputBasis = &result.AnalysisBasis
	if err := store.Repositories().AnalysisRuns.Update(context.Background(), run); err != nil {
		t.Fatal(err)
	}
}
