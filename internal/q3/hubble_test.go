package q3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
)

type fakeHubbleSource struct {
	collection HubbleCollection
	err        error
	block      bool
	query      HubbleQuery
	calls      int
}

func (s *fakeHubbleSource) CollectFlows(ctx context.Context, query HubbleQuery) (HubbleCollection, error) {
	s.query = query
	s.calls++
	if s.block {
		<-ctx.Done()
		return HubbleCollection{}, ctx.Err()
	}
	return s.collection, s.err
}

type fakeHubbleOwners struct {
	ref         domain.WorkloadRef
	refreshErr  error
	resolveErr  error
	refreshes   int
	resolvedUID []string
}

func (r *fakeHubbleOwners) Refresh(_ context.Context, _ string) error {
	r.refreshes++
	return r.refreshErr
}

func (r *fakeHubbleOwners) Resolve(_ context.Context, pod cluster.PodSnapshot) (domain.WorkloadRef, error) {
	r.resolvedUID = append(r.resolvedUID, pod.UID)
	if r.resolveErr != nil {
		return domain.WorkloadRef{}, r.resolveErr
	}
	if pod.UID == "" || len(pod.OwnerRefs) != 1 || pod.OwnerRefs[0].Kind != "ReplicaSet" || pod.OwnerRefs[0].UID != "rs-1" || !pod.OwnerRefs[0].Controller {
		return domain.WorkloadRef{}, errors.New("owner chain does not match test workload")
	}
	return r.ref, nil
}

type fixedHubbleClock time.Time

func (c fixedHubbleClock) Now() time.Time { return time.Time(c) }

func TestHubbleCaptureOmitsZeroWindowAndObservationTimes(t *testing.T) {
	encoded, err := json.Marshal(HubbleCapture{Status: HubbleStatusUnavailable, Flows: []HubbleFlow{{FlowID: "flow:unresolved", Verdict: HubbleVerdictUnknown}}})
	if err != nil {
		t.Fatalf("marshal unavailable capture: %v", err)
	}
	for _, field := range []string{"window_start", "window_end", "collected_at", "observed_at"} {
		if bytes.Contains(encoded, []byte(`"`+field+`"`)) {
			t.Fatalf("zero time %q should be omitted from Hubble data: %s", field, encoded)
		}
	}
}

func hubbleFixture(now time.Time) (domain.WorkloadRef, cluster.NetworkSnapshot, *fakeHubbleOwners) {
	ref := networkTestRef()
	snapshot := completeNetworkSnapshot()
	snapshot.Pods[0].CreatedAt = now.Add(-10 * time.Minute)
	snapshot.Pods[0].NodeName = "node-1"
	owners := &fakeHubbleOwners{ref: ref}
	return ref, snapshot, owners
}

func fakeFlow(id string, observedAt time.Time, verdict HubbleVerdict) HubbleFlow {
	port := uint32(8080)
	return HubbleFlow{
		UUID: id, ObservedAt: observedAt, NodeName: "node-1", Protocol: "TCP", Verdict: verdict,
		Source:      HubbleEndpoint{IP: "10.2.0.8", Namespace: "client", PodName: "client-0", Port: &port},
		Destination: HubbleEndpoint{IP: "10.1.0.5", Namespace: "app", PodName: "web-0", Port: &port},
	}
}

func TestNetworkAnalyzerFakeHubbleForwardedAndDroppedFlows(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	ref, snapshot, owners := hubbleFixture(now)
	forwarded := fakeFlow("flow-forwarded", now.Add(-2*time.Second), HubbleVerdictForwarded)
	dropped := fakeFlow("flow-dropped", now.Add(-time.Second), HubbleVerdictDropped)
	dropped.DropReason = "POLICY_DENIED"
	dropped.Source, dropped.Destination = dropped.Destination, dropped.Source
	source := &fakeHubbleSource{collection: HubbleCollection{
		Flows: []HubbleFlow{forwarded, dropped}, Nodes: []HubbleNodeStatus{{NodeName: "node-1", Status: "AVAILABLE"}},
	}}
	analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
		Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 2, Clock: fixedHubbleClock(now)}}
	outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if !outcome.Complete {
		t.Fatalf("optional Hubble collection changed complete static coverage: %v", outcome.Diagnostics)
	}
	if outcome.Hubble == nil || outcome.Hubble.Status != HubbleStatusPartial || outcome.HubbleObserved || outcome.Hubble.FlowCount != 2 || !containsNetworkDiagnostic(outcome.Hubble.DiagnosticCodes, "HUBBLE_FLOW_ATTRIBUTION_UNRESOLVED") {
		t.Fatalf("unexpected fake Hubble capture: %+v", outcome.Hubble)
	}
	if source.query.Follow || source.query.MaxFlows != 2 || !source.query.Since.Equal(now.Add(-time.Minute)) || !source.query.Until.Equal(now) || len(source.query.TargetPods) != 1 || source.query.TargetPods[0].PodUID != "pod-1" {
		t.Fatalf("unsafe or incorrect Hubble query: %+v", source.query)
	}
	verdicts := map[HubbleVerdict]bool{}
	for _, flow := range outcome.Hubble.Flows {
		verdicts[flow.Verdict] = true
		if len(flow.TargetPodUIDs) != 0 {
			t.Fatalf("current snapshot UID was incorrectly promoted to Flow identity: %+v", flow)
		}
		for _, endpoint := range []HubbleEndpoint{flow.Source, flow.Destination} {
			if endpoint.PodName == "web-0" && (endpoint.Assignment != HubbleAssignmentUnresolved || endpoint.WorkloadUID != "") {
				t.Fatalf("target endpoint was attributed without a source Pod UID: %+v", endpoint)
			}
		}
	}
	if !verdicts[HubbleVerdictForwarded] || !verdicts[HubbleVerdictDropped] {
		t.Fatalf("forwarded and dropped verdicts were not preserved: %+v", outcome.Hubble.Flows)
	}
	if owners.refreshes != 1 || len(owners.resolvedUID) != 1 || owners.resolvedUID[0] != "pod-1" {
		t.Fatalf("existing OwnerResolver contract not used: %+v", owners)
	}
}

func TestNetworkAnalyzerFakeHubbleBoundsAndDeduplicatesFlows(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	ref, snapshot, owners := hubbleFixture(now)
	flow := fakeFlow("flow-one", now.Add(-time.Second), HubbleVerdictForwarded)
	flow.UUID = "" // Exercise deterministic composite-key deduplication.
	source := &fakeHubbleSource{collection: HubbleCollection{
		Flows: []HubbleFlow{flow, flow, fakeFlow("flow-two", now.Add(-500*time.Millisecond), HubbleVerdictDropped)},
		Nodes: []HubbleNodeStatus{{NodeName: "node-1", Status: "AVAILABLE"}},
	}}
	analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
		Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 2, Clock: fixedHubbleClock(now)}}
	outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
	if err != nil {
		t.Fatal(err)
	}
	if source.query.MaxFlows != 2 || outcome.Hubble.ReceivedCount != 3 || outcome.Hubble.FlowCount != 1 || outcome.Hubble.DeduplicatedCount != 1 || !outcome.Hubble.Truncated || outcome.Hubble.Status != HubbleStatusPartial || !strings.HasPrefix(outcome.Hubble.Flows[0].FlowID, "sha256:") {
		t.Fatalf("limit/dedup accounting incorrect: query=%+v capture=%+v", source.query, outcome.Hubble)
	}
}

func TestNetworkAnalyzerFakeHubbleConflictingUUIDIsMarkedPartial(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	ref, snapshot, owners := hubbleFixture(now)
	first := fakeFlow("reused-flow-uuid", now.Add(-time.Second), HubbleVerdictForwarded)
	second := first
	second.Source.NodeName = "node-2"
	source := &fakeHubbleSource{collection: HubbleCollection{Flows: []HubbleFlow{first, second}, Nodes: []HubbleNodeStatus{{NodeName: "node-1", Status: "AVAILABLE"}}}}
	analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
		Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 10, Clock: fixedHubbleClock(now)}}
	outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
	if err != nil || !outcome.Complete || outcome.Hubble.Status != HubbleStatusPartial || outcome.Hubble.DeduplicatedCount != 1 || !containsNetworkDiagnostic(outcome.Hubble.DiagnosticCodes, "HUBBLE_DUPLICATE_FLOW_CONFLICT") {
		t.Fatalf("conflicting duplicate UUID was silently accepted or changed static coverage: capture=%+v err=%v", outcome.Hubble, err)
	}
}

func TestNetworkAnalyzerFakeHubbleRetainsButDoesNotAttributeUnresolvedFlow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	t.Run("exact namespace name and IP still lack historical UID", func(t *testing.T) {
		ref, snapshot, owners := hubbleFixture(now)
		flow := fakeFlow("flow-no-uid", now.Add(-time.Second), HubbleVerdictForwarded)
		flow.Destination.WorkloadUID = ref.UID // Untrusted caller/source claim must be discarded.
		flow.Destination.Assignment = HubbleAssignmentResolved
		flow.TargetPodUIDs = []string{"pod-1"}
		outcome := analyzeFakeHubble(t, now, ref, snapshot, owners, flow)
		assertHubbleFlowUnresolved(t, outcome, HubbleVerdictForwarded)
		if outcome.Hubble.Flows[0].Destination.WorkloadUID != "" || len(outcome.Hubble.Flows[0].TargetPodUIDs) != 0 {
			t.Fatalf("untrusted source identity survived normalization: %+v", outcome.Hubble.Flows[0])
		}
	})
	t.Run("historical name reused by a new Pod remains unresolved", func(t *testing.T) {
		ref, snapshot, owners := hubbleFixture(now)
		snapshot.Pods[0].UID = "replacement-pod-uid"
		snapshot.EndpointSlices[0].Endpoints[0].TargetUID = "replacement-pod-uid"
		flow := fakeFlow("flow-name-reused", now.Add(-time.Second), HubbleVerdictForwarded)
		outcome := analyzeFakeHubble(t, now, ref, snapshot, owners, flow)
		assertHubbleFlowUnresolved(t, outcome, HubbleVerdictForwarded)
		if outcome.Hubble.TargetPods[0].PodUID != "replacement-pod-uid" {
			t.Fatalf("test did not exercise a reused current Pod name: %+v", outcome.Hubble.TargetPods)
		}
	})
	t.Run("reused IP with a different historical Pod name remains unresolved", func(t *testing.T) {
		ref, snapshot, owners := hubbleFixture(now)
		flow := fakeFlow("flow-ip-reused", now.Add(-time.Second), HubbleVerdictDropped)
		flow.Destination.PodName = "deleted-web-0"
		flow.Destination.IP = snapshot.Pods[0].PodIP
		outcome := analyzeFakeHubble(t, now, ref, snapshot, owners, flow)
		assertHubbleFlowUnresolved(t, outcome, HubbleVerdictDropped)
	})
	t.Run("namespace mismatch is not attributed", func(t *testing.T) {
		ref, snapshot, owners := hubbleFixture(now)
		flow := fakeFlow("flow-namespace-mismatch", now.Add(-time.Second), HubbleVerdictDropped)
		flow.Destination.Namespace = "other"
		outcome := analyzeFakeHubble(t, now, ref, snapshot, owners, flow)
		if outcome.HubbleObserved || outcome.Hubble.FlowCount != 0 || outcome.Hubble.OutOfScopeCount != 1 {
			t.Fatalf("cross-namespace Flow was retained as workload evidence: %+v", outcome.Hubble)
		}
	})
	t.Run("cluster mismatch in current Pod snapshot blocks query attribution", func(t *testing.T) {
		ref, snapshot, owners := hubbleFixture(now)
		snapshot.Pods[0].Cluster = "other-cluster"
		source := &fakeHubbleSource{collection: HubbleCollection{Flows: []HubbleFlow{fakeFlow("flow-cluster-mismatch", now.Add(-time.Second), HubbleVerdictForwarded)}}}
		analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
			Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 10, Clock: fixedHubbleClock(now)}}
		outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
		if err != nil || outcome.HubbleObserved || source.calls != 0 || outcome.Hubble.FlowCount != 0 || !containsNetworkDiagnostic(outcome.Hubble.DiagnosticCodes, "HUBBLE_TARGET_PODS_UNRESOLVED") {
			t.Fatalf("cross-cluster target snapshot was accepted: outcome=%+v err=%v", outcome.Hubble, err)
		}
	})
}

func analyzeFakeHubble(t *testing.T, now time.Time, ref domain.WorkloadRef, snapshot cluster.NetworkSnapshot, owners *fakeHubbleOwners, flow HubbleFlow) NetworkOutcome {
	t.Helper()
	source := &fakeHubbleSource{collection: HubbleCollection{Flows: []HubbleFlow{flow}, Nodes: []HubbleNodeStatus{{NodeName: "node-1", Status: "AVAILABLE"}}}}
	analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
		Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 10, Clock: fixedHubbleClock(now)}}
	outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	return outcome
}

func assertHubbleFlowUnresolved(t *testing.T, outcome NetworkOutcome, verdict HubbleVerdict) {
	t.Helper()
	if !outcome.Complete || outcome.HubbleObserved || outcome.Hubble == nil || outcome.Hubble.FlowCount != 1 || outcome.Hubble.Flows[0].Verdict != verdict || len(outcome.Hubble.Flows[0].TargetPodUIDs) != 0 || !containsNetworkDiagnostic(outcome.Hubble.DiagnosticCodes, "HUBBLE_FLOW_ATTRIBUTION_UNRESOLVED") {
		t.Fatalf("Flow was not retained as unresolved without changing static coverage: outcome=%+v", outcome)
	}
	for _, endpoint := range []HubbleEndpoint{outcome.Hubble.Flows[0].Source, outcome.Hubble.Flows[0].Destination} {
		if endpoint.Assignment == HubbleAssignmentResolved || endpoint.WorkloadUID != "" {
			t.Fatalf("Flow endpoint has an unproven workload assignment: %+v", endpoint)
		}
	}
}

func TestNetworkAnalyzerFakeHubbleFailureEmptyAndLostEvents(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	t.Run("connection failure does not fail static Q3", func(t *testing.T) {
		ref, snapshot, owners := hubbleFixture(now)
		source := &fakeHubbleSource{err: errors.New("secret relay endpoint")}
		var logBuffer bytes.Buffer
		analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
			Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 10, Clock: fixedHubbleClock(now)}, Logger: slog.New(slog.NewTextHandler(&logBuffer, nil))}
		outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
		if err != nil || !outcome.Complete || outcome.Hubble.Status != HubbleStatusUnavailable || !containsNetworkDiagnostic(outcome.Hubble.DiagnosticCodes, "HUBBLE_CONNECTION_FAILED") {
			t.Fatalf("connection failure changed static Q3 or leaked error: outcome=%+v err=%v", outcome, err)
		}
		if strings.Contains(logBuffer.String(), "secret relay endpoint") || !strings.Contains(logBuffer.String(), "HUBBLE_CONNECTION_FAILED") {
			t.Fatalf("Hubble logs must retain fixed diagnostics and exclude raw errors: %q", logBuffer.String())
		}
	})
	t.Run("timeout is explicit", func(t *testing.T) {
		ref, snapshot, owners := hubbleFixture(now)
		source := &fakeHubbleSource{block: true}
		analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
			Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Millisecond, MaxFlows: 10, Clock: fixedHubbleClock(now)}}
		outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
		if err != nil || !outcome.Complete || outcome.Hubble.Status != HubbleStatusTimeout || !containsNetworkDiagnostic(outcome.Hubble.DiagnosticCodes, "HUBBLE_QUERY_TIMEOUT") {
			t.Fatalf("timeout changed static Q3 or was not explicit: outcome=%+v err=%v", outcome, err)
		}
	})
	t.Run("empty window is not an observation", func(t *testing.T) {
		ref, snapshot, owners := hubbleFixture(now)
		source := &fakeHubbleSource{collection: HubbleCollection{Nodes: []HubbleNodeStatus{{NodeName: "node-1", Status: "AVAILABLE"}}}}
		analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
			Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 10, Clock: fixedHubbleClock(now)}}
		outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
		if err != nil || !outcome.Complete || outcome.Hubble.Status != HubbleStatusEmpty || outcome.HubbleObserved {
			t.Fatalf("empty Flow window became a security conclusion: outcome=%+v err=%v", outcome, err)
		}
	})
	t.Run("source partial response is explicit without changing static coverage", func(t *testing.T) {
		ref, snapshot, owners := hubbleFixture(now)
		source := &fakeHubbleSource{collection: HubbleCollection{Nodes: []HubbleNodeStatus{{NodeName: "node-1", Status: "AVAILABLE"}}, Partial: true}}
		analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
			Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 10, Clock: fixedHubbleClock(now)}}
		outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
		if err != nil || !outcome.Complete || outcome.Hubble.Status != HubbleStatusPartial || outcome.HubbleObserved || !containsNetworkDiagnostic(outcome.Hubble.DiagnosticCodes, "HUBBLE_SOURCE_PARTIAL") {
			t.Fatalf("partial source response was not explicit or changed static coverage: outcome=%+v err=%v", outcome.Hubble, err)
		}
	})
	t.Run("lost events preserve observed event but mark collection partial", func(t *testing.T) {
		ref, snapshot, owners := hubbleFixture(now)
		source := &fakeHubbleSource{collection: HubbleCollection{Flows: []HubbleFlow{fakeFlow("flow-lost", now.Add(-time.Second), HubbleVerdictDropped)}, Nodes: []HubbleNodeStatus{{NodeName: "node-1", Status: "AVAILABLE"}}, LostEvents: 1}}
		analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
			Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 10, Clock: fixedHubbleClock(now)}}
		outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
		if err != nil || !outcome.Complete || outcome.Hubble.Status != HubbleStatusPartial || outcome.HubbleObserved || outcome.Hubble.LostEvents != 1 || outcome.Hubble.FlowCount != 1 || outcome.Hubble.Flows[0].Verdict != HubbleVerdictDropped || outcome.Hubble.Flows[0].Destination.Assignment != HubbleAssignmentUnresolved || !containsNetworkDiagnostic(outcome.Hubble.DiagnosticCodes, "HUBBLE_EVENTS_LOST") {
			t.Fatalf("lost-event collection semantics incorrect: outcome=%+v err=%v", outcome, err)
		}
	})
	t.Run("unavailable node marks capture partial without changing static coverage", func(t *testing.T) {
		ref, snapshot, owners := hubbleFixture(now)
		source := &fakeHubbleSource{collection: HubbleCollection{Flows: []HubbleFlow{fakeFlow("flow-node-partial", now.Add(-time.Second), HubbleVerdictForwarded)}, Nodes: []HubbleNodeStatus{{NodeName: "node-1", Status: "UNAVAILABLE", Code: "NODE_UNREACHABLE"}}}}
		analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
			Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 10, Clock: fixedHubbleClock(now)}}
		outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
		if err != nil || !outcome.Complete || outcome.Hubble.Status != HubbleStatusPartial || outcome.HubbleObserved || !containsNetworkDiagnostic(outcome.Hubble.DiagnosticCodes, "HUBBLE_NODE_UNAVAILABLE") {
			t.Fatalf("partial node status semantics incorrect: outcome=%+v err=%v", outcome, err)
		}
	})
	t.Run("owner resolution failure is retained as unknown", func(t *testing.T) {
		ref, snapshot, owners := hubbleFixture(now)
		owners.resolveErr = errors.New("private owner lookup detail")
		source := &fakeHubbleSource{collection: HubbleCollection{Flows: []HubbleFlow{fakeFlow("flow-unresolved-owner", now.Add(-time.Second), HubbleVerdictForwarded)}}}
		analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
			Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 10, Clock: fixedHubbleClock(now)}}
		outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
		if err != nil || !outcome.Complete || outcome.Hubble.Status != HubbleStatusPartial || outcome.HubbleObserved || source.calls != 0 || !containsNetworkDiagnostic(outcome.Hubble.DiagnosticCodes, "HUBBLE_TARGET_PODS_UNRESOLVED") {
			t.Fatalf("owner lookup failure was not kept fail-closed: outcome=%+v err=%v", outcome, err)
		}
	})
}

func TestNetworkAnalyzerHubbleDisabledKeepsStaticQ3(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	ref, snapshot, _ := hubbleFixture(now)
	// No Source or OwnerResolver is injected: disabled collection must not be
	// required for the existing static Network Analyzer result.
	analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}
	outcome, err := analyzer.Analyze(context.Background(), NetworkRequest{Ref: ref,
		Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}, CollectHubble: true})
	if err != nil || !outcome.Complete || outcome.HubbleObserved || outcome.Hubble == nil || outcome.Hubble.Status != HubbleStatusDisabled || len(outcome.ServiceAssessments) != 1 {
		t.Fatalf("disabled optional Hubble changed static Q3: outcome=%+v err=%v", outcome, err)
	}
}
