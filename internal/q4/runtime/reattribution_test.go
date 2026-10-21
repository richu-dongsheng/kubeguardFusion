package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

func TestReattributeAfterUnauthorizedIsAuditableAndImportRemainsIdempotent(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	inputRoot := filepath.Join(root, "in")
	if err := os.MkdirAll(inputRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	line := `{"time":"2026-10-14T09:59:58Z","process_exec":{"process":{"exec_id":"exec-1","binary":"/bin/sh","pod":{"namespace":"kyverno","name":"admission-abc","uid":"pod-uid-1"}}}}`
	if err := os.WriteFile(filepath.Join(inputRoot, "events.jsonl"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := q4runtime.NewJSONLFileSource(inputRoot, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := evidence.New(evidence.Options{Root: filepath.Join(root, "evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "runtime.sqlite")
	store, err := sqlite.Open(ctx, sqlite.Options{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	reader := attributionReaderFixture()
	reader.podErr = cluster.ErrUnauthorized
	owners, err := workload.NewOwnerResolver(reader, workload.NewPodOwnerCache(clock.Fixed{T: ingested}, time.Minute, 16))
	if err != nil {
		t.Fatal(err)
	}
	importer, err := q4runtime.NewImporter(q4runtime.ImporterOptions{
		Source: source, Attributor: q4runtime.KubernetesAttributor{Reader: reader, Owners: owners},
		Repository: store.RuntimeEvents(), Raw: raw, IDs: idgen.New(clock.Fixed{T: ingested}), Clock: clock.Fixed{T: ingested},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := q4runtime.ImportRequest{Source: q4runtime.SourceTetragon, RelativePath: "events.jsonl", ProvenanceKind: q4runtime.ProvenanceManual, DeclaredCluster: "lab"}
	firstImport, err := importer.Import(ctx, request)
	if err != nil {
		t.Fatalf("first import: %v", err)
	}
	events, err := store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{Source: q4runtime.SourceTetragon, Unresolved: true, Limit: 10})
	if err != nil || len(events) != 1 {
		t.Fatalf("unresolved event query = %d, %v", len(events), err)
	}
	original := events[0]
	if original.Assignment != q4runtime.AssignmentUnresolved || !containsCode(original.AttributionDiagnosticCodes, "POD_READ_UNAUTHORIZED") || original.Evidence == nil {
		t.Fatalf("initial authorization failure was not safely retained: %+v", original)
	}
	originalEvidenceID := original.Evidence.EvidenceID
	originalSubject := original.Evidence.SubjectRef.LogicalKey()
	if reader.podListCalls != 1 {
		t.Fatalf("first import Pod reads = %d, want 1", reader.podListCalls)
	}

	// Replaying an identical file must return its prior import rather than
	// silently making a new Kubernetes attribution attempt.
	secondImport, err := importer.Import(ctx, request)
	if err != nil {
		t.Fatalf("idempotent re-import: %v", err)
	}
	if secondImport.ImportKey != firstImport.ImportKey || secondImport.NewEventCount != firstImport.NewEventCount || reader.podListCalls != 1 {
		t.Fatalf("duplicate file was not idempotent: first=%+v second=%+v PodReads=%d", firstImport, secondImport, reader.podListCalls)
	}
	attempts, err := store.RuntimeEvents().ListAttributionAttempts(ctx, q4runtime.SourceTetragon, original.EventKey)
	if err != nil || len(attempts) != 1 || attempts[0].Assignment != q4runtime.AssignmentUnresolved || !containsCode(attempts[0].DiagnosticCodes, "POD_READ_UNAUTHORIZED") {
		t.Fatalf("initial attribution audit = %+v, %v", attempts, err)
	}

	// Simulate credential recovery and explicitly retry only the event
	// attribution. OwnerResolver validates the immutable UID chain.
	reader.podErr = nil
	service, err := q4runtime.NewAttributionService(store.RuntimeEvents(), q4runtime.KubernetesAttributor{Reader: reader, Owners: owners}, clock.Fixed{T: ingested.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := service.Reattribute(ctx, q4runtime.SourceTetragon, original.EventKey)
	if err != nil {
		t.Fatalf("reattribute after credentials recovered: %v", err)
	}
	wantRef := attributionWorkloadRef()
	if resolved.Assignment != q4runtime.AssignmentResolved || resolved.WorkloadRef == nil || resolved.WorkloadRef.UID != wantRef.UID || resolved.Resolution != "POD_UID_CURRENT_OWNER_CHAIN" {
		t.Fatalf("resolved event has wrong owner: %+v", resolved)
	}
	if !containsCode(resolved.AttributionDiagnosticCodes, "POD_READ_UNAUTHORIZED") {
		t.Fatalf("first authentication failure was erased: %+v", resolved.AttributionDiagnosticCodes)
	}
	if resolved.Evidence == nil || resolved.Evidence.EvidenceID != originalEvidenceID || resolved.Evidence.SubjectRef.LogicalKey() != originalSubject {
		t.Fatalf("original immutable Evidence changed during reattribution: before=%+v after=%+v", original.Evidence, resolved.Evidence)
	}
	canonicalEvidence, err := store.Repositories().Evidence.GetByID(ctx, originalEvidenceID)
	if err != nil || canonicalEvidence.SubjectRef.LogicalKey() != originalSubject {
		t.Fatalf("canonical SQLite Evidence changed during reattribution: %+v, %v", canonicalEvidence, err)
	}

	// A repeated explicit retry after resolution is a no-op and adds no audit row.
	if _, err := service.Reattribute(ctx, q4runtime.SourceTetragon, original.EventKey); err != nil {
		t.Fatalf("repeat successful reattribution: %v", err)
	}
	attempts, err = store.RuntimeEvents().ListAttributionAttempts(ctx, q4runtime.SourceTetragon, original.EventKey)
	if err != nil || len(attempts) != 2 {
		t.Fatalf("reattribution audit rows = %d, %v; want initial and successful attempt", len(attempts), err)
	}
	if attempts[1].Assignment != q4runtime.AssignmentResolved || attempts[1].WorkloadRef == nil || attempts[1].WorkloadRef.UID != wantRef.UID {
		t.Fatalf("successful audit lost workload UID: %+v", attempts[1])
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = sqlite.Open(ctx, sqlite.Options{Path: dbPath})
	if err != nil {
		t.Fatalf("reopen SQLite: %v", err)
	}
	defer func() { _ = store.Close() }()
	persisted, err := store.RuntimeEvents().GetEvent(ctx, q4runtime.SourceTetragon, original.EventKey)
	if err != nil || persisted.WorkloadRef == nil || persisted.WorkloadRef.UID != wantRef.UID || persisted.Evidence == nil || persisted.Evidence.EvidenceID != originalEvidenceID {
		t.Fatalf("event after restart = %+v, %v", persisted, err)
	}
	persistedAttempts, err := store.RuntimeEvents().ListAttributionAttempts(ctx, q4runtime.SourceTetragon, original.EventKey)
	if err != nil || len(persistedAttempts) != 2 || persistedAttempts[0].Assignment != q4runtime.AssignmentUnresolved || persistedAttempts[1].Assignment != q4runtime.AssignmentResolved {
		t.Fatalf("audit after restart = %+v, %v", persistedAttempts, err)
	}
}

func TestReattributionRejectsChangedPodUIDAndOwnerReferenceUID(t *testing.T) {
	tests := []struct {
		name     string
		podUID   string
		podOwner string
		rsOwner  string
		wantCode string
	}{
		{name: "pod uid not present", podUID: "old-pod-uid", podOwner: "rs-uid-1", rsOwner: "deployment-uid-1", wantCode: "POD_UID_NOT_FOUND"},
		{name: "pod owner reference uid mismatch", podUID: "pod-uid-1", podOwner: "other-rs-uid", rsOwner: "deployment-uid-1", wantCode: "OWNER_CHAIN_UNRESOLVED"},
		{name: "replicaset owner reference uid mismatch", podUID: "pod-uid-1", podOwner: "rs-uid-1", rsOwner: "other-deployment-uid", wantCode: "OWNER_CHAIN_UNRESOLVED"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			inputRoot := filepath.Join(root, "in")
			if err := os.MkdirAll(inputRoot, 0o700); err != nil {
				t.Fatal(err)
			}
			line := `{"time":"2026-10-14T09:59:58Z","process_exec":{"process":{"exec_id":"exec-1","binary":"/bin/sh","pod":{"namespace":"kyverno","name":"admission-abc","uid":"pod-uid-1"}}}}`
			if err := os.WriteFile(filepath.Join(inputRoot, "events.jsonl"), []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
			source, err := q4runtime.NewJSONLFileSource(inputRoot, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := evidence.New(evidence.Options{Root: filepath.Join(root, "evidence"), MaxBytes: 1 << 20})
			if err != nil {
				t.Fatal(err)
			}
			store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(root, "runtime.sqlite")})
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			reader := attributionReaderFixture()
			reader.pods[0].UID = tt.podUID
			reader.pods[0].OwnerRefs[0].UID = tt.podOwner
			reader.replicaSets[0].OwnerRefs[0].UID = tt.rsOwner
			owners, err := workload.NewOwnerResolver(reader, workload.NewPodOwnerCache(clock.Fixed{T: ingested}, time.Minute, 16))
			if err != nil {
				t.Fatal(err)
			}
			importer, err := q4runtime.NewImporter(q4runtime.ImporterOptions{Source: source, Repository: store.RuntimeEvents(), Raw: raw, IDs: idgen.New(clock.Fixed{T: ingested}), Clock: clock.Fixed{T: ingested}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := importer.Import(ctx, q4runtime.ImportRequest{Source: q4runtime.SourceTetragon, RelativePath: "events.jsonl", ProvenanceKind: q4runtime.ProvenanceManual, DeclaredCluster: "lab"}); err != nil {
				t.Fatal(err)
			}
			events, err := store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{Source: q4runtime.SourceTetragon, Unresolved: true, Limit: 10})
			if err != nil || len(events) != 1 {
				t.Fatalf("unresolved event query = %d, %v", len(events), err)
			}
			service, err := q4runtime.NewAttributionService(store.RuntimeEvents(), q4runtime.KubernetesAttributor{Reader: reader, Owners: owners}, clock.Fixed{T: ingested.Add(time.Minute)})
			if err != nil {
				t.Fatal(err)
			}
			result, err := service.Reattribute(ctx, q4runtime.SourceTetragon, events[0].EventKey)
			if err != nil {
				t.Fatal(err)
			}
			if result.Assignment != q4runtime.AssignmentUnresolved || result.WorkloadRef != nil || !containsCode(result.AttributionDiagnosticCodes, tt.wantCode) {
				t.Fatalf("mismatched identity was bound: %+v, expected diagnostic %s", result, tt.wantCode)
			}
			attempts, err := store.RuntimeEvents().ListAttributionAttempts(ctx, q4runtime.SourceTetragon, events[0].EventKey)
			if err != nil || len(attempts) != 1 || attempts[0].Assignment != q4runtime.AssignmentUnresolved || !containsCode(attempts[0].DiagnosticCodes, tt.wantCode) {
				t.Fatalf("mismatch attempt was not audited: %+v, %v", attempts, err)
			}
		})
	}
}

func TestAttributionDiagnosticsDistinguishAuthenticationPermissionNotFoundAndTimeout(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "unauthorized", err: cluster.ErrUnauthorized, want: "POD_READ_UNAUTHORIZED"},
		{name: "forbidden", err: cluster.ErrForbidden, want: "POD_READ_FORBIDDEN"},
		{name: "API not found", err: cluster.ErrNotFound, want: "POD_READ_NOT_FOUND"},
		{name: "UID not found", err: nil, want: "POD_UID_NOT_FOUND"},
		{name: "read timeout", err: cluster.ErrTimeout, want: "POD_READ_TIMEOUT"},
		{name: "context deadline", err: context.DeadlineExceeded, want: "POD_READ_TIMEOUT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := attributionReaderFixture()
			reader.podErr = tt.err
			if tt.err == nil {
				reader.pods = nil
			}
			owners, err := workload.NewOwnerResolver(reader, workload.NewPodOwnerCache(clock.Fixed{T: ingested}, time.Minute, 16))
			if err != nil {
				t.Fatal(err)
			}
			attributor := q4runtime.KubernetesAttributor{Reader: reader, Owners: owners}
			event := &q4runtime.RuntimeEvent{Cluster: "lab", Namespace: "kyverno", PodName: "admission-abc", PodUID: "pod-uid-1"}
			_, _, diagnostic := attributor.Attribute(context.Background(), event)
			if diagnostic != tt.want {
				t.Fatalf("diagnostic = %q, want %q", diagnostic, tt.want)
			}
		})
	}
}

func TestFalcoEventWithoutPodUIDRemainsUnresolved(t *testing.T) {
	reader := attributionReaderFixture()
	owners, err := workload.NewOwnerResolver(reader, workload.NewPodOwnerCache(clock.Fixed{T: ingested}, time.Minute, 16))
	if err != nil {
		t.Fatal(err)
	}
	event := &q4runtime.RuntimeEvent{Cluster: "lab", Namespace: "kyverno", PodName: "admission-abc", PodUID: ""}
	ref, _, diagnostic := (q4runtime.KubernetesAttributor{Reader: reader, Owners: owners}).Attribute(context.Background(), event)
	if ref != nil || diagnostic != "POD_UID_MISSING" || reader.podListCalls != 0 {
		t.Fatalf("name-only Falco identity was used: ref=%+v diagnostic=%q pod_reads=%d", ref, diagnostic, reader.podListCalls)
	}
}

func TestDaemonSetOwnerReferenceCannotBeResolvedAsDeployment(t *testing.T) {
	reader := attributionReaderFixture()
	reader.pods[0].OwnerRefs = []cluster.OwnerRefSnapshot{{Kind: "DaemonSet", Name: "node-agent", UID: "daemonset-uid", Controller: true}}
	owners, err := workload.NewOwnerResolver(reader, workload.NewPodOwnerCache(clock.Fixed{T: ingested}, time.Minute, 16))
	if err != nil {
		t.Fatal(err)
	}
	event := &q4runtime.RuntimeEvent{Cluster: "lab", Namespace: "kyverno", PodName: "admission-abc", PodUID: "pod-uid-1"}
	ref, _, diagnostic := (q4runtime.KubernetesAttributor{Reader: reader, Owners: owners}).Attribute(context.Background(), event)
	if ref != nil || diagnostic != "OWNER_CHAIN_UNRESOLVED" {
		t.Fatalf("DaemonSet was misattributed as a Deployment: ref=%+v diagnostic=%q", ref, diagnostic)
	}
}

type attributionTestReader struct {
	cluster       string
	pods          []cluster.PodSnapshot
	workloads     []cluster.WorkloadSnapshot
	replicaSets   []cluster.ReplicaSetSnapshot
	podErr        error
	workloadErr   error
	replicaSetErr error
	podListCalls  int
}

func attributionReaderFixture() *attributionTestReader {
	ref := attributionWorkloadRef()
	return &attributionTestReader{
		cluster:     "lab",
		pods:        []cluster.PodSnapshot{{Cluster: "lab", Namespace: "kyverno", Name: "admission-abc", UID: "pod-uid-1", OwnerRefs: []cluster.OwnerRefSnapshot{{Kind: "ReplicaSet", Name: "admission-rs", UID: "rs-uid-1", Controller: true}}}},
		workloads:   []cluster.WorkloadSnapshot{{Ref: ref}},
		replicaSets: []cluster.ReplicaSetSnapshot{{Cluster: "lab", Namespace: "kyverno", Name: "admission-rs", UID: "rs-uid-1", OwnerRefs: []cluster.OwnerRefSnapshot{{Kind: "Deployment", Name: ref.Name, UID: ref.UID, Controller: true}}}},
	}
}

func attributionWorkloadRef() domain.WorkloadRef {
	return domain.WorkloadRef{Cluster: "lab", Namespace: "kyverno", Kind: "Deployment", Name: "kyverno-admission-controller", UID: "deployment-uid-1", APIVersion: "apps/v1"}
}

func (r *attributionTestReader) Cluster() string { return r.cluster }

func (r *attributionTestReader) ListPods(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.PodSnapshot], error) {
	r.podListCalls++
	if r.podErr != nil {
		return cluster.ListResult[cluster.PodSnapshot]{}, r.podErr
	}
	return cluster.ListResult[cluster.PodSnapshot]{Items: r.pods}, nil
}

func (r *attributionTestReader) ListWorkloads(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.WorkloadSnapshot], error) {
	if r.workloadErr != nil {
		return cluster.ListResult[cluster.WorkloadSnapshot]{}, r.workloadErr
	}
	return cluster.ListResult[cluster.WorkloadSnapshot]{Items: r.workloads}, nil
}

func (r *attributionTestReader) ListReplicaSets(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.ReplicaSetSnapshot], error) {
	if r.replicaSetErr != nil {
		return cluster.ListResult[cluster.ReplicaSetSnapshot]{}, r.replicaSetErr
	}
	return cluster.ListResult[cluster.ReplicaSetSnapshot]{Items: r.replicaSets}, nil
}

var _ workload.WorkloadReader = (*attributionTestReader)(nil)
