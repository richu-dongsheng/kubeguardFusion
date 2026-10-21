package q3

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

func TestQ3NetworkEvidenceCoexistsWithRBACAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	db := openQ3Store(t, ctx)
	ref, run, saBasis, rbacBasis := q3PersistenceFixture(t, db)
	clk := clock.System{}
	raw, err := evidence.New(evidence.Options{Root: filepath.Join(t.TempDir(), "evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	rbacPermission := Permission{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, BindingKind: "RoleBinding", Binding: "read-secrets", Role: "Role/read-secrets", Namespace: ref.Namespace}
	rbacOutcome := Outcome{Workload: ref, ServiceAccount: clusterSAForTest("runtime", ref.Namespace, "sa-uid", "sa-rv"), ServiceAccountVersion: saBasis, RBACVersions: rbacBasis, Permissions: []Permission{rbacPermission}, Risks: risksFor(rbacPermission), Complete: true}
	rbacService := ResultService{Mapper: ResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: raw, Writer: db}
	rbacPersisted, err := rbacService.Process(ctx, run, rbacOutcome)
	if err != nil {
		t.Fatalf("persist RBAC sub-result: %v", err)
	}

	snapshot := networkSnapshotFor(ref, 4, "workload-rv")
	networkOutcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(ctx, NetworkRequest{Ref: ref, Basis: *run.InputBasis, RBAC: &rbacOutcome})
	if err != nil {
		t.Fatalf("network analysis: %v", err)
	}
	if len(networkOutcome.Risks) == 0 || len(networkOutcome.Paths) != 1 {
		t.Fatalf("expected external exposure risk and RBAC path: %+v", networkOutcome)
	}
	run.InputBasis.NetworkPolicies = networkOutcome.NetworkPolicies
	run.InputBasis.Services = networkOutcome.Services
	run.InputBasis.EndpointSlices = networkOutcome.EndpointSlices
	run.InputBasis.Namespaces = networkOutcome.Namespaces
	if err := db.Repositories().AnalysisRuns.Update(ctx, run); err != nil {
		t.Fatalf("persist combined Q3 Basis: %v", err)
	}
	networkOutcome.RBACEvidenceID = rbacPersisted.Evidence.EvidenceID
	networkService := NetworkResultService{Mapper: NetworkResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: raw, Writer: db}
	persisted, err := networkService.Process(ctx, run, networkOutcome)
	if err != nil {
		t.Fatalf("persist network sub-result: %v", err)
	}
	if !persisted.MetadataPersisted || !persisted.CompleteCoverage || len(persisted.Findings) == 0 {
		t.Fatalf("unexpected network persistence result: %+v", persisted)
	}
	evidenceRows, err := db.Repositories().Evidence.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := db.Repositories().Findings.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	if len(evidenceRows) != 2 || len(findings) != len(rbacPersisted.Findings)+len(persisted.Findings) {
		t.Fatalf("same run Q3 rows did not coexist: evidence=%d findings=%d", len(evidenceRows), len(findings))
	}
	networkArtifactBytes, err := raw.Get(persisted.Evidence.RawRef)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := DecodeNetworkArtifact(networkArtifactBytes)
	if err != nil {
		t.Fatalf("decode saved network artifact: %v", err)
	}
	if artifact.RBACEvidenceID != rbacPersisted.Evidence.EvidenceID || len(artifact.Paths[0].EvidenceIDs) != 2 {
		t.Fatalf("network path lost supporting Evidence links: %+v", artifact.Paths[0])
	}
	for _, finding := range persisted.Findings {
		if finding.EvidenceRefs[0].EvidenceID != persisted.Evidence.EvidenceID || finding.AssertionLevel != domain.AssertionPotential {
			t.Fatalf("network Finding linkage/assertion invalid: %+v", finding)
		}
	}
	text := string(networkArtifactBytes)
	if strings.Contains(text, "private-image-digest") || strings.Contains(text, "token-value") || strings.Contains(text, "environment-secret") || strings.Contains(text, raw.Root()) {
		t.Fatal("network Evidence included unrelated image, secret, or local path data")
	}
	if _, err := networkService.Process(ctx, run, networkOutcome); !errors.Is(err, ErrNetworkDuplicateResult) {
		t.Fatalf("duplicate network persistence error=%v, want controlled conflict", err)
	}
	afterDuplicate, err := db.Repositories().Evidence.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil || len(afterDuplicate) != 2 {
		t.Fatalf("duplicate network run changed metadata count=%d err=%v", len(afterDuplicate), err)
	}
}

func TestQ3NetworkSQLiteFailureRollsBackOnlyNetworkSubResult(t *testing.T) {
	ctx := context.Background()
	db := openQ3Store(t, ctx)
	ref, run, saBasis, rbacBasis := q3PersistenceFixture(t, db)
	clk := clock.System{}
	raw, err := evidence.New(evidence.Options{Root: filepath.Join(t.TempDir(), "network-evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	rbacService := ResultService{Mapper: ResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: raw, Writer: db}
	rbac := Permission{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, BindingKind: "RoleBinding", Binding: "read-secrets", Role: "Role/read-secrets", Namespace: ref.Namespace}
	rbacSaved, err := rbacService.Process(ctx, run, Outcome{Workload: ref, ServiceAccount: clusterSAForTest("runtime", ref.Namespace, "sa-uid", "sa-rv"), ServiceAccountVersion: saBasis, RBACVersions: rbacBasis, Permissions: []Permission{rbac}, Risks: risksFor(rbac), Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := networkSnapshotFor(ref, 4, "workload-rv")
	networkOutcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(ctx, NetworkRequest{Ref: ref, Basis: *run.InputBasis})
	if err != nil {
		t.Fatal(err)
	}
	run.InputBasis.NetworkPolicies, run.InputBasis.Services = networkOutcome.NetworkPolicies, networkOutcome.Services
	run.InputBasis.EndpointSlices, run.InputBasis.Namespaces = networkOutcome.EndpointSlices, networkOutcome.Namespaces
	if err := db.Repositories().AnalysisRuns.Update(ctx, run); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB().ExecContext(ctx, `CREATE TRIGGER fail_network_q3 BEFORE INSERT ON findings WHEN NEW.category='NETWORK' BEGIN SELECT RAISE(ABORT, 'injected network failure'); END`); err != nil {
		t.Fatal(err)
	}
	networkService := NetworkResultService{Mapper: NetworkResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: raw, Writer: db}
	if _, err := networkService.Process(ctx, run, networkOutcome); !errors.Is(err, ErrPersistence) {
		t.Fatalf("network writer failure=%v, want ErrPersistence", err)
	}
	rows, err := db.Repositories().Evidence.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := db.Repositories().Findings.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].EvidenceID != rbacSaved.Evidence.EvidenceID || len(findings) != len(rbacSaved.Findings) {
		t.Fatalf("network failure damaged persisted RBAC evidence: evidence=%+v findings=%+v", rows, findings)
	}
	files := 0
	_ = filepath.Walk(raw.Root(), func(_ string, info os.FileInfo, walkErr error) error {
		if walkErr == nil && !info.IsDir() {
			files++
		}
		return nil
	})
	if files != 1 {
		t.Fatalf("network transaction rollback did not clean its new artifact, files=%d want RBAC artifact only", files)
	}
}

func TestQ3NetworkPersistenceRejectsMissingRBACEvidenceLink(t *testing.T) {
	ctx := context.Background()
	db := openQ3Store(t, ctx)
	ref, run, _, _ := q3PersistenceFixture(t, db)
	clk := clock.System{}
	raw, err := evidence.New(evidence.Options{Root: filepath.Join(t.TempDir(), "network-evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := networkSnapshotFor(ref, 4, "workload-rv")
	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(ctx, NetworkRequest{Ref: ref, Basis: *run.InputBasis})
	if err != nil {
		t.Fatal(err)
	}
	outcome.RBACEvidenceID = "evd_missing_rbac_result"
	run.InputBasis.NetworkPolicies = outcome.NetworkPolicies
	run.InputBasis.Services = outcome.Services
	run.InputBasis.EndpointSlices = outcome.EndpointSlices
	run.InputBasis.Namespaces = outcome.Namespaces
	if err := db.Repositories().AnalysisRuns.Update(ctx, run); err != nil {
		t.Fatal(err)
	}
	service := NetworkResultService{Mapper: NetworkResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: raw, Writer: db}
	if _, err := service.Process(ctx, run, outcome); !errors.Is(err, ErrPersistence) {
		t.Fatalf("missing RBAC Evidence link error=%v, want ErrPersistence", err)
	}
	rows, err := db.Repositories().Evidence.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("network evidence with missing RBAC reference was committed: %+v", rows)
	}
	files := 0
	_ = filepath.Walk(raw.Root(), func(_ string, info os.FileInfo, walkErr error) error {
		if walkErr == nil && !info.IsDir() {
			files++
		}
		return nil
	})
	if files != 0 {
		t.Fatalf("rejected network evidence artifact was not cleaned up: files=%d", files)
	}
}

func TestQ3HubbleEvidenceAndNetworkEvidenceRollbackTogether(t *testing.T) {
	ctx := context.Background()
	db := openQ3Store(t, ctx)
	ref, run, _, _ := q3PersistenceFixture(t, db)
	now := time.Now().UTC().Truncate(time.Microsecond)
	snapshot := networkSnapshotFor(ref, 4, "workload-rv")
	snapshot.Pods[0].CreatedAt = now.Add(-10 * time.Minute)
	flow := fakeFlow("hubble-rollback-flow", now.Add(-time.Second), HubbleVerdictDropped)
	flow.Destination.Namespace = ref.Namespace
	flow.Destination.PodName = snapshot.Pods[0].Name
	flow.Destination.IP = snapshot.Pods[0].PodIP
	source := &fakeHubbleSource{collection: HubbleCollection{Flows: []HubbleFlow{flow}, Nodes: []HubbleNodeStatus{{NodeName: "node-1", Status: "AVAILABLE"}}}}
	owners := &fakeHubbleOwners{ref: ref}
	analyzer := NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}, HubbleSource: source, HubbleOwners: owners,
		Hubble: HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 10, Clock: fixedHubbleClock(now)}}
	outcome, err := analyzer.Analyze(ctx, NetworkRequest{Ref: ref, Basis: *run.InputBasis, CollectHubble: true})
	if err != nil || !outcome.HubbleObserved {
		t.Fatalf("prepare observed fake Hubble result: outcome=%+v err=%v", outcome, err)
	}
	basis := *run.InputBasis
	basis.NetworkPolicies, basis.Services = outcome.NetworkPolicies, outcome.Services
	basis.EndpointSlices, basis.Namespaces = outcome.EndpointSlices, outcome.Namespaces
	run.InputBasis = &basis
	if err := db.Repositories().AnalysisRuns.Update(ctx, run); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB().ExecContext(ctx, `CREATE TRIGGER fail_hubble_insert BEFORE INSERT ON evidence WHEN NEW.source='HUBBLE' BEGIN SELECT RAISE(ABORT, 'injected Hubble insert failure'); END`); err != nil {
		t.Fatalf("install rollback trigger: %v", err)
	}
	raw, err := evidence.New(evidence.Options{Root: filepath.Join(t.TempDir(), "hubble-rollback-evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	service := NetworkResultService{Mapper: NetworkResultMapper{IDs: idgen.New(clock.System{}), Clock: clock.System{}}, Raw: raw, Writer: db}
	if _, err := service.Process(ctx, run, outcome); !errors.Is(err, ErrPersistence) {
		t.Fatalf("Process error=%v, want persistence failure", err)
	}
	rows, err := db.Repositories().Evidence.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := db.Repositories().Findings.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	_ = filepath.Walk(raw.Root(), func(_ string, info os.FileInfo, walkErr error) error {
		if walkErr == nil && !info.IsDir() {
			files++
		}
		return nil
	})
	if len(rows) != 0 || len(findings) != 0 || files != 0 {
		t.Fatalf("Hubble subresult failure left partial transaction or artifact: evidence=%d findings=%d files=%d", len(rows), len(findings), files)
	}
}

func TestQ3NetworkMapperPreservesReadFailureAndRejectsBasisMismatch(t *testing.T) {
	ref := networkTestRef()
	basis := domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}
	run := domain.AnalysisRun{AnalysisRunID: "run-network-failure", WorkloadRef: ref, InputBasis: &basis}
	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{err: errors.New("private endpoint and credential detail")}}).Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: basis})
	if err != nil {
		t.Fatalf("reader failure should produce structured incomplete outcome: %v", err)
	}
	if outcome.Complete || len(outcome.Diagnostics) == 0 || len(outcome.ReadStatus) == 0 {
		t.Fatalf("network read failure was not retained as coverage diagnostics: %+v", outcome)
	}
	clk := clock.System{}
	mapper := NetworkResultMapper{IDs: idgen.New(clk), Clock: clk}
	mapped, err := mapper.Map(run, outcome)
	if err != nil {
		t.Fatalf("map partial network read: %v", err)
	}
	if mapped.CompleteCoverage || mapped.Evidence.Source != "NETWORK_ANALYZER" || strings.Contains(string(mapped.Artifact), "private endpoint") || strings.Contains(string(mapped.Artifact), "credential detail") {
		t.Fatalf("network failure evidence lost explicit safe semantics: %+v", mapped)
	}
	legacyArtifactBytes := []byte(strings.Replace(string(mapped.Artifact), `"artifact_schema_version":"1.1"`, `"artifact_schema_version":"1.0"`, 1))
	if legacyArtifact, legacyErr := DecodeNetworkArtifact(legacyArtifactBytes); legacyErr != nil || legacyArtifact.SchemaVersion != "1.0" {
		t.Fatalf("existing 1.0 network artifacts must remain readable: artifact=%+v err=%v", legacyArtifact, legacyErr)
	}
	unsafeDiagnostic := outcome
	unsafeDiagnostic.Diagnostics = []string{"private endpoint token value"}
	if _, err := mapper.Map(run, unsafeDiagnostic); !errors.Is(err, ErrInvalidNetworkResult) {
		t.Fatalf("untrusted diagnostic must not enter Evidence: %v", err)
	}
	outcome.Workload.UID = "recreated-workload"
	if _, err := mapper.Map(run, outcome); !errors.Is(err, ErrInvalidNetworkResult) {
		t.Fatalf("workload UID mismatch error=%v, want invalid result", err)
	}
}

func TestQ3NetworkEvidenceRetainsWhitelistedPolicyRuleBasis(t *testing.T) {
	ref := networkTestRef()
	policy := cluster.NetworkPolicySnapshot{
		Cluster: ref.Cluster, Namespace: ref.Namespace, Name: "web-ingress", UID: "policy-uid", ResourceVersion: "policy-rv",
		PodSelector: cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "web"}}, PolicyTypes: []string{"Ingress", "Egress"},
		Ingress: []cluster.NetworkPolicyIngressRule{{
			From:  []cluster.NetworkPolicyPeer{{IPBlock: &cluster.NetworkIPBlock{CIDR: "10.0.0.0/8", Except: []string{"10.10.0.0/16"}}}},
			Ports: []cluster.NetworkPolicyPort{{Protocol: "TCP", PortName: "http"}},
		}},
		Egress: []cluster.NetworkPolicyEgressRule{{To: []cluster.NetworkPolicyPeer{{NamespaceSelector: &cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"team": "payments"}}, PodSelector: &cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"role": "db"}}}}}},
	}
	snapshot := completeNetworkSnapshot()
	snapshot.Policies = []cluster.NetworkPolicySnapshot{policy}
	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(context.Background(), NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}})
	if err != nil {
		t.Fatal(err)
	}
	basis := domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv", NetworkPolicies: outcome.NetworkPolicies, Services: outcome.Services, EndpointSlices: outcome.EndpointSlices, Namespaces: outcome.Namespaces}
	run := domain.AnalysisRun{AnalysisRunID: "run-network-policy-basis", WorkloadRef: ref, InputBasis: &basis}
	clk := clock.System{}
	mapped, err := (NetworkResultMapper{IDs: idgen.New(clk), Clock: clk}).Map(run, outcome)
	if err != nil {
		t.Fatalf("Map: %v", err)
	}
	artifact, err := DecodeNetworkArtifact(mapped.Artifact)
	if err != nil {
		t.Fatalf("DecodeNetworkArtifact: %v", err)
	}
	if len(artifact.Policies) != 1 || artifact.Policies[0].UID != policy.UID || artifact.Policies[0].ResourceVersion != policy.ResourceVersion || artifact.Policies[0].PodSelector.MatchLabels["app"] != "web" || len(artifact.Policies[0].Ingress) != 1 || artifact.Policies[0].Ingress[0].From[0].IPBlock.Except[0] != "10.10.0.0/16" || artifact.Policies[0].Ingress[0].Ports[0].PortName != "http" || artifact.Policies[0].Egress[0].To[0].NamespaceSelector.MatchLabels["team"] != "payments" || artifact.Policies[0].Egress[0].To[0].PodSelector.MatchLabels["role"] != "db" {
		t.Fatalf("sanitized Evidence omitted policy decision basis: %+v", artifact.Policies)
	}
	text := string(mapped.Artifact)
	if strings.Contains(text, "annotations") || strings.Contains(text, "token-value") || strings.Contains(text, "private endpoint") {
		t.Fatalf("Evidence included data outside the policy whitelist: %s", text)
	}
}

func networkSnapshotFor(ref domain.WorkloadRef, generation int64, workloadRV string) cluster.NetworkSnapshot {
	snapshot := completeNetworkSnapshot()
	snapshot.Workload.Ref = ref
	snapshot.Workload.Generation = generation
	snapshot.Workload.ResourceVersion = workloadRV
	snapshot.Namespace.Name, snapshot.Namespace.Cluster = ref.Namespace, ref.Cluster
	snapshot.Namespaces[0].Name, snapshot.Namespaces[0].Cluster = ref.Namespace, ref.Cluster
	snapshot.ReplicaSets[0].Namespace, snapshot.ReplicaSets[0].Cluster = ref.Namespace, ref.Cluster
	snapshot.ReplicaSets[0].OwnerRefs[0].UID = ref.UID
	snapshot.Pods[0].Namespace, snapshot.Pods[0].Cluster = ref.Namespace, ref.Cluster
	snapshot.Services[0].Namespace, snapshot.Services[0].Cluster = ref.Namespace, ref.Cluster
	snapshot.EndpointSlices[0].Namespace, snapshot.EndpointSlices[0].Cluster = ref.Namespace, ref.Cluster
	return snapshot
}

var _ storage.Q3NetworkResultWriter = (*sqlite.Store)(nil)
