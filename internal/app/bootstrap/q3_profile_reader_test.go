package bootstrap

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	q3module "github.com/richu-dongsheng/kubeguard-fusion/internal/q3"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

func TestQ3ProfileReaderReturnsVerifiedPermissionsAndPotentialFindings(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "q3-profile.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ref := domain.WorkloadRef{SchemaVersion: domain.SchemaVersion, Cluster: "demo", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "deployment-uid", APIVersion: "apps/v1"}
	sa := domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: "demo", Namespace: "payments", Kind: "ServiceAccount", Name: "runtime", UID: "sa-uid", APIVersion: "v1"}, UID: "sa-uid", ResourceVersion: "sa-rv"}
	binding := domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: "demo", Namespace: "payments", Kind: "RoleBinding", Name: "read-secrets", UID: "binding-uid", APIVersion: "rbac.authorization.k8s.io/v1"}, UID: "binding-uid", ResourceVersion: "binding-rv"}
	basis := domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 3, WorkloadResourceVersion: "workload-rv", ServiceAccount: &sa, RBACResources: []domain.ResourceVersion{binding}, CollectedAt: time.Now().UTC()}
	run := domain.AnalysisRun{SchemaVersion: domain.SchemaVersion, AnalysisRunID: "run_q3_profile", RunType: domain.RunTypeFullAnalysis, WorkloadRef: ref, StartedAt: time.Now().UTC(), Status: domain.RunStatusRunning, RequestedBy: "TEST", StageStatuses: []domain.StageRunStatus{{Stage: domain.StageQ3, Status: domain.StageStatusRunning, Freshness: domain.FreshnessFresh}}, InputBasis: &basis, OutputRefs: []domain.ObjectRef{}}
	if err := db.Repositories().AnalysisRuns.Save(ctx, run); err != nil {
		t.Fatal(err)
	}
	fs, err := evidence.New(evidence.Options{Root: filepath.Join(t.TempDir(), "evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	permission := q3module.Permission{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: []string{"db-creds"}, BindingKind: "RoleBinding", Binding: "read-secrets", Namespace: "payments", Role: "Role/read-secrets"}
	outcome := q3module.Outcome{Workload: ref, ServiceAccount: cluster.ServiceAccountSnapshot{Name: "runtime", Namespace: "payments", UID: "sa-uid", ResourceVersion: "sa-rv"}, ServiceAccountVersion: sa, RBACVersions: []domain.ResourceVersion{binding}, Permissions: []q3module.Permission{permission}, Risks: []q3module.Risk{{ID: "Q3.RBAC.SECRET_READ", Title: "ServiceAccount 可读取 Secret", Reason: "绑定规则授予 secrets 的 get/list/watch 能力；该结论表示潜在权限，不证明已读取 Secret。", Severity: domain.RiskLevelHigh, Permission: permission}}, Complete: true}
	clk := clock.System{}
	processor := q3module.ResultService{Mapper: q3module.ResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: fs, Writer: db}
	persisted, err := processor.Process(ctx, run, outcome)
	if err != nil {
		t.Fatal(err)
	}
	networkBasis := []domain.ResourceVersion{
		q3ProfileVersion(ref.Cluster, "", "Namespace", "v1", "payments", "namespace-uid", "ns-rv"),
		q3ProfileVersion(ref.Cluster, "payments", "Service", "v1", "api", "service-uid", "service-rv"),
		q3ProfileVersion(ref.Cluster, "payments", "EndpointSlice", "discovery.k8s.io/v1", "api-abc", "slice-uid", "slice-rv"),
		q3ProfileVersion(ref.Cluster, "payments", "NetworkPolicy", "networking.k8s.io/v1", "default-deny", "policy-uid", "policy-rv"),
	}
	deploymentVersion := q3ProfileVersion(ref.Cluster, "payments", "Deployment", "apps/v1", "api", ref.UID, "workload-rv")
	deploymentVersion.Generation = 3
	basis.NetworkPolicies = []domain.ResourceVersion{networkBasis[3]}
	basis.Services = []domain.ResourceVersion{networkBasis[1]}
	basis.EndpointSlices = []domain.ResourceVersion{networkBasis[2]}
	basis.Namespaces = []domain.ResourceVersion{networkBasis[0]}
	run.InputBasis = &basis
	if err := db.Repositories().AnalysisRuns.Update(ctx, run); err != nil {
		t.Fatal(err)
	}
	networkOutcome := q3module.NetworkOutcome{
		Workload: ref, WorkloadGeneration: 3, WorkloadResourceVersion: "workload-rv", Complete: true,
		Diagnostics:      []string{"HUBBLE_FLOW_EVIDENCE_UNAVAILABLE"},
		ReadStatus:       []cluster.NetworkResourceReadStatus{{Resource: "deployment", Complete: true}, {Resource: "namespace", Complete: true}, {Resource: "namespaces", Complete: true}, {Resource: "pods", Complete: true}, {Resource: "replicasets", Complete: true}, {Resource: "services", Complete: true}, {Resource: "endpointslices", Complete: true}, {Resource: "networkpolicies", Complete: true}, {Resource: "cilium_policies", Complete: true}},
		ResourceVersions: append([]domain.ResourceVersion{deploymentVersion}, networkBasis...),
		NetworkPolicies:  basis.NetworkPolicies, Services: basis.Services, EndpointSlices: basis.EndpointSlices, Namespaces: basis.Namespaces,
		ServiceAssessments: []q3module.ServiceExposure{{ServiceName: "api", Namespace: "payments", Type: "NodePort", ExposureClass: "NODEPORT_CONFIGURED", EndpointCount: 1, IngressState: q3module.NetworkAllowed}},
		Policies:           []q3module.PolicyAssessment{{Name: "default-deny", Namespace: "payments", SelectedPodCount: 1, PolicyTypes: []string{"Ingress"}}},
		Risks:              []q3module.NetworkRisk{{ID: "Q3.NETWORK.EXTERNAL_SERVICE", Title: "Potential external Service exposure", Reason: "NodePort has a verified endpoint; external routing remains unverified.", Severity: domain.RiskLevelMedium, ServiceName: "api"}},
		Paths:              []q3module.PotentialPath{{AssertionLevel: string(domain.AssertionPotential), Reachability: q3module.NetworkUnknown, SensitiveRule: "Q3.RBAC.SECRET_READ", Nodes: []q3module.PathNode{{ID: "external", Kind: "EXTERNAL_SOURCE", Name: "external source"}, {ID: "service", Kind: "Service", Name: "api", Namespace: "payments", LogicalKey: "demo/payments/Service/api"}, {ID: "workload", Kind: "Deployment", Name: "api", Namespace: "payments", LogicalKey: ref.LogicalKey()}, {ID: "sa", Kind: "ServiceAccount", Name: "runtime", Namespace: "payments"}, {ID: "rbac", Kind: "RBAC_CAPABILITY", Name: "Q3.RBAC.SECRET_READ"}}, Edges: []q3module.PathEdge{{From: "external", To: "service", Relation: "POTENTIAL_EXTERNAL_ENTRY", State: q3module.NetworkUnknown, Assertion: string(domain.AssertionPotential)}, {From: "service", To: "workload", Relation: "SELECTS_AND_RESOLVES_TO", State: q3module.NetworkAllowed, Assertion: string(domain.AssertionDerived)}, {From: "workload", To: "sa", Relation: "USES_SERVICE_ACCOUNT", State: q3module.NetworkAllowed, Assertion: string(domain.AssertionDerived)}, {From: "sa", To: "rbac", Relation: "HAS_POTENTIAL_PERMISSION", State: q3module.NetworkAllowed, Assertion: string(domain.AssertionPotential)}}, Unverified: []string{"external route", "flow", "compromise", "secret access"}}},
	}
	networkOutcome.RBACEvidenceID = persisted.Evidence.EvidenceID
	networkProcessor := q3module.NetworkResultService{Mapper: q3module.NetworkResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: fs, Writer: db}
	networkPersisted, err := networkProcessor.Process(ctx, run, networkOutcome)
	if err != nil {
		t.Fatalf("persist Q3 network result: %v", err)
	}
	reader := q3ProfileReaderAdapter{evidence: db.Repositories().Evidence, findings: db.Repositories().Findings, raw: fs}
	profile := analysis.ProfileSkeleton{AnalysisRunID: run.AnalysisRunID, Profile: domain.WorkloadSecurityProfile{WorkloadRef: ref}, AnalysisBasis: &basis}
	projection, err := reader.ReadQ3Profile(ctx, profile)
	if err != nil {
		t.Fatal(err)
	}
	if projection == nil || !projection.CompleteCoverage || !projection.RBACCompleteCoverage || projection.EvidenceID == "" || projection.EffectivePermissionCount != 1 || len(projection.Findings) != 1 || projection.Network == nil || projection.Network.EvidenceID != networkPersisted.Evidence.EvidenceID || len(projection.NetworkFindings) != 1 {
		t.Fatalf("unexpected Q3 Profile projection: %+v", projection)
	}
	if projection.Findings[0].AssertionLevel != domain.AssertionPotential || projection.Findings[0].Permission.ResourceNames[0] != "db-creds" || projection.WorkloadUID != ref.UID {
		t.Fatalf("Profile lost potential assertion, rule scope or workload basis: %+v", projection)
	}
}

func TestQ3FakeHubbleSourceFlowsThroughSQLiteAndProfile(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "q3-hubble-profile.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ref := domain.WorkloadRef{SchemaVersion: domain.SchemaVersion, Cluster: "demo", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "deployment-uid", APIVersion: "apps/v1"}
	sa := q3ProfileVersion(ref.Cluster, ref.Namespace, "ServiceAccount", "v1", "runtime", "sa-uid", "sa-rv")
	basis := domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 3, WorkloadResourceVersion: "workload-rv", ServiceAccount: &sa, CollectedAt: now}
	run := domain.AnalysisRun{SchemaVersion: domain.SchemaVersion, AnalysisRunID: "run_q3_hubble_profile", RunType: domain.RunTypeFullAnalysis, WorkloadRef: ref, StartedAt: now, Status: domain.RunStatusRunning, RequestedBy: "TEST", StageStatuses: []domain.StageRunStatus{{Stage: domain.StageQ3, Status: domain.StageStatusRunning, Freshness: domain.FreshnessFresh}}, InputBasis: &basis, OutputRefs: []domain.ObjectRef{}}
	if err := db.Repositories().AnalysisRuns.Save(ctx, run); err != nil {
		t.Fatalf("save run: %v", err)
	}

	snapshot := cluster.NetworkSnapshot{
		Workload: &cluster.NetworkWorkloadSnapshot{Ref: ref, Generation: basis.WorkloadGeneration, ResourceVersion: basis.WorkloadResourceVersion,
			TemplateLabels: map[string]string{"app": "api"}, PodSelector: cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "api"}}},
		Namespace:   &cluster.NamespaceSnapshot{Cluster: ref.Cluster, Name: ref.Namespace, UID: "ns-uid", ResourceVersion: "ns-rv", CreatedAt: now.Add(-time.Hour)},
		Namespaces:  []cluster.NamespaceSnapshot{{Cluster: ref.Cluster, Name: ref.Namespace, UID: "ns-uid", ResourceVersion: "ns-rv", CreatedAt: now.Add(-time.Hour)}},
		ReplicaSets: []cluster.ReplicaSetSnapshot{{Cluster: ref.Cluster, Namespace: ref.Namespace, Name: "api-rs", UID: "rs-uid", ResourceVersion: "rs-rv", OwnerRefs: []cluster.OwnerRefSnapshot{{Kind: "Deployment", Name: ref.Name, UID: ref.UID, Controller: true}}}},
		Pods:        []cluster.NetworkPodSnapshot{{Cluster: ref.Cluster, Namespace: ref.Namespace, Name: "api-0", UID: "pod-uid", ResourceVersion: "pod-rv", Labels: map[string]string{"app": "api"}, PodIP: "10.1.0.9", NodeName: "node-a", CreatedAt: now.Add(-time.Hour), OwnerRefs: []cluster.OwnerRefSnapshot{{Kind: "ReplicaSet", Name: "api-rs", UID: "rs-uid", Controller: true}}}},
		Services:    []cluster.NetworkServiceSnapshot{}, EndpointSlices: []cluster.NetworkEndpointSliceSnapshot{}, Policies: []cluster.NetworkPolicySnapshot{}, CiliumPolicies: []cluster.CiliumPolicySnapshot{},
		ReadStatus: []cluster.NetworkResourceReadStatus{{Resource: "deployment", Complete: true}, {Resource: "namespace", Complete: true}, {Resource: "namespaces", Complete: true}, {Resource: "pods", Complete: true}, {Resource: "replicasets", Complete: true}, {Resource: "services", Complete: true}, {Resource: "endpointslices", Complete: true}, {Resource: "networkpolicies", Complete: true}, {Resource: "cilium_policies", Complete: true}},
	}
	port := uint32(8080)
	flow := q3module.HubbleFlow{UUID: "hubble-flow-1", ObservedAt: now.Add(-time.Second), NodeName: "node-a", Protocol: "TCP", Verdict: q3module.HubbleVerdictForwarded,
		Source:      q3module.HubbleEndpoint{IP: "10.2.0.4", Namespace: "client", PodName: "client-0", Port: &port},
		Destination: q3module.HubbleEndpoint{IP: "10.1.0.9", Namespace: ref.Namespace, PodName: "api-0", Port: &port}}
	hubbleSource := &profileFakeHubbleSource{result: q3module.HubbleCollection{Flows: []q3module.HubbleFlow{flow}, Nodes: []q3module.HubbleNodeStatus{{NodeName: "node-a", Status: "AVAILABLE"}}}}
	owners := &profileFakeHubbleOwners{ref: ref}
	analyzer := q3module.NetworkAnalyzer{Reader: profileNetworkReader{snapshot: snapshot}, HubbleSource: hubbleSource, HubbleOwners: owners,
		Hubble: q3module.HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 50, Clock: profileHubbleClock(now)}}
	outcome, err := analyzer.Analyze(ctx, q3module.NetworkRequest{Ref: ref, Basis: basis, CollectHubble: true})
	if err != nil {
		t.Fatalf("analyze fake Hubble Source: %v", err)
	}
	if !outcome.Complete || !outcome.HubbleObserved || outcome.Hubble == nil || outcome.Hubble.FlowCount != 1 || outcome.Hubble.Flows[0].TargetPodUIDs[0] != "pod-uid" {
		t.Fatalf("fake Source result did not carry an observed, UID-bound Flow: %+v", outcome)
	}
	basis.NetworkPolicies, basis.Services = outcome.NetworkPolicies, outcome.Services
	basis.EndpointSlices, basis.Namespaces = outcome.EndpointSlices, outcome.Namespaces
	run.InputBasis = &basis
	if err := db.Repositories().AnalysisRuns.Update(ctx, run); err != nil {
		t.Fatalf("update persisted AnalysisBasis: %v", err)
	}
	raw, err := evidence.New(evidence.Options{Root: filepath.Join(t.TempDir(), "q3-hubble-evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	processor := q3module.NetworkResultService{Mapper: q3module.NetworkResultMapper{IDs: idgen.New(clock.System{}), Clock: clock.System{}}, Raw: raw, Writer: db}
	persisted, err := processor.Process(ctx, run, outcome)
	if err != nil {
		t.Fatalf("persist fake Hubble result: %v", err)
	}
	if persisted.HubbleEvidence == nil || persisted.HubbleEvidence.Source != "HUBBLE" || persisted.HubbleEvidence.AssertionLevel != domain.AssertionObserved {
		t.Fatalf("expected workload-scoped Hubble Evidence: %+v", persisted.HubbleEvidence)
	}
	rows, err := db.Repositories().Evidence.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil || len(rows) != 2 {
		t.Fatalf("network/Hubble Evidence transaction incomplete: rows=%d err=%v", len(rows), err)
	}
	profile := analysis.ProfileSkeleton{AnalysisRunID: run.AnalysisRunID, Profile: domain.WorkloadSecurityProfile{WorkloadRef: ref}, AnalysisBasis: &basis}
	reader := q3ProfileReaderAdapter{evidence: db.Repositories().Evidence, findings: db.Repositories().Findings, raw: raw}
	projection, err := reader.ReadQ3Profile(ctx, profile)
	if err != nil {
		t.Fatalf("read Q3 Profile: %v", err)
	}
	if projection == nil || projection.Network == nil || !projection.Network.HubbleObserved || projection.Network.Hubble == nil || projection.Network.Hubble.FlowCount != 1 || projection.Network.Hubble.EvidenceID != persisted.HubbleEvidence.EvidenceID || projection.Network.Hubble.Flows[0].TargetPodUIDs[0] != "pod-uid" {
		t.Fatalf("Profile did not project the verified Hubble capture: %+v", projection)
	}

	// A same-name Flow with a stale/different Pod IP remains visible as
	// UNRESOLVED inside the signed Network Artifact, without workload-scoped
	// OBSERVED Evidence.
	runUnresolved := run
	runUnresolved.AnalysisRunID = "run_q3_hubble_unresolved"
	runUnresolved.OutputRefs = []domain.ObjectRef{}
	if err := db.Repositories().AnalysisRuns.Save(ctx, runUnresolved); err != nil {
		t.Fatalf("save unresolved-flow run: %v", err)
	}
	unresolvedFlow := flow
	unresolvedFlow.UUID = "hubble-flow-old-pod"
	unresolvedFlow.Destination.IP = "10.1.0.99"
	unresolvedSource := &profileFakeHubbleSource{result: q3module.HubbleCollection{Flows: []q3module.HubbleFlow{unresolvedFlow}, Nodes: []q3module.HubbleNodeStatus{{NodeName: "node-a", Status: "AVAILABLE"}}}}
	unresolvedAnalyzer := q3module.NetworkAnalyzer{Reader: profileNetworkReader{snapshot: snapshot}, HubbleSource: unresolvedSource, HubbleOwners: owners,
		Hubble: q3module.HubbleOptions{Enabled: true, Window: time.Minute, Timeout: time.Second, MaxFlows: 50, Clock: profileHubbleClock(now)}}
	unresolvedOutcome, err := unresolvedAnalyzer.Analyze(ctx, q3module.NetworkRequest{Ref: ref, Basis: basis, CollectHubble: true})
	if err != nil || unresolvedOutcome.HubbleObserved || unresolvedOutcome.Hubble.Flows[0].Destination.Assignment != q3module.HubbleAssignmentUnresolved {
		t.Fatalf("stale Pod Flow was not kept explicitly unresolved: outcome=%+v err=%v", unresolvedOutcome.Hubble, err)
	}
	unresolvedProcessor := q3module.NetworkResultService{Mapper: q3module.NetworkResultMapper{IDs: idgen.New(clock.System{}), Clock: clock.System{}}, Raw: raw, Writer: db}
	unresolvedPersisted, err := unresolvedProcessor.Process(ctx, runUnresolved, unresolvedOutcome)
	if err != nil || unresolvedPersisted.HubbleEvidence != nil {
		t.Fatalf("unresolved Flow must not produce workload-scoped Evidence: persisted=%+v err=%v", unresolvedPersisted, err)
	}
	unresolvedProfile := analysis.ProfileSkeleton{AnalysisRunID: runUnresolved.AnalysisRunID, Profile: domain.WorkloadSecurityProfile{WorkloadRef: ref}, AnalysisBasis: &basis}
	unresolvedProjection, err := reader.ReadQ3Profile(ctx, unresolvedProfile)
	if err != nil {
		t.Fatalf("read unresolved Flow Profile: %v", err)
	}
	if unresolvedProjection == nil || unresolvedProjection.Network == nil || unresolvedProjection.Network.HubbleObserved || unresolvedProjection.Network.Hubble == nil || unresolvedProjection.Network.Hubble.EvidenceID != "" || unresolvedProjection.Network.Hubble.Flows[0].Destination.Assignment != string(q3module.HubbleAssignmentUnresolved) {
		t.Fatalf("Profile lost unresolved source evidence or attributed it to the workload: %+v", unresolvedProjection)
	}
}

type profileNetworkReader struct{ snapshot cluster.NetworkSnapshot }

func (r profileNetworkReader) GetNetworkSnapshot(context.Context, domain.WorkloadRef) (cluster.NetworkSnapshot, error) {
	return r.snapshot, nil
}

type profileFakeHubbleSource struct{ result q3module.HubbleCollection }

func (s *profileFakeHubbleSource) CollectFlows(context.Context, q3module.HubbleQuery) (q3module.HubbleCollection, error) {
	return s.result, nil
}

type profileFakeHubbleOwners struct{ ref domain.WorkloadRef }

func (r *profileFakeHubbleOwners) Refresh(context.Context, string) error { return nil }
func (r *profileFakeHubbleOwners) Resolve(_ context.Context, pod cluster.PodSnapshot) (domain.WorkloadRef, error) {
	if pod.UID != "pod-uid" || len(pod.OwnerRefs) != 1 || pod.OwnerRefs[0].UID != "rs-uid" || !pod.OwnerRefs[0].Controller {
		return domain.WorkloadRef{}, errors.New("unexpected Pod owner chain")
	}
	return r.ref, nil
}

type profileHubbleClock time.Time

func (c profileHubbleClock) Now() time.Time { return time.Time(c) }

func q3ProfileVersion(clusterName, namespace, kind, apiVersion, name, uid, rv string) domain.ResourceVersion {
	return domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: clusterName, Namespace: namespace, Kind: kind, Name: name, UID: uid, APIVersion: apiVersion}, UID: uid, ResourceVersion: rv}
}

type freshnessRBACReader struct {
	fail bool
	saRV string
	rv   string
}

func (r *freshnessRBACReader) err() error {
	if r.fail {
		return errors.New("sensitive test read error")
	}
	return nil
}
func (r *freshnessRBACReader) ListServiceAccounts(context.Context, string) ([]cluster.ServiceAccountSnapshot, error) {
	return []cluster.ServiceAccountSnapshot{{Name: "default", Namespace: "payments", UID: "sa-uid", ResourceVersion: r.saRV}}, r.err()
}
func (r *freshnessRBACReader) ListRoles(context.Context, string) ([]cluster.RoleSnapshot, error) {
	return nil, r.err()
}
func (r *freshnessRBACReader) ListClusterRoles(context.Context) ([]cluster.RoleSnapshot, error) {
	return []cluster.RoleSnapshot{{Name: "read", Cluster: true, UID: "role-uid", ResourceVersion: "role-rv", Rules: []cluster.RBACRuleSnapshot{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}}}, r.err()
}
func (r *freshnessRBACReader) ListRoleBindings(context.Context, string) ([]cluster.RoleBindingSnapshot, error) {
	return nil, r.err()
}
func (r *freshnessRBACReader) ListClusterRoleBindings(context.Context) ([]cluster.RoleBindingSnapshot, error) {
	return []cluster.RoleBindingSnapshot{{Name: "binding", UID: "binding-uid", ResourceVersion: r.rv, RoleRefKind: "ClusterRole", RoleRefName: "read", Subjects: []cluster.RBACSubjectSnapshot{{Kind: "ServiceAccount", Name: "default", Namespace: "payments"}}}}, r.err()
}

func TestQ3ScannerRechecksDependentRBACBasis(t *testing.T) {
	reader := &freshnessRBACReader{saRV: "sa-rv", rv: "binding-rv"}
	ref := domain.WorkloadRef{Cluster: "demo", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "deployment-uid", APIVersion: "apps/v1"}
	adapter := q3ScannerAdapter{analyzer: q3module.Analyzer{Reader: reader}, clock: clock.System{}}
	request := analysis.Q3ScanRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "workload-rv"}, ServiceAccountName: "default"}
	outcome := adapter.ScanQ3(context.Background(), request)
	if outcome.Failure != nil || outcome.ResultHandle == nil {
		t.Fatalf("initial Q3 scan failed: %+v", outcome.Failure)
	}
	if got := adapter.CheckQ3Freshness(context.Background(), request, outcome).State; got != domain.FreshnessFresh {
		t.Fatalf("unchanged RBAC basis state=%s, want FRESH", got)
	}
	reader.rv = "binding-rv-2"
	if got := adapter.CheckQ3Freshness(context.Background(), request, outcome).State; got != domain.FreshnessStale {
		t.Fatalf("changed RoleBinding state=%s, want STALE", got)
	}
	reader.fail = true
	if got := adapter.CheckQ3Freshness(context.Background(), request, outcome).State; got != domain.FreshnessUnknown {
		t.Fatalf("failed RBAC re-read state=%s, want UNKNOWN", got)
	}
}

type recreatedNetworkReader struct{}

func (recreatedNetworkReader) GetNetworkSnapshot(_ context.Context, ref domain.WorkloadRef) (cluster.NetworkSnapshot, error) {
	ref.UID = "newly-recreated-deployment"
	return cluster.NetworkSnapshot{Workload: &cluster.NetworkWorkloadSnapshot{Ref: ref, Generation: 1, ResourceVersion: "new-rv"}}, nil
}

func TestQ3NetworkIdentityFailurePreservesSuccessfulRBACEvidence(t *testing.T) {
	ctx := context.Background()
	clk := clock.System{}
	rbacReader := &freshnessRBACReader{saRV: "sa-rv", rv: "binding-rv"}
	ref := domain.WorkloadRef{SchemaVersion: domain.SchemaVersion, Cluster: "demo", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "deployment-uid", APIVersion: "apps/v1"}
	request := analysis.Q3ScanRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "workload-rv"}, ServiceAccountName: "default"}
	adapter := q3ScannerAdapter{analyzer: q3module.Analyzer{Reader: rbacReader}, networkAnalyzer: q3module.NetworkAnalyzer{Reader: recreatedNetworkReader{}}, clock: clk}
	scan := adapter.ScanQ3(ctx, request)
	if scan.ResultHandle == nil || scan.Failure == nil || scan.Failure.Code != "NETWORK_BASIS_MISMATCH" {
		t.Fatalf("network identity change should retain the RBAC result handle and a network failure: %+v", scan)
	}
	handle := scan.ResultHandle.(q3ScanHandle)
	basis := request.Basis
	basis.ServiceAccount = &handle.RBAC.ServiceAccountVersion
	basis.RBACResources = append([]domain.ResourceVersion(nil), handle.RBAC.RBACVersions...)
	runID := "run_q3_network_basis_mismatch"
	run := domain.AnalysisRun{SchemaVersion: domain.SchemaVersion, AnalysisRunID: runID, RunType: domain.RunTypeFullAnalysis, WorkloadRef: ref, StartedAt: time.Now().UTC(), Status: domain.RunStatusRunning, RequestedBy: "TEST", StageStatuses: []domain.StageRunStatus{{Stage: domain.StageQ3, Status: domain.StageStatusRunning, Freshness: domain.FreshnessFresh}}, InputBasis: &basis, OutputRefs: []domain.ObjectRef{}}
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "q3-preserved-rbac.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Repositories().AnalysisRuns.Save(ctx, run); err != nil {
		t.Fatal(err)
	}
	fs, err := evidence.New(evidence.Options{Root: filepath.Join(t.TempDir(), "q3-preserved-rbac-evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	processor := q3ResultProcessorAdapter{
		service:        q3module.ResultService{Mapper: q3module.ResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: fs, Writer: db},
		networkService: q3module.NetworkResultService{Mapper: q3module.NetworkResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: fs, Writer: db},
	}
	persisted, processErr := processor.ProcessQ3(ctx, run, scan)
	if processErr == nil || !persisted.MetadataPersisted || persisted.Evidence.Source != "RBAC_ANALYZER" {
		t.Fatalf("expected RBAC commit alongside explicit network error, persisted=%+v error=%v", persisted, processErr)
	}
	rows, err := db.Repositories().Evidence.ListByAnalysisRun(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Source != "RBAC_ANALYZER" {
		t.Fatalf("network failure overwrote or discarded RBAC fact: %+v", rows)
	}
}
