package q3

import (
	"context"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
)

type potentialPathFixture struct {
	ref      domain.WorkloadRef
	service  string
	account  string
	snapshot cluster.NetworkSnapshot
	request  NetworkRequest
}

func newPotentialPathFixture(clusterName, namespace, workload, service, serviceAccount string, labels map[string]string) potentialPathFixture {
	ref := domain.WorkloadRef{Cluster: clusterName, Namespace: namespace, Kind: "Deployment", Name: workload, UID: clusterName + "-" + namespace + "-" + workload + "-uid", APIVersion: "apps/v1"}
	workloadRV := "deployment-rv"
	generation := int64(7)
	replicaSet := workload + "-rs"
	pod := workload + "-pod-0"
	podUID := ref.UID + "-pod"
	serviceUID := ref.UID + "-service"
	endpointSlice := service + "-endpoints-1"
	namespaceUID := clusterName + "-" + namespace + "-uid"
	serviceAccountUID := ref.UID + "-sa"
	serviceAccountRV := "service-account-rv"
	selector := clonePotentialPathLabels(labels)
	ready := true
	endpointPort := int32(8080)

	snapshot := cluster.NetworkSnapshot{
		Workload: &cluster.NetworkWorkloadSnapshot{
			Ref: ref, Generation: generation, ResourceVersion: workloadRV,
			TemplateLabels: clonePotentialPathLabels(labels),
			PodSelector:    cluster.LabelSelectorSnapshot{MatchLabels: clonePotentialPathLabels(labels)},
			TemplatePorts:  []cluster.NetworkContainerPort{{Name: "http", Port: endpointPort, Protocol: "TCP"}},
		},
		Namespace:  &cluster.NamespaceSnapshot{Cluster: clusterName, Name: namespace, UID: namespaceUID, ResourceVersion: "namespace-rv"},
		Namespaces: []cluster.NamespaceSnapshot{{Cluster: clusterName, Name: namespace, UID: namespaceUID, ResourceVersion: "namespace-rv"}},
		ReplicaSets: []cluster.ReplicaSetSnapshot{{Cluster: clusterName, Namespace: namespace, Name: replicaSet, UID: ref.UID + "-rs", ResourceVersion: "replicaset-rv",
			OwnerRefs: []cluster.OwnerRefSnapshot{{Kind: "Deployment", Name: workload, UID: ref.UID, Controller: true}}}},
		Pods: []cluster.NetworkPodSnapshot{{Cluster: clusterName, Namespace: namespace, Name: pod, UID: podUID, ResourceVersion: "pod-rv",
			Labels: clonePotentialPathLabels(labels), PodIP: "10.3.0.8", OwnerRefs: []cluster.OwnerRefSnapshot{{Kind: "ReplicaSet", Name: replicaSet, UID: ref.UID + "-rs", Controller: true}},
			ContainerPorts: []cluster.NetworkContainerPort{{Name: "http", Port: endpointPort, Protocol: "TCP"}}}},
		Services: []cluster.NetworkServiceSnapshot{{Cluster: clusterName, Namespace: namespace, Name: service, UID: serviceUID, ResourceVersion: "service-rv", Type: "NodePort",
			Selector: selector, Ports: []cluster.NetworkServicePort{{Name: "http", Protocol: "TCP", Port: 80, TargetPortName: "http", NodePort: 30080}}}},
		EndpointSlices: []cluster.NetworkEndpointSliceSnapshot{{Cluster: clusterName, Namespace: namespace, Name: endpointSlice, UID: ref.UID + "-slice", ResourceVersion: "endpoint-slice-rv", ServiceName: service,
			AddressType: "IPv4", Ports: []cluster.NetworkEndpointPort{{Name: "http", Protocol: "TCP", Port: &endpointPort}},
			Endpoints: []cluster.NetworkEndpoint{{Addresses: []string{"10.3.0.8"}, TargetKind: "Pod", TargetName: pod, TargetUID: podUID, Ready: &ready}}}},
		Policies: []cluster.NetworkPolicySnapshot{}, CiliumPolicies: []cluster.CiliumPolicySnapshot{},
		ReadStatus: []cluster.NetworkResourceReadStatus{
			{Resource: "deployment", Complete: true}, {Resource: "namespace", Complete: true}, {Resource: "namespaces", Complete: true},
			{Resource: "pods", Complete: true}, {Resource: "replicasets", Complete: true}, {Resource: "services", Complete: true},
			{Resource: "endpointslices", Complete: true}, {Resource: "networkpolicies", Complete: true}, {Resource: "cilium_policies", Complete: true},
		},
	}
	permission := Permission{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"},
		BindingKind: "RoleBinding", Binding: "secret-reader-" + serviceAccount, Role: "Role/secret-reader-" + serviceAccount, Namespace: namespace}
	rbac := &Outcome{
		Workload:              ref,
		ServiceAccount:        cluster.ServiceAccountSnapshot{Name: serviceAccount, Namespace: namespace, UID: serviceAccountUID, ResourceVersion: serviceAccountRV},
		ServiceAccountVersion: resourceVersion(clusterName, namespace, "ServiceAccount", "v1", serviceAccount, serviceAccountUID, 0, serviceAccountRV),
		Permissions:           []Permission{permission}, Risks: risksFor(permission), Complete: true,
	}
	return potentialPathFixture{
		ref: ref, service: service, account: serviceAccount, snapshot: snapshot,
		request: NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: generation, WorkloadResourceVersion: workloadRV}, RBAC: rbac},
	}
}

func clonePotentialPathLabels(labels map[string]string) map[string]string {
	copy := make(map[string]string, len(labels))
	for key, value := range labels {
		copy[key] = value
	}
	return copy
}

func TestPotentialPathGeneralizesAndPersistsEvidenceBindings(t *testing.T) {
	cases := []struct {
		name        string
		fixture     potentialPathFixture
		imageDigest string
	}{
		{
			name:        "baseline relationship",
			fixture:     newPotentialPathFixture("lab", "payments", "api", "api-public", "runtime", map[string]string{"app": "api"}),
			imageDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
		{
			name:        "different namespace names labels service account and image",
			imageDigest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			fixture: newPotentialPathFixture("cluster-west", "inventory", "catalog-controller", "catalog-frontdoor", "catalog-runtime",
				map[string]string{"app.kubernetes.io/name": "catalog-controller", "tier": "backend"}),
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			fixture := test.fixture
			fixture.request.Basis.ImageDigests = []string{test.imageDigest}
			outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: fixture.snapshot}}).Analyze(context.Background(), fixture.request)
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if !outcome.Complete || len(outcome.Paths) != 1 || !sameWorkloadIdentity(outcome.Workload, fixture.ref) {
				t.Fatalf("expected one complete, workload-scoped potential path: workload=%+v complete=%t diagnostics=%v paths=%+v", outcome.Workload, outcome.Complete, outcome.Diagnostics, outcome.Paths)
			}
			assertPotentialPathShape(t, outcome.Paths[0], fixture)

			outcome.RBACEvidenceID = "evidence-rbac-fixture"
			basis := domain.AnalysisBasis{
				WorkloadUID: fixture.ref.UID, WorkloadGeneration: outcome.WorkloadGeneration, WorkloadResourceVersion: outcome.WorkloadResourceVersion,
				NetworkPolicies: outcome.NetworkPolicies, Services: outcome.Services, EndpointSlices: outcome.EndpointSlices, Namespaces: outcome.Namespaces,
				CollectedAt: time.Now().UTC(),
			}
			run := domain.AnalysisRun{AnalysisRunID: "run-potential-path-" + fixture.ref.UID, WorkloadRef: fixture.ref, InputBasis: &basis}
			clk := clock.System{}
			mapped, err := (NetworkResultMapper{IDs: idgen.New(clk), Clock: clk}).Map(run, outcome)
			if err != nil {
				t.Fatalf("Map potential path: %v", err)
			}
			artifact, err := DecodeNetworkArtifact(mapped.Artifact)
			if err != nil {
				t.Fatalf("DecodeNetworkArtifact: %v", err)
			}
			if !sameWorkloadIdentity(artifact.Workload, fixture.ref) || artifact.RBACEvidenceID != outcome.RBACEvidenceID || len(artifact.Paths) != 1 {
				t.Fatalf("Artifact lost workload or RBAC evidence identity: workload=%+v rbac_evidence=%q paths=%+v", artifact.Workload, artifact.RBACEvidenceID, artifact.Paths)
			}
			path := artifact.Paths[0]
			if !hasPotentialPathEvidence(path.EvidenceIDs, mapped.Evidence.EvidenceID) || !hasPotentialPathEvidence(path.EvidenceIDs, outcome.RBACEvidenceID) {
				t.Fatalf("persisted path must cite network and RBAC Evidence: path=%+v network_evidence=%q", path, mapped.Evidence.EvidenceID)
			}
			for _, edge := range path.Edges {
				wantEvidence := mapped.Evidence.EvidenceID
				if edge.Relation == "HAS_POTENTIAL_PERMISSION" {
					wantEvidence = outcome.RBACEvidenceID
				}
				if len(edge.EvidenceIDs) != 1 || edge.EvidenceIDs[0] != wantEvidence {
					t.Fatalf("edge %s has incorrect Evidence references: got=%v want=%q", edge.Relation, edge.EvidenceIDs, wantEvidence)
				}
			}
		})
	}
}

func assertPotentialPathShape(t *testing.T, path PotentialPath, fixture potentialPathFixture) {
	t.Helper()
	if path.AssertionLevel != string(domain.AssertionPotential) || path.Reachability != NetworkUnknown || path.SensitiveRule != "Q3.RBAC.SECRET_READ" {
		t.Fatalf("path must remain a potential, unresolved-reachability SECRET_READ relation: %+v", path)
	}
	wantNodes := []PathNode{
		{ID: "external", Kind: "EXTERNAL_SOURCE", Name: "external source"},
		{ID: "service", Kind: "Service", Name: fixture.service, Namespace: fixture.ref.Namespace, LogicalKey: fixture.ref.Cluster + "/" + fixture.ref.Namespace + "/Service/" + fixture.service},
		{ID: "workload", Kind: "Deployment", Name: fixture.ref.Name, Namespace: fixture.ref.Namespace, LogicalKey: fixture.ref.LogicalKey()},
		{ID: "service-account", Kind: "ServiceAccount", Name: fixture.account, Namespace: fixture.ref.Namespace, LogicalKey: fixture.ref.Cluster + "/" + fixture.ref.Namespace + "/ServiceAccount/" + fixture.account},
		{ID: "rbac-capability", Kind: "RBAC_CAPABILITY", Name: "Q3.RBAC.SECRET_READ", Namespace: fixture.ref.Namespace},
	}
	if len(path.Nodes) != len(wantNodes) {
		t.Fatalf("path nodes=%d, want %d: %+v", len(path.Nodes), len(wantNodes), path.Nodes)
	}
	for i := range wantNodes {
		if path.Nodes[i].ID != wantNodes[i].ID || path.Nodes[i].Kind != wantNodes[i].Kind ||
			path.Nodes[i].Name != wantNodes[i].Name || path.Nodes[i].Namespace != wantNodes[i].Namespace || path.Nodes[i].LogicalKey != wantNodes[i].LogicalKey {
			t.Fatalf("path node %d = %+v, want %+v", i, path.Nodes[i], wantNodes[i])
		}
	}
	wantRelations := []string{"POTENTIAL_EXTERNAL_ENTRY", "SELECTS_AND_RESOLVES_TO", "USES_SERVICE_ACCOUNT", "HAS_POTENTIAL_PERMISSION"}
	wantAssertions := []string{string(domain.AssertionPotential), string(domain.AssertionPotential), string(domain.AssertionDerived), string(domain.AssertionPotential)}
	if len(path.Edges) != len(wantRelations) {
		t.Fatalf("path edges=%d, want %d: %+v", len(path.Edges), len(wantRelations), path.Edges)
	}
	for i, edge := range path.Edges {
		if edge.Relation != wantRelations[i] || edge.Assertion != wantAssertions[i] || edge.State == NetworkBlocked {
			t.Fatalf("path edge %d = %+v, want relation=%s assertion=%s and non-blocked source state", i, edge, wantRelations[i], wantAssertions[i])
		}
	}
	if path.Edges[0].State != NetworkUnknown || path.Edges[1].State != NetworkAllowed || path.Edges[2].State != NetworkAllowed || path.Edges[3].State != NetworkAllowed {
		t.Fatalf("unexpected edge states: %+v", path.Edges)
	}
}

func hasPotentialPathEvidence(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func TestPotentialPathRequiresSensitiveRBACPermission(t *testing.T) {
	fixture := newPotentialPathFixture("lab", "payments", "api", "api-public", "runtime", map[string]string{"app": "api"})
	permission := Permission{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}, BindingKind: "RoleBinding", Binding: "pod-reader", Role: "Role/pod-reader", Namespace: fixture.ref.Namespace}
	rbac := fixture.request.RBAC
	rbac.Permissions = []Permission{permission}
	rbac.Risks = risksFor(permission)
	fixture.request.RBAC = rbac

	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: fixture.snapshot}}).Analyze(context.Background(), fixture.request)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(outcome.Paths) != 0 || hasNetworkRisk(outcome.Risks, "Q3.NETWORK.EXTERNAL_TO_SENSITIVE_RBAC") {
		t.Fatalf("without sensitive RBAC, no sensitive permission path should exist: paths=%+v risks=%+v", outcome.Paths, outcome.Risks)
	}
	if !hasNetworkRisk(outcome.Risks, "Q3.NETWORK.EXTERNAL_SERVICE") || outcome.ServiceAssessments[0].EndpointCount != 1 {
		t.Fatalf("external Service fact must remain visible; zero paths must not be treated as a safe conclusion: %+v", outcome)
	}
}

func TestPotentialPathRequiresExternalServiceExposure(t *testing.T) {
	fixture := newPotentialPathFixture("lab", "payments", "api", "api-internal", "runtime", map[string]string{"app": "api"})
	fixture.snapshot.Services[0].Type = "ClusterIP"
	fixture.snapshot.Services[0].Ports[0].NodePort = 0

	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: fixture.snapshot}}).Analyze(context.Background(), fixture.request)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(outcome.Paths) != 0 || outcome.ServiceAssessments[0].ExposureClass != "CLUSTER_INTERNAL" || outcome.ServiceAssessments[0].EndpointCount != 1 {
		t.Fatalf("ClusterIP Service must not produce an external-entry path: %+v", outcome)
	}
	if hasNetworkRisk(outcome.Risks, "Q3.NETWORK.EXTERNAL_SERVICE") || hasNetworkRisk(outcome.Risks, "Q3.NETWORK.EXTERNAL_TO_SENSITIVE_RBAC") {
		t.Fatalf("internal Service should not produce external exposure findings: %+v", outcome.Risks)
	}
}

func TestPotentialPathRequiresReadyWorkloadEndpointIdentity(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*cluster.NetworkEndpoint)
	}{
		{name: "endpoint not ready", mutate: func(endpoint *cluster.NetworkEndpoint) { notReady := false; endpoint.Ready = &notReady }},
		{name: "endpoint resolves to another pod UID", mutate: func(endpoint *cluster.NetworkEndpoint) {
			endpoint.TargetUID = "foreign-pod-uid"
			endpoint.TargetName = "foreign-pod"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newPotentialPathFixture("lab", "payments", "api", "api-public", "runtime", map[string]string{"app": "api"})
			test.mutate(&fixture.snapshot.EndpointSlices[0].Endpoints[0])
			outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: fixture.snapshot}}).Analyze(context.Background(), fixture.request)
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if len(outcome.Paths) != 0 || outcome.Complete || len(outcome.ServiceAssessments) != 1 || outcome.ServiceAssessments[0].EndpointCount != 0 || outcome.ServiceAssessments[0].IngressState != NetworkUnknown {
				t.Fatalf("unready or foreign endpoint must not create a valid path or imply complete coverage: %+v", outcome)
			}
		})
	}
}

func hasNetworkRisk(risks []NetworkRisk, id string) bool {
	for _, risk := range risks {
		if risk.ID == id {
			return true
		}
	}
	return false
}
