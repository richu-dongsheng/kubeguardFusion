package q3

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
)

type fixedNetworkReader struct {
	snapshot cluster.NetworkSnapshot
	err      error
}

func (r fixedNetworkReader) GetNetworkSnapshot(context.Context, domain.WorkloadRef) (cluster.NetworkSnapshot, error) {
	return r.snapshot, r.err
}

func networkTestRef() domain.WorkloadRef {
	return domain.WorkloadRef{Cluster: "lab", Namespace: "app", Kind: "Deployment", Name: "web", UID: "deploy-1", APIVersion: "apps/v1"}
}

func completeNetworkSnapshot() cluster.NetworkSnapshot {
	ready := true
	port := int32(8080)
	return cluster.NetworkSnapshot{
		Workload: &cluster.NetworkWorkloadSnapshot{
			Ref: networkTestRef(), Generation: 1, ResourceVersion: "d-rv",
			TemplateLabels: map[string]string{"app": "web"},
			PodSelector:    cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "web"}},
			TemplatePorts:  []cluster.NetworkContainerPort{{Name: "http", Port: 8080, Protocol: "TCP"}},
		},
		Namespace:      &cluster.NamespaceSnapshot{Cluster: "lab", Name: "app", UID: "ns-1", ResourceVersion: "ns-rv", Labels: map[string]string{"team": "payments"}},
		Namespaces:     []cluster.NamespaceSnapshot{{Cluster: "lab", Name: "app", UID: "ns-1", ResourceVersion: "ns-rv", Labels: map[string]string{"team": "payments"}}},
		ReplicaSets:    []cluster.ReplicaSetSnapshot{{Cluster: "lab", Namespace: "app", Name: "web-rs", UID: "rs-1", ResourceVersion: "rs-rv", OwnerRefs: []cluster.OwnerRefSnapshot{{Kind: "Deployment", Name: "web", UID: "deploy-1", Controller: true}}}},
		Pods:           []cluster.NetworkPodSnapshot{{Cluster: "lab", Namespace: "app", Name: "web-0", UID: "pod-1", ResourceVersion: "pod-rv", Labels: map[string]string{"app": "web"}, PodIP: "10.1.0.5", OwnerRefs: []cluster.OwnerRefSnapshot{{Kind: "ReplicaSet", Name: "web-rs", UID: "rs-1", Controller: true}}, ContainerPorts: []cluster.NetworkContainerPort{{Name: "http", Port: 8080, Protocol: "TCP"}}}},
		Services:       []cluster.NetworkServiceSnapshot{{Cluster: "lab", Namespace: "app", Name: "web", UID: "svc-1", ResourceVersion: "svc-rv", Type: "NodePort", Selector: map[string]string{"app": "web"}, Ports: []cluster.NetworkServicePort{{Name: "http", Protocol: "TCP", Port: 80, TargetPortName: "http", NodePort: 30080}}}},
		EndpointSlices: []cluster.NetworkEndpointSliceSnapshot{{Cluster: "lab", Namespace: "app", Name: "web-abc", UID: "slice-1", ResourceVersion: "slice-rv", ServiceName: "web", AddressType: "IPv4", Ports: []cluster.NetworkEndpointPort{{Name: "http", Protocol: "TCP", Port: &port}}, Endpoints: []cluster.NetworkEndpoint{{Addresses: []string{"10.1.0.5"}, TargetKind: "Pod", TargetName: "web-0", TargetUID: "pod-1", Ready: &ready}}}},
		Policies:       []cluster.NetworkPolicySnapshot{}, CiliumPolicies: []cluster.CiliumPolicySnapshot{},
		ReadStatus: []cluster.NetworkResourceReadStatus{
			{Resource: "deployment", Complete: true}, {Resource: "namespace", Complete: true}, {Resource: "namespaces", Complete: true},
			{Resource: "pods", Complete: true}, {Resource: "replicasets", Complete: true}, {Resource: "services", Complete: true},
			{Resource: "endpointslices", Complete: true}, {Resource: "networkpolicies", Complete: true}, {Resource: "cilium_policies", Complete: true},
		},
	}
}

func networkTestRequest() NetworkRequest {
	ref := networkTestRef()
	return NetworkRequest{Ref: ref, Basis: domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "d-rv"}}
}

func TestNetworkAnalyzerServiceEndpointsAndPotentialRBACPath(t *testing.T) {
	snapshot := completeNetworkSnapshot()
	permission := Permission{BindingKind: "ClusterRoleBinding", Binding: "read-secrets", Role: "reader", APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}
	ref := networkTestRef()
	rbac := &Outcome{Workload: ref, ServiceAccount: cluster.ServiceAccountSnapshot{Namespace: "app", Name: "default", UID: "sa-1", ResourceVersion: "sa-rv"}, ServiceAccountVersion: resourceVersion("lab", "app", "ServiceAccount", "v1", "default", "sa-1", 0, "sa-rv"), Risks: []Risk{{ID: "Q3.RBAC.SECRET_READ", Severity: domain.RiskLevelHigh, Reason: "permission allows secret reads", Permission: permission}}}
	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(context.Background(), networkTestRequestWithRBAC(rbac))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if !outcome.Complete {
		t.Fatalf("static API coverage should be complete without Hubble: %v", outcome.Diagnostics)
	}
	if len(outcome.ServiceAssessments) != 1 {
		t.Fatalf("services = %d, want 1", len(outcome.ServiceAssessments))
	}
	service := outcome.ServiceAssessments[0]
	if service.ExposureClass != "NODEPORT_CONFIGURED" || service.EndpointCount != 1 || service.IngressState != NetworkAllowed {
		t.Fatalf("unexpected Service assessment: %+v", service)
	}
	if len(outcome.Paths) != 1 || outcome.Paths[0].AssertionLevel != string(domain.AssertionPotential) || outcome.Paths[0].Reachability != NetworkUnknown {
		t.Fatalf("path must remain potential and externally unverified: %+v", outcome.Paths)
	}
	for _, node := range outcome.Paths[0].Nodes {
		if node.Kind == "COMPROMISED" {
			t.Fatal("network/RBAC configuration must not assert compromise")
		}
	}
}

func TestPotentialPathPermissionEdgeUsesExactGrantedSecretVerbs(t *testing.T) {
	tests := []struct {
		name        string
		verbs       []string
		verbSummary string
	}{
		{name: "get only", verbs: []string{"get"}, verbSummary: "get"},
		{name: "all read verbs", verbs: []string{"watch", "get", "list"}, verbSummary: "get/list/watch"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			permission := Permission{BindingKind: "RoleBinding", Binding: "read-secrets", Role: "Role/read-secrets", Namespace: "app", APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: test.verbs}
			var finding *Risk
			for _, risk := range risksFor(permission) {
				if risk.ID == "Q3.RBAC.SECRET_READ" {
					finding = &risk
					break
				}
			}
			if finding == nil {
				t.Fatal("SECRET_READ finding missing for read permission")
			}
			ref := networkTestRef()
			rbac := &Outcome{
				Workload:              ref,
				ServiceAccount:        cluster.ServiceAccountSnapshot{Namespace: ref.Namespace, Name: "reader", UID: "sa-1", ResourceVersion: "sa-rv"},
				ServiceAccountVersion: resourceVersion(ref.Cluster, ref.Namespace, "ServiceAccount", "v1", "reader", "sa-1", 0, "sa-rv"),
				Risks:                 []Risk{*finding},
			}
			outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: completeNetworkSnapshot()}}).Analyze(context.Background(), networkTestRequestWithRBAC(rbac))
			if err != nil {
				t.Fatal(err)
			}
			if len(outcome.Paths) != 1 {
				t.Fatalf("potential path count = %d, want 1", len(outcome.Paths))
			}
			for _, edge := range outcome.Paths[0].Edges {
				if edge.Relation != "HAS_POTENTIAL_PERMISSION" {
					continue
				}
				if edge.Reason != finding.Reason || !strings.Contains(edge.Reason, "secrets 的 "+test.verbSummary+" 能力") {
					t.Fatalf("permission edge reason = %q, want exact granted verbs %q", edge.Reason, test.verbSummary)
				}
				if test.verbSummary == "get" && (strings.Contains(edge.Reason, "list") || strings.Contains(edge.Reason, "watch")) {
					t.Fatalf("get-only grant overstates list/watch: %q", edge.Reason)
				}
				return
			}
			t.Fatal("HAS_POTENTIAL_PERMISSION edge missing")
		})
	}
}

func TestNetworkAnalyzerCreatesPotentialPathForVerifiedAllowedServicePortSubset(t *testing.T) {
	snapshot := completeNetworkSnapshot()
	secondPort := int32(9090)
	snapshot.Pods[0].ContainerPorts = append(snapshot.Pods[0].ContainerPorts, cluster.NetworkContainerPort{Name: "metrics", Port: secondPort, Protocol: "TCP"})
	snapshot.Services[0].Ports = append(snapshot.Services[0].Ports, cluster.NetworkServicePort{Name: "metrics", Protocol: "TCP", Port: 9090, TargetPort: secondPort, NodePort: 30090})
	snapshot.EndpointSlices[0].Ports = append(snapshot.EndpointSlices[0].Ports, cluster.NetworkEndpointPort{Name: "metrics", Protocol: "TCP", Port: &secondPort})
	firstPort := int32(8080)
	snapshot.Policies = []cluster.NetworkPolicySnapshot{{
		Namespace: "app", Name: "allow-http-only", UID: "np-allow", ResourceVersion: "np-rv",
		PodSelector: cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "web"}}, PolicyTypes: []string{"Ingress"},
		Ingress: []cluster.NetworkPolicyIngressRule{{Ports: []cluster.NetworkPolicyPort{{Protocol: "TCP", Port: &firstPort}}}},
	}}
	permission := Permission{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, BindingKind: "RoleBinding", Binding: "read-secrets", Role: "Role/read-secrets", Namespace: "app"}
	ref := networkTestRef()
	rbac := &Outcome{Workload: ref, ServiceAccount: cluster.ServiceAccountSnapshot{Namespace: "app", Name: "default", UID: "sa-1", ResourceVersion: "sa-rv"}, ServiceAccountVersion: resourceVersion("lab", "app", "ServiceAccount", "v1", "default", "sa-1", 0, "sa-rv"), Risks: []Risk{{ID: "Q3.RBAC.SECRET_READ", Severity: domain.RiskLevelHigh, Reason: "permission allows secret reads", Permission: permission}}}
	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(context.Background(), networkTestRequestWithRBAC(rbac))
	if err != nil {
		t.Fatal(err)
	}
	if outcome.ServiceAssessments[0].IngressState != NetworkPartiallyBlocked || len(outcome.Paths) != 1 || outcome.Paths[0].Reachability != NetworkUnknown {
		t.Fatalf("known allowed port subset should produce only a potential path: %+v", outcome)
	}
	for _, edge := range outcome.Paths[0].Edges {
		if edge.Relation == "SELECTS_AND_RESOLVES_TO" && edge.State != NetworkPartiallyBlocked {
			t.Fatalf("path edge lost partial policy state: %+v", edge)
		}
	}
	foundPartialExplanation := false
	for _, risk := range outcome.Risks {
		if risk.ID == "Q3.NETWORK.EXTERNAL_TO_SENSITIVE_RBAC" && strings.Contains(risk.Reason, "允许子集") {
			foundPartialExplanation = true
		}
	}
	if !foundPartialExplanation {
		t.Fatalf("partial path finding lacks allowed-subset explanation: %+v", outcome.Risks)
	}
}

func TestNetworkAnalyzerRejectsRBACFromAnotherWorkloadOrServiceAccountBasis(t *testing.T) {
	ref := networkTestRef()
	rbac := Outcome{Workload: ref, ServiceAccount: cluster.ServiceAccountSnapshot{Namespace: ref.Namespace, Name: "default", UID: "sa-1", ResourceVersion: "sa-rv"}, ServiceAccountVersion: resourceVersion(ref.Cluster, ref.Namespace, "ServiceAccount", "v1", "default", "sa-1", 0, "sa-rv")}
	request := networkTestRequestWithRBAC(&rbac)
	request.RBAC.Workload.UID = "recreated-deployment"
	if _, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: completeNetworkSnapshot()}}).Analyze(context.Background(), request); !errors.Is(err, ErrNetworkBasisMismatch) {
		t.Fatalf("foreign RBAC workload error=%v, want ErrNetworkBasisMismatch", err)
	}

	rbac.Workload = ref
	request = networkTestRequestWithRBAC(&rbac)
	request.Basis.ServiceAccount = &domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: ref.Cluster, Namespace: ref.Namespace, Kind: "ServiceAccount", Name: "default", UID: "sa-1", APIVersion: "v1"}, UID: "sa-1", ResourceVersion: "different-rv"}
	if _, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: completeNetworkSnapshot()}}).Analyze(context.Background(), request); !errors.Is(err, ErrNetworkBasisMismatch) {
		t.Fatalf("stale RBAC ServiceAccount basis error=%v, want ErrNetworkBasisMismatch", err)
	}
}

func TestPotentialSensitiveAccessPathRequiresSpecificCredentialPermission(t *testing.T) {
	ref := networkTestRef()
	rbac := &Outcome{
		Workload:              ref,
		ServiceAccount:        cluster.ServiceAccountSnapshot{Namespace: ref.Namespace, Name: "default", UID: "sa-1", ResourceVersion: "sa-rv"},
		ServiceAccountVersion: resourceVersion(ref.Cluster, ref.Namespace, "ServiceAccount", "v1", "default", "sa-1", 0, "sa-rv"),
		Risks:                 []Risk{{ID: "Q3.RBAC.WILDCARD", Severity: domain.RiskLevelHigh, Reason: "wildcard permission", Permission: Permission{Resources: []string{"deployments"}, Verbs: []string{"*"}, APIGroups: []string{"apps"}}}},
	}
	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: completeNetworkSnapshot()}}).Analyze(context.Background(), networkTestRequestWithRBAC(rbac))
	if err != nil {
		t.Fatal(err)
	}
	if len(outcome.Paths) != 0 {
		t.Fatalf("generic wildcard finding must not be promoted to a sensitive credential-access path: %+v", outcome.Paths)
	}
}

func TestNetworkAnalyzerSelectorMismatchAndIncompleteReads(t *testing.T) {
	snapshot := completeNetworkSnapshot()
	snapshot.Workload.TemplateLabels = map[string]string{"app": "new-label"}
	snapshot.Pods[0].Labels = map[string]string{"app": "legacy-web"}
	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(context.Background(), networkTestRequest())
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(outcome.ServiceAssessments) != 1 || outcome.ServiceAssessments[0].SelectorMatchesTemplate || outcome.ServiceAssessments[0].EndpointCount != 1 {
		t.Fatalf("selector drift must remain explicit while EndpointSlice identity is preserved: %+v", outcome.ServiceAssessments)
	}

	snapshot = completeNetworkSnapshot()
	snapshot.ReadStatus[7].Complete = false // NetworkPolicy list denied or unavailable.
	snapshot.ReadStatus[7].Code = "NETWORKPOLICIES_READ_FORBIDDEN"
	outcome, err = (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(context.Background(), networkTestRequest())
	if err != nil {
		t.Fatalf("Analyze after policy read failure: %v", err)
	}
	if outcome.Complete || outcome.ServiceAssessments[0].IngressState != NetworkUnknown || len(outcome.Risks) != 0 {
		t.Fatalf("failed policy read must not become zero-policy ALLOWED: %+v", outcome)
	}
}

func TestNetworkAnalyzerRejectsDuplicateResourceReadStatusForPolicyDecisions(t *testing.T) {
	snapshot := completeNetworkSnapshot()
	snapshot.ReadStatus = append(snapshot.ReadStatus, cluster.NetworkResourceReadStatus{Resource: "networkpolicies", Complete: true})
	if got := evaluateExternalIngress(snapshot, snapshot.Pods[0], "TCP", 8080); got != NetworkUnknown {
		t.Fatalf("duplicate policy read status must not prove a complete read, got %s", got)
	}
	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(context.Background(), networkTestRequest())
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Complete || len(outcome.Risks) != 0 {
		t.Fatalf("duplicate resource read status must fail closed: %+v", outcome)
	}
}

func TestNetworkAnalyzerUnverifiedServicePortsRemainIncomplete(t *testing.T) {
	snapshot := completeNetworkSnapshot()
	snapshot.EndpointSlices[0].Ports[0].Protocol = "UDP"
	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(context.Background(), networkTestRequest())
	if err != nil {
		t.Fatalf("Analyze protocol mismatch: %v", err)
	}
	if outcome.Complete || !containsNetworkDiagnostic(outcome.Diagnostics, "SERVICE_ENDPOINT_PORT_UNVERIFIED") || outcome.ServiceAssessments[0].IngressState != NetworkUnknown || outcome.ServiceAssessments[0].Ports[0].Diagnostic != "ENDPOINTSLICE_PROTOCOL_MISMATCH" {
		t.Fatalf("protocol mismatch must retain incomplete coverage, got %+v", outcome)
	}

	snapshot = completeNetworkSnapshot()
	snapshot.EndpointSlices = nil
	outcome, err = (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(context.Background(), networkTestRequest())
	if err != nil {
		t.Fatalf("Analyze missing EndpointSlice: %v", err)
	}
	if outcome.Complete || !containsNetworkDiagnostic(outcome.Diagnostics, "SERVICE_ENDPOINT_PORT_UNVERIFIED") || outcome.ServiceAssessments[0].IngressState != NetworkUnknown || outcome.ServiceAssessments[0].Ports[0].Diagnostic != "ENDPOINTSLICE_PORT_UNVERIFIED" {
		t.Fatalf("missing EndpointSlice must not become complete zero exposure, got %+v", outcome)
	}

	snapshot = completeNetworkSnapshot()
	snapshot.Services[0].Type = "unrecognized"
	outcome, err = (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(context.Background(), networkTestRequest())
	if err != nil {
		t.Fatalf("Analyze unsupported Service type: %v", err)
	}
	if outcome.Complete || !containsNetworkDiagnostic(outcome.Diagnostics, "SERVICE_TYPE_UNSUPPORTED") || len(outcome.Risks) != 0 {
		t.Fatalf("unknown Service type must not be classified as internal or external success: %+v", outcome)
	}
}

func TestNetworkAnalyzerCiliumPolicyMakesStandardPolicyConclusionUnknown(t *testing.T) {
	snapshot := completeNetworkSnapshot()
	snapshot.CiliumPolicies = []cluster.CiliumPolicySnapshot{{Kind: "CiliumNetworkPolicy", Namespace: "app", Name: "deny-all", UID: "cnp-uid", ResourceVersion: "cnp-rv"}}
	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(context.Background(), networkTestRequest())
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if outcome.Complete || !containsNetworkDiagnostic(outcome.Diagnostics, "CILIUM_POLICY_UNSUPPORTED") || outcome.ServiceAssessments[0].IngressState != NetworkUnknown || len(outcome.Risks) != 0 {
		t.Fatalf("unsupported Cilium policy must suppress a standard-only allow conclusion: %+v", outcome)
	}
}

func TestNetworkPolicyDefaultDenyAndUnion(t *testing.T) {
	snapshot := completeNetworkSnapshot()
	target := snapshot.Pods[0]
	deny := cluster.NetworkPolicySnapshot{Namespace: "app", Name: "default-deny", PodSelector: cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "web"}}, PolicyTypes: []string{"Ingress"}}
	snapshot.Policies = []cluster.NetworkPolicySnapshot{deny}
	if got := evaluateExternalIngress(snapshot, target, "TCP", 8080); got != NetworkBlocked {
		t.Fatalf("empty ingress rules should default deny, got %s", got)
	}

	// Multiple policies are additive: one policy's empty rule list does not
	// cancel another policy's matching ingress allow.
	allow := cluster.NetworkPolicySnapshot{Namespace: "app", Name: "allow-from-app", PodSelector: cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "web"}}, PolicyTypes: []string{"Ingress"}, Ingress: []cluster.NetworkPolicyIngressRule{{From: []cluster.NetworkPolicyPeer{{PodSelector: &cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"role": "client"}}}}}}}
	snapshot.Policies = append(snapshot.Policies, allow)
	source := target
	source.Labels = map[string]string{"role": "client"}
	if got := EvaluatePodToPod(snapshot, source, target, "TCP", 8080); got != NetworkAllowed {
		t.Fatalf("matching rule from any selected policy should allow the tuple, got %s", got)
	}
}

func TestNetworkPolicyIngressAndEgressBothConstrainFlow(t *testing.T) {
	snapshot := completeNetworkSnapshot()
	source := snapshot.Pods[0]
	target := source
	target.UID = "target-pod"
	target.Name = "target"
	target.PodIP = "10.1.0.6"
	target.Labels = map[string]string{"app": "target"}
	allowAllEgress := cluster.NetworkPolicySnapshot{Namespace: "app", Name: "egress-allow", PodSelector: cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "web"}}, PolicyTypes: []string{"Egress"}, Egress: []cluster.NetworkPolicyEgressRule{{}}}
	denyTargetIngress := cluster.NetworkPolicySnapshot{Namespace: "app", Name: "ingress-deny", PodSelector: cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "target"}}, PolicyTypes: []string{"Ingress"}}
	snapshot.Policies = []cluster.NetworkPolicySnapshot{allowAllEgress, denyTargetIngress}
	if got := EvaluatePodToPod(snapshot, source, target, "TCP", 8080); got != NetworkBlocked {
		t.Fatalf("either endpoint's isolated direction can block the flow, got %s", got)
	}
	denyTargetIngress.Ingress = []cluster.NetworkPolicyIngressRule{{}}
	snapshot.Policies[1] = denyTargetIngress
	if got := EvaluatePodToPod(snapshot, source, target, "TCP", 8080); got != NetworkAllowed {
		t.Fatalf("empty peer and port lists in an ingress rule allow all, got %s", got)
	}
}

func TestNetworkPolicyNamespacePodSelectorAndIPBlockExcept(t *testing.T) {
	snapshot := completeNetworkSnapshot()
	source := snapshot.Pods[0]
	target := source
	target.Namespace = "other"
	target.UID = "target-pod"
	target.PodIP = "10.2.0.5"
	target.Labels = map[string]string{"app": "target"}
	snapshot.Namespaces = append(snapshot.Namespaces, cluster.NamespaceSnapshot{Name: "other", Labels: map[string]string{"team": "payments"}})
	networks := cluster.NetworkPolicySnapshot{Namespace: "other", Name: "namespace-and-pod", PodSelector: cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "target"}}, PolicyTypes: []string{"Ingress"}, Ingress: []cluster.NetworkPolicyIngressRule{{From: []cluster.NetworkPolicyPeer{{NamespaceSelector: &cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"team": "payments"}}, PodSelector: &cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "web"}}}}}}}
	snapshot.Policies = []cluster.NetworkPolicySnapshot{networks}
	if got := EvaluatePodToPod(snapshot, source, target, "TCP", 8080); got != NetworkAllowed {
		t.Fatalf("namespaceSelector and podSelector in one peer are ANDed, got %s", got)
	}

	block := cluster.NetworkPolicyPeer{IPBlock: &cluster.NetworkIPBlock{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}}}
	if matches, known := ipBlockMatch(*block.IPBlock, source.PodIP); matches || !known {
		t.Fatalf("IPBlock except should exclude address: matches=%v known=%v", matches, known)
	}
	source.PodIP = "10.3.0.4"
	if matches, known := ipBlockMatch(*block.IPBlock, source.PodIP); !matches || !known {
		t.Fatalf("IP outside except should match CIDR mathematically, matches=%v known=%v", matches, known)
	}
	if matches, known := networkPeerMatchResult(snapshot, block, source, "app"); matches || known {
		t.Fatalf("Pod-IP match cannot prove CNI IPBlock behavior for Pod traffic: matches=%v known=%v", matches, known)
	}
	unknownBlock := cluster.NetworkPolicyPeer{IPBlock: &cluster.NetworkIPBlock{CIDR: "not-a-prefix"}}
	if matches, known := networkPeerMatchResult(snapshot, unknownBlock, source, "app"); matches || known {
		t.Fatalf("invalid IPBlock must not become a definitive deny/allow: matches=%v known=%v", matches, known)
	}

	snapshot = completeNetworkSnapshot()
	snapshot.Policies = []cluster.NetworkPolicySnapshot{{Namespace: "app", Name: "external-cidr", PodSelector: cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "web"}}, PolicyTypes: []string{"Ingress"}, Ingress: []cluster.NetworkPolicyIngressRule{{From: []cluster.NetworkPolicyPeer{block}}}}}
	if got := evaluateExternalIngress(snapshot, snapshot.Pods[0], "TCP", 8080); got != NetworkUnknown {
		t.Fatalf("IPBlock allow must not prove external route or source NAT, got %s", got)
	}
}

func TestLoadBalancerExposureClassificationDoesNotClaimInternetReachability(t *testing.T) {
	service := cluster.NetworkServiceSnapshot{Type: "LoadBalancer", LoadBalancerIPs: []string{"10.0.0.10"}}
	if got := exposureClass(service); got != "LOADBALANCER_ADDRESS_ASSIGNED" {
		t.Fatalf("exposure class=%s", got)
	}
	assessment := ServiceExposure{ExposureClass: exposureClass(service), EndpointCount: 1, IngressState: NetworkAllowed}
	if !isExternalExposure(assessment) {
		t.Fatal("LoadBalancer config should be exposed as a potential external class")
	}
	// The analyst still has no route/flow evidence, so a Service classification
	// is not itself a network reachability or compromise claim.
	if assessment.IngressState != NetworkAllowed {
		t.Fatal("NetworkPolicy state should remain separate from routing evidence")
	}
}

func containsNetworkDiagnostic(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func TestNetworkPolicyUnknownOnMissingReadOrUnresolvedNamedPort(t *testing.T) {
	snapshot := completeNetworkSnapshot()
	target := snapshot.Pods[0]
	snapshot.ReadStatus[7].Complete = false
	if got := EvaluatePodToPod(snapshot, target, target, "TCP", 8080); got != NetworkUnknown {
		t.Fatalf("missing policy coverage must be UNKNOWN, got %s", got)
	}

	snapshot = completeNetworkSnapshot()
	snapshot.Policies = []cluster.NetworkPolicySnapshot{{Namespace: "app", Name: "named-port", PodSelector: cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "web"}}, PolicyTypes: []string{"Ingress"}, Ingress: []cluster.NetworkPolicyIngressRule{{Ports: []cluster.NetworkPolicyPort{{Protocol: "TCP", PortName: "not-declared"}}}}}}
	if got := EvaluatePodToPod(snapshot, target, target, "TCP", 8080); got != NetworkUnknown {
		t.Fatalf("unresolved named port must remain unknown, got %s", got)
	}
	if got := EvaluatePodToPod(snapshot, target, target, "UDP", 8080); got != NetworkBlocked {
		t.Fatalf("a TCP named-port rule must not make a UDP tuple unknown, got %s", got)
	}

	snapshot = completeNetworkSnapshot()
	snapshot.Pods[0].ContainerPorts = append(snapshot.Pods[0].ContainerPorts, cluster.NetworkContainerPort{Name: "http", Port: 9090, Protocol: "TCP"})
	target = snapshot.Pods[0]
	snapshot.Policies = []cluster.NetworkPolicySnapshot{{Namespace: "app", Name: "ambiguous-port", PodSelector: cluster.LabelSelectorSnapshot{MatchLabels: map[string]string{"app": "web"}}, PolicyTypes: []string{"Ingress"}, Ingress: []cluster.NetworkPolicyIngressRule{{Ports: []cluster.NetworkPolicyPort{{Protocol: "TCP", PortName: "http"}}}}}}
	if got := EvaluatePodToPod(snapshot, target, target, "TCP", 8080); got != NetworkUnknown {
		t.Fatalf("conflicting named-port definitions must remain unknown, got %s", got)
	}
	outcome, err := (NetworkAnalyzer{Reader: fixedNetworkReader{snapshot: snapshot}}).Analyze(context.Background(), networkTestRequest())
	if err != nil {
		t.Fatalf("Analyze ambiguous named port: %v", err)
	}
	if outcome.Complete || !containsNetworkDiagnostic(outcome.Diagnostics, "NETWORKPOLICY_NAMED_PORT_UNRESOLVED") {
		t.Fatalf("ambiguous named port must lower coverage: %+v", outcome)
	}
}

func networkTestRequestWithRBAC(rbac *Outcome) NetworkRequest {
	request := networkTestRequest()
	request.RBAC = rbac
	return request
}
