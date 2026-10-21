package q3

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
)

var ErrNetworkReadFailed = errors.New("q3: network snapshot read failed")
var ErrNetworkBasisMismatch = errors.New("q3: workload basis does not match network snapshot")

type NetworkState string

const (
	NetworkAllowed          NetworkState = "ALLOWED"
	NetworkBlocked          NetworkState = "BLOCKED"
	NetworkPartiallyBlocked NetworkState = "PARTIALLY_BLOCKED"
	NetworkUnknown          NetworkState = "UNKNOWN"
)

type NetworkReader interface {
	GetNetworkSnapshot(context.Context, domain.WorkloadRef) (cluster.NetworkSnapshot, error)
}

type NetworkAnalyzer struct {
	Reader       NetworkReader
	HubbleSource HubbleSource
	HubbleOwners HubbleWorkloadResolver
	Hubble       HubbleOptions
	Logger       *slog.Logger
}

type PortAssessment struct {
	ServicePort        int32  `json:"service_port"`
	ServicePortName    string `json:"service_port_name,omitempty"`
	Protocol           string `json:"protocol"`
	TargetPort         int32  `json:"target_port,omitempty"`
	EndpointPort       int32  `json:"endpoint_port,omitempty"`
	EndpointSliceCount int    `json:"endpoint_slice_count"`
	Diagnostic         string `json:"diagnostic,omitempty"`
}

type ServiceExposure struct {
	ServiceName             string           `json:"service_name"`
	Namespace               string           `json:"namespace"`
	Type                    string           `json:"type"`
	ExposureClass           string           `json:"exposure_class"`
	ExternalAddressSet      bool             `json:"external_address_set"`
	SelectorMatchesTemplate bool             `json:"selector_matches_template"`
	EndpointCount           int              `json:"endpoint_count"`
	EndpointSlices          []string         `json:"endpoint_slices"`
	IngressState            NetworkState     `json:"ingress_policy_state"`
	IngressReasons          []string         `json:"ingress_reasons"`
	Ports                   []PortAssessment `json:"ports"`
}

type PolicyAssessment struct {
	Name             string   `json:"name"`
	Namespace        string   `json:"namespace"`
	UID              string   `json:"uid,omitempty"`
	ResourceVersion  string   `json:"resource_version,omitempty"`
	SelectedPodCount int      `json:"selected_pod_count"`
	PolicyTypes      []string `json:"policy_types"`
	// These fields are a security-relevant whitelist projection of the source
	// NetworkPolicy. Retaining them lets a reviewer reproduce the L3/L4 basis
	// without persisting arbitrary Kubernetes metadata.
	PodSelector cluster.LabelSelectorSnapshot      `json:"pod_selector"`
	Ingress     []cluster.NetworkPolicyIngressRule `json:"ingress_rules"`
	Egress      []cluster.NetworkPolicyEgressRule  `json:"egress_rules"`
}

type NetworkRisk struct {
	ID          string           `json:"rule_id"`
	Title       string           `json:"title"`
	Reason      string           `json:"reason"`
	Severity    domain.RiskLevel `json:"severity"`
	ServiceName string           `json:"service_name"`
}

type PathNode struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Namespace  string `json:"namespace,omitempty"`
	LogicalKey string `json:"logical_key,omitempty"`
}

type PathEdge struct {
	From        string       `json:"from"`
	To          string       `json:"to"`
	Relation    string       `json:"relation"`
	State       NetworkState `json:"state"`
	Assertion   string       `json:"assertion"`
	Reason      string       `json:"reason"`
	EvidenceIDs []string     `json:"evidence_ids,omitempty"`
}

type PotentialPath struct {
	PathID         string       `json:"path_id"`
	AssertionLevel string       `json:"assertion_level"`
	Reachability   NetworkState `json:"reachability"`
	Nodes          []PathNode   `json:"nodes"`
	Edges          []PathEdge   `json:"edges"`
	EvidenceIDs    []string     `json:"evidence_ids,omitempty"`
	Unverified     []string     `json:"unverified"`
	SensitiveRule  string       `json:"sensitive_rule"`
}

type NetworkOutcome struct {
	Workload                domain.WorkloadRef                  `json:"workload"`
	WorkloadGeneration      int64                               `json:"workload_generation"`
	WorkloadResourceVersion string                              `json:"workload_resource_version"`
	Complete                bool                                `json:"complete_coverage"`
	HubbleObserved          bool                                `json:"hubble_observed"`
	Hubble                  *HubbleCapture                      `json:"hubble,omitempty"`
	CiliumPolicyCount       int                                 `json:"cilium_policy_count"`
	ReadStatus              []cluster.NetworkResourceReadStatus `json:"read_status"`
	Diagnostics             []string                            `json:"diagnostics,omitempty"`
	ResourceVersions        []domain.ResourceVersion            `json:"resource_versions,omitempty"`
	NetworkPolicies         []domain.ResourceVersion            `json:"network_policy_basis,omitempty"`
	Services                []domain.ResourceVersion            `json:"service_basis,omitempty"`
	EndpointSlices          []domain.ResourceVersion            `json:"endpoint_slice_basis,omitempty"`
	Namespaces              []domain.ResourceVersion            `json:"namespace_basis,omitempty"`
	ServiceAssessments      []ServiceExposure                   `json:"services"`
	Policies                []PolicyAssessment                  `json:"policies"`
	Risks                   []NetworkRisk                       `json:"risks"`
	Paths                   []PotentialPath                     `json:"potential_paths"`
	RBACEvidenceID          string                              `json:"rbac_evidence_id,omitempty"`
}

type NetworkRequest struct {
	Ref           domain.WorkloadRef
	Basis         domain.AnalysisBasis
	RBAC          *Outcome
	CollectHubble bool
}

func (a NetworkAnalyzer) Analyze(ctx context.Context, request NetworkRequest) (NetworkOutcome, error) {
	out := NetworkOutcome{Workload: cleanWorkloadRef(request.Ref), Complete: true, HubbleObserved: false,
		ReadStatus: []cluster.NetworkResourceReadStatus{}, Diagnostics: []string{}, ResourceVersions: []domain.ResourceVersion{},
		NetworkPolicies: []domain.ResourceVersion{}, Services: []domain.ResourceVersion{}, EndpointSlices: []domain.ResourceVersion{}, Namespaces: []domain.ResourceVersion{},
		ServiceAssessments: []ServiceExposure{}, Policies: []PolicyAssessment{}, Risks: []NetworkRisk{}, Paths: []PotentialPath{}}
	if ctx == nil || ctx.Err() != nil {
		return NetworkOutcome{}, ErrNetworkReadFailed
	}
	if request.Ref.Kind != "Deployment" || request.Ref.APIVersion != "apps/v1" || request.Basis.WorkloadUID == "" || request.Basis.WorkloadUID != request.Ref.UID || request.Basis.WorkloadGeneration <= 0 || request.Basis.WorkloadResourceVersion == "" {
		return NetworkOutcome{}, ErrNetworkBasisMismatch
	}
	if request.RBAC != nil && !validNetworkRBACAssociation(request.Ref, request.Basis, *request.RBAC) {
		return NetworkOutcome{}, ErrNetworkBasisMismatch
	}
	out.WorkloadGeneration = request.Basis.WorkloadGeneration
	out.WorkloadResourceVersion = request.Basis.WorkloadResourceVersion
	out.ResourceVersions = append(out.ResourceVersions, resourceVersion(request.Ref.Cluster, request.Ref.Namespace, "Deployment", "apps/v1", request.Ref.Name, request.Ref.UID, request.Basis.WorkloadGeneration, request.Basis.WorkloadResourceVersion))
	if a.Reader == nil {
		out.incomplete("NETWORK_READER_UNAVAILABLE")
		out.setHubbleUnavailable(a, request, "HUBBLE_NETWORK_SNAPSHOT_UNAVAILABLE")
		for _, resource := range []string{"deployment", "namespace", "namespaces", "pods", "replicasets", "services", "endpointslices", "networkpolicies", "cilium_policies"} {
			out.ReadStatus = append(out.ReadStatus, cluster.NetworkResourceReadStatus{Resource: resource, Complete: false, Code: "NETWORK_READER_UNAVAILABLE"})
		}
		return out, nil
	}
	snapshot, err := a.Reader.GetNetworkSnapshot(ctx, request.Ref)
	if err != nil {
		if ctx.Err() != nil {
			return NetworkOutcome{}, ctx.Err()
		}
		out.incomplete("NETWORK_SNAPSHOT_READ_FAILED")
		out.setHubbleUnavailable(a, request, "HUBBLE_NETWORK_SNAPSHOT_UNAVAILABLE")
		for _, resource := range []string{"deployment", "namespace", "namespaces", "pods", "replicasets", "services", "endpointslices", "networkpolicies", "cilium_policies"} {
			out.ReadStatus = append(out.ReadStatus, cluster.NetworkResourceReadStatus{Resource: resource, Complete: false, Code: "NETWORK_SNAPSHOT_READ_FAILED"})
		}
		return out, nil
	}
	out.ReadStatus = append([]cluster.NetworkResourceReadStatus(nil), snapshot.ReadStatus...)
	for _, status := range snapshot.ReadStatus {
		if !status.Complete {
			out.incomplete(status.Code)
		}
	}
	for _, required := range []string{"deployment", "namespace", "namespaces", "pods", "replicasets", "services", "endpointslices", "networkpolicies", "cilium_policies"} {
		if !networkResourceStatusKnown(snapshot, required) {
			code := strings.ToUpper(strings.ReplaceAll(required, "/", "_")) + "_READ_STATUS_MISSING"
			out.incomplete(code)
			out.ReadStatus = append(out.ReadStatus, cluster.NetworkResourceReadStatus{Resource: required, Complete: false, Code: code})
		}
	}
	if snapshot.Workload == nil {
		out.incomplete("NETWORK_DEPLOYMENT_UNAVAILABLE")
		out.setHubbleUnavailable(a, request, "HUBBLE_NETWORK_SNAPSHOT_UNAVAILABLE")
		return out, nil
	}
	workload := snapshot.Workload
	if !sameWorkloadIdentity(workload.Ref, request.Ref) || workload.Generation != request.Basis.WorkloadGeneration || workload.ResourceVersion != request.Basis.WorkloadResourceVersion {
		return NetworkOutcome{}, ErrNetworkBasisMismatch
	}
	out.WorkloadGeneration = workload.Generation
	out.WorkloadResourceVersion = workload.ResourceVersion
	addVersion := func(namespace, kind, apiVersion, name, uid, rv string, generation int64, target *[]domain.ResourceVersion) {
		v := resourceVersion(request.Ref.Cluster, namespace, kind, apiVersion, name, uid, generation, rv)
		out.ResourceVersions = appendUniqueVersion(out.ResourceVersions, v)
		if target != nil {
			*target = appendUniqueVersion(*target, v)
		}
	}
	addVersion(request.Ref.Namespace, "Deployment", "apps/v1", request.Ref.Name, request.Ref.UID, workload.ResourceVersion, workload.Generation, nil)
	if snapshot.Namespace != nil {
		addVersion("", "Namespace", "v1", snapshot.Namespace.Name, snapshot.Namespace.UID, snapshot.Namespace.ResourceVersion, 0, &out.Namespaces)
	}
	for _, ns := range snapshot.Namespaces {
		addVersion("", "Namespace", "v1", ns.Name, ns.UID, ns.ResourceVersion, 0, &out.Namespaces)
	}
	for _, rs := range snapshot.ReplicaSets {
		addVersion(rs.Namespace, "ReplicaSet", "apps/v1", rs.Name, rs.UID, rs.ResourceVersion, 0, nil)
	}
	for _, pod := range snapshot.Pods {
		addVersion(pod.Namespace, "Pod", "v1", pod.Name, pod.UID, pod.ResourceVersion, 0, nil)
	}
	for _, service := range snapshot.Services {
		addVersion(service.Namespace, "Service", "v1", service.Name, service.UID, service.ResourceVersion, 0, &out.Services)
	}
	for _, slice := range snapshot.EndpointSlices {
		addVersion(slice.Namespace, "EndpointSlice", "discovery.k8s.io/v1", slice.Name, slice.UID, slice.ResourceVersion, 0, &out.EndpointSlices)
	}
	for _, policy := range snapshot.Policies {
		addVersion(policy.Namespace, "NetworkPolicy", "networking.k8s.io/v1", policy.Name, policy.UID, policy.ResourceVersion, 0, &out.NetworkPolicies)
	}
	for _, policy := range snapshot.CiliumPolicies {
		out.CiliumPolicyCount++
		kind := policy.Kind
		if kind == "CiliumNetworkPolicy" || kind == "CiliumClusterwideNetworkPolicy" {
			addVersion(policy.Namespace, kind, "cilium.io/v2", policy.Name, policy.UID, policy.ResourceVersion, 0, &out.NetworkPolicies)
		}
	}
	out.sortVersions()

	if snapshot.Namespace == nil {
		out.incomplete("NAMESPACE_METADATA_UNAVAILABLE")
	}
	validateNetworkPolicySemantics(&out, snapshot)
	targetPods, ownershipComplete := ownedDeploymentPods(snapshot, request.Ref)
	if !ownershipComplete {
		out.incomplete("POD_OWNER_CHAIN_INCOMPLETE")
	}
	if len(targetPods) == 0 {
		out.incomplete("NO_DEPLOYMENT_PODS_AVAILABLE_FOR_LIVE_ENDPOINT_CHECK")
	}
	for _, policy := range snapshot.Policies {
		selected := 0
		for _, pod := range targetPods {
			if policySelectsPod(policy, pod) {
				selected++
			}
		}
		out.Policies = append(out.Policies, PolicyAssessment{
			Name: policy.Name, Namespace: policy.Namespace, UID: policy.UID, ResourceVersion: policy.ResourceVersion,
			SelectedPodCount: selected, PolicyTypes: effectivePolicyTypes(policy), PodSelector: cloneNetworkSelector(policy.PodSelector),
			Ingress: cloneNetworkIngressRules(policy.Ingress), Egress: cloneNetworkEgressRules(policy.Egress),
		})
	}
	validateNetworkNamedPorts(&out, snapshot, targetPods)
	if out.CiliumPolicyCount > 0 {
		out.incomplete("CILIUM_POLICY_UNSUPPORTED")
	}
	// Hubble is an optional observed-flow source. Its status and any captured
	// events remain separate from static Kubernetes configuration coverage.
	capture, observed, diagnostics := a.collectHubble(ctx, request, snapshot, targetPods)
	if err := ctx.Err(); err != nil {
		return NetworkOutcome{}, err
	}
	a.logHubbleCapture(request, capture)
	if request.CollectHubble || a.Hubble.Enabled {
		out.Hubble = &capture
	}
	out.HubbleObserved = observed
	for _, code := range diagnostics {
		out.addDiagnostic(code)
	}

	for _, service := range snapshot.Services {
		if service.Type != "ClusterIP" && service.Type != "NodePort" && service.Type != "LoadBalancer" && service.Type != "ExternalName" {
			out.incomplete("SERVICE_TYPE_UNSUPPORTED")
		}
		assessment := assessService(snapshot, service, targetPods)
		if (assessment.SelectorMatchesTemplate || len(assessment.EndpointSlices) > 0) && serviceEndpointCoverageUnknown(assessment) {
			// A relevant Service without a verified endpoint-port mapping must not
			// be counted as complete coverage or silently treated as no exposure.
			out.incomplete("SERVICE_ENDPOINT_PORT_UNVERIFIED")
		}
		if !assessment.SelectorMatchesTemplate && assessment.EndpointCount == 0 {
			// Keep the mismatch visible for audit, but never associate an
			// unrelated selector with this workload or derive an exposure path.
			out.ServiceAssessments = append(out.ServiceAssessments, assessment)
			continue
		}
		out.ServiceAssessments = append(out.ServiceAssessments, assessment)
		if !isExternalExposure(assessment) || assessment.EndpointCount == 0 || (assessment.IngressState != NetworkAllowed && assessment.IngressState != NetworkPartiallyBlocked) {
			continue
		}
		out.Risks = append(out.Risks, NetworkRisk{ID: "Q3.NETWORK.EXTERNAL_SERVICE", Title: "Workload 存在潜在外部 Service 暴露", Severity: domain.RiskLevelMedium, ServiceName: service.Name,
			Reason: fmt.Sprintf("Service 类型 %s 配置了外部入口并通过 EndpointSlice 关联到 Deployment Pod；NetworkPolicy ingress 结论为 %s。此项表示 Kubernetes 配置层面的潜在暴露，不证明集群外路由或实际连接。", assessment.Type, assessment.IngressState)})
		if risk, ok := sensitiveRBACRisk(request.RBAC); ok && (assessment.IngressState == NetworkAllowed || assessment.IngressState == NetworkPartiallyBlocked) {
			out.Paths = append(out.Paths, buildPotentialPath(request.Ref, service, assessment, request.RBAC.ServiceAccount, risk))
			reason := "Service 配置存在外部入口且 EndpointSlice 关联到该 Workload；NetworkPolicy ingress 对已验证的流量元组未显示阻断。外部路由、实际流量和资源访问均未验证，不能据此认定 Workload 已失陷或 Secret 已读取。"
			if assessment.IngressState == NetworkPartiallyBlocked {
				reason = "Service 配置存在外部入口且 EndpointSlice 关联到该 Workload；NetworkPolicy 对不同已验证端口呈现部分允许、部分阻断，潜在路径仅对应允许子集。外部路由、实际流量和资源访问均未验证，不能据此认定 Workload 已失陷或 Secret 已读取。"
			}
			out.Risks = append(out.Risks, NetworkRisk{ID: "Q3.NETWORK.EXTERNAL_TO_SENSITIVE_RBAC", Title: "潜在外部暴露与敏感 RBAC 权限关联", Severity: domain.RiskLevelHigh, ServiceName: service.Name,
				Reason: reason})
		}
	}
	sort.Slice(out.ServiceAssessments, func(i, j int) bool {
		return out.ServiceAssessments[i].ServiceName < out.ServiceAssessments[j].ServiceName
	})
	sort.Slice(out.Policies, func(i, j int) bool {
		return out.Policies[i].Namespace+"/"+out.Policies[i].Name < out.Policies[j].Namespace+"/"+out.Policies[j].Name
	})
	sort.Slice(out.Risks, func(i, j int) bool {
		if out.Risks[i].ID != out.Risks[j].ID {
			return out.Risks[i].ID < out.Risks[j].ID
		}
		return out.Risks[i].ServiceName < out.Risks[j].ServiceName
	})
	sort.Slice(out.Paths, func(i, j int) bool { return out.Paths[i].Nodes[1].LogicalKey < out.Paths[j].Nodes[1].LogicalKey })
	sort.Strings(out.Diagnostics)
	return out, nil
}

func (a NetworkAnalyzer) logHubbleCapture(request NetworkRequest, capture HubbleCapture) {
	if a.Logger == nil || (!request.CollectHubble && !a.Hubble.Enabled) {
		return
	}
	attrs := []any{"status", capture.Status, "flow_count", capture.FlowCount, "lost_events", capture.LostEvents, "truncated", capture.Truncated}
	if len(capture.DiagnosticCodes) > 0 {
		attrs = append(attrs, "diagnostic_codes", capture.DiagnosticCodes)
	}
	switch capture.Status {
	case HubbleStatusObserved:
		a.Logger.Info("Q3 Hubble Flow collection completed", attrs...)
	case HubbleStatusEmpty:
		a.Logger.Debug("Q3 Hubble query returned no Flow", attrs...)
	case HubbleStatusPartial, HubbleStatusUnavailable, HubbleStatusTimeout:
		a.Logger.Warn("Q3 Hubble Flow collection is incomplete", attrs...)
	}
}

func (o *NetworkOutcome) setHubbleUnavailable(analyzer NetworkAnalyzer, request NetworkRequest, code string) {
	if !analyzer.Hubble.Enabled {
		o.addDiagnostic("HUBBLE_FLOW_EVIDENCE_UNAVAILABLE")
		return
	}
	if request.CollectHubble {
		capture := newHubbleCapture(HubbleStatusUnavailable)
		capture.DiagnosticCodes = []string{code}
		o.Hubble = &capture
		o.addDiagnostic(code)
	}
}

func (o *NetworkOutcome) incomplete(code string) {
	o.Complete = false
	if code == "" {
		return
	}
	for _, existing := range o.Diagnostics {
		if existing == code {
			return
		}
	}
	o.Diagnostics = append(o.Diagnostics, code)
}

func (o *NetworkOutcome) addDiagnostic(code string) {
	if code == "" {
		return
	}
	for _, existing := range o.Diagnostics {
		if existing == code {
			return
		}
	}
	o.Diagnostics = append(o.Diagnostics, code)
}

func networkResourceStatusKnown(snapshot cluster.NetworkSnapshot, resource string) bool {
	count := 0
	for _, status := range snapshot.ReadStatus {
		if status.Resource == resource {
			count++
		}
	}
	return count == 1
}

func networkResourceComplete(snapshot cluster.NetworkSnapshot, resource string) bool {
	count := 0
	complete := false
	for _, status := range snapshot.ReadStatus {
		if status.Resource == resource {
			count++
			complete = status.Complete
		}
	}
	return count == 1 && complete
}

func validateNetworkPolicySemantics(out *NetworkOutcome, snapshot cluster.NetworkSnapshot) {
	for _, policy := range snapshot.Policies {
		for _, policyType := range effectivePolicyTypes(policy) {
			if policyType != "Ingress" && policyType != "Egress" {
				out.incomplete("NETWORKPOLICY_UNSUPPORTED_POLICY_TYPE")
			}
		}
		if !selectorSupported(policy.PodSelector) {
			out.incomplete("NETWORKPOLICY_UNSUPPORTED_POD_SELECTOR")
		}
		for _, rule := range policy.Ingress {
			validateNetworkPeers(out, rule.From)
			validateNetworkPorts(out, rule.Ports)
		}
		for _, rule := range policy.Egress {
			validateNetworkPeers(out, rule.To)
			validateNetworkPorts(out, rule.Ports)
		}
	}
}

func validateNetworkPeers(out *NetworkOutcome, peers []cluster.NetworkPolicyPeer) {
	for _, peer := range peers {
		if peer.IPBlock != nil {
			block := *peer.IPBlock
			prefix, err := netip.ParsePrefix(block.CIDR)
			if err != nil {
				out.incomplete("NETWORKPOLICY_INVALID_IPBLOCK")
				continue
			}
			for _, exception := range block.Except {
				except, parseErr := netip.ParsePrefix(exception)
				if parseErr != nil || except.Addr().Is4() != prefix.Addr().Is4() || !prefix.Contains(except.Addr()) || except.Bits() < prefix.Bits() {
					out.incomplete("NETWORKPOLICY_INVALID_IPBLOCK_EXCEPT")
				}
			}
			out.addDiagnostic("NETWORKPOLICY_IPBLOCK_REACHABILITY_UNVERIFIED")
			if peer.PodSelector != nil || peer.NamespaceSelector != nil {
				out.incomplete("NETWORKPOLICY_UNSUPPORTED_PEER_COMBINATION")
			}
			continue
		}
		if peer.PodSelector == nil && peer.NamespaceSelector == nil {
			out.incomplete("NETWORKPOLICY_INVALID_PEER")
		}
		if peer.PodSelector != nil && !selectorSupported(*peer.PodSelector) {
			out.incomplete("NETWORKPOLICY_UNSUPPORTED_PEER_POD_SELECTOR")
		}
		if peer.NamespaceSelector != nil && !selectorSupported(*peer.NamespaceSelector) {
			out.incomplete("NETWORKPOLICY_UNSUPPORTED_NAMESPACE_SELECTOR")
		}
	}
}

func validateNetworkPorts(out *NetworkOutcome, ports []cluster.NetworkPolicyPort) {
	for _, port := range ports {
		protocol := defaultNetworkProtocol(port.Protocol)
		if protocol != "TCP" && protocol != "UDP" && protocol != "SCTP" {
			out.incomplete("NETWORKPOLICY_UNSUPPORTED_PROTOCOL")
		}
		if port.Port != nil && *port.Port <= 0 {
			out.incomplete("NETWORKPOLICY_INVALID_PORT")
		}
		if port.EndPort != nil && (port.Port == nil || *port.EndPort < *port.Port) {
			out.incomplete("NETWORKPOLICY_INVALID_END_PORT")
		}
	}
}

func validateNetworkNamedPorts(out *NetworkOutcome, snapshot cluster.NetworkSnapshot, workloadPods []cluster.NetworkPodSnapshot) {
	for _, policy := range snapshot.Policies {
		for _, target := range workloadPods {
			if !policySelectsPod(policy, target) {
				continue
			}
			if hasPolicyType(policy, "Ingress") {
				for _, rule := range policy.Ingress {
					for _, port := range rule.Ports {
						if port.PortName != "" && !declaresNetworkPort(target, port.PortName, port.Protocol) {
							out.incomplete("NETWORKPOLICY_NAMED_PORT_UNRESOLVED")
						}
					}
				}
			}
			if hasPolicyType(policy, "Egress") {
				for _, rule := range policy.Egress {
					for _, port := range rule.Ports {
						if port.PortName == "" {
							continue
						}
						peers := 0
						for _, pod := range snapshot.Pods {
							peerMatches := len(rule.To) == 0
							for _, peer := range rule.To {
								if networkPeerMatches(snapshot, peer, pod, policy.Namespace) {
									peerMatches = true
									break
								}
							}
							if !peerMatches {
								continue
							}
							peers++
							if !declaresNetworkPort(pod, port.PortName, port.Protocol) {
								out.incomplete("NETWORKPOLICY_NAMED_PORT_UNRESOLVED")
							}
						}
						if peers == 0 && !networkResourceComplete(snapshot, "pods") {
							out.incomplete("NETWORKPOLICY_NAMED_PORT_PEERS_UNAVAILABLE")
						}
					}
				}
			}
		}
	}
	if !networkResourceComplete(snapshot, "pods") {
		for _, policy := range snapshot.Policies {
			for _, rule := range policy.Egress {
				for _, port := range rule.Ports {
					if port.PortName != "" {
						out.incomplete("NETWORKPOLICY_NAMED_PORT_PEERS_UNAVAILABLE")
					}
				}
			}
		}
	}
}

func declaresNetworkPort(pod cluster.NetworkPodSnapshot, name, protocol string) bool {
	_, ok := resolveNetworkContainerPort(pod, name, protocol)
	return ok
}

func resolveNetworkContainerPort(pod cluster.NetworkPodSnapshot, name, protocol string) (int32, bool) {
	var resolved int32
	found := false
	for _, port := range pod.ContainerPorts {
		if port.Name == name && defaultNetworkProtocol(port.Protocol) == defaultNetworkProtocol(protocol) {
			if found && resolved != port.Port {
				return 0, false
			}
			resolved = port.Port
			found = true
		}
	}
	return resolved, found && resolved > 0
}

func selectorSupported(selector cluster.LabelSelectorSnapshot) bool {
	for _, requirement := range selector.MatchExpressions {
		switch requirement.Operator {
		case "In", "NotIn":
			if len(requirement.Values) == 0 {
				return false
			}
		case "Exists", "DoesNotExist":
			if len(requirement.Values) != 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func cloneNetworkSelector(selector cluster.LabelSelectorSnapshot) cluster.LabelSelectorSnapshot {
	labels := make(map[string]string, len(selector.MatchLabels))
	for key, value := range selector.MatchLabels {
		labels[key] = value
	}
	expressions := make([]cluster.LabelSelectorRequirementSnapshot, len(selector.MatchExpressions))
	for i, requirement := range selector.MatchExpressions {
		expressions[i] = requirement
		expressions[i].Values = append([]string(nil), requirement.Values...)
	}
	return cluster.LabelSelectorSnapshot{MatchLabels: labels, MatchExpressions: expressions}
}

func cloneNetworkPeers(peers []cluster.NetworkPolicyPeer) []cluster.NetworkPolicyPeer {
	out := make([]cluster.NetworkPolicyPeer, len(peers))
	for i, peer := range peers {
		if peer.PodSelector != nil {
			selector := cloneNetworkSelector(*peer.PodSelector)
			out[i].PodSelector = &selector
		}
		if peer.NamespaceSelector != nil {
			selector := cloneNetworkSelector(*peer.NamespaceSelector)
			out[i].NamespaceSelector = &selector
		}
		if peer.IPBlock != nil {
			block := *peer.IPBlock
			block.Except = append([]string(nil), peer.IPBlock.Except...)
			out[i].IPBlock = &block
		}
	}
	return out
}

func cloneNetworkPorts(ports []cluster.NetworkPolicyPort) []cluster.NetworkPolicyPort {
	out := make([]cluster.NetworkPolicyPort, len(ports))
	for i, port := range ports {
		out[i] = port
		if port.Port != nil {
			value := *port.Port
			out[i].Port = &value
		}
		if port.EndPort != nil {
			value := *port.EndPort
			out[i].EndPort = &value
		}
	}
	return out
}

func cloneNetworkIngressRules(rules []cluster.NetworkPolicyIngressRule) []cluster.NetworkPolicyIngressRule {
	out := make([]cluster.NetworkPolicyIngressRule, len(rules))
	for i, rule := range rules {
		out[i] = cluster.NetworkPolicyIngressRule{From: cloneNetworkPeers(rule.From), Ports: cloneNetworkPorts(rule.Ports)}
	}
	return out
}

func cloneNetworkEgressRules(rules []cluster.NetworkPolicyEgressRule) []cluster.NetworkPolicyEgressRule {
	out := make([]cluster.NetworkPolicyEgressRule, len(rules))
	for i, rule := range rules {
		out[i] = cluster.NetworkPolicyEgressRule{To: cloneNetworkPeers(rule.To), Ports: cloneNetworkPorts(rule.Ports)}
	}
	return out
}

func (o *NetworkOutcome) sortVersions() {
	sortVersions := func(values []domain.ResourceVersion) {
		sort.Slice(values, func(i, j int) bool { return values[i].Ref.LogicalKey() < values[j].Ref.LogicalKey() })
	}
	sortVersions(o.ResourceVersions)
	sortVersions(o.NetworkPolicies)
	sortVersions(o.Services)
	sortVersions(o.EndpointSlices)
	sortVersions(o.Namespaces)
}

func appendUniqueVersion(values []domain.ResourceVersion, version domain.ResourceVersion) []domain.ResourceVersion {
	if version.Ref == nil {
		return values
	}
	for _, old := range values {
		if old.Ref != nil && old.Ref.LogicalKey() == version.Ref.LogicalKey() {
			return values
		}
	}
	return append(values, version)
}

func ownedDeploymentPods(snapshot cluster.NetworkSnapshot, ref domain.WorkloadRef) ([]cluster.NetworkPodSnapshot, bool) {
	set := map[string]bool{}
	complete := true
	for _, rs := range snapshot.ReplicaSets {
		if rs.UID == "" {
			complete = false
			continue
		}
		for _, owner := range rs.OwnerRefs {
			if owner.Kind == "Deployment" && owner.UID == ref.UID && owner.Controller {
				set[rs.UID] = true
			}
		}
	}
	var out []cluster.NetworkPodSnapshot
	for _, pod := range snapshot.Pods {
		if pod.Namespace != ref.Namespace {
			continue
		}
		owned := false
		for _, owner := range pod.OwnerRefs {
			if owner.Kind == "ReplicaSet" && set[owner.UID] && owner.Controller {
				owned = true
			}
		}
		if owned {
			out = append(out, pod)
		}
	}
	return out, complete
}

func serviceSelectsTemplate(service cluster.NetworkServiceSnapshot, labels map[string]string) bool {
	if len(service.Selector) == 0 {
		return false
	}
	for key, value := range service.Selector {
		if labels[key] != value {
			return false
		}
	}
	return true
}

func assessService(snapshot cluster.NetworkSnapshot, service cluster.NetworkServiceSnapshot, targetPods []cluster.NetworkPodSnapshot) ServiceExposure {
	out := ServiceExposure{ServiceName: service.Name, Namespace: service.Namespace, Type: service.Type, ExposureClass: exposureClass(service), ExternalAddressSet: len(service.LoadBalancerIPs) > 0 || len(service.ExternalIPs) > 0,
		SelectorMatchesTemplate: labelsMatch(service.Selector, snapshot.Workload.TemplateLabels), EndpointSlices: []string{}, IngressState: NetworkUnknown, IngressReasons: []string{}, Ports: []PortAssessment{}}
	selectedPods := map[string]cluster.NetworkPodSnapshot{}
	for _, pod := range targetPods {
		if labelsMatch(service.Selector, pod.Labels) {
			selectedPods[pod.UID] = pod
		}
	}
	// EndpointSlice targetRefs provide a direct, versioned association even
	// for Services without selectors or with selector drift. Keep the selector
	// comparison as its own diagnostic; do not discard an explicit endpoint.
	workloadPodsByUID := make(map[string]cluster.NetworkPodSnapshot, len(targetPods))
	for _, pod := range targetPods {
		workloadPodsByUID[pod.UID] = pod
	}
	for _, slice := range snapshot.EndpointSlices {
		if slice.Namespace != service.Namespace || slice.ServiceName != service.Name {
			continue
		}
		for _, endpoint := range slice.Endpoints {
			if endpoint.TargetKind != "Pod" || endpoint.TargetUID == "" {
				continue
			}
			if pod, ok := workloadPodsByUID[endpoint.TargetUID]; ok {
				selectedPods[pod.UID] = pod
			}
		}
	}
	sliceNames := map[string]bool{}
	for _, slice := range snapshot.EndpointSlices {
		if slice.Namespace != service.Namespace || slice.ServiceName != service.Name {
			continue
		}
		relevant := false
		for _, endpoint := range slice.Endpoints {
			if endpoint.TargetKind == "Pod" && endpoint.TargetUID != "" && selectedPods[endpoint.TargetUID].UID != "" {
				relevant = true
			}
		}
		if relevant {
			sliceNames[slice.Name] = true
		}
	}
	for name := range sliceNames {
		out.EndpointSlices = append(out.EndpointSlices, name)
	}
	sort.Strings(out.EndpointSlices)
	portStates := []NetworkState{}
	verifiedEndpointUIDs := map[string]bool{}
	for _, svcPort := range service.Ports {
		port := PortAssessment{ServicePort: svcPort.Port, ServicePortName: svcPort.Name, Protocol: defaultNetworkProtocol(svcPort.Protocol), EndpointSliceCount: 0}
		matchedPorts := map[int32]bool{}
		protocolMismatch := false
		for _, slice := range snapshot.EndpointSlices {
			if slice.Namespace != service.Namespace || slice.ServiceName != service.Name {
				continue
			}
			matchingEndpoints := []cluster.NetworkEndpoint{}
			for _, endpoint := range slice.Endpoints {
				pod, ok := selectedPods[endpoint.TargetUID]
				if !ok || endpoint.TargetKind != "Pod" || (endpoint.Ready != nil && !*endpoint.Ready) {
					continue
				}
				if endpoint.Ready == nil {
					port.Diagnostic = "ENDPOINT_READINESS_UNKNOWN"
					continue
				}
				if endpoint.TargetName != "" && endpoint.TargetName != pod.Name {
					continue
				}
				matchingEndpoints = append(matchingEndpoints, endpoint)
			}
			if len(matchingEndpoints) == 0 {
				continue
			}
			for _, endpointPort := range slice.Ports {
				if svcPort.Name != endpointPort.Name {
					continue
				}
				if endpointPort.Protocol != "" && defaultNetworkProtocol(endpointPort.Protocol) != port.Protocol {
					protocolMismatch = true
					continue
				}
				expected := resolveServiceTargetPort(svcPort, matchingEndpoints, selectedPods)
				if expected == 0 {
					port.Diagnostic = "TARGET_PORT_UNRESOLVED"
					continue
				}
				if endpointPort.Port == nil || *endpointPort.Port != expected {
					port.Diagnostic = "ENDPOINTSLICE_PORT_MISMATCH"
					continue
				}
				matchedPorts[expected] = true
				port.EndpointSliceCount++
				for _, endpoint := range matchingEndpoints {
					verifiedEndpointUIDs[endpoint.TargetUID] = true
				}
			}
		}
		if len(matchedPorts) == 0 && port.Diagnostic == "" && protocolMismatch {
			port.Diagnostic = "ENDPOINTSLICE_PROTOCOL_MISMATCH"
		}
		for actual := range matchedPorts {
			port.EndpointPort = actual
			port.TargetPort = actual
		}
		if port.Diagnostic != "" {
			out.IngressReasons = append(out.IngressReasons, port.Diagnostic)
			portStates = append(portStates, NetworkUnknown)
		} else if port.EndpointSliceCount == 0 {
			port.Diagnostic = "ENDPOINTSLICE_PORT_UNVERIFIED"
			portStates = append(portStates, NetworkUnknown)
		} else {
			states := []NetworkState{}
			for _, slice := range snapshot.EndpointSlices {
				if slice.Namespace != service.Namespace || slice.ServiceName != service.Name {
					continue
				}
				for _, endpoint := range slice.Endpoints {
					pod, ok := selectedPods[endpoint.TargetUID]
					if !ok || endpoint.TargetKind != "Pod" || endpoint.Ready == nil || !*endpoint.Ready {
						continue
					}
					states = append(states, evaluateExternalIngress(snapshot, pod, port.Protocol, port.EndpointPort))
				}
			}
			portStates = append(portStates, aggregateStates(states))
		}
		out.Ports = append(out.Ports, port)
	}
	out.EndpointCount = len(verifiedEndpointUIDs)
	if len(portStates) == 0 {
		out.IngressReasons = append(out.IngressReasons, "NO_VERIFIABLE_SERVICE_ENDPOINT_PORTS")
		out.IngressState = NetworkUnknown
	} else {
		out.IngressState = aggregateStates(portStates)
	}
	if len(selectedPods) == 0 {
		out.IngressReasons = append(out.IngressReasons, "SERVICE_SELECTOR_HAS_NO_VERIFIED_DEPLOYMENT_PODS")
	}
	sort.Strings(out.IngressReasons)
	return out
}

func exposureClass(service cluster.NetworkServiceSnapshot) string {
	if len(service.ExternalIPs) > 0 {
		return "EXTERNAL_IPS_CONFIGURED"
	}
	switch service.Type {
	case "ClusterIP":
		return "CLUSTER_INTERNAL"
	case "NodePort":
		return "NODEPORT_CONFIGURED"
	case "LoadBalancer":
		if len(service.LoadBalancerIPs) > 0 {
			return "LOADBALANCER_ADDRESS_ASSIGNED"
		}
		return "LOADBALANCER_CONFIGURED"
	case "ExternalName":
		return "EXTERNAL_NAME_CONFIGURED"
	default:
		return "UNKNOWN_SERVICE_TYPE"
	}
}

func serviceEndpointCoverageUnknown(service ServiceExposure) bool {
	if len(service.Ports) == 0 {
		return true
	}
	for _, port := range service.Ports {
		if port.Diagnostic != "" {
			return true
		}
	}
	return false
}

func isExternalExposure(service ServiceExposure) bool {
	switch service.ExposureClass {
	case "EXTERNAL_IPS_CONFIGURED", "NODEPORT_CONFIGURED", "LOADBALANCER_ADDRESS_ASSIGNED", "LOADBALANCER_CONFIGURED":
		return true
	default:
		return false
	}
}

func resolveServiceTargetPort(servicePort cluster.NetworkServicePort, endpoints []cluster.NetworkEndpoint, pods map[string]cluster.NetworkPodSnapshot) int32 {
	if servicePort.TargetPortName == "" {
		if servicePort.TargetPort != 0 {
			return servicePort.TargetPort
		}
		return servicePort.Port
	}
	var found int32
	for _, endpoint := range endpoints {
		pod, ok := pods[endpoint.TargetUID]
		if !ok {
			continue
		}
		for _, port := range pod.ContainerPorts {
			if port.Name != servicePort.TargetPortName || defaultNetworkProtocol(port.Protocol) != defaultNetworkProtocol(servicePort.Protocol) {
				continue
			}
			if found != 0 && found != port.Port {
				return 0
			}
			found = port.Port
		}
	}
	return found
}

func effectivePolicyTypes(policy cluster.NetworkPolicySnapshot) []string {
	if len(policy.PolicyTypes) > 0 {
		return append([]string(nil), policy.PolicyTypes...)
	}
	types := []string{"Ingress"}
	if len(policy.Egress) > 0 {
		types = append(types, "Egress")
	}
	return types
}

func policySelectsPod(policy cluster.NetworkPolicySnapshot, pod cluster.NetworkPodSnapshot) bool {
	matches, known := policySelectsPodResult(policy, pod)
	return known && matches
}

func policySelectsPodResult(policy cluster.NetworkPolicySnapshot, pod cluster.NetworkPodSnapshot) (bool, bool) {
	if policy.Namespace != pod.Namespace {
		return false, true
	}
	matched, supported := selectorMatches(pod.Labels, policy.PodSelector)
	return matched, supported
}

func evaluateExternalIngress(snapshot cluster.NetworkSnapshot, target cluster.NetworkPodSnapshot, protocol string, port int32) NetworkState {
	if !networkResourceComplete(snapshot, "networkpolicies") || !networkResourceComplete(snapshot, "cilium_policies") || len(snapshot.CiliumPolicies) != 0 {
		return NetworkUnknown
	}
	selected := make([]cluster.NetworkPolicySnapshot, 0)
	selectionUnknown := false
	for _, policy := range snapshot.Policies {
		matches, known := policySelectsPodResult(policy, target)
		if !known {
			selectionUnknown = true
			continue
		}
		if matches {
			direction, typeKnown := policyTypeApplies(policy, "Ingress")
			if !typeKnown {
				selectionUnknown = true
			} else if direction {
				selected = append(selected, policy)
			}
		}
	}
	if len(selected) == 0 {
		if selectionUnknown {
			return NetworkUnknown
		}
		return NetworkAllowed
	}
	unknown := false
	for _, policy := range selected {
		for _, rule := range policy.Ingress {
			if !networkPolicyPortsMatch(rule.Ports, protocol, port, target) {
				if networkPolicyPortsUnknown(rule.Ports, protocol, port, target) {
					unknown = true
				}
				continue
			}
			if len(rule.From) == 0 {
				return NetworkAllowed
			}
			for _, peer := range rule.From {
				if peer.IPBlock != nil {
					// The source address and upstream NAT behavior are unknown. An
					// IPBlock can permit some external source, but not prove this route.
					unknown = true
				}
				// Namespace/pod selectors describe in-cluster peers, not an
				// arbitrary external client.
			}
		}
	}
	if selectionUnknown {
		unknown = true
	}
	if unknown {
		return NetworkUnknown
	}
	return NetworkBlocked
}

// EvaluatePodToPod applies NetworkPolicy isolation independently on both ends.
// ALLOWED means the selected L3/L4 policy rules permit this tuple; it does not
// prove routing, application authorization, traffic observation or compromise.
func EvaluatePodToPod(snapshot cluster.NetworkSnapshot, source, target cluster.NetworkPodSnapshot, protocol string, port int32) NetworkState {
	egress := evaluatePodDirection(snapshot, source, target, "Egress", protocol, port)
	ingress := evaluatePodDirection(snapshot, target, source, "Ingress", protocol, port)
	if egress == NetworkBlocked || ingress == NetworkBlocked {
		return NetworkBlocked
	}
	if egress == NetworkUnknown || ingress == NetworkUnknown {
		return NetworkUnknown
	}
	if egress == NetworkPartiallyBlocked || ingress == NetworkPartiallyBlocked {
		return NetworkPartiallyBlocked
	}
	return NetworkAllowed
}

func evaluatePodDirection(snapshot cluster.NetworkSnapshot, policyTarget, peer cluster.NetworkPodSnapshot, direction, protocol string, port int32) NetworkState {
	if !networkResourceComplete(snapshot, "networkpolicies") || !networkResourceComplete(snapshot, "cilium_policies") || len(snapshot.CiliumPolicies) != 0 {
		return NetworkUnknown
	}
	selected := []cluster.NetworkPolicySnapshot{}
	selectionUnknown := false
	for _, policy := range snapshot.Policies {
		matches, known := policySelectsPodResult(policy, policyTarget)
		if !known {
			selectionUnknown = true
			continue
		}
		if matches {
			directionApplies, typeKnown := policyTypeApplies(policy, direction)
			if !typeKnown {
				selectionUnknown = true
			} else if directionApplies {
				selected = append(selected, policy)
			}
		}
	}
	if len(selected) == 0 {
		if selectionUnknown {
			return NetworkUnknown
		}
		return NetworkAllowed
	}
	unknown := false
	for _, policy := range selected {
		if direction == "Ingress" {
			for _, rule := range policy.Ingress {
				matches, known := policyIngressMatchResult(snapshot, rule, peer, policy.Namespace, protocol, port, policyTarget)
				if matches {
					return NetworkAllowed
				} else if !known {
					unknown = true
				}
			}
		} else {
			for _, rule := range policy.Egress {
				matches, known := policyEgressMatchResult(snapshot, rule, peer, policy.Namespace, protocol, port, policyTarget)
				if matches {
					return NetworkAllowed
				} else if !known {
					unknown = true
				}
			}
		}
	}
	if selectionUnknown {
		unknown = true
	}
	if unknown {
		return NetworkUnknown
	}
	return NetworkBlocked
}

func hasPolicyType(policy cluster.NetworkPolicySnapshot, direction string) bool {
	applies, known := policyTypeApplies(policy, direction)
	return known && applies
}

func policyTypeApplies(policy cluster.NetworkPolicySnapshot, direction string) (bool, bool) {
	for _, typ := range effectivePolicyTypes(policy) {
		if typ != "Ingress" && typ != "Egress" {
			return false, false
		}
		if typ == direction {
			return true, true
		}
	}
	return false, true
}
func policyIngressMatches(snapshot cluster.NetworkSnapshot, rule cluster.NetworkPolicyIngressRule, source cluster.NetworkPodSnapshot, policyNamespace, protocol string, port int32, target cluster.NetworkPodSnapshot) bool {
	matches, _ := policyIngressMatchResult(snapshot, rule, source, policyNamespace, protocol, port, target)
	return matches
}
func policyIngressMatchResult(snapshot cluster.NetworkSnapshot, rule cluster.NetworkPolicyIngressRule, source cluster.NetworkPodSnapshot, policyNamespace, protocol string, port int32, target cluster.NetworkPodSnapshot) (bool, bool) {
	if !networkPolicyPortsMatch(rule.Ports, protocol, port, target) {
		return false, !networkPolicyPortsUnknown(rule.Ports, protocol, port, target)
	}
	if len(rule.From) == 0 {
		return true, true
	}
	unknown := false
	for _, peer := range rule.From {
		matches, known := networkPeerMatchResult(snapshot, peer, source, policyNamespace)
		if matches {
			return true, true
		}
		unknown = unknown || !known
	}
	return false, !unknown
}
func policyEgressMatches(snapshot cluster.NetworkSnapshot, rule cluster.NetworkPolicyEgressRule, target cluster.NetworkPodSnapshot, policyNamespace, protocol string, port int32, source cluster.NetworkPodSnapshot) bool {
	matches, _ := policyEgressMatchResult(snapshot, rule, target, policyNamespace, protocol, port, source)
	return matches
}
func policyEgressMatchResult(snapshot cluster.NetworkSnapshot, rule cluster.NetworkPolicyEgressRule, target cluster.NetworkPodSnapshot, policyNamespace, protocol string, port int32, source cluster.NetworkPodSnapshot) (bool, bool) {
	if !networkPolicyPortsMatch(rule.Ports, protocol, port, target) {
		return false, !networkPolicyPortsUnknown(rule.Ports, protocol, port, target)
	}
	if len(rule.To) == 0 {
		return true, true
	}
	unknown := false
	for _, peer := range rule.To {
		matches, known := networkPeerMatchResult(snapshot, peer, target, policyNamespace)
		if matches {
			return true, true
		}
		unknown = unknown || !known
	}
	return false, !unknown
}

func networkPeerMatches(snapshot cluster.NetworkSnapshot, peer cluster.NetworkPolicyPeer, pod cluster.NetworkPodSnapshot, policyNamespace string) bool {
	matches, known := networkPeerMatchResult(snapshot, peer, pod, policyNamespace)
	return known && matches
}

func networkPeerMatchResult(snapshot cluster.NetworkSnapshot, peer cluster.NetworkPolicyPeer, pod cluster.NetworkPodSnapshot, policyNamespace string) (bool, bool) {
	if peer.IPBlock != nil {
		// Kubernetes leaves IPBlock treatment for Pod-to-Pod traffic to the
		// CNI implementation; a Pod IP match alone cannot prove the flow.
		return false, false
	}
	if peer.PodSelector == nil && peer.NamespaceSelector == nil {
		return false, false
	}
	namespace := pod.Namespace
	if peer.NamespaceSelector != nil {
		var ns *cluster.NamespaceSnapshot
		if snapshot.Namespace != nil && snapshot.Namespace.Name == pod.Namespace {
			ns = snapshot.Namespace
		}
		for i := range snapshot.Namespaces {
			if ns == nil && snapshot.Namespaces[i].Name == pod.Namespace {
				ns = &snapshot.Namespaces[i]
				break
			}
		}
		if ns == nil {
			if !networkResourceComplete(snapshot, "namespaces") {
				return false, false
			}
			return false, true
		}
		matches, supported := selectorMatches(ns.Labels, *peer.NamespaceSelector)
		if !supported || !matches {
			return matches, supported
		}
	} else if namespace != policyNamespace {
		return false, true
	}
	if peer.PodSelector != nil {
		matches, supported := selectorMatches(pod.Labels, *peer.PodSelector)
		return matches, supported
	}
	return true, true
}

func networkPolicyPortsMatch(ports []cluster.NetworkPolicyPort, protocol string, port int32, target cluster.NetworkPodSnapshot) bool {
	if len(ports) == 0 {
		return true
	}
	for _, rule := range ports {
		if defaultNetworkProtocol(rule.Protocol) != defaultNetworkProtocol(protocol) {
			continue
		}
		if rule.PortName != "" {
			resolved, ok := resolveNetworkContainerPort(target, rule.PortName, protocol)
			if ok && resolved == port {
				return true
			}
			continue
		}
		if rule.Port == nil {
			return true
		}
		end := *rule.Port
		if rule.EndPort != nil {
			end = *rule.EndPort
		}
		if end < *rule.Port {
			continue
		}
		if port >= *rule.Port && port <= end {
			return true
		}
	}
	return false
}

func networkPolicyPortsUnknown(ports []cluster.NetworkPolicyPort, protocol string, port int32, target cluster.NetworkPodSnapshot) bool {
	for _, rule := range ports {
		if rule.PortName != "" {
			if defaultNetworkProtocol(rule.Protocol) != defaultNetworkProtocol(protocol) {
				continue
			}
			if _, ok := resolveNetworkContainerPort(target, rule.PortName, protocol); !ok {
				return true
			}
		}
	}
	return false
}

func ruleCouldBeUnknown(snapshot cluster.NetworkSnapshot, peers []cluster.NetworkPolicyPeer) bool {
	for _, peer := range peers {
		if peer.IPBlock != nil {
			return true
		}
		if peer.NamespaceSelector != nil && len(snapshot.Namespaces) == 0 {
			return true
		}
	}
	return false
}

func selectorMatches(labels map[string]string, selector cluster.LabelSelectorSnapshot) (bool, bool) {
	for key, value := range selector.MatchLabels {
		if labels[key] != value {
			return false, true
		}
	}
	for _, requirement := range selector.MatchExpressions {
		value, exists := labels[requirement.Key]
		switch requirement.Operator {
		case "In":
			if !exists || !containsValue(requirement.Values, value) {
				return false, true
			}
		case "NotIn":
			if exists && containsValue(requirement.Values, value) {
				return false, true
			}
		case "Exists":
			if !exists {
				return false, true
			}
		case "DoesNotExist":
			if exists {
				return false, true
			}
		default:
			return false, false
		}
	}
	return true, true
}

func labelsMatch(selector, labels map[string]string) bool {
	for key, value := range selector {
		if labels[key] != value {
			return false
		}
	}
	return len(selector) > 0
}
func containsValue(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
func defaultNetworkProtocol(protocol string) string {
	if protocol == "" {
		return "TCP"
	}
	return protocol
}

func ipBlockContains(block cluster.NetworkIPBlock, value string) bool {
	matches, known := ipBlockMatch(block, value)
	return known && matches
}

func ipBlockMatch(block cluster.NetworkIPBlock, value string) (bool, bool) {
	address, err := netip.ParseAddr(value)
	if err != nil {
		return false, false
	}
	cidr, err := netip.ParsePrefix(block.CIDR)
	if err != nil || cidr.Addr().Is4() != address.Is4() {
		return false, false
	}
	if !cidr.Contains(address) {
		return false, true
	}
	for _, exception := range block.Except {
		prefix, parseErr := netip.ParsePrefix(exception)
		if parseErr != nil || prefix.Addr().Is4() != cidr.Addr().Is4() || !cidr.Contains(prefix.Addr()) || prefix.Bits() < cidr.Bits() {
			return false, false
		}
		if prefix.Contains(address) {
			return false, true
		}
	}
	return true, true
}

func aggregateStates(states []NetworkState) NetworkState {
	if len(states) == 0 {
		return NetworkUnknown
	}
	allowed, blocked, unknown := false, false, false
	for _, state := range states {
		switch state {
		case NetworkAllowed:
			allowed = true
		case NetworkBlocked:
			blocked = true
		default:
			unknown = true
		}
	}
	if allowed && blocked {
		return NetworkPartiallyBlocked
	}
	if unknown {
		return NetworkUnknown
	}
	if allowed {
		return NetworkAllowed
	}
	return NetworkBlocked
}

func sensitiveRBACRisk(outcome *Outcome) (Risk, bool) {
	if outcome == nil {
		return Risk{}, false
	}
	for _, risk := range outcome.Risks {
		if risk.ID == "Q3.RBAC.SECRET_READ" || risk.ID == "Q3.RBAC.SERVICEACCOUNT_TOKEN" {
			return risk, true
		}
	}
	return Risk{}, false
}

func validNetworkRBACAssociation(ref domain.WorkloadRef, basis domain.AnalysisBasis, outcome Outcome) bool {
	sa := outcome.ServiceAccount
	version := outcome.ServiceAccountVersion
	if !sameWorkloadIdentity(ref, outcome.Workload) || sa.Name == "" || sa.Namespace != ref.Namespace || sa.UID == "" || sa.ResourceVersion == "" ||
		version.Ref == nil || version.Ref.Cluster != ref.Cluster || version.Ref.Namespace != ref.Namespace || version.Ref.Kind != "ServiceAccount" || version.Ref.APIVersion != "v1" || version.Ref.Name != sa.Name || version.Ref.UID != version.UID || version.UID != sa.UID || version.ResourceVersion != sa.ResourceVersion {
		return false
	}
	return basis.ServiceAccount == nil || sameResourceVersion(version, basis.ServiceAccount)
}

func buildPotentialPath(ref domain.WorkloadRef, service cluster.NetworkServiceSnapshot, exposure ServiceExposure, sa cluster.ServiceAccountSnapshot, risk Risk) PotentialPath {
	serviceKey := ref.Cluster + "/" + service.Namespace + "/Service/" + service.Name
	workloadKey := ref.LogicalKey()
	saKey := ref.Cluster + "/" + sa.Namespace + "/ServiceAccount/" + sa.Name
	return PotentialPath{AssertionLevel: string(domain.AssertionPotential), Reachability: NetworkUnknown, SensitiveRule: risk.ID,
		Nodes:       []PathNode{{ID: "external", Kind: "EXTERNAL_SOURCE", Name: "external source"}, {ID: "service", Kind: "Service", Name: service.Name, Namespace: service.Namespace, LogicalKey: serviceKey}, {ID: "workload", Kind: "Deployment", Name: ref.Name, Namespace: ref.Namespace, LogicalKey: workloadKey}, {ID: "service-account", Kind: "ServiceAccount", Name: sa.Name, Namespace: sa.Namespace, LogicalKey: saKey}, {ID: "rbac-capability", Kind: "RBAC_CAPABILITY", Name: risk.ID, Namespace: risk.Permission.Namespace}},
		Edges:       []PathEdge{{From: "external", To: "service", Relation: "POTENTIAL_EXTERNAL_ENTRY", State: NetworkUnknown, Assertion: string(domain.AssertionPotential), Reason: "外部路由未由 Kubernetes API 对象证明。"}, {From: "service", To: "workload", Relation: "SELECTS_AND_RESOLVES_TO", State: exposure.IngressState, Assertion: string(domain.AssertionPotential), Reason: fmt.Sprintf("Service selector 与 Pod/EndpointSlice 身份匹配；NetworkPolicy ingress=%s。", exposure.IngressState)}, {From: "workload", To: "service-account", Relation: "USES_SERVICE_ACCOUNT", State: NetworkAllowed, Assertion: string(domain.AssertionDerived), Reason: "ServiceAccount 来自当前 Workload PodTemplate。"}, {From: "service-account", To: "rbac-capability", Relation: "HAS_POTENTIAL_PERMISSION", State: NetworkAllowed, Assertion: string(domain.AssertionPotential), Reason: risk.Reason}},
		EvidenceIDs: []string{}, Unverified: []string{"外部路由与防火墙可达性", "实际 FORWARDED/DROPPED 流量（Hubble 未接入）", "目标 Workload 是否已失陷", "Secret/API 资源是否实际读取"}}
}

func appendUniqueString(values []string, value string) []string {
	for _, old := range values {
		if old == value {
			return values
		}
	}
	return append(values, value)
}

// SameNetworkReadBasis compares the bounded source versions that fed the
// static network result. It does not claim a Kubernetes-wide transaction or
// any runtime flow observation.
func SameNetworkReadBasis(a, b NetworkOutcome) bool {
	return sameWorkloadIdentity(a.Workload, b.Workload) && a.WorkloadGeneration == b.WorkloadGeneration && a.WorkloadResourceVersion == b.WorkloadResourceVersion && sameResourceVersions(a.ResourceVersions, b.ResourceVersions)
}

// SameNetworkReadCoverage compares successful/failed resource reads separately
// from resource versions, so losing RBAC visibility becomes UNKNOWN instead of
// looking like an empty-but-fresh resource list.
func SameNetworkReadCoverage(a, b NetworkOutcome) bool {
	if len(a.ReadStatus) != len(b.ReadStatus) {
		return false
	}
	left := make(map[string]cluster.NetworkResourceReadStatus, len(a.ReadStatus))
	for _, status := range a.ReadStatus {
		if _, exists := left[status.Resource]; exists {
			return false
		}
		left[status.Resource] = status
	}
	for _, status := range b.ReadStatus {
		previous, ok := left[status.Resource]
		if !ok || previous.Complete != status.Complete || previous.Code != status.Code {
			return false
		}
	}
	return true
}
