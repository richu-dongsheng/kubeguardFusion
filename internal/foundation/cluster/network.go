package cluster

import (
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

// The network snapshots below are a deliberately small, read-only projection
// of Kubernetes objects. They omit annotations, arbitrary metadata and all
// Secret data; Q3 needs only identity, labels, selectors, ports and policy rules.

type NetworkSnapshot struct {
	Workload       *NetworkWorkloadSnapshot       `json:"workload,omitempty"`
	Namespace      *NamespaceSnapshot             `json:"namespace,omitempty"`
	Namespaces     []NamespaceSnapshot            `json:"namespaces"`
	ReplicaSets    []ReplicaSetSnapshot           `json:"replicasets"`
	Pods           []NetworkPodSnapshot           `json:"pods"`
	Services       []NetworkServiceSnapshot       `json:"services"`
	EndpointSlices []NetworkEndpointSliceSnapshot `json:"endpoint_slices"`
	Policies       []NetworkPolicySnapshot        `json:"network_policies"`
	CiliumPolicies []CiliumPolicySnapshot         `json:"cilium_policies"`
	ReadStatus     []NetworkResourceReadStatus    `json:"read_status"`
}

type NetworkResourceReadStatus struct {
	Resource string `json:"resource"`
	Complete bool   `json:"complete"`
	Code     string `json:"code,omitempty"`
}

type NetworkWorkloadSnapshot struct {
	Ref             domainWorkloadRefAlias `json:"ref"`
	Generation      int64                  `json:"generation"`
	ResourceVersion string                 `json:"resource_version"`
	TemplateLabels  map[string]string      `json:"template_labels"`
	PodSelector     LabelSelectorSnapshot  `json:"pod_selector"`
	TemplatePorts   []NetworkContainerPort `json:"template_ports"`
}

// domainWorkloadRefAlias is an alias to keep this file's public snapshot shape
// explicit without introducing a second Workload identity type.
type domainWorkloadRefAlias = domain.WorkloadRef

type LabelSelectorSnapshot struct {
	MatchLabels      map[string]string                  `json:"match_labels,omitempty"`
	MatchExpressions []LabelSelectorRequirementSnapshot `json:"match_expressions,omitempty"`
}

type LabelSelectorRequirementSnapshot struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values,omitempty"`
}

type NetworkContainerPort struct {
	Name     string `json:"name,omitempty"`
	Port     int32  `json:"port"`
	Protocol string `json:"protocol"`
}

type NetworkPodSnapshot struct {
	Cluster         string                 `json:"cluster"`
	Namespace       string                 `json:"namespace"`
	Name            string                 `json:"name"`
	UID             string                 `json:"uid"`
	ResourceVersion string                 `json:"resource_version,omitempty"`
	Labels          map[string]string      `json:"labels,omitempty"`
	PodIP           string                 `json:"pod_ip,omitempty"`
	NodeName        string                 `json:"node_name,omitempty"`
	CreatedAt       time.Time              `json:"created_at,omitempty"`
	OwnerRefs       []OwnerRefSnapshot     `json:"owner_refs,omitempty"`
	ContainerPorts  []NetworkContainerPort `json:"container_ports,omitempty"`
}

type NetworkServiceSnapshot struct {
	Cluster         string               `json:"cluster"`
	Namespace       string               `json:"namespace"`
	Name            string               `json:"name"`
	UID             string               `json:"uid"`
	ResourceVersion string               `json:"resource_version,omitempty"`
	Type            string               `json:"type"`
	Selector        map[string]string    `json:"selector,omitempty"`
	ClusterIPs      []string             `json:"cluster_ips,omitempty"`
	ExternalIPs     []string             `json:"external_ips,omitempty"`
	LoadBalancerIPs []string             `json:"load_balancer_ips,omitempty"`
	Ports           []NetworkServicePort `json:"ports,omitempty"`
}

type NetworkServicePort struct {
	Name           string `json:"name,omitempty"`
	Protocol       string `json:"protocol"`
	Port           int32  `json:"port"`
	TargetPort     int32  `json:"target_port,omitempty"`
	TargetPortName string `json:"target_port_name,omitempty"`
	NodePort       int32  `json:"node_port,omitempty"`
}

type NetworkEndpointSliceSnapshot struct {
	Cluster         string                `json:"cluster"`
	Namespace       string                `json:"namespace"`
	Name            string                `json:"name"`
	UID             string                `json:"uid"`
	ResourceVersion string                `json:"resource_version,omitempty"`
	ServiceName     string                `json:"service_name,omitempty"`
	AddressType     string                `json:"address_type"`
	Ports           []NetworkEndpointPort `json:"ports,omitempty"`
	Endpoints       []NetworkEndpoint     `json:"endpoints,omitempty"`
}

type NetworkEndpointPort struct {
	Name     string `json:"name,omitempty"`
	Protocol string `json:"protocol"`
	Port     *int32 `json:"port,omitempty"`
}

type NetworkEndpoint struct {
	Addresses  []string `json:"addresses,omitempty"`
	TargetKind string   `json:"target_kind,omitempty"`
	TargetName string   `json:"target_name,omitempty"`
	TargetUID  string   `json:"target_uid,omitempty"`
	Ready      *bool    `json:"ready,omitempty"`
}

type NetworkPolicySnapshot struct {
	Cluster         string                     `json:"cluster"`
	Namespace       string                     `json:"namespace"`
	Name            string                     `json:"name"`
	UID             string                     `json:"uid"`
	ResourceVersion string                     `json:"resource_version,omitempty"`
	PodSelector     LabelSelectorSnapshot      `json:"pod_selector"`
	PolicyTypes     []string                   `json:"policy_types,omitempty"`
	Ingress         []NetworkPolicyIngressRule `json:"ingress,omitempty"`
	Egress          []NetworkPolicyEgressRule  `json:"egress,omitempty"`
}

type NetworkPolicyIngressRule struct {
	From  []NetworkPolicyPeer `json:"from,omitempty"`
	Ports []NetworkPolicyPort `json:"ports,omitempty"`
}

type NetworkPolicyEgressRule struct {
	To    []NetworkPolicyPeer `json:"to,omitempty"`
	Ports []NetworkPolicyPort `json:"ports,omitempty"`
}

type NetworkPolicyPeer struct {
	PodSelector       *LabelSelectorSnapshot `json:"pod_selector,omitempty"`
	NamespaceSelector *LabelSelectorSnapshot `json:"namespace_selector,omitempty"`
	IPBlock           *NetworkIPBlock        `json:"ip_block,omitempty"`
}

type NetworkIPBlock struct {
	CIDR   string   `json:"cidr"`
	Except []string `json:"except,omitempty"`
}

type NetworkPolicyPort struct {
	Protocol string `json:"protocol"`
	Port     *int32 `json:"port,omitempty"`
	PortName string `json:"port_name,omitempty"`
	EndPort  *int32 `json:"end_port,omitempty"`
}

type CiliumPolicySnapshot struct {
	Kind            string `json:"kind"`
	Namespace       string `json:"namespace,omitempty"`
	Name            string `json:"name"`
	UID             string `json:"uid,omitempty"`
	ResourceVersion string `json:"resource_version,omitempty"`
}
