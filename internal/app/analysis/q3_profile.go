package analysis

import (
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

// Q3ScanProfile is a read-only view over the independently persisted Q3
// identity/RBAC and network sub-results. It is a
// transport DTO: it does not add a canonical risk or stage state model.
type Q3ScanProfile struct {
	AnalysisRunID                 string                    `json:"analysis_run_id"`
	AnalyzerVersion               string                    `json:"analyzer_version"`
	ArtifactSchemaVersion         string                    `json:"artifact_schema_version"`
	WorkloadUID                   string                    `json:"workload_uid"`
	WorkloadGeneration            int64                     `json:"workload_generation"`
	WorkloadResourceVersion       string                    `json:"workload_resource_version"`
	ServiceAccountName            string                    `json:"service_account_name"`
	ServiceAccountNamespace       string                    `json:"service_account_namespace"`
	ServiceAccountUID             string                    `json:"service_account_uid"`
	ServiceAccountResourceVersion string                    `json:"service_account_resource_version"`
	CompleteCoverage              bool                      `json:"complete_coverage"`
	RBACCompleteCoverage          bool                      `json:"rbac_complete_coverage"`
	EffectivePermissionCount      int                       `json:"effective_permission_count"`
	EvidenceID                    string                    `json:"evidence_id"`
	EvidenceSummary               string                    `json:"evidence_summary"`
	Diagnostics                   []string                  `json:"diagnostics"`
	Permissions                   []Q3PermissionProfile     `json:"effective_permissions"`
	Findings                      []Q3FindingProfile        `json:"findings"`
	Network                       *Q3NetworkProfile         `json:"network,omitempty"`
	NetworkFindings               []Q3NetworkFindingProfile `json:"network_findings"`
}

type Q3NetworkProfile struct {
	CompleteCoverage      bool                    `json:"complete_coverage"`
	EvidenceID            string                  `json:"evidence_id"`
	EvidenceSummary       string                  `json:"evidence_summary"`
	ArtifactSchemaVersion string                  `json:"artifact_schema_version"`
	HubbleObserved        bool                    `json:"hubble_observed"`
	Hubble                *Q3HubbleCaptureProfile `json:"hubble,omitempty"`
	CiliumPolicyCount     int                     `json:"cilium_policy_count"`
	Diagnostics           []string                `json:"diagnostics"`
	ReadStatus            []Q3NetworkReadStatus   `json:"read_status"`
	Services              []Q3NetworkService      `json:"services"`
	Policies              []Q3NetworkPolicy       `json:"policies"`
	PotentialPaths        []Q3PotentialPath       `json:"potential_paths"`
}

// These Hubble DTOs are a read-only Profile projection; canonical normalized
// collection types remain owned by Q3 to avoid an App <-> Q3 import cycle.
type Q3HubbleCaptureProfile struct {
	Status            string                `json:"status"`
	WindowStart       time.Time             `json:"window_start,omitempty,omitzero"`
	WindowEnd         time.Time             `json:"window_end,omitempty,omitzero"`
	CollectedAt       time.Time             `json:"collected_at,omitempty,omitzero"`
	RequestedLimit    int                   `json:"requested_limit,omitempty"`
	ReceivedCount     int                   `json:"received_count"`
	FlowCount         int                   `json:"flow_count"`
	DeduplicatedCount int                   `json:"deduplicated_count"`
	OutOfScopeCount   int                   `json:"out_of_scope_count"`
	LostEvents        uint64                `json:"lost_events"`
	Truncated         bool                  `json:"truncated"`
	Nodes             []Q3HubbleNodeProfile `json:"nodes"`
	TargetPods        []Q3HubblePodProfile  `json:"target_pods"`
	Flows             []Q3HubbleFlowProfile `json:"flows"`
	DiagnosticCodes   []string              `json:"diagnostic_codes"`
	EvidenceID        string                `json:"evidence_id,omitempty"`
}

type Q3HubbleNodeProfile struct {
	NodeName string `json:"node_name"`
	Status   string `json:"status"`
	Code     string `json:"code,omitempty"`
}

type Q3HubblePodProfile struct {
	Namespace string    `json:"namespace"`
	PodName   string    `json:"pod_name"`
	PodUID    string    `json:"pod_uid"`
	PodIP     string    `json:"pod_ip"`
	CreatedAt time.Time `json:"created_at"`
}

type Q3HubbleFlowProfile struct {
	FlowID        string                  `json:"flow_id"`
	UUID          string                  `json:"uuid,omitempty"`
	ObservedAt    time.Time               `json:"observed_at,omitempty,omitzero"`
	NodeName      string                  `json:"node_name,omitempty"`
	Source        Q3HubbleEndpointProfile `json:"source"`
	Destination   Q3HubbleEndpointProfile `json:"destination"`
	Protocol      string                  `json:"protocol,omitempty"`
	Verdict       string                  `json:"verdict"`
	DropReason    string                  `json:"drop_reason,omitempty"`
	TargetPodUIDs []string                `json:"target_pod_uids,omitempty"`
}

type Q3HubbleEndpointProfile struct {
	IP          string  `json:"ip,omitempty"`
	Namespace   string  `json:"namespace,omitempty"`
	PodName     string  `json:"pod_name,omitempty"`
	NodeName    string  `json:"node_name,omitempty"`
	Port        *uint32 `json:"port,omitempty"`
	WorkloadUID string  `json:"workload_uid,omitempty"`
	Assignment  string  `json:"assignment"`
}

type Q3NetworkReadStatus struct {
	Resource string `json:"resource"`
	Complete bool   `json:"complete"`
	Code     string `json:"code,omitempty"`
}

type Q3NetworkService struct {
	ServiceName             string                    `json:"service_name"`
	Namespace               string                    `json:"namespace"`
	Type                    string                    `json:"type"`
	ExposureClass           string                    `json:"exposure_class"`
	ExternalAddressSet      bool                      `json:"external_address_set"`
	SelectorMatchesTemplate bool                      `json:"selector_matches_template"`
	EndpointCount           int                       `json:"endpoint_count"`
	EndpointSlices          []string                  `json:"endpoint_slices"`
	IngressState            string                    `json:"ingress_policy_state"`
	IngressReasons          []string                  `json:"ingress_reasons"`
	Ports                   []Q3NetworkPortAssessment `json:"ports"`
}

type Q3NetworkPortAssessment struct {
	ServicePort        int32  `json:"service_port"`
	ServicePortName    string `json:"service_port_name,omitempty"`
	Protocol           string `json:"protocol"`
	TargetPort         int32  `json:"target_port,omitempty"`
	EndpointPort       int32  `json:"endpoint_port,omitempty"`
	EndpointSliceCount int    `json:"endpoint_slice_count"`
	Diagnostic         string `json:"diagnostic,omitempty"`
}

type Q3NetworkPolicy struct {
	Name             string   `json:"name"`
	Namespace        string   `json:"namespace"`
	UID              string   `json:"uid,omitempty"`
	ResourceVersion  string   `json:"resource_version,omitempty"`
	SelectedPodCount int      `json:"selected_pod_count"`
	PolicyTypes      []string `json:"policy_types"`
}

type Q3PotentialPath struct {
	PathID         string       `json:"path_id"`
	AssertionLevel string       `json:"assertion_level"`
	Reachability   string       `json:"reachability"`
	Nodes          []Q3PathNode `json:"nodes"`
	Edges          []Q3PathEdge `json:"edges"`
	EvidenceIDs    []string     `json:"evidence_ids,omitempty"`
	Unverified     []string     `json:"unverified"`
	SensitiveRule  string       `json:"sensitive_rule"`
}

type Q3PathNode struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Namespace  string `json:"namespace,omitempty"`
	LogicalKey string `json:"logical_key,omitempty"`
}
type Q3PathEdge struct {
	From        string   `json:"from"`
	To          string   `json:"to"`
	Relation    string   `json:"relation"`
	State       string   `json:"state"`
	Assertion   string   `json:"assertion"`
	Reason      string   `json:"reason"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
}

type Q3NetworkFindingProfile struct {
	FindingID      string                `json:"finding_id"`
	EvidenceID     string                `json:"evidence_id"`
	RuleID         string                `json:"rule_id"`
	Severity       domain.RiskLevel      `json:"severity"`
	Title          string                `json:"title"`
	Message        string                `json:"message"`
	AssertionLevel domain.AssertionLevel `json:"assertion_level"`
	ServiceName    string                `json:"service_name"`
}

type Q3PermissionProfile struct {
	APIGroups       []string `json:"api_groups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	Verbs           []string `json:"verbs,omitempty"`
	ResourceNames   []string `json:"resource_names,omitempty"`
	NonResourceURLs []string `json:"non_resource_urls,omitempty"`
	BindingKind     string   `json:"binding_kind"`
	Binding         string   `json:"binding"`
	Role            string   `json:"role"`
	Namespace       string   `json:"namespace,omitempty"`
}

type Q3FindingProfile struct {
	FindingID      string                `json:"finding_id"`
	EvidenceID     string                `json:"evidence_id"`
	RuleID         string                `json:"rule_id"`
	Severity       domain.RiskLevel      `json:"severity"`
	Title          string                `json:"title"`
	Message        string                `json:"message"`
	AssertionLevel domain.AssertionLevel `json:"assertion_level"`
	Permission     Q3PermissionProfile   `json:"permission"`
}
