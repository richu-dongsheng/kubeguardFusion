package domain

import "time"

// AttackPath expresses a deterministically derived Exposure Path, or a path
// upgraded to Verified Attack Path when additional evidence exists (01 §7).
//
// Reachability must never be reported as "compromise" (02 §7):
//
//	EXPOSURE_PATH   = potential exposure chain derived from deterministic
//	                  permission/network relations
//	VERIFIED_ATTACK_PATH = at least one key transition is backed by controlled
//	                  lab validation, runtime evidence, API evidence or network
//	                  evidence, satisfying the upgrade conditions of 02.
type AttackPath struct {
	SchemaVersion string `json:"schema_version"`

	AttackPathID string `json:"attack_path_id"`

	// PathKind is EXPOSURE_PATH / VERIFIED_ATTACK_PATH.
	PathKind AttackPathKind `json:"path_kind"`

	StartRef  Subject `json:"start_ref"`
	TargetRef Subject `json:"target_ref"`

	Nodes []PathNode `json:"nodes"`
	Edges []PathEdge `json:"edges"`

	// ReachabilityState is ALLOWED / BLOCKED / PARTIALLY_BLOCKED / UNKNOWN.
	// ALLOWED is not OBSERVED (02 §6).
	ReachabilityState ReachabilityState `json:"reachability_state"`
	// AssertionLevel records how strongly the path itself is believed.
	AssertionLevel AssertionLevel `json:"assertion_level"`
	// Confidence is evidence strength, orthogonal to severity.
	Confidence Confidence `json:"confidence"`

	// BlockingControlRefs are the controls that block part or all of the path.
	BlockingControlRefs []ControlDecisionRef `json:"blocking_control_refs,omitempty"`
	// EvidenceRefs support the path.
	EvidenceRefs []EvidenceRef `json:"evidence_refs"`

	// ResidualRisk reports whether an uncontrolled effective path still exists.
	ResidualRisk bool `json:"residual_risk"`

	CreatedAt time.Time `json:"created_at"`

	Producer        string `json:"producer"`
	ProducerVersion string `json:"producer_version"`
	AnalysisRunID   string `json:"analysis_run_id"`
}

// PathNodeRole classifies a node's position within a path.
type PathNodeRole string

const (
	PathNodeRoleStart        PathNodeRole = "START"
	PathNodeRoleIntermediate PathNodeRole = "INTERMEDIATE"
	PathNodeRoleTarget       PathNodeRole = "TARGET"
)

// PathNode is one node of an AttackPath (01 §7.2).
type PathNode struct {
	NodeID    string       `json:"node_id"`
	ObjectRef ObjectRef    `json:"object_ref"`
	Role      PathNodeRole `json:"role,omitempty"`
}

// PathEdge is one hop of an AttackPath (01 §7.2).
type PathEdge struct {
	EdgeID string `json:"edge_id"`

	FromRef ObjectRef `json:"from_ref"`
	ToRef   ObjectRef `json:"to_ref"`

	// RelationType is USES_SERVICE_ACCOUNT / CAN_API / CAN_REACH /
	// RESOLVES_TO / OBSERVED_FLOW / SUPPORTED_BY / BLOCKED_BY / ...
	RelationType string `json:"relation_type"`

	// RelationState is ALLOWED / BLOCKED / UNKNOWN.
	RelationState ReachabilityState `json:"relation_state"`
	// AssertionLevel records whether the relation is derived or observed.
	AssertionLevel AssertionLevel `json:"assertion_level"`

	EvidenceRefs        []EvidenceRef        `json:"evidence_refs,omitempty"`
	ControlDecisionRefs []ControlDecisionRef `json:"control_decision_refs,omitempty"`
}
