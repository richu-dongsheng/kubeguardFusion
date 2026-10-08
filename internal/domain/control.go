package domain

import "time"

// ControlDecision records whether a control mechanism allowed, denied, warned
// about or audited a subject action (01 §6).
//
// This object exists so that "the risk itself" and "did a control block it"
// are never conflated:
//
//	Finding(ACTIVE on artifact) + ControlDecision(DENY) = PREVENTED attempt
//
// but the underlying artifact risk is still ACTIVE, not REMEDIATED.
type ControlDecision struct {
	SchemaVersion string `json:"schema_version"`

	ControlDecisionID string `json:"control_decision_id"`

	// ControlType is CI_GATE / KYVERNO / PSA / NETWORK_POLICY / CILIUM /
	// RBAC_AUTHORIZATION / POLICY_GATEWAY / ...
	ControlType string `json:"control_type"`

	SubjectRef Subject `json:"subject_ref"`

	// Action is the action the control evaluated, e.g. "ADMIT_DEPLOYMENT",
	// "GET_SECRET", "CAN_REACH".
	Action string `json:"action"`
	// Outcome is the frozen control outcome enum.
	Outcome ControlOutcome `json:"outcome"`
	// EffectState is the contextual risk effect this control produced, e.g.
	// PREVENTED for a denied admission attempt. It is optional because a plain
	// ALLOW/WARN carries no risk-effect transition.
	EffectState RiskEffectState `json:"effect_state,omitempty"`

	// PolicyRef references the policy that produced the decision, if any.
	PolicyRef *K8sResourceRef `json:"policy_ref,omitempty"`
	// Reason explains the decision.
	Reason string `json:"reason"`

	EvidenceRefs []EvidenceRef `json:"evidence_refs"`

	ObservedAt *time.Time `json:"observed_at,omitempty"`

	Producer        string `json:"producer"`
	ProducerVersion string `json:"producer_version"`
	AnalysisRunID   string `json:"analysis_run_id,omitempty"`
}
