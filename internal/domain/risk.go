package domain

import "time"

// StageRisk is the per-stage risk contribution computed by Q5's Risk Engine.
// Severity-first with capped accumulation: many LOW findings must not add up to
// a single CRITICAL finding (00 §10.5).
type StageRisk struct {
	// Stage is Q1 / Q2 / Q3 / Q4.
	Stage FindingStage `json:"stage"`
	// RiskLevel is the stage's own risk verdict.
	RiskLevel RiskLevel `json:"risk_level"`
	// TopDriverRefs point at the findings/paths/incidents driving the level.
	TopDriverRefs []ObjectRef `json:"top_driver_refs"`
	// ActiveFindingCount counts findings that still affect current risk.
	ActiveFindingCount int `json:"active_finding_count"`
	// BlockedOrPreventedCount records controlling outcomes. These are excluded
	// from current residual risk but retained for control-effectiveness evidence
	// (02 §13).
	BlockedOrPreventedCount int `json:"blocked_or_prevented_count"`
	// Confidence is evidence strength for this stage.
	Confidence Confidence `json:"confidence"`
}

// AmplificationResult records one cross-stage amplification rule firing, so the
// Unified Risk can always explain why it was raised (01 §9.2, 00 §10.4).
//
// Example rule_id: RISK.AMP.RUNTIME_CREDENTIAL_PLUS_SENSITIVE_RBAC
type AmplificationResult struct {
	RuleID    string      `json:"rule_id"`
	InputRefs []ObjectRef `json:"input_refs"`
	FromLevel RiskLevel   `json:"from_level"`
	ToLevel   RiskLevel   `json:"to_level"`
	Reason    string      `json:"reason"`
}

// RiskDecision is the single authoritative output of the Q5 Deterministic
// Unified Risk Engine (01 §9). The Agent must never create or modify it.
//
// Unified Risk uses Max + Amplification, never a naive weighted average
// (agent.md §8.5, 00 §10.3).
type RiskDecision struct {
	SchemaVersion string `json:"schema_version"`

	RiskDecisionID string `json:"risk_decision_id"`

	WorkloadRef WorkloadRef `json:"workload_ref"`
	// SnapshotRef links the decision to the snapshot capturing its context.
	SnapshotRef *SnapshotRef `json:"snapshot_ref,omitempty"`

	// StageRisks are the per-stage contributions.
	StageRisks []StageRisk `json:"stage_risks"`
	// PostureRisk aggregates Q1-Q3 posture risk.
	PostureRisk RiskLevel `json:"posture_risk"`
	// RuntimeThreat carries the Q4 runtime threat input. Q5 does not recompute
	// Q4 severity; it consumes it.
	RuntimeThreat RiskLevel `json:"runtime_threat"`

	// UnifiedRiskLevel is the platform's authoritative security conclusion.
	UnifiedRiskLevel RiskLevel `json:"unified_risk_level"`
	// PriorityScore is for ordering only (0-100). It is not an attack
	// probability and must not be presented as a precise physical quantity.
	PriorityScore int `json:"priority_score"`
	// Confidence is evidence strength. It must NOT be multiplied into the risk
	// level: a severe threat is not downgraded because evidence is thinner.
	Confidence Confidence `json:"confidence"`

	// KeyDriverRefs are the top drivers behind the level.
	KeyDriverRefs []ObjectRef `json:"key_driver_refs"`
	// AmplificationResults explain every amplification that was applied.
	AmplificationResults []AmplificationResult `json:"amplification_results,omitempty"`
	// ExcludedFromCurrentRiskRefs explains why serious-looking results did NOT
	// raise current risk: PREVENTED / BLOCKED / REMEDIATED /
	// DUPLICATE_SEMANTIC_RISK / STALE_CONTEXT (01 §9.3).
	ExcludedFromCurrentRiskRefs []ExcludedRiskRef `json:"excluded_from_current_risk_refs,omitempty"`

	// DecisionState is the Q5 user-facing decision state.
	DecisionState DecisionState `json:"decision_state"`

	// EngineVersion / PolicyVersion / CalibrationVersion make the decision
	// reproducible and auditable.
	EngineVersion      string `json:"engine_version"`
	PolicyVersion      string `json:"policy_version"`
	CalibrationVersion string `json:"calibration_version"`

	CreatedAt     time.Time `json:"created_at"`
	AnalysisRunID string    `json:"analysis_run_id"`
}

// ExclusionReason explains why a result was excluded from current residual risk
// (01 §9.3).
type ExclusionReason string

const (
	ExclusionPrevented             ExclusionReason = "PREVENTED"
	ExclusionBlocked               ExclusionReason = "BLOCKED"
	ExclusionRemediated            ExclusionReason = "REMEDIATED"
	ExclusionDuplicateSemanticRisk ExclusionReason = "DUPLICATE_SEMANTIC_RISK"
	ExclusionStaleContext          ExclusionReason = "STALE_CONTEXT"
)

// IsValid reports whether the ExclusionReason is one of the frozen values.
func (v ExclusionReason) IsValid() bool {
	return validateEnum("exclusion_reason", v,
		ExclusionPrevented, ExclusionBlocked, ExclusionRemediated,
		ExclusionDuplicateSemanticRisk, ExclusionStaleContext) == nil
}

// ExcludedRiskRef records one serious result that was deliberately NOT counted
// into the current residual risk, together with the reason. The reference
// points at the excluded canonical object.
type ExcludedRiskRef struct {
	Ref    ObjectRef       `json:"ref"`
	Reason ExclusionReason `json:"reason"`
	// Detail is an optional short human explanation. Never sensitive.
	Detail string `json:"detail,omitempty"`
}
