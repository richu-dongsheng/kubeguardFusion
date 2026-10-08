package domain

import "time"

// Finding is a structured security conclusion by an analyzer or rule (01 §5).
//
// A Finding is neither a raw log nor the final Unified Risk.
//
// The three identity levels must not be conflated:
//
//	rule_id        -> the rule definition
//	finding_id     -> this specific discovery instance
//	canonical_key  -> the cross-tool semantic de-duplication key
//
// Multiple sources hitting the same canonical_key must merge Evidence and raise
// Confidence instead of producing multiple risk scores (01 §5.3).
type Finding struct {
	SchemaVersion string `json:"schema_version"`

	FindingID string `json:"finding_id"`

	// Stage is Q1 / Q2 / Q3 / Q4.
	Stage FindingStage `json:"stage"`
	// Scope is ARTIFACT / WORKLOAD / NAMESPACE / CLUSTER / RUNTIME.
	Scope FindingScope `json:"scope"`

	// SubjectRef is the object judged by this finding.
	SubjectRef Subject `json:"subject_ref"`

	// RuleID is the platform's stable rule identifier.
	RuleID string `json:"rule_id"`
	// SourceRuleID preserves the external engine's own rule identifier.
	SourceRuleID string `json:"source_rule_id,omitempty"`
	// CanonicalKey is the cross-tool semantic de-duplication key.
	CanonicalKey string `json:"canonical_key"`

	// Category is the risk category.
	Category string `json:"category"`
	// Title is the short human title.
	Title string `json:"title"`
	// Description is the structured description.
	Description string `json:"description"`

	// Severity is the single-risk-condition severity (RiskLevel enum).
	Severity RiskLevel `json:"severity"`

	// EffectState is the risk-effect lifecycle state. It is NOT the assertion
	// level and NOT the control outcome.
	EffectState RiskEffectState `json:"effect_state"`
	// AssertionLevel is how strongly we believe this finding.
	AssertionLevel AssertionLevel `json:"assertion_level"`
	// Confidence is evidence strength, orthogonal to Severity.
	// A HIGH severity finding with LOW confidence is NOT downgraded to MEDIUM.
	Confidence Confidence `json:"confidence"`

	// EvidenceRefs must contain at least one reference.
	EvidenceRefs []EvidenceRef `json:"evidence_refs"`
	// ControlDecisionRefs records related control results. A DENY here does NOT
	// mean this finding was remediated (01 §6, 02 §12.1).
	ControlDecisionRefs []ControlDecisionRef `json:"control_decision_refs,omitempty"`

	// Fixable reports whether deterministic remediation exists.
	Fixable bool `json:"fixable"`
	// RemediationActionRefs are candidate or executed ResponseActions.
	RemediationActionRefs []ResponseActionRef `json:"remediation_action_refs,omitempty"`

	FirstSeenAt *time.Time `json:"first_seen_at,omitempty"`
	LastSeenAt  *time.Time `json:"last_seen_at,omitempty"`

	Producer        string `json:"producer"`
	ProducerVersion string `json:"producer_version"`
	AnalysisRunID   string `json:"analysis_run_id,omitempty"`

	// Attributes carries non-decisive tool-specific detail (01 §16 rule 7).
	// Key security fields must be explicitly modelled, not hidden here.
	Attributes map[string]any `json:"attributes,omitempty"`
}
