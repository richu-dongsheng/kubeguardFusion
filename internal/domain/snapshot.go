package domain

import "time"

// EvidenceSummary is the compact evidence digest stored inside a snapshot.
// A snapshot keeps references and summaries, not copies of all raw evidence
// (01 §11).
type EvidenceSummary struct {
	// EvidenceCount is the number of evidence records in scope.
	EvidenceCount int `json:"evidence_count"`
	// ByAssertionLevel counts evidence per assertion level.
	ByAssertionLevel map[string]int `json:"by_assertion_level,omitempty"`
	// BySource counts evidence per producing source.
	BySource map[string]int `json:"by_source,omitempty"`
	// Notes is an optional short human summary.
	Notes string `json:"notes,omitempty"`
}

// SecuritySnapshot fixes the security view at a point in time for Before/After,
// "why now?" and limited historical comparison (01 §11, 03 §24-§25).
//
// A historical snapshot represents a real past security view and is therefore
// NOT marked STALE. Only the profile's current_snapshot_ref decides what is
// "current".
type SecuritySnapshot struct {
	SchemaVersion string `json:"schema_version"`

	SnapshotID string `json:"snapshot_id"`

	WorkloadRef WorkloadRef `json:"workload_ref"`

	// CapturedAt is when this view was frozen (03 §1).
	CapturedAt time.Time `json:"captured_at"`

	// WorkloadGeneration / WorkloadUID pin which live instance was captured.
	WorkloadGeneration int64  `json:"workload_generation,omitempty"`
	WorkloadUID        string `json:"workload_uid,omitempty"`

	// StageResultRefs reference the stage outputs included in this view.
	StageResultRefs []ObjectRef `json:"stage_result_refs"`
	// ActiveIncidentRefs are incidents active at capture time.
	ActiveIncidentRefs []IncidentRef `json:"active_incident_refs,omitempty"`

	// RiskDecisionRef references the authoritative decision for this view.
	RiskDecisionRef RiskDecisionRef `json:"risk_decision_ref"`

	ResponseActionRefs []ResponseActionRef `json:"response_action_refs,omitempty"`

	EvidenceSummary EvidenceSummary `json:"evidence_summary"`

	AnalysisRunID string `json:"analysis_run_id"`
}
