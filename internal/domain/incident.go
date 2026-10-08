package domain

import "time"

// BehaviorCategory is the normalized runtime behavior taxonomy (01 §8.2).
type BehaviorCategory string

const (
	BehaviorProcessExecution    BehaviorCategory = "PROCESS_EXECUTION"
	BehaviorShellExecution      BehaviorCategory = "SHELL_EXECUTION"
	BehaviorCredentialAccess    BehaviorCategory = "CREDENTIAL_ACCESS"
	BehaviorSensitiveFileAccess BehaviorCategory = "SENSITIVE_FILE_ACCESS"
	BehaviorToolExecution       BehaviorCategory = "TOOL_EXECUTION"
	BehaviorNetworkConnection   BehaviorCategory = "NETWORK_CONNECTION"
	BehaviorPrivilegeActivity   BehaviorCategory = "PRIVILEGE_ACTIVITY"
)

// IsValid reports whether the BehaviorCategory is one of the frozen values.
func (v BehaviorCategory) IsValid() bool {
	return validateEnum("behavior_category", v,
		BehaviorProcessExecution, BehaviorShellExecution, BehaviorCredentialAccess,
		BehaviorSensitiveFileAccess, BehaviorToolExecution, BehaviorNetworkConnection,
		BehaviorPrivilegeActivity) == nil
}

// CorrelationReasonType is the explainable correlation reason type (01 §8.2).
type CorrelationReasonType string

const (
	CorrelationSameWorkload           CorrelationReasonType = "SAME_WORKLOAD"
	CorrelationSamePodUID             CorrelationReasonType = "SAME_POD_UID"
	CorrelationTimeProximity          CorrelationReasonType = "TIME_PROXIMITY"
	CorrelationBehaviorCategory       CorrelationReasonType = "BEHAVIOR_CATEGORY"
	CorrelationProcessLineage         CorrelationReasonType = "PROCESS_LINEAGE"
	CorrelationMultiSourceCorroborate CorrelationReasonType = "MULTI_SOURCE_CORROBORATION"
)

// CorrelationReason is a structured, explainable correlation reason (01 §8.2).
//
// Example:
//
//	{"type": "SAME_POD_UID", "detail": "..."}
//	{"type": "TIME_PROXIMITY", "detail": "63s"}
//	{"type": "MULTI_SOURCE_CORROBORATION", "detail": "Falco + Tetragon"}
type CorrelationReason struct {
	Type   CorrelationReasonType `json:"type"`
	Detail string                `json:"detail,omitempty"`
}

// RuntimeIncident is Q4's high-level security event after de-duplicating,
// correlating and classifying runtime records for one Workload (01 §8).
//
// It is NOT an alias for a raw Falco alert, and it owns Runtime Threat Severity
// only — never Unified Risk (02 §4, agent.md §9).
type RuntimeIncident struct {
	SchemaVersion string `json:"schema_version"`

	IncidentID string `json:"incident_id"`

	WorkloadRef WorkloadRef `json:"workload_ref"`

	// IncidentType classifies the incident pattern.
	IncidentType string `json:"incident_type"`
	Title        string `json:"title"`

	// RuntimeThreatSeverity is Q4's severity verdict. It must never be used as
	// the Unified Risk.
	RuntimeThreatSeverity RiskLevel `json:"runtime_threat_severity"`
	// IncidentState is the Q4 incident lifecycle.
	IncidentState IncidentState `json:"incident_state"`
	// Confidence is evidence strength, orthogonal to severity.
	Confidence Confidence `json:"confidence"`

	StartAt time.Time  `json:"start_at"`
	EndAt   *time.Time `json:"end_at,omitempty"`

	BehaviorCategories []BehaviorCategory  `json:"behavior_categories"`
	EvidenceRefs       []EvidenceRef       `json:"evidence_refs"`
	CorrelationReasons []CorrelationReason `json:"correlation_reasons"`

	// MitreTactics is a light optional mapping; this is not a full ATT&CK platform.
	MitreTactics []string `json:"mitre_tactics,omitempty"`

	ResponseActionRefs []ResponseActionRef `json:"response_action_refs,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	Producer        string `json:"producer"`
	ProducerVersion string `json:"producer_version"`
	AnalysisRunID   string `json:"analysis_run_id,omitempty"`
}
