package domain

import "time"

// ActionType is the initial frozen action set (01 §10.3). The competition
// version deliberately keeps this list small.
type ActionType string

const (
	ActionGenerateReport                 ActionType = "GENERATE_REPORT"
	ActionAddReviewLabel                 ActionType = "ADD_REVIEW_LABEL"
	ActionGenerateManifestPatch          ActionType = "GENERATE_MANIFEST_PATCH"
	ActionApplyManifestPatch             ActionType = "APPLY_MANIFEST_PATCH"
	ActionGenerateRBACCandidate          ActionType = "GENERATE_RBAC_CANDIDATE"
	ActionGenerateNetworkPolicyCandidate ActionType = "GENERATE_NETWORKPOLICY_CANDIDATE"
	ActionQuarantineWorkload             ActionType = "QUARANTINE_WORKLOAD"
	ActionRollbackQuarantine             ActionType = "ROLLBACK_QUARANTINE"
)

// IsValid reports whether the ActionType is one of the frozen values.
func (v ActionType) IsValid() bool {
	return validateEnum("action_type", v,
		ActionGenerateReport, ActionAddReviewLabel, ActionGenerateManifestPatch,
		ActionApplyManifestPatch, ActionGenerateRBACCandidate,
		ActionGenerateNetworkPolicyCandidate, ActionQuarantineWorkload,
		ActionRollbackQuarantine) == nil
}

// RequestedBy records who proposed the action (01 §10.2).
type RequestedBy string

const (
	RequestedByUser   RequestedBy = "USER"
	RequestedByAgent  RequestedBy = "AGENT"
	RequestedBySystem RequestedBy = "SYSTEM"
)

// IsValid reports whether the RequestedBy value is one of the frozen values.
func (v RequestedBy) IsValid() bool {
	return validateEnum("requested_by", v, RequestedByUser, RequestedByAgent, RequestedBySystem) == nil
}

// AuthorizationMode records the authorization basis for an action (01 §10.2).
type AuthorizationMode string

const (
	AuthorizationNone         AuthorizationMode = "NONE"
	AuthorizationDelegated    AuthorizationMode = "DELEGATED"
	AuthorizationExplicit     AuthorizationMode = "EXPLICIT"
	AuthorizationEngineerOnly AuthorizationMode = "ENGINEER_ONLY"
)

// IsValid reports whether the AuthorizationMode is one of the frozen values.
func (v AuthorizationMode) IsValid() bool {
	return validateEnum("authorization_mode", v,
		AuthorizationNone, AuthorizationDelegated, AuthorizationExplicit,
		AuthorizationEngineerOnly) == nil
}

// ResponseActionPreview is the human-readable, pre-execution impact preview
// shown before any approval (00 §9.6, 04 §16).
type ResponseActionPreview struct {
	// Target is what the action will touch.
	Target string `json:"target"`
	// Impact describes the expected business/technical effect.
	Impact string `json:"impact"`
	// Rollback describes how the action can be undone.
	Rollback string `json:"rollback,omitempty"`
	// Diff holds a candidate patch diff when the action produces one.
	Diff string `json:"diff,omitempty"`
	// CreatedAt is the preview creation time, part of the TOCTOU
	// precondition_basis (03 §26).
	CreatedAt time.Time `json:"created_at"`
}

// ResponseActionResult records the executor outcome (01 §10.2).
//
// SUCCEEDED here means the executor returned success. It does NOT mean the
// security effect was verified: that requires separate verification evidence
// (02 §9, 03 §27).
type ResponseActionResult struct {
	StatusCode  string     `json:"status_code,omitempty"`
	Message     string     `json:"message,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

// PreconditionBasis captures the object versions an action was previewed
// against, so execution can detect TOCTOU drift before writing (03 §26).
type PreconditionBasis struct {
	// TargetRef is the object the action targets.
	TargetRef *K8sResourceRef `json:"target_ref,omitempty"`
	// TargetUID proves which concrete instance was previewed.
	TargetUID string `json:"target_uid,omitempty"`
	// TargetGeneration is the workload generation at preview time.
	TargetGeneration int64 `json:"target_generation,omitempty"`
	// TargetResourceVersion is Kubernetes' opaque change token. It is only ever
	// compared for equality; never parsed as a number or timestamp.
	TargetResourceVersion string `json:"target_resource_version,omitempty"`
	// PolicyResourceVersions records key policy versions the action depended on.
	PolicyResourceVersions map[string]string `json:"policy_resource_versions,omitempty"`
	// PreviewCreatedAt is when the preview was produced.
	PreviewCreatedAt time.Time `json:"preview_created_at"`
}

// ResponseAction is a trackable, authorizable, auditable remediation or
// response action (01 §10).
//
// The LLM may only propose or request an action. The action risk class, release
// decision and execution result belong to the Trusted Platform.
type ResponseAction struct {
	SchemaVersion string `json:"schema_version"`

	ActionID string `json:"action_id"`

	// ActionType is one of the frozen action types.
	ActionType ActionType `json:"action_type"`
	// TargetRef is the object the action operates on.
	TargetRef Subject `json:"target_ref"`
	// SourceRefs are the Finding / Incident / RiskDecision objects that
	// motivated this action.
	SourceRefs []ObjectRef `json:"source_refs"`

	// RiskClass is determined by semantic side effects, never by the LLM and
	// never by the API action name (02 §10).
	RiskClass ActionRiskClass `json:"risk_class"`
	// ActionState is the response action lifecycle.
	ActionState ResponseActionState `json:"action_state"`

	// SemanticImpact explains the meaning of the side effect, e.g.
	// "may interrupt traffic".
	SemanticImpact string `json:"semantic_impact"`

	RequestedBy       RequestedBy       `json:"requested_by"`
	AuthorizationMode AuthorizationMode `json:"authorization_mode"`
	// AuthorizationRef references the approval record, when one exists.
	AuthorizationRef string `json:"authorization_ref,omitempty"`

	// Scope bounds where the action may apply.
	Scope string `json:"scope"`
	// ExpiresAt bounds a delegated authorization window.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`

	// PreconditionBasis supports the TOCTOU precondition re-check.
	PreconditionBasis *PreconditionBasis `json:"precondition_basis,omitempty"`

	Preview *ResponseActionPreview `json:"preview,omitempty"`

	// Executor names the deterministic executor that owns execution.
	Executor string `json:"executor,omitempty"`

	RollbackPlan     string `json:"rollback_plan,omitempty"`
	VerificationPlan string `json:"verification_plan,omitempty"`

	Result *ResponseActionResult `json:"result,omitempty"`

	// VerificationEvidenceRefs are independent verification evidence. Without
	// these the action may not reach VERIFIED (03 §27).
	VerificationEvidenceRefs []EvidenceRef `json:"verification_evidence_refs"`

	// AuditRef references the audit trail record.
	AuditRef string `json:"audit_ref,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
