// Package domain holds the KubeGuard Fusion Canonical Domain Model.
//
// This package is the platform's shared language. It intentionally has ZERO
// dependencies outside the Go standard library: no Kubernetes client-go, no
// SQLite driver, no HTTP framework, no external tool SDK.
//
// Every field and enum below is defined by the frozen architecture contracts:
//
//	docs/architecture/01-domain-model-and-schema.md
//	docs/architecture/02-security-state-semantics.md
//	docs/architecture/03-cross-module-dataflow-and-freshness.md
//
// Do not add fields or states here without Project Owner approval.
package domain

// SchemaVersion is the data-contract version every cross-module canonical
// object must declare (01 §2.3). Initial frozen value: "1.0".
const SchemaVersion = "1.0"

// ---------------------------------------------------------------------------
// Enum value sets (01 / 02 / 03 frozen)
// ---------------------------------------------------------------------------

// RiskEffectState describes whether a risk condition is still effective in the
// current context (02 §1, 02 §17).
type RiskEffectState string

const (
	RiskEffectActive     RiskEffectState = "ACTIVE"
	RiskEffectPrevented  RiskEffectState = "PREVENTED"
	RiskEffectBlocked    RiskEffectState = "BLOCKED"
	RiskEffectRemediated RiskEffectState = "REMEDIATED"
)

// AssertionLevel describes the epistemic/evidence level of a fact (02 §2).
// It is orthogonal to RiskEffectState and to FreshnessState.
type AssertionLevel string

const (
	AssertionPotential    AssertionLevel = "POTENTIAL"
	AssertionDerived      AssertionLevel = "DERIVED"
	AssertionObserved     AssertionLevel = "OBSERVED"
	AssertionCorroborated AssertionLevel = "CORROBORATED"
	AssertionConfirmed    AssertionLevel = "CONFIRMED"
)

// Confidence is evidence strength. Confidence is orthogonal to RiskLevel:
// a HIGH risk with MEDIUM confidence must never be silently downgraded (02 §3).
type Confidence string

const (
	ConfidenceLow    Confidence = "LOW"
	ConfidenceMedium Confidence = "MEDIUM"
	ConfidenceHigh   Confidence = "HIGH"
)

// RiskLevel is used for Finding severity, Stage Risk, Runtime Threat Severity
// and Unified Risk Level. The enum is shared, the semantic scope is not (02 §4).
type RiskLevel string

const (
	RiskLevelLow      RiskLevel = "LOW"
	RiskLevelMedium   RiskLevel = "MEDIUM"
	RiskLevelHigh     RiskLevel = "HIGH"
	RiskLevelCritical RiskLevel = "CRITICAL"
)

// ControlOutcome is the result of a control mechanism such as CI Gate,
// Kyverno, PSA, RBAC authorization or the Security Policy Gateway (02 §5).
// ControlOutcome is NOT RiskEffectState: DENY may lead to PREVENTED or BLOCKED.
type ControlOutcome string

const (
	ControlOutcomeAllow   ControlOutcome = "ALLOW"
	ControlOutcomeDeny    ControlOutcome = "DENY"
	ControlOutcomeWarn    ControlOutcome = "WARN"
	ControlOutcomeAudit   ControlOutcome = "AUDIT"
	ControlOutcomeError   ControlOutcome = "ERROR"
	ControlOutcomeUnknown ControlOutcome = "UNKNOWN"
)

// ReachabilityState describes whether a relation can actually be traversed
// (02 §6). ALLOWED is not OBSERVED.
type ReachabilityState string

const (
	ReachabilityAllowed          ReachabilityState = "ALLOWED"
	ReachabilityBlocked          ReachabilityState = "BLOCKED"
	ReachabilityPartiallyBlocked ReachabilityState = "PARTIALLY_BLOCKED"
	ReachabilityUnknown          ReachabilityState = "UNKNOWN"
)

// AttackPathKind separates deterministic exposure from evidence-backed paths
// (02 §7, 01 §7.3).
type AttackPathKind string

const (
	AttackPathKindExposure AttackPathKind = "EXPOSURE_PATH"
	AttackPathKindVerified AttackPathKind = "VERIFIED_ATTACK_PATH"
)

// IncidentState is the Q4 Runtime Incident lifecycle (02 §8).
// AUTHORIZED != executed, CONTAINED != VERIFIED, RESOLVED != permanently fixed.
type IncidentState string

const (
	IncidentStateOpen             IncidentState = "OPEN"
	IncidentStateInvestigating    IncidentState = "INVESTIGATING"
	IncidentStateResponseProposed IncidentState = "RESPONSE_PROPOSED"
	IncidentStateAuthorized       IncidentState = "AUTHORIZED"
	IncidentStateContained        IncidentState = "CONTAINED"
	IncidentStateVerified         IncidentState = "VERIFIED"
	IncidentStateResolved         IncidentState = "RESOLVED"
)

// ResponseActionState is the ResponseAction lifecycle (02 §9).
// SUCCEEDED means the executor returned success, NOT that the security effect
// was verified.
type ResponseActionState string

const (
	ResponseActionProposed         ResponseActionState = "PROPOSED"
	ResponseActionAwaitingApproval ResponseActionState = "AWAITING_APPROVAL"
	ResponseActionAuthorized       ResponseActionState = "AUTHORIZED"
	ResponseActionExecuting        ResponseActionState = "EXECUTING"
	ResponseActionSucceeded        ResponseActionState = "SUCCEEDED"
	ResponseActionVerified         ResponseActionState = "VERIFIED"
	ResponseActionFailed           ResponseActionState = "FAILED"
	ResponseActionDenied           ResponseActionState = "DENIED"
	ResponseActionRolledBack       ResponseActionState = "ROLLED_BACK"
)

// ActionRiskClass is decided by semantic side effects, never by the LLM and
// never by the HTTP verb or API action name (02 §10).
type ActionRiskClass string

const (
	ActionRiskR0 ActionRiskClass = "R0"
	ActionRiskR1 ActionRiskClass = "R1"
	ActionRiskR2 ActionRiskClass = "R2"
	ActionRiskR3 ActionRiskClass = "R3"
)

// DecisionState is the Q5 user-facing decision state (02 §11).
type DecisionState string

const (
	DecisionStateNormal                 DecisionState = "NORMAL"
	DecisionStateWatch                  DecisionState = "WATCH"
	DecisionStateInvestigate            DecisionState = "INVESTIGATE"
	DecisionStateResponseRecommended    DecisionState = "RESPONSE_RECOMMENDED"
	DecisionStateContainmentRecommended DecisionState = "CONTAINMENT_RECOMMENDED"
)

// FreshnessState answers "does this analysis still represent the current
// system state?" (03 §2). It is orthogonal to AssertionLevel.
// UNKNOWN must never be silently treated as FRESH or as "safe".
type FreshnessState string

const (
	FreshnessFresh   FreshnessState = "FRESH"
	FreshnessStale   FreshnessState = "STALE"
	FreshnessUnknown FreshnessState = "UNKNOWN"
)

// SourceHealthState is the data-source health dimension (03 §3).
//
// NOTE (reported, not silently resolved): 03 §3 enumerates three states
// (HEALTHY / DEGRADED / UNAVAILABLE). TASK-M1-001 explicitly requires UNKNOWN
// to be representable as well, because a registered source with no successful
// probe yet cannot honestly claim any of the other three. UNKNOWN is therefore
// modelled as "no determinable health information yet".
type SourceHealthState string

const (
	SourceHealthHealthy     SourceHealthState = "HEALTHY"
	SourceHealthDegraded    SourceHealthState = "DEGRADED"
	SourceHealthUnavailable SourceHealthState = "UNAVAILABLE"
	SourceHealthUnknown     SourceHealthState = "UNKNOWN"
)

// FindingStage identifies which lifecycle stage owns a Finding (00 §1.2, 01 §5.2).
type FindingStage string

const (
	StageQ1 FindingStage = "Q1"
	StageQ2 FindingStage = "Q2"
	StageQ3 FindingStage = "Q3"
	StageQ4 FindingStage = "Q4"
)

// FindingScope is the granularity a Finding is asserted at (01 §5.2).
type FindingScope string

const (
	ScopeArtifact  FindingScope = "ARTIFACT"
	ScopeWorkload  FindingScope = "WORKLOAD"
	ScopeNamespace FindingScope = "NAMESPACE"
	ScopeCluster   FindingScope = "CLUSTER"
	ScopeRuntime   FindingScope = "RUNTIME"
)

// ---------------------------------------------------------------------------
// String enum validation helpers (generic, no reflection)
// ---------------------------------------------------------------------------

// enumValue is the type set of every enum in this package. All platform enums
// are string-based, so one generic validator covers all of them.
type enumValue interface {
	~string
}

// validateEnum reports whether v is one of allowed. It returns a
// ValidationError so callers can wrap it with domain context.
func validateEnum[T enumValue](field string, v T, allowed ...T) error {
	for _, a := range allowed {
		if v == a {
			return nil
		}
	}
	if v == "" {
		return &ValidationError{Field: field, Problem: "must not be empty"}
	}
	return &ValidationError{
		Field:   field,
		Problem: "unknown enum value",
		Value:   string(v),
	}
}

// IsValid reports whether the RiskEffectState is one of the frozen values.
func (v RiskEffectState) IsValid() bool {
	return validateEnum("risk_effect_state", v,
		RiskEffectActive, RiskEffectPrevented, RiskEffectBlocked, RiskEffectRemediated) == nil
}

// IsValid reports whether the AssertionLevel is one of the frozen values.
func (v AssertionLevel) IsValid() bool {
	return validateEnum("assertion_level", v,
		AssertionPotential, AssertionDerived, AssertionObserved,
		AssertionCorroborated, AssertionConfirmed) == nil
}

// IsValid reports whether the Confidence is one of the frozen values.
func (v Confidence) IsValid() bool {
	return validateEnum("confidence", v, ConfidenceLow, ConfidenceMedium, ConfidenceHigh) == nil
}

// IsValid reports whether the RiskLevel is one of the frozen values.
func (v RiskLevel) IsValid() bool {
	return validateEnum("risk_level", v,
		RiskLevelLow, RiskLevelMedium, RiskLevelHigh, RiskLevelCritical) == nil
}

// IsValid reports whether the ControlOutcome is one of the frozen values.
func (v ControlOutcome) IsValid() bool {
	return validateEnum("outcome", v,
		ControlOutcomeAllow, ControlOutcomeDeny, ControlOutcomeWarn,
		ControlOutcomeAudit, ControlOutcomeError, ControlOutcomeUnknown) == nil
}

// IsValid reports whether the ReachabilityState is one of the frozen values.
func (v ReachabilityState) IsValid() bool {
	return validateEnum("reachability_state", v,
		ReachabilityAllowed, ReachabilityBlocked,
		ReachabilityPartiallyBlocked, ReachabilityUnknown) == nil
}

// IsValid reports whether the AttackPathKind is one of the frozen values.
func (v AttackPathKind) IsValid() bool {
	return validateEnum("path_kind", v, AttackPathKindExposure, AttackPathKindVerified) == nil
}

// IsValid reports whether the IncidentState is one of the frozen values.
func (v IncidentState) IsValid() bool {
	return validateEnum("incident_state", v,
		IncidentStateOpen, IncidentStateInvestigating, IncidentStateResponseProposed,
		IncidentStateAuthorized, IncidentStateContained, IncidentStateVerified,
		IncidentStateResolved) == nil
}

// IsValid reports whether the ResponseActionState is one of the frozen values.
func (v ResponseActionState) IsValid() bool {
	return validateEnum("action_state", v,
		ResponseActionProposed, ResponseActionAwaitingApproval, ResponseActionAuthorized,
		ResponseActionExecuting, ResponseActionSucceeded, ResponseActionVerified,
		ResponseActionFailed, ResponseActionDenied, ResponseActionRolledBack) == nil
}

// IsValid reports whether the ActionRiskClass is one of the frozen values.
func (v ActionRiskClass) IsValid() bool {
	return validateEnum("risk_class", v, ActionRiskR0, ActionRiskR1, ActionRiskR2, ActionRiskR3) == nil
}

// IsValid reports whether the DecisionState is one of the frozen values.
func (v DecisionState) IsValid() bool {
	return validateEnum("decision_state", v,
		DecisionStateNormal, DecisionStateWatch, DecisionStateInvestigate,
		DecisionStateResponseRecommended, DecisionStateContainmentRecommended) == nil
}

// IsValid reports whether the FreshnessState is one of the frozen values.
func (v FreshnessState) IsValid() bool {
	return validateEnum("freshness", v, FreshnessFresh, FreshnessStale, FreshnessUnknown) == nil
}

// IsValid reports whether the SourceHealthState is one of the supported values.
func (v SourceHealthState) IsValid() bool {
	return validateEnum("health", v, SourceHealthHealthy, SourceHealthDegraded,
		SourceHealthUnavailable, SourceHealthUnknown) == nil
}

// IsValid reports whether the FindingStage is one of the frozen values.
func (v FindingStage) IsValid() bool {
	return validateEnum("stage", v, StageQ1, StageQ2, StageQ3, StageQ4) == nil
}

// IsValid reports whether the FindingScope is one of the frozen values.
func (v FindingScope) IsValid() bool {
	return validateEnum("scope", v,
		ScopeArtifact, ScopeWorkload, ScopeNamespace, ScopeCluster, ScopeRuntime) == nil
}

// ---------------------------------------------------------------------------
// ValidationError
// ---------------------------------------------------------------------------

// ValidationError is a lightweight domain validation error. It deliberately
// carries only the field name, the offending value and a short problem string
// so it can never leak sensitive material such as tokens or secret values.
type ValidationError struct {
	Field   string
	Problem string
	Value   string
}

func (e *ValidationError) Error() string {
	if e.Value == "" {
		return e.Field + ": " + e.Problem
	}
	return e.Field + ": " + e.Problem + " (" + e.Value + ")"
}
