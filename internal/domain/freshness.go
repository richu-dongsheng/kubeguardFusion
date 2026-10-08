package domain

import "time"

// FreshnessReason explains WHY something is STALE (03 §2.2). It is deliberately
// an explicit enum rather than free text so the Reason can be asserted on.
type FreshnessReason string

const (
	FreshnessReasonResourceChanged         FreshnessReason = "RESOURCE_CHANGED"
	FreshnessReasonMaxAgeExceeded          FreshnessReason = "MAX_AGE_EXCEEDED"
	FreshnessReasonImageDigestChanged      FreshnessReason = "IMAGE_DIGEST_CHANGED"
	FreshnessReasonPolicyVersionChanged    FreshnessReason = "POLICY_VERSION_CHANGED"
	FreshnessReasonTrustPolicyChanged      FreshnessReason = "TRUST_POLICY_CHANGED"
	FreshnessReasonContextChangedDuringRun FreshnessReason = "CONTEXT_CHANGED_DURING_RUN"
)

// IsValid reports whether the FreshnessReason is one of the frozen values.
func (v FreshnessReason) IsValid() bool {
	return validateEnum("freshness_reason", v,
		FreshnessReasonResourceChanged, FreshnessReasonMaxAgeExceeded,
		FreshnessReasonImageDigestChanged, FreshnessReasonPolicyVersionChanged,
		FreshnessReasonTrustPolicyChanged, FreshnessReasonContextChangedDuringRun) == nil
}

// FreshnessAssessment is the evaluated freshness of one analysis input, with an
// explanation of why (03 §2).
//
// Freshness must never be collapsed into AssertionLevel, and UNKNOWN must never
// be silently treated as FRESH or as "safe" (03 §2.3).
type FreshnessAssessment struct {
	// State is FRESH / STALE / UNKNOWN.
	State FreshnessState `json:"state"`
	// Reasons lists the concrete triggers when the state is STALE.
	Reasons []FreshnessReason `json:"reasons,omitempty"`
	// Detail is a short, non-sensitive explanation.
	Detail string `json:"detail,omitempty"`
	// EvaluatedAt is when this assessment was made.
	EvaluatedAt time.Time `json:"evaluated_at"`
}

// SourceHealth tracks the health of one data source (03 §3).
//
// Security semantic, verbatim from the architecture:
//
//	No Alert + Sensor UNAVAILABLE != No Risk
//
// An unavailable sensor must never be reported as "runtime clean".
type SourceHealth struct {
	// Source is the data source name, e.g. KUBERNETES_API / TRIVY / FALCO /
	// TETRAGON / HUBBLE / AUDIT / KUBEGUARD / KUBE_BENCH / LLM_PROVIDER.
	Source string `json:"source"`
	// Health is HEALTHY / DEGRADED / UNAVAILABLE / UNKNOWN.
	Health SourceHealthState `json:"health"`

	// LastSuccessAt is when this source last produced usable data. Nil means it
	// has never succeeded, which is NOT evidence of a clean result.
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	// LastError is a short, non-sensitive error summary. It must never contain
	// credential material or secret values.
	LastError string `json:"last_error,omitempty"`

	// UpdatedAt is when this record was last changed.
	UpdatedAt time.Time `json:"updated_at"`
}
