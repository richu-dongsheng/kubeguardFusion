package domain

import "time"

// Evidence is a traceable, verifiable or referenceable factual basis (01 §4).
//
// Evidence is NOT a risk conclusion. Findings, AttackPaths, RuntimeIncidents,
// RiskDecisions and ResponseActions must all be traceable back to Evidence.
//
// Plaintext secret values, ServiceAccount tokens, API keys, passwords and
// private keys must never be placed in Summary or Attributes. They may only be
// referenced through raw_ref with Sensitive/Redacted set accordingly (01 §4.3).
type Evidence struct {
	SchemaVersion string `json:"schema_version"`

	EvidenceID string `json:"evidence_id"`

	// Source is the producing system: TRIVY / KUBEGUARD / KYVERNO / PSA /
	// KUBE_BENCH / K8S_API / RBAC_ANALYZER / HUBBLE / AUDIT / FALCO /
	// TETRAGON / ACTIVE_PROBE / ... Kept as a plain string because tool
	// coverage legitimately grows.
	Source string `json:"source"`

	// EvidenceType is one of the frozen 01 §4.2 values.
	EvidenceType string `json:"evidence_type"`

	// SubjectRef is the object the evidence is about (01 §4.2 requires it).
	SubjectRef Subject `json:"subject_ref"`

	// AssertionLevel is POTENTIAL / DERIVED / OBSERVED / CORROBORATED / CONFIRMED.
	AssertionLevel AssertionLevel `json:"assertion_level"`

	// Summary is a displayable, structured summary. Never sensitive values.
	Summary string `json:"summary"`

	// RawRef points at the raw artifact in the Evidence Store. It is a logical
	// reference, never an arbitrary caller-supplied absolute path.
	RawRef string `json:"raw_ref,omitempty"`

	// Sensitive marks whether the raw evidence contains sensitive information.
	Sensitive bool `json:"sensitive"`
	// Redacted marks whether the evidence shown to consumers was redacted.
	Redacted bool `json:"redacted"`

	// ObservedAt is when the fact happened at the source. Optional: not every
	// source provides trustworthy event time (03 §14).
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	// CollectedAt is when the platform collected/received the fact.
	CollectedAt time.Time `json:"collected_at"`

	// Producer / ProducerVersion identify the adapter or analyzer.
	Producer        string `json:"producer"`
	ProducerVersion string `json:"producer_version"`

	// AnalysisRunID is the analysis run this evidence belongs to, if any.
	AnalysisRunID string `json:"analysis_run_id,omitempty"`

	// Attributes carries tool-specific detail that is NOT required by the Risk
	// Engine (01 §16 rule 7). Key security fields must be explicitly modelled.
	Attributes map[string]any `json:"attributes,omitempty"`
}
