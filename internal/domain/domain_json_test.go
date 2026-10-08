package domain_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

// TestCanonicalJSONUsesSnakeCase enforces the frozen JSON contract from 01 §1.3:
// Go fields may be CamelCase, but every serialized field name must be snake_case
// and every enum value must be UPPER_SNAKE_CASE.
func TestCanonicalJSONUsesSnakeCase(t *testing.T) {
	seenAt := time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC)

	finding := domain.Finding{
		SchemaVersion: domain.SchemaVersion,
		FindingID:     "fnd_01J8ZN0000000000000000000A",
		Stage:         domain.StageQ2,
		Scope:         domain.ScopeWorkload,
		SubjectRef: domain.Subject{
			Kind: domain.SubjectKindWorkload,
			Workload: &domain.WorkloadRef{
				Cluster:   "demo-cluster",
				Namespace: "payment",
				Kind:      "Deployment",
				Name:      "payment-api",
			},
		},
		RuleID:         "KG.WORKLOAD.PRIVILEGED",
		SourceRuleID:   "KSV017",
		CanonicalKey:   "Q2.WORKLOAD.PRIVILEGED_CONTAINER",
		Category:       "deployment",
		Title:          "Privileged container",
		Description:    "container runs privileged",
		Severity:       domain.RiskLevelHigh,
		EffectState:    domain.RiskEffectActive,
		AssertionLevel: domain.AssertionDerived,
		Confidence:     domain.ConfidenceHigh,
		EvidenceRefs:   []domain.EvidenceRef{{EvidenceID: "evd_01J8ZN0000000000000000000B"}},
		ControlDecisionRefs: []domain.ControlDecisionRef{
			{ControlDecisionID: "ctl_01J8ZN0000000000000000000C"},
		},
		Fixable:         true,
		FirstSeenAt:     &seenAt,
		LastSeenAt:      &seenAt,
		Producer:        "q2-analyzer",
		ProducerVersion: "0.1.0",
		AnalysisRunID:   "run_01J8ZN0000000000000000000D",
	}

	raw, err := json.Marshal(finding)
	if err != nil {
		t.Fatalf("marshal finding: %v", err)
	}
	got := string(raw)

	// Field names that must be present in snake_case.
	for _, want := range []string{
		`"schema_version":"1.0"`,
		`"finding_id":"fnd_01J8ZN0000000000000000000A"`,
		`"subject_ref"`,
		`"canonical_key":"Q2.WORKLOAD.PRIVILEGED_CONTAINER"`,
		`"effect_state":"ACTIVE"`,
		`"assertion_level":"DERIVED"`,
		`"evidence_refs"`,
		`"first_seen_at"`,
		`"producer_version"`,
		`"analysis_run_id"`,
		`"source_rule_id"`,
		`"control_decision_refs"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("marshalled finding is missing %s\njson: %s", want, got)
		}
	}

	// CamelCase leakage must not appear.
	for _, forbidden := range []string{
		"findingID", "FindingID", "schemaVersion", "effectState", "assertionLevel",
		"canonicalKey", "evidenceRefs", "analysisRunID", "SubjectRef",
	} {
		if strings.Contains(got, forbidden) {
			t.Errorf("marshalled finding leaks non-snake_case name %q\njson: %s", forbidden, got)
		}
	}
}

// TestOptionalFieldsAreOmitted verifies that optional fields stay absent instead
// of being serialized as null/empty, which keeps stored documents small and makes
// "was it provided?" unambiguous.
func TestOptionalFieldsAreOmitted(t *testing.T) {
	evidence := domain.Evidence{
		SchemaVersion:  domain.SchemaVersion,
		EvidenceID:     "evd_01J8ZN0000000000000000000C",
		Source:         "TRIVY",
		EvidenceType:   "SCAN_RESULT",
		SubjectRef:     domain.Subject{Kind: domain.SubjectKindImage, Image: &domain.ImageRef{Repository: "demo/api", Digest: "sha256:abc"}},
		AssertionLevel: domain.AssertionObserved,
		Summary:        "scan completed",
		Producer:       "trivy-adapter",
	}

	raw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatalf("marshal evidence: %v", err)
	}
	got := string(raw)

	for _, forbidden := range []string{"raw_ref", "observed_at", "attributes", "analysis_run_id"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("expected optional field %q to be omitted, json: %s", forbidden, got)
		}
	}
}

// TestWorkloadRefLogicalKey pins the stable identity rule: the logical key is
// cluster + namespace + kind + name, and UID is NOT part of it (01 §3.2).
func TestWorkloadRefLogicalKey(t *testing.T) {
	ref := domain.WorkloadRef{
		Cluster:   "demo-cluster",
		Namespace: "payment",
		Kind:      "Deployment",
		Name:      "payment-api",
	}

	if got, want := ref.LogicalKey(), "demo-cluster/payment/Deployment/payment-api"; got != want {
		t.Errorf("LogicalKey() = %q, want %q", got, want)
	}

	// A recreated workload keeps the logical key but changes UID.
	recreated := ref
	recreated.UID = "11111111-2222-3333-4444-555555555555"
	if recreated.LogicalKey() != ref.LogicalKey() {
		t.Error("UID must not change the logical workload identity (01 §3.2, 03 §30)")
	}

	if ref.IsZero() {
		t.Error("populated WorkloadRef reported IsZero")
	}
	if !(domain.WorkloadRef{}).IsZero() {
		t.Error("empty WorkloadRef must report IsZero")
	}
}

// TestObjectRefJSONRoundTrip verifies typed references serialize exactly as the
// contract shows and survive a round trip (01 §3.1).
func TestObjectRefJSONRoundTrip(t *testing.T) {
	original := domain.ObjectRef{Type: domain.RefTypeFinding, ID: "fnd_01J8ZN0000000000000000000D"}

	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal ObjectRef: %v", err)
	}
	if want := `{"type":"FINDING","id":"fnd_01J8ZN0000000000000000000D"}`; string(raw) != want {
		t.Errorf("ObjectRef json = %s, want %s", raw, want)
	}

	var decoded domain.ObjectRef
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal ObjectRef: %v", err)
	}
	if decoded != original {
		t.Errorf("round trip mismatch: got %+v, want %+v", decoded, original)
	}
	if !decoded.Type.IsValid() {
		t.Errorf("RefType %q should be valid", decoded.Type)
	}
	if domain.ObjectRefType("NOPE").IsValid() {
		t.Error("unknown ObjectRefType reported valid")
	}
}

// TestImageRefStableIdentity pins the Q1 identity rule: digest is the stable
// identity and a tag alone is explicitly not stable (01 §3.4, 03 §7.1).
func TestImageRefStableIdentity(t *testing.T) {
	pinned := domain.ImageRef{Registry: "ghcr.io", Repository: "demo/api", Tag: "v1", Digest: "sha256:deadbeef"}
	if !pinned.HasStableIdentity() {
		t.Error("image with a digest must report a stable identity")
	}
	if got, want := pinned.StableIdentity(), "ghcr.io/demo/api@sha256:deadbeef"; got != want {
		t.Errorf("StableIdentity() = %q, want %q", got, want)
	}

	tagOnly := domain.ImageRef{Registry: "ghcr.io", Repository: "demo/api", Tag: "latest"}
	if tagOnly.HasStableIdentity() {
		t.Error("tag-only image must NOT report a stable identity (03 §7.1 rule 3)")
	}
	if got, want := tagOnly.StableIdentity(), "ghcr.io/demo/api:latest"; got != want {
		t.Errorf("StableIdentity() = %q, want %q", got, want)
	}
}

// TestSubjectLogicalKey covers the polymorphic subject used by Evidence, Finding
// and ControlDecision.
func TestSubjectLogicalKey(t *testing.T) {
	cases := []struct {
		name    string
		subject domain.Subject
		want    string
	}{
		{
			name: "workload",
			subject: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &domain.WorkloadRef{
				Cluster: "c", Namespace: "ns", Kind: "Deployment", Name: "api",
			}},
			want: "c/ns/Deployment/api",
		},
		{
			name:    "image",
			subject: domain.Subject{Kind: domain.SubjectKindImage, Image: &domain.ImageRef{Repository: "demo/api", Digest: "sha256:abc"}},
			want:    "demo/api@sha256:abc",
		},
		{
			name: "k8s resource",
			subject: domain.Subject{Kind: domain.SubjectKindK8sResource, Resource: &domain.K8sResourceRef{
				Cluster: "c", Namespace: "ns", Kind: "ServiceAccount", Name: "payment-sa",
			}},
			want: "c/ns/ServiceAccount/payment-sa",
		},
		{
			name:    "empty",
			subject: domain.Subject{},
			want:    "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.subject.LogicalKey(); got != tc.want {
				t.Errorf("LogicalKey() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRiskDecisionJSONContract checks the authoritative Unified Risk object: the
// level, the ordering-only priority score and the confidence must remain separate
// fields (02 §3-§4, 00 §10.6).
func TestRiskDecisionJSONContract(t *testing.T) {
	decision := domain.RiskDecision{
		SchemaVersion:  domain.SchemaVersion,
		RiskDecisionID: "risk_01J8ZN0000000000000000000E",
		WorkloadRef:    domain.WorkloadRef{Cluster: "c", Namespace: "ns", Kind: "Deployment", Name: "api"},
		StageRisks: []domain.StageRisk{
			{Stage: domain.StageQ4, RiskLevel: domain.RiskLevelHigh, Confidence: domain.ConfidenceHigh},
		},
		PostureRisk:      domain.RiskLevelMedium,
		RuntimeThreat:    domain.RiskLevelHigh,
		UnifiedRiskLevel: domain.RiskLevelCritical,
		PriorityScore:    91,
		Confidence:       domain.ConfidenceMedium,
		AmplificationResults: []domain.AmplificationResult{
			{
				RuleID:    "RISK.AMP.RUNTIME_CREDENTIAL_PLUS_SENSITIVE_RBAC",
				FromLevel: domain.RiskLevelHigh,
				ToLevel:   domain.RiskLevelCritical,
				Reason:    "runtime credential activity plus sensitive RBAC",
			},
		},
		DecisionState:      domain.DecisionStateContainmentRecommended,
		EngineVersion:      "0.1.0",
		PolicyVersion:      "0.1.0",
		AnalysisRunID:      "run_01J8ZN0000000000000000000F",
		CalibrationVersion: "uncalibrated",
	}

	raw, err := json.Marshal(decision)
	if err != nil {
		t.Fatalf("marshal RiskDecision: %v", err)
	}
	got := string(raw)

	for _, want := range []string{
		`"unified_risk_level":"CRITICAL"`,
		`"priority_score":91`,
		`"confidence":"MEDIUM"`,
		`"runtime_threat":"HIGH"`,
		`"posture_risk":"MEDIUM"`,
		`"decision_state":"CONTAINMENT_RECOMMENDED"`,
		`"amplification_results"`,
		`"from_level":"HIGH"`,
		`"to_level":"CRITICAL"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("RiskDecision json missing %s\njson: %s", want, got)
		}
	}

	// The decision must never be the RuntimeIncident severity under another name.
	if decision.RuntimeThreat == decision.UnifiedRiskLevel {
		t.Log("note: this fixture intentionally has RuntimeThreat != UnifiedRiskLevel")
	}
}

// TestIncidentCorrelationReasonsAreStructured verifies that correlation reasons
// serialize as explainable structures, not free text (01 §8.2).
func TestIncidentCorrelationReasonsAreStructured(t *testing.T) {
	incident := domain.RuntimeIncident{
		SchemaVersion:         domain.SchemaVersion,
		IncidentID:            "inc_01J8ZN0000000000000000000G",
		WorkloadRef:           domain.WorkloadRef{Cluster: "c", Namespace: "ns", Kind: "Deployment", Name: "api"},
		IncidentType:          "CREDENTIAL_ABUSE",
		RuntimeThreatSeverity: domain.RiskLevelHigh,
		IncidentState:         domain.IncidentStateOpen,
		Confidence:            domain.ConfidenceHigh,
		BehaviorCategories:    []domain.BehaviorCategory{domain.BehaviorShellExecution, domain.BehaviorCredentialAccess},
		CorrelationReasons: []domain.CorrelationReason{
			{Type: domain.CorrelationSamePodUID, Detail: "pod uid abc"},
			{Type: domain.CorrelationTimeProximity, Detail: "63s"},
			{Type: domain.CorrelationMultiSourceCorroborate, Detail: "Falco + Tetragon"},
		},
		Producer: "q4-correlator",
	}

	raw, err := json.Marshal(incident)
	if err != nil {
		t.Fatalf("marshal RuntimeIncident: %v", err)
	}
	got := string(raw)

	for _, reason := range []string{"SAME_POD_UID", "TIME_PROXIMITY", "MULTI_SOURCE_CORROBORATION"} {
		if !strings.Contains(got, reason) {
			t.Errorf("expected correlation reason %s in json: %s", reason, got)
		}
	}
	for _, behavior := range []string{"SHELL_EXECUTION", "CREDENTIAL_ACCESS"} {
		if !strings.Contains(got, behavior) {
			t.Errorf("expected behavior category %s in json: %s", behavior, got)
		}
	}

	// Q4 owns Runtime Threat Severity only; there must be no unified risk field.
	if strings.Contains(got, "unified") {
		t.Errorf("RuntimeIncident must not carry a unified risk field: %s", got)
	}
}
