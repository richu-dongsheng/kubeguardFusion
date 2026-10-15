package risk

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
)

var goldenAt = time.Date(2026, 10, 15, 10, 0, 0, 0, time.UTC)

func TestGoldenCompleteNoDrivers(t *testing.T) {
	input, metadata := goldenInput()
	got, err := NewEngine().Evaluate(input, metadata)
	if err != nil {
		t.Fatal(err)
	}
	decision := requireDecision(t, got)
	if decision.PriorityScore != 0 || decision.UnifiedRiskLevel != domain.RiskLevelLow || decision.DecisionState != domain.DecisionStateNormal {
		t.Fatalf("empty complete scan decision = score %d, level %s, state %s", decision.PriorityScore, decision.UnifiedRiskLevel, decision.DecisionState)
	}
	if decision.Confidence != domain.ConfidenceMedium {
		t.Fatalf("no-driver confidence=%s, want Owner-approved MEDIUM", decision.Confidence)
	}
	for _, stage := range decision.StageRisks {
		if stage.RiskLevel != domain.RiskLevelLow || stage.Confidence != domain.ConfidenceMedium || len(stage.TopDriverRefs) != 0 {
			t.Errorf("empty stage risk is not deterministic/medium confidence: %+v", stage)
		}
	}
	second, err := NewEngine().Evaluate(input, metadata)
	if err != nil {
		t.Fatal(err)
	}
	if !sameDecisionContent(*decision, *second.Decision) {
		t.Fatal("identical inputs and versions produced different decision content")
	}
}

func TestGoldenStageMaximumAndConfidenceAreOrthogonal(t *testing.T) {
	input, metadata := goldenInput()
	addFinding(&input, domain.StageQ1, "fnd_q1_high", "TRIVY-CVE", "Q1.CVE", domain.RiskLevelHigh, domain.AssertionObserved, domain.ConfidenceMedium, false)
	addFinding(&input, domain.StageQ2, "fnd_q2_medium", "KGL-RULE", "Q2.CONFIG", domain.RiskLevelMedium, domain.AssertionDerived, domain.ConfidenceHigh, false)
	got, err := NewEngine().Evaluate(input, metadata)
	if err != nil {
		t.Fatal(err)
	}
	d := requireDecision(t, got)
	if d.PriorityScore != 70 || d.UnifiedRiskLevel != domain.RiskLevelHigh || d.PostureRisk != domain.RiskLevelHigh {
		t.Fatalf("max aggregation = %+v, want 70/HIGH posture max(70,45)", d)
	}
	if d.Confidence != domain.ConfidenceMedium {
		t.Fatalf("confidence=%s, want minimum confidence among highest-score drivers", d.Confidence)
	}
	if d.KeyDriverRefs[0].ID != "fnd_q1_high" {
		t.Fatalf("key drivers do not identify the max contributor: %+v", d.KeyDriverRefs)
	}
}

func TestSemanticDuplicateFindingsCountOnceAndRemainTraceable(t *testing.T) {
	input, metadata := goldenInput()
	addFinding(&input, domain.StageQ2, "fnd_duplicate_high", "Q2.TEST", "Q2.CANONICAL", domain.RiskLevelHigh, domain.AssertionDerived, domain.ConfidenceMedium, false)
	addFinding(&input, domain.StageQ2, "fnd_duplicate_medium", "Q2.TEST", "Q2.CANONICAL", domain.RiskLevelMedium, domain.AssertionDerived, domain.ConfidenceHigh, false)
	got, err := NewEngine().Evaluate(input, metadata)
	if err != nil {
		t.Fatal(err)
	}
	d := requireDecision(t, got)
	if d.PriorityScore != 70 || len(d.KeyDriverRefs) != 1 || d.KeyDriverRefs[0].ID != "fnd_duplicate_high" {
		t.Fatalf("semantic duplicate changed the max driver: %+v", d)
	}
	if len(d.ExcludedFromCurrentRiskRefs) != 1 || d.ExcludedFromCurrentRiskRefs[0].Reason != domain.ExclusionDuplicateSemanticRisk || d.ExcludedFromCurrentRiskRefs[0].Ref.ID != "fnd_duplicate_medium" {
		t.Fatalf("duplicate finding was not traceably excluded: %+v", d.ExcludedFromCurrentRiskRefs)
	}
}

func TestGoldenAmplification01And03(t *testing.T) {
	t.Run("AMP.01", func(t *testing.T) {
		input, metadata := goldenInput()
		input.Q2.PodSecurity.PrivilegedContainers = []string{"app"}
		syncQ2SecurityFacts(&input)
		addFinding(&input, domain.StageQ2, "fnd_privileged", "KGL-SEC-001", "Q2.PRIVILEGED", domain.RiskLevelHigh, domain.AssertionDerived, domain.ConfidenceHigh, false)
		input.Q3.Services = []NetworkService{{ServiceName: "api", ExposureClass: "NODEPORT", EndpointCount: 1, IngressState: "ALLOWED"}}
		addFinding(&input, domain.StageQ3, "fnd_external", "Q3.NETWORK.EXTERNAL_SERVICE", "Q3.NETWORK.EXTERNAL_SERVICE", domain.RiskLevelMedium, domain.AssertionPotential, domain.ConfidenceLow, true)
		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		d := requireDecision(t, got)
		if d.PriorityScore != 80 || d.UnifiedRiskLevel != domain.RiskLevelHigh || len(d.AmplificationResults) != 1 || d.AmplificationResults[0].RuleID != "RISK.AMP.01" {
			t.Fatalf("AMP.01 decision = %+v", d)
		}
		if strings.Contains(strings.ToLower(d.AmplificationResults[0].Reason), "攻陷") {
			t.Fatal("AMP.01 reason must not claim compromise")
		}
	})

	t.Run("AMP.03 named permission still counts", func(t *testing.T) {
		input, metadata := goldenInput()
		automount := true
		input.Q2.PodSecurity.AutomountServiceAccountToken = &automount
		syncQ2SecurityFacts(&input)
		input.Q3.Permissions = []Permission{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: []string{"db-password"}, BindingKind: "RoleBinding", Binding: "read-one-secret", Role: "Role/read-one-secret", Namespace: "payments"}}
		addFinding(&input, domain.StageQ3, "fnd_secret", "Q3.RBAC.SECRET_READ", "Q3.RBAC.SECRET_READ", domain.RiskLevelMedium, domain.AssertionPotential, domain.ConfidenceLow, false)
		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		d := requireDecision(t, got)
		if d.PriorityScore != 55 || d.UnifiedRiskLevel != domain.RiskLevelMedium || len(d.AmplificationResults) != 1 || d.AmplificationResults[0].RuleID != "RISK.AMP.03" {
			t.Fatalf("AMP.03 decision = %+v", d)
		}
	})
}

func TestGoldenAmplification02AndBonusCapSuppressDuplicate03(t *testing.T) {
	input, metadata := goldenInput()
	input.Q2.PodSecurity.PrivilegedContainers = []string{"app"}
	input.Q2.PodSecurity.AutomountServiceAccountToken = boolPtr(true)
	syncQ2SecurityFacts(&input)
	addFinding(&input, domain.StageQ2, "fnd_privileged", "KGL-SEC-001", "Q2.PRIVILEGED", domain.RiskLevelHigh, domain.AssertionDerived, domain.ConfidenceHigh, false)
	input.Q3.Permissions = []Permission{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, BindingKind: "RoleBinding", Binding: "read-secrets", Role: "Role/read-secrets", Namespace: "payments"}}
	addFinding(&input, domain.StageQ3, "fnd_secret", "Q3.RBAC.SECRET_READ", "Q3.RBAC.SECRET_READ", domain.RiskLevelHigh, domain.AssertionPotential, domain.ConfidenceLow, false)
	input.Q3.Services = []NetworkService{{ServiceName: "api", ExposureClass: "LOADBALANCER", EndpointCount: 1, IngressState: "ALLOWED"}}
	addFinding(&input, domain.StageQ3, "fnd_external", "Q3.NETWORK.EXTERNAL_SERVICE", "Q3.NETWORK.EXTERNAL_SERVICE", domain.RiskLevelMedium, domain.AssertionPotential, domain.ConfidenceLow, true)
	addTokenAccessIncident(&input)

	got, err := NewEngine().Evaluate(input, metadata)
	if err != nil {
		t.Fatal(err)
	}
	d := requireDecision(t, got)
	if d.PriorityScore != 90 || d.UnifiedRiskLevel != domain.RiskLevelCritical {
		t.Fatalf("AMP.01 + AMP.02 must cap total bonus at 20: score=%d level=%s", d.PriorityScore, d.UnifiedRiskLevel)
	}
	if len(d.AmplificationResults) != 2 || d.AmplificationResults[0].RuleID != "RISK.AMP.01" || d.AmplificationResults[1].RuleID != "RISK.AMP.02" {
		t.Fatalf("unexpected amplification/suppression set: %+v", d.AmplificationResults)
	}
	if !strings.Contains(d.AmplificationResults[1].Reason, "20") {
		t.Errorf("capped amplification lacks cap explanation: %+v", d.AmplificationResults[1])
	}
	if d.DecisionState == domain.DecisionStateContainmentRecommended {
		t.Fatal("runtime evidence in this fixture does not justify containment")
	}
}

func TestFreshnessCoverageAndIdentityGatesNeverProduceDecision(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Input)
		code   string
	}{
		{"partial run", func(in *Input) { in.Run.Status = domain.RunStatusPartial }, "ANALYSIS_RUN_NOT_SUCCEEDED"},
		{"failed run", func(in *Input) { in.Run.Status = domain.RunStatusFailed }, "ANALYSIS_RUN_NOT_SUCCEEDED"},
		{"invalidated run", func(in *Input) { in.Run.Status = domain.RunStatusInvalidated }, "ANALYSIS_RUN_NOT_SUCCEEDED"},
		{"unknown severity", func(in *Input) {
			in.Q1.CompleteCoverage = false
			evidenceBySource(in, "TRIVY").Attributes["coverage_complete"] = false
			evidenceBySource(in, "TRIVY").Attributes["unknown_severity_count"] = 1
		}, "Q1_COVERAGE_INCOMPLETE"},
		{"trust not configured", func(in *Input) { in.Q1.Images[0].SignatureStatus = "NOT_CONFIGURED" }, "Q1_COSIGN_NOT_CONFIGURED"},
		{"Q3 incomplete", func(in *Input) {
			in.Q3.NetworkCompleteCoverage = false
			in.Q3.CompleteCoverage = false
			evidenceBySource(in, "NETWORK_ANALYZER").Attributes["complete_coverage"] = false
		}, "Q3_COVERAGE_INCOMPLETE"},
		{"Q4 missing source", func(in *Input) { in.Q4.SourceCoverage = in.Q4.SourceCoverage[:1]; in.Q4.CompleteCoverage = false }, "Q4_SOURCE_COVERAGE_INCOMPLETE"},
		{"basis conflict", func(in *Input) { in.Q2.PodSecurity.ServiceAccountName = "other" }, "Q2_SECURITY_CONTEXT_UNAVAILABLE"},
		{"expired Q1", func(in *Input) {
			evidenceBySource(in, "TRIVY").CollectedAt = in.Run.StartedAt.Add(-Q1MaxAge - time.Second)
		}, "Q1_EVIDENCE_EXPIRED"},
		{"cross-run finding", func(in *Input) {
			in.Findings = append(in.Findings, testFinding(in, domain.StageQ2, "fnd_old", "OLD", "OLD", domain.RiskLevelCritical, false))
			in.Findings[len(in.Findings)-1].AnalysisRunID = "another-run"
		}, "FINDING_INVALID_OR_CROSS_RUN"},
		{"cross-stage evidence", func(in *Input) {
			addFinding(in, domain.StageQ1, "fnd_cross_stage", "TRIVY-CVE", "Q1.CVE", domain.RiskLevelHigh, domain.AssertionObserved, domain.ConfidenceMedium, false)
			in.Findings[len(in.Findings)-1].EvidenceRefs[0].EvidenceID = "evd-network"
		}, "FINDING_EVIDENCE_STAGE_MISMATCH"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input, metadata := goldenInput()
			tt.mutate(&input)
			got, err := NewEngine().Evaluate(input, metadata)
			if err != nil {
				t.Fatal(err)
			}
			if got.Authoritative || got.Decision != nil || got.RiskDecisionID != "" {
				t.Fatalf("gate failure generated authority: %+v", got)
			}
			if !hasBlocker(got, tt.code) {
				t.Fatalf("missing blocker %s: %+v", tt.code, got.Blockers)
			}
		})
	}
}

func TestUnknownUnresolvedRuntimeEvidenceAndBasisMismatchBlock(t *testing.T) {
	t.Run("unresolved event", func(t *testing.T) {
		input, metadata := goldenInput()
		addTokenAccessIncident(&input)
		input.Q4.Incidents[0].Timeline[0].AttributionResolution = "UNRESOLVED"
		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		if got.Decision != nil || !hasBlocker(got, "Q4_RUNTIME_EVIDENCE_UNVERIFIED") {
			t.Fatalf("unresolved event was not blocked: %+v", got)
		}
	})
	t.Run("unverified runtime provenance", func(t *testing.T) {
		input, metadata := goldenInput()
		addTokenAccessIncident(&input)
		input.Q4.Incidents[0].Provenance[0].Authentic = false
		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		if got.Decision != nil || !hasBlocker(got, "Q4_INCIDENT_PROVENANCE_UNVERIFIED") {
			t.Fatalf("unverified provenance was not blocked: %+v", got)
		}
	})
	t.Run("verified historical incident is not current risk", func(t *testing.T) {
		input, metadata := goldenInput()
		addTokenAccessIncident(&input)
		input.Q4.Incidents[0].Incident.IncidentState = domain.IncidentStateVerified
		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		d := requireDecision(t, got)
		if d.PriorityScore != 0 || len(d.KeyDriverRefs) != 0 || len(d.ExcludedFromCurrentRiskRefs) != 1 || d.ExcludedFromCurrentRiskRefs[0].Reason != domain.ExclusionRemediated {
			t.Fatalf("verified historical incident raised current risk or lost its exclusion: %+v", d)
		}
	})
	for _, name := range []string{"basis generation mismatch", "workload UID mismatch"} {
		t.Run(name, func(t *testing.T) {
			input, metadata := goldenInput()
			if name == "basis generation mismatch" {
				input.Q4.AnalysisBasis.WorkloadGeneration++
			} else {
				input.Q4.WorkloadRef.UID = "replacement-uid"
			}
			got, err := NewEngine().Evaluate(input, metadata)
			if err != nil {
				t.Fatal(err)
			}
			if got.Decision != nil || !hasBlocker(got, "Q4_ANALYSIS_BASIS_OR_WINDOW_MISMATCH") {
				t.Fatalf("identity mismatch was not blocked: %+v", got)
			}
		})
	}
}

func TestRuntimeEvidenceMustMatchAuthenticatedProvenanceHash(t *testing.T) {
	t.Run("evidence hash mismatch", func(t *testing.T) {
		input, metadata := goldenInput()
		addTokenAccessIncident(&input)
		input.RuntimeEvidence[0].Attributes["source_file_sha256"] = strings.Repeat("b", 64)
		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		if got.Decision != nil || !hasBlocker(got, "Q4_RUNTIME_PROVENANCE_MISMATCH") {
			t.Fatalf("unlinked runtime source hash was not blocked: %+v", got)
		}
	})
	t.Run("evidence authenticity mismatch", func(t *testing.T) {
		input, metadata := goldenInput()
		addTokenAccessIncident(&input)
		input.RuntimeEvidence[0].Attributes["authenticity_verified"] = false
		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		if got.Decision != nil || !hasBlocker(got, "Q4_RUNTIME_PROVENANCE_MISMATCH") {
			t.Fatalf("unverified runtime evidence was not blocked: %+v", got)
		}
	})
	t.Run("malformed source coverage digest", func(t *testing.T) {
		input, metadata := goldenInput()
		input.Q4.SourceCoverage[0].SourceFileSHA256 = []string{strings.Repeat("g", 64)}
		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		if got.Decision != nil || !hasBlocker(got, "Q4_SOURCE_COVERAGE_INCOMPLETE") {
			t.Fatalf("malformed source digest was not blocked: %+v", got)
		}
	})
}

func goldenInput() (Input, DecisionMetadata) {
	start := goldenAt.Add(-time.Minute)
	completed := goldenAt.Add(time.Minute)
	ref := domain.WorkloadRef{SchemaVersion: domain.SchemaVersion, Cluster: "demo", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "deployment-uid", APIVersion: "apps/v1"}
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sa := domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: ref.Cluster, Namespace: ref.Namespace, APIVersion: "v1", Kind: "ServiceAccount", Name: "default", UID: "sa-uid"}, UID: "sa-uid", ResourceVersion: "sa-rv"}
	rbac := domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: ref.Cluster, Namespace: ref.Namespace, APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding", Name: "read", UID: "rb-uid"}, UID: "rb-uid", ResourceVersion: "rb-rv"}
	service := domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: ref.Cluster, Namespace: ref.Namespace, APIVersion: "v1", Kind: "Service", Name: "api", UID: "svc-uid"}, UID: "svc-uid", ResourceVersion: "svc-rv"}
	basis := domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 3, WorkloadResourceVersion: "deployment-rv", ImageDigests: []string{digest}, ServiceAccount: &sa, RBACResources: []domain.ResourceVersion{rbac}, Services: []domain.ResourceVersion{service}, CollectedAt: start}
	run := domain.AnalysisRun{SchemaVersion: domain.SchemaVersion, AnalysisRunID: "run-golden", RunType: domain.RunTypeFullAnalysis, WorkloadRef: ref,
		StartedAt: start, CompletedAt: &completed, Status: domain.RunStatusSucceeded, RequestedBy: "GOLDEN_FIXTURE",
		StageStatuses: []domain.StageRunStatus{{Stage: domain.StageQ1, Status: domain.StageStatusSucceeded, Freshness: domain.FreshnessFresh}, {Stage: domain.StageQ2, Status: domain.StageStatusSucceeded, Freshness: domain.FreshnessFresh}, {Stage: domain.StageQ3, Status: domain.StageStatusSucceeded, Freshness: domain.FreshnessFresh}, {Stage: domain.StageQ4, Status: domain.StageStatusSucceeded, Freshness: domain.FreshnessFresh}}, InputBasis: &basis, OutputRefs: []domain.ObjectRef{}}
	input := Input{Run: run, Evidence: []domain.Evidence{}, Findings: []domain.Finding{}, RuntimeEvidence: []domain.Evidence{}, Q1: Q1Context{ScanStatus: "COMPLETED", CompleteCoverage: true, Images: []Q1Image{{Digest: digest, RuntimeConfirmed: true, ScanStatus: "COMPLETED", SignatureStatus: "VERIFIED"}}},
		Q2: Q2Context{ScannerStatus: "COMPLETED", CompleteCoverage: true, PodSecurity: PodSecurityFacts{ServiceAccountName: "default", PrivilegedContainers: []string{}}},
		Q3: Q3Context{CompleteCoverage: true, RBACCompleteCoverage: true, NetworkCompleteCoverage: true, RBACEvidenceID: "evd-rbac", NetworkEvidenceID: "evd-network", ServiceAccountName: "default", ServiceAccountNamespace: ref.Namespace, Permissions: []Permission{}, Services: []NetworkService{}},
		Q4: &q4incident.Analysis{SchemaVersion: q4incident.SchemaVersion, AnalysisRunID: run.AnalysisRunID, WorkloadRef: ref, AnalysisBasis: basis, AnalysisAt: completed,
			AnalysisWindow: q4incident.Window{Start: completed.Add(-q4incident.DefaultLookback), End: completed}, CompleteCoverage: true,
			SourceCoverage: []q4incident.SourceCoverage{{Source: q4runtime.SourceFalco, ImportCount: 1, SourceFileSHA256: []string{strings.Repeat("f", 64)}, WindowCovered: true, AuthenticityVerified: true, Complete: true}, {Source: q4runtime.SourceTetragon, ImportCount: 1, SourceFileSHA256: []string{strings.Repeat("a", 64)}, WindowCovered: true, AuthenticityVerified: true, Complete: true}}, Incidents: []q4incident.IncidentRecord{}}}
	input.Evidence = append(input.Evidence,
		evidence("evd-trivy", "TRIVY", "SCAN_RESULT", domain.Subject{Kind: domain.SubjectKindImage, Image: &domain.ImageRef{Registry: "ghcr.io", Repository: "demo/api", Digest: digest}}, run, map[string]any{"scanner_version": "0.75.0", "scan_status": "COMPLETED", "coverage_complete": true, "unknown_severity_count": 0, "image_digests": []string{digest}}),
		evidence("evd-kgl", "KUBEGUARD", "SCAN_RESULT", workloadSubject(ref), run, map[string]any{"scanner_status": "COMPLETED", "coverage_complete": true, "unknown_finding_count": 0, "scanner_version": "0.2.0", "artifact_schema_version": "1.0", "scanner_schema_version": 1, "pod_security_facts": input.Q2.PodSecurity}),
		evidence("evd-rbac", "RBAC_ANALYZER", "CONFIG_FRAGMENT", workloadSubject(ref), run, map[string]any{"analysis_basis": basis, "artifact_schema_version": "1.0", "complete_coverage": true}),
		evidence("evd-network", "NETWORK_ANALYZER", "CONFIG_FRAGMENT", workloadSubject(ref), run, map[string]any{"analysis_basis": basis, "artifact_schema_version": "1.0", "complete_coverage": true, "rbac_evidence_id": "evd-rbac"}),
	)
	input.Run.OutputRefs = append(input.Run.OutputRefs, domain.ObjectRef{Type: domain.RefTypeEvidence, ID: "evd-trivy"}, domain.ObjectRef{Type: domain.RefTypeEvidence, ID: "evd-kgl"}, domain.ObjectRef{Type: domain.RefTypeEvidence, ID: "evd-rbac"}, domain.ObjectRef{Type: domain.RefTypeEvidence, ID: "evd-network"})
	input.Q3.Services = []NetworkService{}
	return input, DecisionMetadata{RiskDecisionID: "risk-golden", CreatedAt: completed}
}

func evidence(id, source, kind string, subject domain.Subject, run domain.AnalysisRun, attrs map[string]any) domain.Evidence {
	attrs["analysis_basis"] = *run.InputBasis
	return domain.Evidence{SchemaVersion: domain.SchemaVersion, EvidenceID: id, Source: source, EvidenceType: kind, SubjectRef: subject,
		AssertionLevel: domain.AssertionDerived, Summary: "sanitized golden fixture", Redacted: true, CollectedAt: run.StartedAt.Add(time.Second),
		Producer: "GOLDEN_FIXTURE", ProducerVersion: "1", AnalysisRunID: run.AnalysisRunID, Attributes: attrs}
}

func workloadSubject(ref domain.WorkloadRef) domain.Subject {
	return domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &ref}
}

func addFinding(input *Input, stage domain.FindingStage, id, rule, canonical string, severity domain.RiskLevel, assertion domain.AssertionLevel, confidence domain.Confidence, network bool) {
	source := map[domain.FindingStage]string{domain.StageQ1: "evd-trivy", domain.StageQ2: "evd-kgl", domain.StageQ3: "evd-rbac"}[stage]
	subject, scope := workloadSubject(input.Run.WorkloadRef), domain.ScopeWorkload
	if stage == domain.StageQ1 {
		subject = input.Evidence[0].SubjectRef
		scope = domain.ScopeArtifact
	}
	if network {
		source = "evd-network"
	}
	finding := domain.Finding{SchemaVersion: domain.SchemaVersion, FindingID: id, Stage: stage, Scope: scope, SubjectRef: subject,
		RuleID: rule, SourceRuleID: rule, CanonicalKey: canonical, Category: string(stage), Title: rule, Description: "golden fixture risk driver",
		Severity: severity, EffectState: domain.RiskEffectActive, AssertionLevel: assertion, Confidence: confidence,
		EvidenceRefs: []domain.EvidenceRef{{EvidenceID: source}}, Producer: "GOLDEN_FIXTURE", ProducerVersion: "1", AnalysisRunID: input.Run.AnalysisRunID, Attributes: map[string]any{}}
	if rule == "Q3.NETWORK.EXTERNAL_SERVICE" {
		finding.Attributes["service_name"] = "api"
	}
	input.Findings = append(input.Findings, finding)
	input.Run.OutputRefs = append(input.Run.OutputRefs, domain.ObjectRef{Type: domain.RefTypeFinding, ID: id})
}

func testFinding(input *Input, stage domain.FindingStage, id, rule, canonical string, severity domain.RiskLevel, network bool) domain.Finding {
	addFinding(input, stage, id, rule, canonical, severity, domain.AssertionDerived, domain.ConfidenceMedium, network)
	return input.Findings[len(input.Findings)-1]
}

func addTokenAccessIncident(input *Input) {
	run := input.Run
	observed := run.StartedAt.Add(20 * time.Second)
	evidenceID := "evd-runtime-token"
	fileHash := strings.Repeat("a", 64)
	e := domain.Evidence{SchemaVersion: domain.SchemaVersion, EvidenceID: evidenceID, Source: q4runtime.SourceTetragon, EvidenceType: "RUNTIME_EVENT",
		SubjectRef: workloadSubject(run.WorkloadRef), AssertionLevel: domain.AssertionObserved, Summary: "golden runtime observation", Redacted: true,
		ObservedAt: &observed, CollectedAt: observed.Add(time.Second), Producer: "GOLDEN_FIXTURE", ProducerVersion: "1",
		Attributes: map[string]any{"source_file_sha256": fileHash, "authenticity_verified": true}}
	input.RuntimeEvidence = append(input.RuntimeEvidence, e)
	input.Run.OutputRefs = append(input.Run.OutputRefs, domain.ObjectRef{Type: domain.RefTypeEvidence, ID: evidenceID})
	input.Run.OutputRefs = append(input.Run.OutputRefs, domain.ObjectRef{Type: domain.RefTypeRuntimeIncident, ID: "inc-token"})
	end := observed.Add(time.Second)
	input.Q4.Incidents = []q4incident.IncidentRecord{{IncidentKey: "token-access", AssertionLevel: domain.AssertionConfirmed,
		Incident: domain.RuntimeIncident{SchemaVersion: domain.SchemaVersion, IncidentID: "inc-token", WorkloadRef: run.WorkloadRef,
			IncidentType: "TOKEN_ACCESS", Title: "ServiceAccount token access", RuntimeThreatSeverity: domain.RiskLevelHigh, IncidentState: domain.IncidentStateOpen,
			Confidence: domain.ConfidenceHigh, StartAt: observed, EndAt: &end, EvidenceRefs: []domain.EvidenceRef{{EvidenceID: evidenceID}},
			CreatedAt: observed, UpdatedAt: end, Producer: "GOLDEN_FIXTURE", ProducerVersion: "1", AnalysisRunID: run.AnalysisRunID},
		Timeline: []q4incident.TimelineEntry{{Source: e.Source, EventKey: "event-token", EventType: "SERVICE_ACCOUNT_TOKEN_ACCESS", ObservedAt: observed,
			IngestedAt: e.CollectedAt, AttributionResolution: q4runtime.AssignmentResolved, EvidenceID: evidenceID}},
		Provenance: []q4incident.ImportProvenance{{Source: e.Source, SourceFileSHA256: fileHash, FormatVersion: "1", Authentic: true}}}}
}

func evidenceBySource(input *Input, source string) *domain.Evidence {
	for i := range input.Evidence {
		if input.Evidence[i].Source == source {
			return &input.Evidence[i]
		}
	}
	return nil
}

func syncQ2SecurityFacts(input *Input) {
	if evidence := evidenceBySource(input, "KUBEGUARD"); evidence != nil {
		evidence.Attributes["pod_security_facts"] = input.Q2.PodSecurity
	}
}

func requireDecision(t *testing.T, assessment Assessment) *domain.RiskDecision {
	t.Helper()
	if !assessment.Authoritative || assessment.Decision == nil || assessment.RiskDecisionID == "" {
		t.Fatalf("expected authoritative RiskDecision, got blockers: %+v", assessment.Blockers)
	}
	return assessment.Decision
}

func hasBlocker(assessment Assessment, code string) bool {
	for _, blocker := range assessment.Blockers {
		if blocker.Code == code {
			return true
		}
	}
	return false
}

func boolPtr(value bool) *bool { return &value }

func sameDecisionContent(a, b domain.RiskDecision) bool {
	a.RiskDecisionID, b.RiskDecisionID = "", ""
	a.CreatedAt, b.CreatedAt = time.Time{}, time.Time{}
	return fmtDecision(a) == fmtDecision(b)
}

func fmtDecision(value domain.RiskDecision) string {
	return strings.TrimSpace(string(mustJSON(value)))
}

func mustJSON(value any) []byte {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return encoded
}
