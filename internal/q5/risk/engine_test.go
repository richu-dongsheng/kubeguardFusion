package risk

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q1module "github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
	q2module "github.com/richu-dongsheng/kubeguard-fusion/internal/q2"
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

func TestReferenceScoreUsesOnlyQualifiedEvidenceBackedDrivers(t *testing.T) {
	t.Run("partial run with a valid Finding produces a bounded reference score", func(t *testing.T) {
		input, metadata := goldenInput()
		input.Run.Status = domain.RunStatusPartial
		input.Q1.CompleteCoverage = false
		input.Run.StageStatuses[0].Status = domain.StageStatusSucceeded
		input.Run.StageStatuses[0].Freshness = domain.FreshnessUnknown
		addFinding(&input, domain.StageQ2, "fnd_partial_high", "Q2.TEST", "Q2.TEST", domain.RiskLevelHigh, domain.AssertionPotential, domain.ConfidenceHigh, false)

		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		if got.Authoritative || got.Decision != nil || len(got.Blockers) == 0 {
			t.Fatalf("partial run unexpectedly became authoritative: %+v", got)
		}
		if got.ReferenceScore == nil {
			t.Fatal("expected eligible Q2 Finding to produce a reference score")
		}
		score := got.ReferenceScore
		if score.AlgorithmVersion != ReferenceAlgorithmVersion || score.Score != 70 || score.RiskLevel != domain.RiskLevelHigh ||
			score.Confidence != domain.ConfidenceLow || score.QualifyingDriverCount != 1 ||
			len(score.DriverRefs) != 1 || score.DriverRefs[0].ID != "fnd_partial_high" || len(score.Stages) != 1 || score.Stages[0] != "Q2" {
			t.Fatalf("unexpected reference score: %+v", score)
		}
		if !hasBlocker(got, "STAGE_NOT_FRESH") {
			t.Fatalf("unknown freshness blocker was lost: %+v", got.Blockers)
		}
	})

	t.Run("partial run scores Q1 Finding backed by production Trivy Mapper Evidence", func(t *testing.T) {
		input, _ := goldenInput()
		input.Run.Status = domain.RunStatusPartial
		input.Q1.CompleteCoverage = false
		input.Q4.CompleteCoverage = false
		addFinding(&input, domain.StageQ1, "fnd_partial_q1_high", "TRIVY-CVE", "Q1.CVE", domain.RiskLevelHigh, domain.AssertionObserved, domain.ConfidenceMedium, false)
		got := referenceScore(input)
		if got == nil || got.Score != 70 || got.QualifyingDriverCount != 1 || len(got.DriverRefs) != 1 || got.DriverRefs[0].ID != "fnd_partial_q1_high" {
			t.Fatalf("production Trivy Mapper Evidence did not qualify a partial Q1 risk driver: %+v", got)
		}
	})

	t.Run("no qualifying findings does not produce a zero score", func(t *testing.T) {
		input, metadata := goldenInput()
		input.Run.Status = domain.RunStatusPartial
		input.Q4.CompleteCoverage = false
		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		if got.ReferenceScore != nil {
			t.Fatalf("empty partial snapshot produced a false low/zero risk: %+v", got.ReferenceScore)
		}
	})

	t.Run("cross run or untrusted evidence Finding is excluded", func(t *testing.T) {
		input, _ := goldenInput()
		input.Run.Status = domain.RunStatusPartial
		input.Q4.CompleteCoverage = false
		finding := testFinding(&input, domain.StageQ2, "fnd_cross_run", "Q2.TEST", "Q2.TEST", domain.RiskLevelCritical, false)
		input.Findings[len(input.Findings)-1].AnalysisRunID = "another-run"
		if got := referenceScore(input); got != nil {
			t.Fatalf("cross-run Finding was scored: %+v (finding=%+v)", got, finding)
		}
		input.Findings[len(input.Findings)-1].AnalysisRunID = input.Run.AnalysisRunID
		input.Findings[len(input.Findings)-1].EvidenceRefs[0].EvidenceID = "missing-evidence"
		if got := referenceScore(input); got != nil {
			t.Fatalf("Finding without valid supporting Evidence was scored: %+v", got)
		}
	})

	t.Run("unsupported Q2 schema cannot support a reference score", func(t *testing.T) {
		input, _ := goldenInput()
		input.Run.Status = domain.RunStatusPartial
		input.Q4.CompleteCoverage = false
		addFinding(&input, domain.StageQ2, "fnd_bad_q2_schema", "Q2.TEST", "Q2.TEST", domain.RiskLevelCritical, domain.AssertionPotential, domain.ConfidenceHigh, false)
		for i := range input.Evidence {
			if input.Evidence[i].EvidenceID == "evd-kgl" {
				input.Evidence[i].Attributes["scanner_schema_version"] = "99.0"
			}
		}
		if got := referenceScore(input); got != nil {
			t.Fatalf("Finding with unsupported scanner schema was scored: %+v", got)
		}
	})

	t.Run("Q3 Evidence must remain bound to its exact RBAC and network projection", func(t *testing.T) {
		input, _ := goldenInput()
		input.Run.Status = domain.RunStatusPartial
		input.Q1.CompleteCoverage = false
		addFinding(&input, domain.StageQ3, "fnd_bad_q3_link", "Q3.TEST", "Q3.TEST", domain.RiskLevelHigh, domain.AssertionDerived, domain.ConfidenceHigh, false)
		input.Q3.RBACEvidenceID = "evd-other-rbac"
		if got := referenceScore(input); got != nil {
			t.Fatalf("Finding with mismatched Q3 Evidence linkage was scored: %+v", got)
		}
	})

	t.Run("unknown Q3 artifact schemas cannot support a reference score", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			evidence string
		}{
			{name: "RBAC", evidence: "evd-rbac"},
			{name: "network", evidence: "evd-network"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				input, _ := goldenInput()
				input.Run.Status = domain.RunStatusPartial
				input.Q1.CompleteCoverage = false
				addFinding(&input, domain.StageQ3, "fnd_unknown_q3_schema", "Q3.TEST", "Q3.TEST", domain.RiskLevelHigh, domain.AssertionDerived, domain.ConfidenceHigh, tc.name == "network")
				for i := range input.Evidence {
					if input.Evidence[i].EvidenceID == tc.evidence {
						input.Evidence[i].Attributes["artifact_schema_version"] = "99.0"
					}
				}
				if got := referenceScore(input); got != nil {
					t.Fatalf("Finding with unknown %s schema was scored: %+v", tc.name, got)
				}
			})
		}
	})

	t.Run("supported historical Q3 network schema remains eligible", func(t *testing.T) {
		input, _ := goldenInput()
		input.Run.Status = domain.RunStatusPartial
		input.Q1.CompleteCoverage = false
		addFinding(&input, domain.StageQ3, "fnd_q3_network_legacy", "Q3.NETWORK.EXTERNAL_SERVICE", "Q3.NETWORK.EXTERNAL_SERVICE", domain.RiskLevelHigh, domain.AssertionDerived, domain.ConfidenceHigh, true)
		for i := range input.Evidence {
			if input.Evidence[i].EvidenceID == "evd-network" {
				input.Evidence[i].Attributes["artifact_schema_version"] = q3PreviousNetworkSchemaVersion
			}
		}
		if got := referenceScore(input); got == nil {
			t.Fatal("supported historical network schema was excluded")
		}
	})

	t.Run("authoritative RiskDecision remains unchanged and has no reference score", func(t *testing.T) {
		input, metadata := goldenInput()
		addFinding(&input, domain.StageQ2, "fnd_auth_high", "Q2.TEST", "Q2.TEST", domain.RiskLevelHigh, domain.AssertionDerived, domain.ConfidenceHigh, false)
		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		decision := requireDecision(t, got)
		if decision.PriorityScore != 70 || decision.UnifiedRiskLevel != domain.RiskLevelHigh || got.ReferenceScore != nil {
			t.Fatalf("authoritative result changed or reference score leaked into it: %+v", got)
		}
	})

	t.Run("ordinary runtime event is not a risk driver", func(t *testing.T) {
		input, metadata := goldenInput()
		input.Run.Status = domain.RunStatusPartial
		addTokenAccessIncident(&input)
		input.Q4.Incidents = nil
		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		if got.ReferenceScore != nil {
			t.Fatalf("ordinary runtime event was scored without a qualified Incident: %+v", got.ReferenceScore)
		}
	})

	t.Run("corroborated incident may contribute without cross stage amplification", func(t *testing.T) {
		input, metadata := goldenInput()
		input.Run.Status = domain.RunStatusPartial
		input.Q1.CompleteCoverage = false
		addTokenAccessIncident(&input)
		got, err := NewEngine().Evaluate(input, metadata)
		if err != nil {
			t.Fatal(err)
		}
		if got.Authoritative || got.Decision != nil || got.ReferenceScore == nil || got.ReferenceScore.Score != 70 ||
			got.ReferenceScore.RiskLevel != domain.RiskLevelHigh || len(got.ReferenceScore.DriverRefs) != 1 ||
			got.ReferenceScore.DriverRefs[0].Type != domain.RefTypeRuntimeIncident {
			t.Fatalf("expected a facts-only incident reference score, got %+v", got)
		}
	})

	t.Run("failed run never presents a successful reference assessment", func(t *testing.T) {
		input, _ := goldenInput()
		input.Run.Status = domain.RunStatusFailed
		addFinding(&input, domain.StageQ2, "fnd_failed_high", "Q2.TEST", "Q2.TEST", domain.RiskLevelHigh, domain.AssertionDerived, domain.ConfidenceHigh, false)
		if got := referenceScore(input); got != nil {
			t.Fatalf("failed run produced reference score: %+v", got)
		}
	})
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
		{"Q1 valid Cosign does not bypass incomplete coverage", func(in *Input) {
			in.Q1.CompleteCoverage = false
			evidenceBySource(in, "TRIVY").Attributes["coverage_complete"] = false
		}, "Q1_COVERAGE_INCOMPLETE"},
		{"Q2 missing schema", func(in *Input) { delete(evidenceBySource(in, "KUBEGUARD").Attributes, "scanner_schema_version") }, "Q2_SCANNER_SCHEMA_MISSING"},
		{"Q2 malformed schema", func(in *Input) {
			evidenceBySource(in, "KUBEGUARD").Attributes["scanner_schema_version"] = "not-a-version"
		}, "Q2_SCANNER_SCHEMA_MISSING"},
		{"Q2 unsupported schema", func(in *Input) { evidenceBySource(in, "KUBEGUARD").Attributes["scanner_schema_version"] = "9.9" }, "Q2_SCANNER_SCHEMA_MISSING"},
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
		{"missing Trivy DB metadata", func(in *Input) {
			delete(evidenceBySource(in, "TRIVY").Attributes, "database_updated_at")
		}, "Q1_DB_METADATA_MISSING"},
		{"missing Trivy DB version", func(in *Input) {
			delete(evidenceBySource(in, "TRIVY").Attributes, "database_version")
		}, "Q1_DB_METADATA_MISSING"},
		{"expired Trivy DB", func(in *Input) {
			evidenceBySource(in, "TRIVY").Attributes["database_updated_at"] = in.Run.CompletedAt.Add(-Q1MaxAge - time.Second).Format(time.RFC3339Nano)
		}, "Q1_DB_STALE"},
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

func TestQ1EvidenceIdentityContractRejectsMismatches(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Input)
	}{
		{"wrong workload UID", func(in *Input) { evidenceBySource(in, "TRIVY").SubjectRef.Workload.UID = "other-uid" }},
		{"wrong workload name", func(in *Input) { evidenceBySource(in, "TRIVY").SubjectRef.Workload.Name = "other-workload" }},
		{"missing digest set", func(in *Input) { delete(evidenceBySource(in, "TRIVY").Attributes, "image_digests") }},
		{"extra digest", func(in *Input) {
			attrs := evidenceBySource(in, "TRIVY").Attributes
			digests := []string{in.Run.InputBasis.ImageDigests[0], "sha256:" + strings.Repeat("b", 64)}
			sort.Strings(digests)
			attrs["image_digests"] = digests
		}},
		{"missing verified artifact", func(in *Input) { in.Q1.Artifact = nil }},
		{"unconfirmed image summary", func(in *Input) {
			attrs := evidenceBySource(in, "TRIVY").Attributes
			var summaries []q1module.ImageSummary
			if !decodeAttribute(attrs["image_summaries"], &summaries) {
				t.Fatal("decode summaries")
			}
			summaries[0].RuntimeConfirmed = false
			attrs["image_summaries"] = summaries
		}},
		{"summary digest mismatch", func(in *Input) {
			attrs := evidenceBySource(in, "TRIVY").Attributes
			var summaries []q1module.ImageSummary
			if !decodeAttribute(attrs["image_summaries"], &summaries) {
				t.Fatal("decode summaries")
			}
			summaries[0].Digest = "sha256:" + strings.Repeat("c", 64)
			attrs["image_summaries"] = summaries
		}},
		{"artifact digest mismatch with valid hash", func(in *Input) {
			old := in.Run.InputBasis.ImageDigests[0]
			updated := "sha256:" + strings.Repeat("d", 64)
			in.Q1.Artifact = bytes.Replace(in.Q1.Artifact, []byte(old), []byte(updated), 1)
			digest := sha256.Sum256(in.Q1.Artifact)
			evidenceBySource(in, "TRIVY").Attributes["artifact_sha256"] = hex.EncodeToString(digest[:])
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input, metadata := goldenInput()
			tc.mutate(&input)
			got, err := NewEngine().Evaluate(input, metadata)
			if err != nil {
				t.Fatal(err)
			}
			if got.Decision != nil || !hasBlocker(got, "EVIDENCE_WORKLOAD_MISMATCH") {
				t.Fatalf("invalid Q1 identity accepted: %+v", got.Blockers)
			}
		})
	}
}

func TestQ1EvidenceSupportsExactMultipleRuntimeDigestSet(t *testing.T) {
	input, metadata := goldenInput()
	second := "sha256:" + strings.Repeat("b", 64)
	updateGoldenQ1Digests(&input, []string{input.Run.InputBasis.ImageDigests[0], second})
	got, err := NewEngine().Evaluate(input, metadata)
	if err != nil {
		t.Fatal(err)
	}
	requireDecision(t, got)

	// A multi-image Evidence that drops one member of the trusted set is rejected.
	input, metadata = goldenInput()
	updateGoldenQ1Digests(&input, []string{input.Run.InputBasis.ImageDigests[0], second})
	trivy := evidenceBySource(&input, "TRIVY")
	trivy.Attributes["image_digests"] = []string{input.Run.InputBasis.ImageDigests[0]}
	got, err = NewEngine().Evaluate(input, metadata)
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != nil || !hasBlocker(got, "EVIDENCE_WORKLOAD_MISMATCH") {
		t.Fatalf("multi-image digest omission was accepted: %+v", got.Blockers)
	}
}

func TestProductionQ1AndQ2MapperProjectionsPassQ5Gate(t *testing.T) {
	input, metadata := goldenInput()
	ref := input.Run.WorkloadRef
	mapper, err := q2module.NewResultMapper(goldenQ2IDs{}, goldenQ2Clock{at: *input.Run.CompletedAt})
	if err != nil {
		t.Fatal(err)
	}
	q2Result := &kubeguard.Result{SchemaVersion: kubeguard.ContractSchemaVersion, ScannerVersion: kubeguard.ScannerVersion,
		Status: kubeguard.StatusCompleted, ResourceCounts: kubeguard.ResourceCounts{Total: 1, Scanned: 1},
		FindingCounts: kubeguard.FindingCounts{}, Findings: []kubeguard.Finding{}, SkippedResources: []kubeguard.SkippedResource{}, Diagnostics: []kubeguard.Diagnostic{}}
	q2Mapped, err := mapper.Map(input.Run, q2module.LiveScanOutcome{Result: q2Result, Source: &q2module.SourceMetadata{
		Ref: ref, UID: ref.UID, Generation: input.Run.InputBasis.WorkloadGeneration,
		ResourceVersion: input.Run.InputBasis.WorkloadResourceVersion,
		PodSecurity: q2module.PodSecurityFacts{ServiceAccountName: input.Q2.PodSecurity.ServiceAccountName,
			AutomountServiceAccountToken: input.Q2.PodSecurity.AutomountServiceAccountToken,
			PrivilegedContainers:         input.Q2.PodSecurity.PrivilegedContainers},
	}})
	if err != nil {
		t.Fatalf("production Q2 Mapper.Map: %v", err)
	}
	if q2Mapped.Evidence.Attributes["scanner_schema_version"] != kubeguard.ContractSchemaVersion {
		t.Fatalf("Q2 Mapper schema type/value = %#v", q2Mapped.Evidence.Attributes["scanner_schema_version"])
	}
	rows := input.Evidence[:0]
	for _, row := range input.Evidence {
		if row.Source != "KUBEGUARD" {
			rows = append(rows, row)
		}
	}
	input.Evidence = append(rows, q2Mapped.Evidence)
	refs := input.Run.OutputRefs[:0]
	for _, ref := range input.Run.OutputRefs {
		if ref.ID != "evd-kgl" {
			refs = append(refs, ref)
		}
	}
	input.Run.OutputRefs = append(refs, domain.ObjectRef{Type: domain.RefTypeEvidence, ID: q2Mapped.Evidence.EvidenceID})
	got, err := NewEngine().Evaluate(input, metadata)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Authoritative || len(got.Blockers) != 0 {
		t.Fatalf("production Q1/Q2 mapper output did not pass Q5: %+v", got.Blockers)
	}

	input.Run.Status = domain.RunStatusPartial
	input.Q1.CompleteCoverage = false
	addFinding(&input, domain.StageQ2, "fnd_partial_q2_high", "Q2.TEST", "Q2.TEST", domain.RiskLevelHigh, domain.AssertionPotential, domain.ConfidenceHigh, false)
	input.Findings[len(input.Findings)-1].EvidenceRefs = []domain.EvidenceRef{{EvidenceID: q2Mapped.Evidence.EvidenceID}}
	got, err = NewEngine().Evaluate(input, metadata)
	if err != nil {
		t.Fatal(err)
	}
	if got.Authoritative || got.ReferenceScore == nil || got.ReferenceScore.Score != 70 || got.ReferenceScore.DriverRefs[0].ID != "fnd_partial_q2_high" {
		t.Fatalf("production Q2 Mapper Evidence did not support a bounded reference score: %+v", got)
	}
}

type goldenQ2IDs struct{}

func (goldenQ2IDs) NewID(string) (string, error) { return "evd-q2-golden", nil }

type goldenQ2Clock struct{ at time.Time }

func (c goldenQ2Clock) Now() time.Time { return c.at }

func updateGoldenQ1Digests(input *Input, digests []string) {
	sort.Strings(digests)
	basis := *input.Run.InputBasis
	basis.ImageDigests = append([]string(nil), digests...)
	input.Run.InputBasis = &basis
	input.Q1.Artifact = nil
	for i := range input.Evidence {
		if input.Evidence[i].Source == "TRIVY" {
			input.Evidence = append(input.Evidence[:i], input.Evidence[i+1:]...)
			break
		}
	}
	mapped := goldenQ1Mapped(input.Run, digests)
	input.Q1.Artifact = mapped.Artifact
	input.Evidence = append(input.Evidence, mapped.Evidence)
	for i := range input.Evidence {
		if input.Evidence[i].Source == "TRIVY" {
			continue
		}
		input.Evidence[i].Attributes["analysis_basis"] = basis
	}
	input.Q1.Images = nil
	for _, digest := range digests {
		input.Q1.Images = append(input.Q1.Images, Q1Image{Digest: digest, RuntimeConfirmed: true, ScanStatus: "COMPLETED", SignatureStatus: "VERIFIED"})
	}
	input.Q4.AnalysisBasis = basis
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
	q1Mapped := goldenQ1Mapped(run, []string{digest})
	input := Input{Run: run, Evidence: []domain.Evidence{}, Findings: []domain.Finding{}, RuntimeEvidence: []domain.Evidence{}, Q1: Q1Context{ScanStatus: "COMPLETED", CompleteCoverage: true, Artifact: q1Mapped.Artifact, Images: []Q1Image{{Digest: digest, RuntimeConfirmed: true, ScanStatus: "COMPLETED", SignatureStatus: "VERIFIED"}}},
		Q2: Q2Context{ScannerStatus: "COMPLETED", CompleteCoverage: true, PodSecurity: PodSecurityFacts{ServiceAccountName: "default", PrivilegedContainers: []string{}}},
		Q3: Q3Context{CompleteCoverage: true, RBACCompleteCoverage: true, NetworkCompleteCoverage: true, RBACEvidenceID: "evd-rbac", NetworkEvidenceID: "evd-network", ServiceAccountName: "default", ServiceAccountNamespace: ref.Namespace, Permissions: []Permission{}, Services: []NetworkService{}},
		Q4: &q4incident.Analysis{SchemaVersion: q4incident.SchemaVersion, AnalysisRunID: run.AnalysisRunID, WorkloadRef: ref, AnalysisBasis: basis, AnalysisAt: completed,
			AnalysisWindow: q4incident.Window{Start: completed.Add(-q4incident.DefaultLookback), End: completed}, CompleteCoverage: true,
			SourceCoverage: []q4incident.SourceCoverage{{Source: q4runtime.SourceFalco, ImportCount: 1, SourceFileSHA256: []string{strings.Repeat("f", 64)}, WindowCovered: true, AuthenticityVerified: true, Complete: true}, {Source: q4runtime.SourceTetragon, ImportCount: 1, SourceFileSHA256: []string{strings.Repeat("a", 64)}, WindowCovered: true, AuthenticityVerified: true, Complete: true}}, Incidents: []q4incident.IncidentRecord{}}}
	input.Evidence = append(input.Evidence,
		q1Mapped.Evidence,
		evidence("evd-kgl", "KUBEGUARD", "SCAN_RESULT", workloadSubject(ref), run, map[string]any{"scanner_status": "COMPLETED", "coverage_complete": true, "unknown_finding_count": 0, "scanner_version": "0.2.0", "artifact_schema_version": "1.0", "scanner_schema_version": "1.0", "pod_security_facts": input.Q2.PodSecurity}),
		evidence("evd-rbac", "RBAC_ANALYZER", "CONFIG_FRAGMENT", workloadSubject(ref), run, map[string]any{"analysis_basis": basis, "artifact_schema_version": "1.0", "complete_coverage": true}),
		evidence("evd-network", "NETWORK_ANALYZER", "CONFIG_FRAGMENT", workloadSubject(ref), run, map[string]any{"analysis_basis": basis, "artifact_schema_version": "1.0", "complete_coverage": true, "rbac_evidence_id": "evd-rbac"}),
	)
	input.Run.OutputRefs = append(input.Run.OutputRefs, domain.ObjectRef{Type: domain.RefTypeEvidence, ID: q1Mapped.Evidence.EvidenceID}, domain.ObjectRef{Type: domain.RefTypeEvidence, ID: "evd-kgl"}, domain.ObjectRef{Type: domain.RefTypeEvidence, ID: "evd-rbac"}, domain.ObjectRef{Type: domain.RefTypeEvidence, ID: "evd-network"})
	input.Q3.Services = []NetworkService{}
	return input, DecisionMetadata{RiskDecisionID: "risk-golden", CreatedAt: completed}
}

type goldenQ1IDs struct{}

func (goldenQ1IDs) NewID(string) (string, error) { return "evd-q1-golden", nil }

func goldenQ1Mapped(run domain.AnalysisRun, digests []string) q1module.MappedResult {
	mapper, err := q1module.NewResultMapper(goldenQ1IDs{})
	if err != nil {
		panic(err)
	}
	images := make([]q1module.ImageAssessment, 0, len(digests))
	for _, digest := range digests {
		image := domain.ImageRef{Registry: "ghcr.io", Repository: "demo/api", Digest: digest}
		images = append(images, q1module.ImageAssessment{
			Image: image, RuntimeConfirmed: true, ScanStatus: q1module.ImageScanCompleted,
			Occurrences: []q1module.ImageOccurrence{{PodName: "api-0", ContainerName: "api", IdentitySource: "RUNTIME_IMAGE_ID"}, {PodName: "api-0", ContainerName: "sidecar", IdentitySource: "RUNTIME_IMAGE_ID"}},
			Signature:   q1module.SignatureResult{Status: q1module.SignatureVerified},
			Report: &q1module.ImageScanReport{SchemaVersion: 2, ArtifactName: image.Registry + "/" + image.Repository + "@" + digest,
				ArtifactType: "container_image", RepoDigests: []string{image.Registry + "/" + image.Repository + "@" + digest}, ResultCount: 1, VulnerabilityTargetCount: 1, Vulnerabilities: []q1module.Vulnerability{}},
		})
	}
	completed := *run.CompletedAt
	outcome := q1module.Outcome{AnalysisRunID: run.AnalysisRunID, WorkloadRef: run.WorkloadRef, Basis: *run.InputBasis,
		Status: q1module.ScanStatusCompleted, CompleteCoverage: true, Scanner: q1module.ScannerMetadata{Version: "0.75.0", DatabaseVersion: q1module.SupportedTrivyDatabaseVersion, DatabaseUpdatedAt: completed.Add(-time.Hour).Format(time.RFC3339Nano)},
		Images: images, CompletedAt: completed}
	mapped, err := mapper.Map(run, outcome)
	if err != nil {
		panic(err)
	}
	return mapped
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
	source := map[domain.FindingStage]string{domain.StageQ2: "evd-kgl", domain.StageQ3: "evd-rbac"}[stage]
	if stage == domain.StageQ1 {
		for _, row := range input.Evidence {
			if row.Source == "TRIVY" {
				source = row.EvidenceID
				break
			}
		}
	}
	subject, scope := workloadSubject(input.Run.WorkloadRef), domain.ScopeWorkload
	if stage == domain.StageQ1 {
		image := domain.ImageRef{Registry: "ghcr.io", Repository: "demo/api", Digest: input.Q1.Images[0].Digest}
		subject = domain.Subject{Kind: domain.SubjectKindImage, Image: &image}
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
