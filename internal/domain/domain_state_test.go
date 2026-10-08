package domain_test

import (
	"encoding/json"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

// TestEnumValidValues locks down every frozen enum value set from 02 and 03, so
// a future refactor cannot silently drop or rename a state.
func TestEnumValidValues(t *testing.T) {
	t.Run("RiskEffectState", func(t *testing.T) {
		valid := []domain.RiskEffectState{
			domain.RiskEffectActive, domain.RiskEffectPrevented,
			domain.RiskEffectBlocked, domain.RiskEffectRemediated,
		}
		assertAllValid(t, valid)
		if domain.RiskEffectState("OBSERVED").IsValid() {
			t.Error("OBSERVED belongs to AssertionLevel, not RiskEffectState (02 §0, §17)")
		}
		if domain.RiskEffectState("").IsValid() {
			t.Error("empty RiskEffectState must be invalid")
		}
	})

	t.Run("AssertionLevel", func(t *testing.T) {
		valid := []domain.AssertionLevel{
			domain.AssertionPotential, domain.AssertionDerived, domain.AssertionObserved,
			domain.AssertionCorroborated, domain.AssertionConfirmed,
		}
		assertAllValid(t, valid)
		if domain.AssertionLevel("ACTIVE").IsValid() {
			t.Error("ACTIVE belongs to RiskEffectState, not AssertionLevel")
		}
	})

	t.Run("Confidence", func(t *testing.T) {
		assertAllValid(t, []domain.Confidence{
			domain.ConfidenceLow, domain.ConfidenceMedium, domain.ConfidenceHigh,
		})
		if domain.Confidence("CRITICAL").IsValid() {
			t.Error("CRITICAL is a RiskLevel, not a Confidence")
		}
	})

	t.Run("RiskLevel", func(t *testing.T) {
		assertAllValid(t, []domain.RiskLevel{
			domain.RiskLevelLow, domain.RiskLevelMedium,
			domain.RiskLevelHigh, domain.RiskLevelCritical,
		})
	})

	t.Run("ControlOutcome", func(t *testing.T) {
		assertAllValid(t, []domain.ControlOutcome{
			domain.ControlOutcomeAllow, domain.ControlOutcomeDeny, domain.ControlOutcomeWarn,
			domain.ControlOutcomeAudit, domain.ControlOutcomeError, domain.ControlOutcomeUnknown,
		})
		if domain.ControlOutcome("PREVENTED").IsValid() {
			t.Error("PREVENTED is a RiskEffectState, not a ControlOutcome (02 §5)")
		}
	})

	t.Run("ReachabilityState", func(t *testing.T) {
		assertAllValid(t, []domain.ReachabilityState{
			domain.ReachabilityAllowed, domain.ReachabilityBlocked,
			domain.ReachabilityPartiallyBlocked, domain.ReachabilityUnknown,
		})
		if domain.ReachabilityState("POTENTIAL").IsValid() {
			t.Error("POTENTIAL is an AssertionLevel, not a ReachabilityState (02 §17)")
		}
	})

	t.Run("AttackPathKind", func(t *testing.T) {
		assertAllValid(t, []domain.AttackPathKind{
			domain.AttackPathKindExposure, domain.AttackPathKindVerified,
		})
	})

	t.Run("IncidentState", func(t *testing.T) {
		assertAllValid(t, []domain.IncidentState{
			domain.IncidentStateOpen, domain.IncidentStateInvestigating,
			domain.IncidentStateResponseProposed, domain.IncidentStateAuthorized,
			domain.IncidentStateContained, domain.IncidentStateVerified,
			domain.IncidentStateResolved,
		})
	})

	t.Run("ResponseActionState", func(t *testing.T) {
		assertAllValid(t, []domain.ResponseActionState{
			domain.ResponseActionProposed, domain.ResponseActionAwaitingApproval,
			domain.ResponseActionAuthorized, domain.ResponseActionExecuting,
			domain.ResponseActionSucceeded, domain.ResponseActionVerified,
			domain.ResponseActionFailed, domain.ResponseActionDenied,
			domain.ResponseActionRolledBack,
		})
	})

	t.Run("ActionRiskClass", func(t *testing.T) {
		assertAllValid(t, []domain.ActionRiskClass{
			domain.ActionRiskR0, domain.ActionRiskR1, domain.ActionRiskR2, domain.ActionRiskR3,
		})
		if domain.ActionRiskClass("R4").IsValid() {
			t.Error("R4 is not a defined Action Risk Class")
		}
	})

	t.Run("DecisionState", func(t *testing.T) {
		assertAllValid(t, []domain.DecisionState{
			domain.DecisionStateNormal, domain.DecisionStateWatch,
			domain.DecisionStateInvestigate, domain.DecisionStateResponseRecommended,
			domain.DecisionStateContainmentRecommended,
		})
	})

	t.Run("FreshnessState", func(t *testing.T) {
		assertAllValid(t, []domain.FreshnessState{
			domain.FreshnessFresh, domain.FreshnessStale, domain.FreshnessUnknown,
		})
	})

	t.Run("SourceHealthState", func(t *testing.T) {
		assertAllValid(t, []domain.SourceHealthState{
			domain.SourceHealthHealthy, domain.SourceHealthDegraded,
			domain.SourceHealthUnavailable, domain.SourceHealthUnknown,
		})
	})

	t.Run("FindingStage", func(t *testing.T) {
		assertAllValid(t, []domain.FindingStage{
			domain.StageQ1, domain.StageQ2, domain.StageQ3, domain.StageQ4,
		})
		if domain.FindingStage("Q5").IsValid() {
			t.Error("Q5 owns Unified Risk and does not produce Findings (agent.md §9)")
		}
	})

	t.Run("FindingScope", func(t *testing.T) {
		assertAllValid(t, []domain.FindingScope{
			domain.ScopeArtifact, domain.ScopeWorkload, domain.ScopeNamespace,
			domain.ScopeCluster, domain.ScopeRuntime,
		})
	})

	t.Run("BehaviorCategory", func(t *testing.T) {
		assertAllValid(t, []domain.BehaviorCategory{
			domain.BehaviorProcessExecution, domain.BehaviorShellExecution,
			domain.BehaviorCredentialAccess, domain.BehaviorSensitiveFileAccess,
			domain.BehaviorToolExecution, domain.BehaviorNetworkConnection,
			domain.BehaviorPrivilegeActivity,
		})
	})

	t.Run("AnalysisRunType", func(t *testing.T) {
		assertAllValid(t, []domain.AnalysisRunType{
			domain.RunTypeFullAnalysis, domain.RunTypeTargetedRefresh,
			domain.RunTypePreActionValidation, domain.RunTypePostActionVerification,
			domain.RunTypeIncidentContextRefresh,
		})
	})

	t.Run("AnalysisRunStatus", func(t *testing.T) {
		assertAllValid(t, []domain.AnalysisRunStatus{
			domain.RunStatusPending, domain.RunStatusRunning, domain.RunStatusSucceeded,
			domain.RunStatusPartial, domain.RunStatusFailed, domain.RunStatusInvalidated,
		})
	})

	t.Run("AnalysisRunStatusTerminal", func(t *testing.T) {
		// PENDING 与 RUNNING 是非终态：进程重启后需要 reconciliation 收尾。
		nonTerminal := []domain.AnalysisRunStatus{domain.RunStatusPending, domain.RunStatusRunning}
		for _, status := range nonTerminal {
			if status.IsTerminal() {
				t.Errorf("%s.IsTerminal() = true, want false", status)
			}
		}
		terminal := []domain.AnalysisRunStatus{
			domain.RunStatusSucceeded, domain.RunStatusPartial,
			domain.RunStatusFailed, domain.RunStatusInvalidated,
		}
		for _, status := range terminal {
			if !status.IsTerminal() {
				t.Errorf("%s.IsTerminal() = false, want true", status)
			}
		}
	})

	t.Run("ExclusionReason", func(t *testing.T) {
		assertAllValid(t, []domain.ExclusionReason{
			domain.ExclusionPrevented, domain.ExclusionBlocked, domain.ExclusionRemediated,
			domain.ExclusionDuplicateSemanticRisk, domain.ExclusionStaleContext,
		})
	})

	t.Run("ActionType", func(t *testing.T) {
		assertAllValid(t, []domain.ActionType{
			domain.ActionGenerateReport, domain.ActionAddReviewLabel,
			domain.ActionGenerateManifestPatch, domain.ActionApplyManifestPatch,
			domain.ActionGenerateRBACCandidate, domain.ActionGenerateNetworkPolicyCandidate,
			domain.ActionQuarantineWorkload, domain.ActionRollbackQuarantine,
		})
	})
}

// TestAnalysisRunStatusRiskDecisionGate pins the Freshness Gate rule from 03 §20:
// only a SUCCEEDED run may produce a new authoritative RiskDecision. PENDING,
// RUNNING, PARTIAL, FAILED and INVALIDATED runs must not.
func TestAnalysisRunStatusRiskDecisionGate(t *testing.T) {
	cases := []struct {
		status domain.AnalysisRunStatus
		want   bool
	}{
		{domain.RunStatusSucceeded, true},
		{domain.RunStatusPending, false},
		{domain.RunStatusPartial, false},
		{domain.RunStatusFailed, false},
		{domain.RunStatusInvalidated, false},
		{domain.RunStatusRunning, false},
	}

	for _, tc := range cases {
		t.Run(string(tc.status), func(t *testing.T) {
			if got := tc.status.MayProduceRiskDecision(); got != tc.want {
				t.Errorf("%s.MayProduceRiskDecision() = %v, want %v", tc.status, got, tc.want)
			}
		})
	}
}

// TestEnumJSONEncoding verifies enums serialize as plain UPPER_SNAKE strings.
func TestEnumJSONEncoding(t *testing.T) {
	payload := struct {
		Effect    domain.RiskEffectState   `json:"effect_state"`
		Assertion domain.AssertionLevel    `json:"assertion_level"`
		Freshness domain.FreshnessState    `json:"freshness"`
		Outcome   domain.ControlOutcome    `json:"outcome"`
		Reach     domain.ReachabilityState `json:"reachability_state"`
	}{
		Effect:    domain.RiskEffectPrevented,
		Assertion: domain.AssertionCorroborated,
		Freshness: domain.FreshnessStale,
		Outcome:   domain.ControlOutcomeDeny,
		Reach:     domain.ReachabilityPartiallyBlocked,
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal enums: %v", err)
	}

	want := `{"effect_state":"PREVENTED","assertion_level":"CORROBORATED","freshness":"STALE","outcome":"DENY","reachability_state":"PARTIALLY_BLOCKED"}`
	if string(raw) != want {
		t.Errorf("enum json = %s, want %s", raw, want)
	}
}

// TestValidationErrorDoesNotLeakValues checks that the validation error renders a
// short field-level message and never wraps arbitrary content.
func TestValidationErrorDoesNotLeakValues(t *testing.T) {
	err := &domain.ValidationError{Field: "effect_state", Problem: "unknown enum value", Value: "BOGUS"}
	if got, want := err.Error(), "effect_state: unknown enum value (BOGUS)"; got != want {
		t.Errorf("ValidationError.Error() = %q, want %q", got, want)
	}

	empty := &domain.ValidationError{Field: "confidence", Problem: "must not be empty"}
	if got, want := empty.Error(), "confidence: must not be empty"; got != want {
		t.Errorf("ValidationError.Error() = %q, want %q", got, want)
	}
}

// assertAllValid fails when any value in the set is rejected.
func assertAllValid[T interface{ IsValid() bool }](t *testing.T, values []T) {
	t.Helper()
	for _, v := range values {
		if !v.IsValid() {
			t.Errorf("%v reported invalid", v)
		}
	}
}
