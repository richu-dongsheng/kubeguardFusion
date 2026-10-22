package analysis

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q5risk "github.com/richu-dongsheng/kubeguard-fusion/internal/q5/risk"
)

func TestNotAnalyzedStageListSerializesEmptyListInsteadOfNull(t *testing.T) {
	stages := []StageAnalysis{
		{Stage: "Q1", State: StageAnalysisSucceeded},
		{Stage: "Q2", State: StageAnalysisFailed},
		{Stage: "Q3", State: StageAnalysisSkipped},
		{Stage: "Q4", State: StageAnalysisSucceeded},
		{Stage: "Q5", State: StageAnalysisSucceeded},
	}

	got := NotAnalyzedStageList(stages)
	if got == nil {
		t.Fatal("NotAnalyzedStageList returned nil for a profile with no NOT_ANALYZED stages")
	}

	encoded, err := json.Marshal(struct {
		NotAnalyzedStages []string `json:"not_analyzed_stages"`
	}{NotAnalyzedStages: got})
	if err != nil {
		t.Fatalf("marshal profile field: %v", err)
	}
	if string(encoded) != `{"not_analyzed_stages":[]}` {
		t.Fatalf("not_analyzed_stages JSON = %s, want an empty JSON array", encoded)
	}
}

func TestApplyQ3ProfileStateKeepsNoteConsistentWithStatusCoverageAndFreshness(t *testing.T) {
	tests := []struct {
		name               string
		stage              *domain.StageRunStatus
		coverageIncomplete bool
		wantState          StageAnalysisState
		wantNote           string
		avoidNote          string
	}{
		{
			name:      "succeeded fresh with complete coverage",
			stage:     &domain.StageRunStatus{Stage: domain.StageQ3, Status: domain.StageStatusSucceeded, Freshness: domain.FreshnessFresh},
			wantState: StageAnalysisSucceeded, wantNote: "覆盖满足", avoidNote: "尚未执行",
		},
		{
			name:      "succeeded with unknown freshness",
			stage:     &domain.StageRunStatus{Stage: domain.StageQ3, Status: domain.StageStatusSucceeded, Freshness: domain.FreshnessUnknown},
			wantState: StageAnalysisSucceeded, wantNote: "Freshness 为 UNKNOWN", avoidNote: "analyzer not implemented",
		},
		{
			name:               "succeeded with incomplete coverage",
			stage:              &domain.StageRunStatus{Stage: domain.StageQ3, Status: domain.StageStatusSucceeded, Freshness: domain.FreshnessFresh},
			coverageIncomplete: true, wantState: StageAnalysisSucceeded, wantNote: "覆盖不足", avoidNote: "尚未执行",
		},
		{
			name:      "failed",
			stage:     &domain.StageRunStatus{Stage: domain.StageQ3, Status: domain.StageStatusFailed, Freshness: domain.FreshnessUnknown, Error: "Q3 analyzer unavailable"},
			wantState: StageAnalysisFailed, wantNote: "Q3 analyzer unavailable", avoidNote: "analyzer not implemented",
		},
		{
			name:      "not analyzed",
			wantState: StageAnalysisNotAnalyzed, wantNote: "尚未执行 Q3", avoidNote: "analyzer not implemented",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := ProfileSkeleton{StageAnalysis: NewNotAnalyzedStages()}
			run := domain.AnalysisRun{}
			if tt.stage != nil {
				run.StageStatuses = []domain.StageRunStatus{*tt.stage}
			}
			applyQ3ProfileState(&profile, run, tt.coverageIncomplete, nil)
			stage := findProfileStage(profile.StageAnalysis, "Q3")
			if stage.State != tt.wantState {
				t.Fatalf("Q3 state=%s, want %s", stage.State, tt.wantState)
			}
			if !containsText(stage.Note, tt.wantNote) || containsText(stage.Note, tt.avoidNote) {
				t.Fatalf("Q3 note=%q, want substring %q and not %q", stage.Note, tt.wantNote, tt.avoidNote)
			}
		})
	}
}

func TestApplyQ5RiskProfileProjectsReferenceScoreWithoutCreatingDomainConclusion(t *testing.T) {
	profile := ProfileSkeleton{StageAnalysis: NewNotAnalyzedStages()}
	reference := &q5risk.ReferenceScore{
		AlgorithmVersion: q5risk.ReferenceAlgorithmVersion, Score: 70, RiskLevel: domain.RiskLevelHigh,
		Confidence: domain.ConfidenceLow, QualifyingDriverCount: 1,
		DriverRefs: []domain.ObjectRef{{Type: domain.RefTypeFinding, ID: "fnd-reference"}}, Stages: []string{"Q2"},
	}
	applyQ5RiskProfile(&profile, q5risk.Assessment{
		ReferenceScore: reference,
		Blockers:       []q5risk.GateBlocker{{Code: "Q1_COVERAGE_INCOMPLETE", Stage: "Q1", Detail: "coverage is incomplete"}},
	}, true)

	if profile.Q5Risk == nil || profile.Q5Risk.ReferenceScore == nil || profile.Q5Risk.Authoritative || profile.Q5Risk.Decision != nil {
		t.Fatalf("reference score projection changed authoritative state: %+v", profile.Q5Risk)
	}
	if profile.Profile.UnifiedRiskLevel != nil || profile.Profile.PriorityScore != nil {
		t.Fatalf("reference score leaked into frozen authoritative WorkloadSecurityProfile fields: %+v", profile.Profile)
	}
	encoded, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatal(err)
	}
	q5, ok := payload["q5_risk"].(map[string]any)
	if !ok {
		t.Fatalf("Q5 API projection missing: %s", encoded)
	}
	if q5["reference_score"] == nil {
		t.Fatalf("optional reference_score field missing from additive API projection: %s", encoded)
	}
}

func findProfileStage(stages []StageAnalysis, name string) StageAnalysis {
	for _, stage := range stages {
		if stage.Stage == name {
			return stage
		}
	}
	return StageAnalysis{}
}

func containsText(value, substring string) bool {
	return substring == "" || strings.Contains(value, substring)
}
