package analysis

import (
	"encoding/json"
	"testing"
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
