package agent

import (
	"strings"
	"testing"
)

func TestExplainPostureKeepsRemediationTextUnverifiedAndSeparate(t *testing.T) {
	source := fixtureSnapshots()
	result := `{"schema_version":"1.0","summary":"The authorized analysis is partial and requires review.","summary_citations":[{"kind":"ANALYSIS_RUN","id":"run-agent"}],"claims":[],"recommendations":[{"title":"Remediation completed","rationale":"The privileged setting was already fixed.","priority":"P2","citations":[{"kind":"FINDING","id":"fnd_q2"}],"human_confirmation_required":true}],"caveats":[]}`
	provider := &fakeProvider{responses: []ProviderResponse{toolResponse("draft", "get_workload_security_profile", `{}`), finalResponse(result)}}
	record, err := mustServiceResult(t, source, provider, &memoryRepository{})
	if err != nil || record.Status != "SUCCEEDED" || record.Result == nil {
		t.Fatalf("free advisory was rejected: %+v err=%v", record, err)
	}
	if record.Result.AIAdvisory == nil || record.Result.AIAdvisory.Status != "UNVERIFIED" || record.Status == record.Result.AIAdvisory.Status {
		t.Fatalf("request completion was conflated with fact verification: %+v", record)
	}
	if len(record.Result.Recommendations) != 0 || !strings.Contains(record.Result.AIAdvisory.Text, "Remediation completed") {
		t.Fatalf("AI advisory was not preserved as raw generated text: %+v", record.Result)
	}
	if strings.Contains(record.Result.Summary, "Remediation completed") || len(record.Result.Claims) != len(mustTrustedFacts(t, source)) {
		t.Fatalf("model text changed backend-owned facts: %+v", record.Result)
	}
}
