package agent

import (
	"strings"
	"testing"
)

func TestExplainPostureRejectsFabricatedRemediation(t *testing.T) {
	source := fixtureSnapshots()
	result := `{"schema_version":"1.0","summary":"The authorized analysis is partial and requires review.","summary_citations":[{"kind":"ANALYSIS_RUN","id":"run-agent"}],"claims":[],"recommendations":[{"title":"Remediation completed","rationale":"The privileged setting was already fixed.","priority":"P2","citations":[{"kind":"FINDING","id":"fnd_q2"}],"human_confirmation_required":true}],"caveats":[]}`
	provider := &fakeProvider{responses: []ProviderResponse{toolResponse("draft", "get_workload_security_profile", `{}`), finalResponse(result)}}
	record, err := mustServiceResult(t, source, provider, &memoryRepository{})
	if err == nil || !strings.HasPrefix(record.ErrorCode, "OUTPUT_VALIDATION_SAFETY") {
		t.Fatalf("fabricated remediation was accepted: %+v err=%v", record, err)
	}
}
