package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q5/risk"
)

func referenceSnapshots() *fakeSnapshots {
	source := fixtureSnapshots()
	source.profile.Q5Risk.ReferenceScore = &risk.ReferenceScore{
		AlgorithmVersion: risk.ReferenceAlgorithmVersion, Score: 45,
		RiskLevel: domain.RiskLevelMedium, Confidence: domain.ConfidenceMedium,
		QualifyingDriverCount: 1, Stages: []string{"Q2"},
		DriverRefs: []domain.ObjectRef{{Type: domain.RefTypeFinding, ID: "fnd_q2"}},
	}
	return source
}

func TestReferenceScoreSurvivesRiskToolAndChatProjection(t *testing.T) {
	source := referenceSnapshots()
	snapshot, err := buildSnapshot(source.run, source.profile)
	if err != nil {
		t.Fatal(err)
	}
	tool, err := snapshot.toolData("get_risk_decision_or_gate_diagnostics", []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(tool)
	var envelope struct {
		Data struct {
			Q5 struct {
				Authoritative bool                 `json:"authoritative"`
				Reference     *risk.ReferenceScore `json:"reference_score"`
				Unified       string               `json:"unified_risk_level"`
			} `json:"risk_decision_or_gate"`
		} `json:"data"`
		Catalog []citationCatalogEntry `json:"citation_catalog"`
	}
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	q5 := envelope.Data.Q5
	if q5.Reference == nil || q5.Reference.Score != 45 || q5.Reference.RiskLevel != domain.RiskLevelMedium || q5.Authoritative || q5.Unified != "" {
		t.Fatalf("reference score lost or promoted to authority: %s", encoded)
	}
	if q5.Reference.AlgorithmVersion != risk.ReferenceAlgorithmVersion || len(q5.Reference.DriverRefs) != 1 || q5.Reference.DriverRefs[0].ID != "fnd_q2" {
		t.Fatalf("reference provenance lost: %+v", q5.Reference)
	}
	found := false
	for _, citation := range envelope.Catalog {
		if citation.Kind == "FINDING" && citation.ID == "fnd_q2" {
			found = true
		}
	}
	if !found {
		t.Fatal("score driver missing from risk tool citation catalog")
	}
	chat, err := chatSnapshotProjection(snapshot)
	if err != nil || !strings.Contains(string(chat), `"reference_score"`) || !strings.Contains(string(chat), `"score":45`) {
		t.Fatalf("chat projection omitted reference score: err=%v", err)
	}
	if source.profile.Q5Risk.Authoritative || source.profile.Profile.PriorityScore != nil || source.profile.Q5Risk.Decision != nil {
		t.Fatal("projection mutated canonical risk facts")
	}
}

func TestReferenceScoreChangesFingerprintAndRejectsOutOfRunDriver(t *testing.T) {
	source := referenceSnapshots()
	first, err := buildSnapshot(source.run, source.profile)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := first.fingerprint(TaskExplainPosture)
	source.profile.Q5Risk.ReferenceScore.Score = 70
	source.profile.Q5Risk.ReferenceScore.RiskLevel = domain.RiskLevelHigh
	second, err := buildSnapshot(source.run, source.profile)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := second.fingerprint(TaskExplainPosture)
	if a == b {
		t.Fatal("reference-only changes reused the old input fingerprint")
	}
	// A safe projection must copy values, not retain a pointer into the Profile.
	raw, _ := json.Marshal(first)
	if !strings.Contains(string(raw), `"score":45`) {
		t.Fatal("snapshot changed when the source Profile was mutated")
	}
	source.profile.Q5Risk.ReferenceScore.DriverRefs[0].ID = "fnd_other_run"
	if _, err := buildSnapshot(source.run, source.profile); err == nil {
		t.Fatal("out-of-run reference driver entered the Agent snapshot")
	}
}

func TestChatProviderReceivesReferenceScoreAsSnapshotData(t *testing.T) {
	source := referenceSnapshots()
	provider := &requestKeyFakeProvider{fakeProvider: fakeProvider{responses: []ProviderResponse{
		finalResponse(`{"answer":"参考风险评分为45/100、MEDIUM，属于非权威参考；权威结论仍不可用。","citations":[{"kind":"ANALYSIS_RUN","id":"run-agent"},{"kind":"FINDING","id":"fnd_q2"}]}`),
	}}}
	service := mustService(t, source, provider, &memoryRepository{}, defaultTestLimits())
	got, err := service.Chat(context.Background(), "run-agent", "本快照的参考评分是多少？", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(provider.requests) != 1 || !strings.Contains(provider.requests[0].Messages[1].Content, `"reference_score"`) || !strings.Contains(provider.requests[0].Messages[1].Content, `"score":45`) {
		t.Fatal("the Provider did not receive the stored score as authorized snapshot data")
	}
	if got.Result.AIAdvisory.Status != AIAdvisoryStatusUnverified || !strings.Contains(got.Result.Summary, "45/100") || source.profile.Q5Risk.Decision != nil {
		t.Fatal("chat lost the reference/authority boundary")
	}
}

func TestReferenceScoreUnavailableAndFailedSnapshotsStayUnscored(t *testing.T) {
	for _, state := range []domain.AnalysisRunStatus{domain.RunStatusFailed, domain.RunStatusInvalidated} {
		t.Run(string(state), func(t *testing.T) {
			source := referenceSnapshots()
			source.run.Status, source.profile.RunStatus = state, state
			snapshot, err := buildSnapshot(source.run, source.profile)
			if err != nil || snapshot.Q5.ReferenceScore != nil {
				t.Fatalf("ineligible snapshot exposed reference score: %v", err)
			}
		})
	}
	source := referenceSnapshots()
	source.profile.Q5Risk.ReferenceScore = nil
	if view := projectQ5(source.profile.Q5Risk); view.ReferenceScore != nil {
		t.Fatal("missing score became a fabricated zero/LOW")
	}
	source = referenceSnapshots()
	source.profile.Q5Risk.Authoritative = true
	if view := projectQ5(source.profile.Q5Risk); view.ReferenceScore != nil {
		t.Fatal("an authoritative view exposed stale reference data")
	}
	source.profile.Q5Risk.Authoritative = false
	source.profile.Q5Risk.Evaluated = false
	if view := projectQ5(source.profile.Q5Risk); view.ReferenceScore != nil {
		t.Fatal("unevaluated view exposed a score")
	}
}

func TestReferenceDriverTruncationAndIncidentCitationKeepScope(t *testing.T) {
	source := referenceSnapshots()
	ref := source.profile.Q5Risk.ReferenceScore
	ref.DriverRefs = []domain.ObjectRef{{Type: domain.RefTypeRuntimeIncident, ID: "inc_runtime"}}
	for i := 0; i < maxToolOutputItems+3; i++ {
		driver := domain.ObjectRef{Type: domain.RefTypeFinding, ID: fmt.Sprintf("fnd_driver_%02d", i)}
		source.run.OutputRefs = append(source.run.OutputRefs, driver)
		ref.DriverRefs = append(ref.DriverRefs, driver)
	}
	ref.QualifyingDriverCount = len(ref.DriverRefs)
	snapshot, err := buildSnapshot(source.run, source.profile)
	if err != nil {
		t.Fatal(err)
	}
	tool, err := snapshot.toolData("get_risk_decision_or_gate_diagnostics", []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(tool)
	if !strings.Contains(string(data), `"driver_refs_truncated":true`) || !strings.Contains(string(data), `"kind":"INCIDENT","id":"inc_runtime"`) {
		t.Fatalf("reference truncation or Incident citation missing: %s", data)
	}
	if strings.Contains(string(data), fmt.Sprintf("fnd_driver_%02d", maxToolOutputItems+2)) {
		t.Fatal("a truncated reference driver leaked into the citation catalog")
	}
}
