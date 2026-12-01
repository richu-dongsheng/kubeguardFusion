package openai

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/agent"
	httpapi "github.com/richu-dongsheng/kubeguard-fusion/internal/api/http"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q5/risk"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

type workbenchSnapshot struct {
	store   *sqlite.Store
	profile analysis.ProfileSkeleton
}

func (s workbenchSnapshot) Get(ctx context.Context, id string) (domain.AnalysisRun, error) {
	return s.store.Repositories().AnalysisRuns.GetByID(ctx, id)
}

func (s workbenchSnapshot) ProfileByRun(_ context.Context, id string) (analysis.ProfileSkeleton, error) {
	if id != s.profile.AnalysisRunID {
		return analysis.ProfileSkeleton{}, agent.ErrRunUnavailable
	}
	return s.profile, nil
}

func TestWorkbenchChatHTTPProviderParsingAndAudit(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "flow.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const runID = "run_workbench_offline"
	const findingID = "fnd_workbench"
	const evidenceID = "evd_workbench"
	const sentinel = "provider-key-workbench-fixture"
	now := time.Now().UTC()
	ref := domain.WorkloadRef{Cluster: "fixture", Namespace: "lab", Kind: "Deployment", Name: "app", UID: "workbench-uid"}
	basis := domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "1", CollectedAt: now}
	run := domain.AnalysisRun{
		AnalysisRunID: runID, WorkloadRef: ref, RunType: domain.RunTypeFullAnalysis, Status: domain.RunStatusPartial,
		StartedAt: now, CompletedAt: &now, InputBasis: &basis,
		OutputRefs: []domain.ObjectRef{{Type: domain.RefTypeEvidence, ID: evidenceID}, {Type: domain.RefTypeFinding, ID: findingID}},
	}
	if err := store.Repositories().AnalysisRuns.Save(ctx, run); err != nil {
		t.Fatal(err)
	}
	profile := analysis.ProfileSkeleton{
		AnalysisRunID: runID, RunStatus: run.Status, AnalysisBasis: &basis, StartedAt: now,
		Profile: domain.WorkloadSecurityProfile{WorkloadRef: ref},
		Q2Scan: &analysis.Q2ScanProfile{
			AnalysisRunID: runID, WorkloadUID: ref.UID, WorkloadGeneration: 1, WorkloadResourceVersion: "1",
			ScannerStatus: "COMPLETED", CompleteCoverage: true, FindingCount: 1, EvidenceID: evidenceID,
			Findings: []analysis.Q2FindingProfile{{FindingID: findingID, EvidenceID: evidenceID, RuleID: "FIXTURE", Severity: domain.RiskLevelMedium}},
		},
		Q5Risk: &analysis.Q5RiskProfile{Evaluated: true, Blockers: []risk.GateBlocker{{Code: "RUN_PARTIAL"}},
			ReferenceScore: &risk.ReferenceScore{AlgorithmVersion: risk.ReferenceAlgorithmVersion, Score: 45,
				RiskLevel: domain.RiskLevelMedium, Confidence: domain.ConfidenceMedium, QualifyingDriverCount: 1,
				Stages: []string{"Q2"}, DriverRefs: []domain.ObjectRef{{Type: domain.RefTypeFinding, ID: findingID}}}},
	}
	adapter, err := New(Config{
		BaseURL: "https://api.deepseek.com/v1", Model: "fixture-model", AllowedDomains: []string{"api.deepseek.com"},
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	adapter.client.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		var payload agent.ProviderRequest
		if json.NewDecoder(request.Body).Decode(&payload) != nil || len(payload.Messages) != 3 ||
			len(payload.Tools) != 0 || request.Header.Get("Authorization") != "Bearer "+sentinel {
			t.Fatal("provider request did not use the expected chat protocol")
		}
		snapshot := payload.Messages[1].Content
		if !strings.Contains(snapshot, `"score":45`) || !strings.Contains(snapshot, evidenceID) ||
			strings.Contains(snapshot, sentinel) || !strings.Contains(snapshot, runID) {
			t.Fatal("provider request did not carry the sanitized bound snapshot")
		}
		answers := []string{
			`{"answer":"快照参考评分为 45/100，权威结论仍不可用。","citations":[{"kind":"EVIDENCE","id":"` + evidenceID + `"}]}`,
			`{"answer":"参考评分为45/100。","citations":[{"kind":"EVIDENCE","id":"other-run-evidence"}]}`,
		}
		if calls > len(answers) {
			t.Fatal("unexpected provider call")
		}
		reply, err := json.Marshal(map[string]any{
			"choices": []agent.ProviderResponse{{
				Message: agent.ProviderMessage{Role: "assistant", Content: answers[calls-1]}, FinishReason: "stop",
			}},
			"usage": map[string]int{"prompt_tokens": 240, "completion_tokens": 30},
		})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(reply)))}, nil
	})
	service, err := agent.NewService(workbenchSnapshot{store, profile}, adapter, store.AgentRuns(), agent.Limits{
		Timeout: 3 * time.Second, MaxSteps: 4, MaxToolCalls: 5, MaxContextBytes: 65536,
		MaxInputTokens: 8000, MaxOutputTokens: 512, MaxTotalTokens: 10000, MaxCostMicros: 1000000,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := httpapi.New(httpapi.Options{Agent: service, AgentLocalDemoMode: true}).Routes()
	for _, want := range []int{http.StatusOK, http.StatusUnprocessableEntity} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18087/api/v1/analyses/"+runID+"/agent/chat",
			strings.NewReader(`{"message":"这个快照的参考分是多少？","provider_api_key":"`+sentinel+`"}`))
		req.RemoteAddr = "127.0.0.1:50000"
		req.Header.Set("Origin", "http://127.0.0.1:18087")
		req.Header.Set("X-KGF-Agent-Request", "browser")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		var result httpapi.AgentChatResponse
		if w.Code != want || strings.Contains(w.Body.String(), sentinel) ||
			json.Unmarshal(w.Body.Bytes(), &result) != nil || result.AnalysisRunID != runID ||
			!result.NonAuthoritative || result.AdvisoryStatus != "UNVERIFIED" {
			t.Fatalf("unexpected chat response: HTTP %d, status %s, code %s", w.Code, result.Status, result.ErrorCode)
		}
		if want == http.StatusOK && (len(result.Citations) != 1 || result.Citations[0].ID != evidenceID ||
			!strings.Contains(result.Answer, "45/100")) {
			t.Fatal("expected parsed advisory and verified evidence citation")
		}
		if want != http.StatusOK && (len(result.Citations) != 0 || result.Answer != "") {
			t.Fatal("out-of-scope citations must suppress the model answer")
		}
		stored, found, err := store.AgentRuns().GetByRequestID(ctx, result.RequestID)
		wire, _ := json.Marshal(stored)
		if err != nil || !found || stored.AnalysisRunID != runID || strings.Contains(string(wire), sentinel) {
			t.Fatal("agent audit did not retain only scoped non-credential output")
		}
	}
}
