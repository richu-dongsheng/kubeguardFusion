package http_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/agent"
	httpapi "github.com/richu-dongsheng/kubeguard-fusion/internal/api/http"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
)

// fakeAPI 是 AnalysisAPI 的测试替身。
//
// 它让 HTTP 层可以在没有真实集群、没有数据库的情况下被完整测试
// （本任务测试要求第 13 项），同时不引入 mock 框架。
type fakeAPI struct {
	workloads []workload.Discovery

	createResult analysis.CreateResult
	createErr    error

	run    domain.AnalysisRun
	getErr error

	profile    analysis.ProfileSkeleton
	profileErr error
	q4Analysis *q4incident.Analysis

	lastCreate          analysis.CreateRequest
	lastNS              string
	lastRunID           string
	lastProfileRef      domain.WorkloadRef
	lastHistoryRef      domain.WorkloadRef
	lastHistoryPrefix   string
	lastHistoryPage     int
	lastHistoryPageSize int
}

type fakeAgentAPI struct {
	runID           string
	task            agent.Task
	providerAPIKey  string
	byokCalls       int
	chatCalls       int
	chatMessage     string
	chatHistory     []agent.ChatMessage
	chatProviderKey string
	record          agent.Record
	err             error
}

func (f *fakeAgentAPI) Analyze(_ context.Context, runID string, task agent.Task) (agent.Record, error) {
	f.runID, f.task = runID, task
	return f.record, f.err
}

func (f *fakeAgentAPI) AnalyzeWithProviderAPIKey(_ context.Context, runID string, task agent.Task, key string) (agent.Record, error) {
	f.runID, f.task, f.providerAPIKey = runID, task, key
	f.byokCalls++
	return f.record, f.err
}

func (f *fakeAgentAPI) Chat(_ context.Context, runID, message string, history []agent.ChatMessage) (agent.Record, error) {
	f.runID, f.chatMessage, f.chatHistory = runID, message, append([]agent.ChatMessage{}, history...)
	f.chatCalls++
	return f.record, f.err
}

func (f *fakeAgentAPI) ChatWithProviderAPIKey(_ context.Context, runID, message string, history []agent.ChatMessage, key string) (agent.Record, error) {
	f.runID, f.chatMessage, f.chatHistory, f.chatProviderKey = runID, message, append([]agent.ChatMessage{}, history...), key
	f.chatCalls++
	return f.record, f.err
}

func (f *fakeAPI) ListWorkloads(_ context.Context, namespace string) ([]workload.Discovery, error) {
	f.lastNS = namespace
	return f.workloads, nil
}

func (f *fakeAPI) ListHistory(_ context.Context, ref domain.WorkloadRef, prefix string, page, pageSize int) (analysis.HistoryPage, error) {
	f.lastHistoryRef, f.lastHistoryPrefix, f.lastHistoryPage, f.lastHistoryPageSize = ref, prefix, page, pageSize
	return analysis.HistoryPage{Items: []analysis.HistoryItem{{
		Run: domain.AnalysisRun{
			AnalysisRunID: "run-history-1", RunType: domain.RunTypeFullAnalysis, WorkloadRef: ref,
			StartedAt: time.Date(2026, 10, 20, 10, 0, 0, 0, time.UTC), Status: domain.RunStatusPartial,
		}, SnapshotAvailable: true,
	}}, TotalCount: 1, Page: page, PageSize: pageSize}, nil
}

func (f *fakeAPI) Create(_ context.Context, req analysis.CreateRequest) (analysis.CreateResult, error) {
	f.lastCreate = req
	if f.createErr != nil {
		return analysis.CreateResult{}, f.createErr
	}
	return f.createResult, nil
}

func (f *fakeAPI) Get(_ context.Context, runID string) (domain.AnalysisRun, error) {
	f.lastRunID = runID
	if f.getErr != nil {
		return domain.AnalysisRun{}, f.getErr
	}
	return f.run, nil
}

func (f *fakeAPI) Profile(_ context.Context, ref domain.WorkloadRef) (analysis.ProfileSkeleton, error) {
	f.lastProfileRef = ref
	if f.profileErr != nil {
		return analysis.ProfileSkeleton{}, f.profileErr
	}
	return f.profile, nil
}

func (f *fakeAPI) ProfileByRun(_ context.Context, runID string) (analysis.ProfileSkeleton, error) {
	f.lastRunID = runID
	if f.profileErr != nil {
		return analysis.ProfileSkeleton{}, f.profileErr
	}
	profile := f.profile
	if f.q4Analysis != nil {
		profile.Q4Scan = f.q4Analysis
	}
	return profile, nil
}

func (f *fakeAPI) ProfileForWorkloadRun(ctx context.Context, ref domain.WorkloadRef, runID string) (analysis.ProfileSkeleton, error) {
	if f.profile.Profile.WorkloadRef.LogicalKey() != ref.LogicalKey() || f.profile.AnalysisRunID != runID {
		return analysis.ProfileSkeleton{}, analysis.ErrRunNotFound
	}
	return f.ProfileByRun(ctx, runID)
}

// paymentRef 返回比赛主角 Workload 引用。
func paymentRef() domain.WorkloadRef {
	return domain.WorkloadRef{
		Cluster: "demo-cluster", Namespace: "payment", Kind: "Deployment", Name: "payment-api",
	}
}

// sampleProfile 返回一个符合 M1 语义的 Profile Skeleton。
func sampleProfile() analysis.ProfileSkeleton {
	now := time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC)
	stages := analysis.NewNotAnalyzedStages()

	return analysis.ProfileSkeleton{
		SchemaVersion: domain.SchemaVersion,
		Profile: domain.WorkloadSecurityProfile{
			SchemaVersion: domain.SchemaVersion,
			WorkloadRef:   paymentRef(),
			// nil（JSON 缺失）：表示“尚无风险结论”，而不是 LOW，也不是空字符串。
			UnifiedRiskLevel:  nil,
			PriorityScore:     nil,
			Confidence:        nil,
			DecisionState:     nil,
			StageRisks:        []domain.StageRisk{},
			TopRiskDriverRefs: []domain.ObjectRef{},
			Freshness:         domain.FreshnessFresh,
			LastUpdatedAt:     now,
		},
		RunStatus:         domain.RunStatusSucceeded,
		AnalysisRunID:     "run_01J8ZN00000000000000000001",
		StartedAt:         now,
		StageAnalysis:     stages,
		NotAnalyzedStages: analysis.NotAnalyzedStageList(stages),
		LastUpdatedAt:     now,
	}
}

// newServer 构造被测 HTTP 服务。
func newServer(api httpapi.AnalysisAPI) http.Handler {
	handlers := httpapi.New(httpapi.Options{
		API:    api,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return handlers.Routes()
}

// doRequest 执行一次请求并返回 recorder。
func doRequest(t *testing.T, handler http.Handler, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()

	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

// TestListWorkloadsSuccess 覆盖 GET /api/v1/workloads 的正常路径。
func TestListWorkloadsSuccess(t *testing.T) {
	api := &fakeAPI{
		workloads: []workload.Discovery{{
			Ref:                paymentRef(),
			Generation:         3,
			ResourceVersion:    "918273",
			ReplicasDesired:    2,
			ReplicasReady:      2,
			ServiceAccountName: "payment-sa",
			TemplateImages: []domain.ImageRef{
				{Registry: "ghcr.io", Repository: "demo/payment-api", Tag: "v1.2.3"},
			},
		}},
	}

	recorder := doRequest(t, newServer(api), http.MethodGet, "/api/v1/workloads?namespace=payment", "")

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", recorder.Code, recorder.Body.String())
	}
	if api.lastNS != "payment" {
		t.Errorf("namespace passed to service = %q, want payment", api.lastNS)
	}

	var response struct {
		Items []struct {
			Ref struct {
				Cluster   string `json:"cluster"`
				Namespace string `json:"namespace"`
				Kind      string `json:"kind"`
				Name      string `json:"name"`
			} `json:"workload_ref"`
			Generation      int64    `json:"generation"`
			RequestedImages []string `json:"requested_images"`
		} `json:"items"`
		SupportedKinds []string `json:"supported_kinds"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if len(response.Items) != 1 {
		t.Fatalf("items = %d, want 1", len(response.Items))
	}
	if response.Items[0].Ref.Name != "payment-api" || response.Items[0].Ref.Namespace != "payment" {
		t.Errorf("workload ref = %+v", response.Items[0].Ref)
	}
	if response.Items[0].Generation != 3 {
		t.Errorf("generation = %d, want 3", response.Items[0].Generation)
	}
	// 本阶段只支持 Deployment，必须显式声明。
	if len(response.SupportedKinds) != 1 || response.SupportedKinds[0] != "Deployment" {
		t.Errorf("supported_kinds = %v, want [Deployment]", response.SupportedKinds)
	}
}

// TestListWorkloadsUnavailableWhenServiceMissing 验证服务缺失时返回 503。
//
// 关键：不能返回空列表，否则调用方会误以为“集群里没有 Workload”。
func TestListWorkloadsUnavailableWhenServiceMissing(t *testing.T) {
	recorder := doRequest(t, newServer(nil), http.MethodGet, "/api/v1/workloads", "")

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (不得用空列表掩盖不可用)", recorder.Code)
	}
}

// TestCreateAnalysisReturnsAcceptedAndRunID 覆盖 POST /api/v1/analyses。
//
// 必须立即返回 analysis_run_id，且状态码为 202：不阻塞等待分析完成。
// 创建后的 canonical 状态必须是 PENDING（已落库但 worker 未开始）。
func TestCreateAnalysisReturnsAcceptedAndRunID(t *testing.T) {
	api := &fakeAPI{
		createResult: analysis.CreateResult{
			AnalysisRunID: "run_01J8ZN00000000000000000001",
			Status:        domain.RunStatusPending,
			WorkloadRef:   paymentRef(),
			StartedAt:     time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC),
			PollAfterMS:   1000,
		},
	}

	body := `{"cluster":"demo-cluster","namespace":"payment","kind":"Deployment","name":"payment-api"}`
	recorder := doRequest(t, newServer(api), http.MethodPost, "/api/v1/analyses", body)

	if recorder.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202 (body=%s)", recorder.Code, recorder.Body.String())
	}

	var response struct {
		AnalysisRunID string `json:"analysis_run_id"`
		Status        string `json:"status"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.AnalysisRunID != "run_01J8ZN00000000000000000001" {
		t.Errorf("analysis_run_id = %q", response.AnalysisRunID)
	}
	if response.Status != string(domain.RunStatusPending) {
		t.Errorf("status = %q, want PENDING", response.Status)
	}

	// 扁平字段必须被正确归一化后传给 service。
	if api.lastCreate.Ref.LogicalKey() != paymentRef().LogicalKey() {
		t.Errorf("service received ref %q", api.lastCreate.Ref.LogicalKey())
	}
}

// TestCreateAnalysisAcceptsNestedWorkloadRef 验证嵌套写法。
func TestCreateAnalysisAcceptsNestedWorkloadRef(t *testing.T) {
	api := &fakeAPI{createResult: analysis.CreateResult{AnalysisRunID: "run_1"}}

	body := `{"workload_ref":{"cluster":"demo-cluster","namespace":"payment","kind":"Deployment","name":"payment-api"},"requested_by":"USER"}`
	recorder := doRequest(t, newServer(api), http.MethodPost, "/api/v1/analyses", body)

	if recorder.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202 (body=%s)", recorder.Code, recorder.Body.String())
	}
	if api.lastCreate.Ref.Name != "payment-api" {
		t.Errorf("service received ref %+v", api.lastCreate.Ref)
	}
}

// TestCreateAnalysisRejectsMalformedJSON 验证请求体校验。
func TestCreateAnalysisRejectsMalformedJSON(t *testing.T) {
	recorder := doRequest(t, newServer(&fakeAPI{}), http.MethodPost, "/api/v1/analyses", "{not json")

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", recorder.Code)
	}
}

// TestCreateAnalysisRejectsUnknownFields 验证严格解析。
func TestCreateAnalysisRejectsUnknownFields(t *testing.T) {
	body := `{"cluster":"c","namespace":"n","kind":"Deployment","name":"x","unexpected":"field"}`
	recorder := doRequest(t, newServer(&fakeAPI{}), http.MethodPost, "/api/v1/analyses", body)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for an unknown field", recorder.Code)
	}
}

// TestGetAnalysisReturnsRunState 覆盖 GET /api/v1/analyses/{id}。
//
// 运行状态只来自 canonical run_status；响应中不再有平行的 analysis_state。
func TestGetAnalysisReturnsRunState(t *testing.T) {
	completed := time.Date(2026, 10, 4, 10, 0, 5, 0, time.UTC)
	api := &fakeAPI{
		run: domain.AnalysisRun{
			AnalysisRunID: "run_01J8ZN00000000000000000001",
			RunType:       domain.RunTypeFullAnalysis,
			WorkloadRef:   paymentRef(),
			Status:        domain.RunStatusSucceeded,
			StartedAt:     time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC),
			CompletedAt:   &completed,
			StageStatuses: []domain.StageRunStatus{
				{Stage: domain.StageQ1, Status: domain.StageStatusSkipped, Freshness: domain.FreshnessUnknown},
			},
		},
		profile: sampleProfile(),
	}

	recorder := doRequest(t, newServer(api), http.MethodGet, "/api/v1/analyses/run_01J8ZN00000000000000000001", "")

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", recorder.Code, recorder.Body.String())
	}
	if api.lastRunID != "run_01J8ZN00000000000000000001" {
		t.Errorf("run id passed to service = %q", api.lastRunID)
	}

	var response struct {
		AnalysisRunID string `json:"analysis_run_id"`
		Status        string `json:"status"`
		// AnalysisState 必须**不再存在**（不得维护两套运行状态真相）。
		AnalysisState *string `json:"analysis_state"`
		StageStatuses []struct {
			Stage  string `json:"stage"`
			Status string `json:"status"`
		} `json:"stage_statuses"`
		Profile *struct {
			RunStatus         string   `json:"run_status"`
			NotAnalyzedStages []string `json:"not_analyzed_stages"`
		} `json:"profile"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if response.Status != string(domain.RunStatusSucceeded) {
		t.Errorf("status = %q, want SUCCEEDED", response.Status)
	}
	if response.AnalysisState != nil {
		t.Errorf("response still exposes analysis_state=%q; 运行状态只允许一份真相", *response.AnalysisState)
	}
	// 阶段状态必须是 SKIPPED，不能伪装成 SUCCEEDED。
	if len(response.StageStatuses) != 1 || response.StageStatuses[0].Status != string(domain.StageStatusSkipped) {
		t.Errorf("stage_statuses = %+v, want SKIPPED", response.StageStatuses)
	}
	if response.Profile == nil {
		t.Fatal("terminal run response must embed the profile")
	}
	if response.Profile.RunStatus != string(domain.RunStatusSucceeded) {
		t.Errorf("profile run_status = %q, want SUCCEEDED", response.Profile.RunStatus)
	}
	if len(response.Profile.NotAnalyzedStages) != 5 {
		t.Errorf("not_analyzed_stages = %v, want five stages", response.Profile.NotAnalyzedStages)
	}
}

func TestQ4IncidentQueryReturnsStructuredReadOnlyAnalysis(t *testing.T) {
	analysisResult := &q4incident.Analysis{
		SchemaVersion:    q4incident.SchemaVersion,
		AnalysisRunID:    "run_01J8ZN00000000000000000001",
		CompleteCoverage: false,
		Diagnostics:      []string{"SOURCE_AUTHENTICITY_UNVERIFIED"},
		Incidents:        []q4incident.IncidentRecord{{PodUID: "pod-uid", AssertionLevel: domain.AssertionPotential, Timeline: []q4incident.TimelineEntry{{Source: "FALCO", EvidenceID: "evd_01J8ZN00000000000000000001"}}}},
	}
	api := &fakeAPI{q4Analysis: analysisResult}
	response := doRequest(t, newServer(api), http.MethodGet, "/api/v1/analyses/run_01J8ZN00000000000000000001/incidents", "")
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "SOURCE_AUTHENTICITY_UNVERIFIED") || !strings.Contains(response.Body.String(), "pod-uid") || !strings.Contains(response.Body.String(), "POTENTIAL") {
		t.Fatalf("Q4 provenance/identity/assertion missing from query response: %s", response.Body.String())
	}
	if api.lastRunID != "run_01J8ZN00000000000000000001" {
		t.Fatalf("query used run id %q", api.lastRunID)
	}
}

// TestProfileEndpointByWorkloadPath 覆盖按 Workload 路径读取 Profile。
//
// 关键语义：未分析时风险字段必须是 JSON null/缺失，
// 绝不是空字符串 pseudo-enum，也绝不是 LOW。
func TestProfileEndpointByWorkloadPath(t *testing.T) {
	api := &fakeAPI{profile: sampleProfile()}

	target := "/api/v1/workloads/demo-cluster/payment/Deployment/payment-api/profile"
	recorder := doRequest(t, newServer(api), http.MethodGet, target, "")

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", recorder.Code, recorder.Body.String())
	}

	// 用原始 JSON 断言字段存在性，而不是依赖解码后的零值
	// —— 这正是"空字符串 vs null"必须区分的场景。
	rawBody := recorder.Body.String()

	var response struct {
		RunStatus string `json:"run_status"`
		Profile   struct {
			UnifiedRiskLevel *string `json:"unified_risk_level"`
			Confidence       *string `json:"confidence"`
			DecisionState    *string `json:"decision_state"`
			PriorityScore    *int    `json:"priority_score"`
			WorkloadRef      struct {
				Name string `json:"name"`
			} `json:"workload_ref"`
		} `json:"profile"`
		StageAnalysis []struct {
			Stage     string  `json:"stage"`
			State     string  `json:"state"`
			RiskLevel *string `json:"risk_level"`
		} `json:"stage_analysis"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if response.Profile.WorkloadRef.Name != "payment-api" {
		t.Errorf("workload name = %q", response.Profile.WorkloadRef.Name)
	}
	if response.RunStatus != string(domain.RunStatusSucceeded) {
		t.Errorf("run_status = %q, want SUCCEEDED", response.RunStatus)
	}

	// 未分析：字段必须缺失（nil），不能是空字符串。
	for name, value := range map[string]*string{
		"unified_risk_level": response.Profile.UnifiedRiskLevel,
		"confidence":         response.Profile.Confidence,
		"decision_state":     response.Profile.DecisionState,
	} {
		if value != nil {
			t.Errorf("%s = %q, want null/missing（不得用空字符串冒充枚举）", name, *value)
		}
	}
	if response.Profile.PriorityScore != nil {
		t.Errorf("priority_score = %d, want null/missing", *response.Profile.PriorityScore)
	}
	// 原始 JSON 中不得出现空字符串风险字段。
	for _, forbidden := range []string{`"unified_risk_level":""`, `"confidence":""`, `"decision_state":""`} {
		if strings.Contains(rawBody, forbidden) {
			t.Errorf("raw JSON contains empty-string pseudo-enum %s", forbidden)
		}
	}
	// 更不得出现 LOW。
	if strings.Contains(rawBody, `"unified_risk_level":"LOW"`) {
		t.Error("unanalyzed profile must never report LOW")
	}

	// 五个阶段必须全部 NOT_ANALYZED 且没有 risk_level。
	if len(response.StageAnalysis) != 5 {
		t.Fatalf("stage_analysis = %d, want 5", len(response.StageAnalysis))
	}
	for _, stage := range response.StageAnalysis {
		if stage.State != string(analysis.StageAnalysisNotAnalyzed) {
			t.Errorf("stage %s state = %s, want NOT_ANALYZED", stage.Stage, stage.State)
		}
		if stage.RiskLevel != nil {
			t.Errorf("stage %s risk_level = %q, want null/missing", stage.Stage, *stage.RiskLevel)
		}
	}
}

func TestProfileEndpointReturnsQ2FindingAndCoverageWithoutFilesystemReference(t *testing.T) {
	profile := sampleProfile()
	profile.RunStatus = domain.RunStatusPartial
	profile.StageAnalysis[1].State = analysis.StageAnalysisSucceeded
	containerIndex := int64(0)
	profile.Q2Scan = &analysis.Q2ScanProfile{
		AnalysisRunID: profile.AnalysisRunID, WorkloadUID: "uid-123", WorkloadGeneration: 4,
		WorkloadResourceVersion: "opaque-rv", ScannerStatus: "COMPLETED", ScannerVersion: "0.2.0",
		SchemaVersion: "1.0", CompleteCoverage: true, TotalResources: 1, ScannedResources: 1,
		FindingCount: 1, EvidenceID: "evd_01J8ZN00000000000000000001", EvidenceSummary: "KubeGuard-Lite COMPLETED scan for payment-api: 1 finding(s).",
		Findings: []analysis.Q2FindingProfile{{
			FindingID: "fnd_01J8ZN00000000000000000001", EvidenceID: "evd_01J8ZN00000000000000000001",
			RuleID: "KGL-SEC-001", Severity: domain.RiskLevelHigh, Message: "Privileged container",
			Suggestion: "disable privileged mode", ResourceKind: "Deployment", Namespace: "payment", ResourceName: "payment-api",
			Path:      "spec.template.spec.containers[0].securityContext.privileged",
			Container: &analysis.Q2ContainerLocation{Type: "container", Name: "app", Index: &containerIndex},
		}}, SkippedResources: []analysis.Q2SkippedResource{}, Diagnostics: []analysis.Q2ProfileDiagnostic{},
	}
	recorder := doRequest(t, newServer(&fakeAPI{profile: profile}), http.MethodGet,
		"/api/v1/workloads/demo-cluster/payment/Deployment/payment-api/profile", "")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		RunStatus string `json:"run_status"`
		Q2Scan    struct {
			ScannerStatus string `json:"scanner_status"`
			EvidenceID    string `json:"evidence_id"`
			Findings      []struct {
				RuleID     string `json:"rule_id"`
				Severity   string `json:"severity"`
				EvidenceID string `json:"evidence_id"`
				Container  struct {
					Name  string `json:"name"`
					Index *int64 `json:"index"`
				} `json:"container"`
			} `json:"findings"`
		} `json:"q2_scan"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode Q2 Profile: %v", err)
	}
	if response.Q2Scan.ScannerStatus != "COMPLETED" || response.Q2Scan.EvidenceID == "" || len(response.Q2Scan.Findings) != 1 ||
		response.Q2Scan.Findings[0].RuleID != "KGL-SEC-001" || response.Q2Scan.Findings[0].Severity != "HIGH" ||
		response.Q2Scan.Findings[0].EvidenceID != response.Q2Scan.EvidenceID || response.Q2Scan.Findings[0].Container.Name != "app" ||
		response.Q2Scan.Findings[0].Container.Index == nil || *response.Q2Scan.Findings[0].Container.Index != 0 {
		t.Fatalf("Q2 finding/coverage projection incomplete: %#v", response.Q2Scan)
	}
	if response.RunStatus != string(domain.RunStatusPartial) {
		// A Q2-complete scan can coexist with an overall PARTIAL AnalysisRun
		// because Q1/Q3/Q4/Q5 remain outside the current execution plan.
		t.Fatalf("fixture run_status = %q, want the independent AnalysisRun status", response.RunStatus)
	}
	for _, forbidden := range []string{"evidence://", "private/path", "RawRef", "kubeconfig", "token"} {
		if strings.Contains(strings.ToLower(recorder.Body.String()), strings.ToLower(forbidden)) {
			t.Errorf("Profile API leaked %q: %s", forbidden, recorder.Body.String())
		}
	}
}

// TestProfileSerializesRealRiskValuesWhenPresent 验证有真实结论时能正常序列化。
//
// 与"未分析必须为 null"配套：一旦 Q5 真的产出结论，
// 这里必须能把 canonical 值原样输出（而不是被 nullable 改造吃掉）。
func TestProfileSerializesRealRiskValuesWhenPresent(t *testing.T) {
	profile := sampleProfile()
	// 模拟 Q5 已经产出权威结论的场景。
	profile.Profile.UnifiedRiskLevel = domain.RiskPtr(domain.RiskLevelCritical)
	profile.Profile.PriorityScore = domain.IntPtr(91)
	profile.Profile.Confidence = domain.ConfidencePtr(domain.ConfidenceHigh)
	profile.Profile.DecisionState = domain.DecisionStatePtr(domain.DecisionStateContainmentRecommended)
	profile.StageAnalysis[0].RiskLevel = domain.RiskPtr(domain.RiskLevelHigh)

	api := &fakeAPI{profile: profile}
	target := "/api/v1/workloads/demo-cluster/payment/Deployment/payment-api/profile"
	recorder := doRequest(t, newServer(api), http.MethodGet, target, "")

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", recorder.Code, recorder.Body.String())
	}

	var response struct {
		Profile struct {
			UnifiedRiskLevel string `json:"unified_risk_level"`
			Confidence       string `json:"confidence"`
			DecisionState    string `json:"decision_state"`
			PriorityScore    int    `json:"priority_score"`
		} `json:"profile"`
		StageAnalysis []struct {
			Stage     string `json:"stage"`
			RiskLevel string `json:"risk_level"`
		} `json:"stage_analysis"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if response.Profile.UnifiedRiskLevel != string(domain.RiskLevelCritical) {
		t.Errorf("unified_risk_level = %q, want CRITICAL", response.Profile.UnifiedRiskLevel)
	}
	if response.Profile.Confidence != string(domain.ConfidenceHigh) {
		t.Errorf("confidence = %q, want HIGH", response.Profile.Confidence)
	}
	if response.Profile.DecisionState != string(domain.DecisionStateContainmentRecommended) {
		t.Errorf("decision_state = %q", response.Profile.DecisionState)
	}
	if response.Profile.PriorityScore != 91 {
		t.Errorf("priority_score = %d, want 91", response.Profile.PriorityScore)
	}
	if response.StageAnalysis[0].RiskLevel != string(domain.RiskLevelHigh) {
		t.Errorf("stage Q1 risk_level = %q, want HIGH", response.StageAnalysis[0].RiskLevel)
	}
}

// TestProfileEndpointRejectsUnknownPath 验证路径校验。
func TestProfileEndpointRejectsUnknownPath(t *testing.T) {
	targets := []string{
		"/api/v1/workloads/demo-cluster/payment/Deployment/profile",
		"/api/v1/workloads/demo-cluster/payment/Deployment/payment-api/other",
		"/api/v1/workloads/demo-cluster/Deployment/payment-api/profile",
	}

	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			recorder := doRequest(t, newServer(&fakeAPI{}), http.MethodGet, target, "")
			if recorder.Code != http.StatusNotFound {
				t.Errorf("status = %d, want 404", recorder.Code)
			}
		})
	}
}

// TestMethodNotAllowed 验证非预期方法被拒绝。
func TestMethodNotAllowed(t *testing.T) {
	cases := []struct{ method, target string }{
		{http.MethodPost, "/api/v1/workloads"},
		{http.MethodDelete, "/api/v1/analyses/run_x"},
		{http.MethodGet, "/api/v1/analyses"},
	}

	for _, tc := range cases {
		t.Run(tc.method+" "+tc.target, func(t *testing.T) {
			recorder := doRequest(t, newServer(&fakeAPI{}), tc.method, tc.target, "")
			if recorder.Code != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want 405", recorder.Code)
			}
		})
	}
}

// TestServiceErrorsMapToSafeHTTPStatus 是本任务的安全与语义测试：
// 应用层错误必须映射为合适的状态码，并且响应体绝不能包含内部细节。
func TestServiceErrorsMapToSafeHTTPStatus(t *testing.T) {
	cases := []struct {
		name       string
		apiErr     error
		wantStatus int
	}{
		{"invalid request", analysis.ErrInvalidRequest, http.StatusBadRequest},
		{"workload not found", analysis.ErrWorkloadNotFound, http.StatusNotFound},
		{"run not found", analysis.ErrRunNotFound, http.StatusNotFound},
		{"profile not ready", analysis.ErrProfileNotReady, http.StatusNotFound},
		{"queue full", analysis.ErrQueueFull, http.StatusServiceUnavailable},
		{"read plane unavailable", analysis.ErrReadPlaneUnavailable, http.StatusServiceUnavailable},
		{"internal error is generic", errors.New("sqlite: database is locked at C:\\secret\\path.db"), http.StatusInternalServerError},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeAPI{getErr: tc.apiErr, profileErr: tc.apiErr, createErr: tc.apiErr}

			// 通过 GET /analyses/{id} 触发错误映射。
			recorder := doRequest(t, newServer(api), http.MethodGet, "/api/v1/analyses/run_x", "")

			if recorder.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", recorder.Code, tc.wantStatus, recorder.Body.String())
			}
			profileRecorder := doRequest(t, newServer(api), http.MethodGet,
				"/api/v1/workloads/demo-cluster/payment/Deployment/payment-api/profile", "")
			if profileRecorder.Code != tc.wantStatus {
				t.Fatalf("profile status = %d, want %d (body=%s)", profileRecorder.Code, tc.wantStatus, profileRecorder.Body.String())
			}

			body := recorder.Body.String() + profileRecorder.Body.String()
			// 绝不能回显原始内部错误。
			for _, leaked := range []string{"sqlite", "C:\\secret", "database is locked", "analysis:"} {
				if strings.Contains(body, leaked) {
					t.Errorf("response leaked internal detail %q: %s", leaked, body)
				}
			}
		})
	}
}

// TestErrorResponseShape 验证统一错误响应结构。
func TestErrorResponseShape(t *testing.T) {
	recorder := doRequest(t, newServer(nil), http.MethodGet, "/api/v1/workloads", "")

	var response struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if response.Error == "" {
		t.Error("error field must be populated")
	}
}

// TestProfileEndpointWithAnalysisRunQuery 验证按运行 ID 读取 Profile。
func TestProfileEndpointWithAnalysisRunQuery(t *testing.T) {
	api := &fakeAPI{profile: sampleProfile()}
	api.profile.Profile.WorkloadRef.UID = "uid-payment-1"
	api.profile.AnalysisBasis = &domain.AnalysisBasis{WorkloadUID: "uid-payment-1"}

	target := "/api/v1/workloads/demo-cluster/payment/Deployment/payment-api/profile?analysis_run_id=run_01J8ZN00000000000000000001&workload_uid=uid-payment-1"
	recorder := doRequest(t, newServer(api), http.MethodGet, target, "")

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", recorder.Code, recorder.Body.String())
	}
	if api.lastRunID != "run_01J8ZN00000000000000000001" {
		t.Errorf("run id passed to service = %q", api.lastRunID)
	}
}

func TestProfileEndpointRequiresUIDForHistoricalRun(t *testing.T) {
	api := &fakeAPI{profile: sampleProfile()}
	target := "/api/v1/workloads/demo-cluster/payment/Deployment/payment-api/profile?analysis_run_id=run_01J8ZN00000000000000000001"
	recorder := doRequest(t, newServer(api), http.MethodGet, target, "")
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body=%s)", recorder.Code, recorder.Body.String())
	}
}

func TestLatestProfileEndpointPassesWorkloadUID(t *testing.T) {
	api := &fakeAPI{profile: sampleProfile()}
	target := "/api/v1/workloads/demo-cluster/payment/Deployment/payment-api/profile?workload_uid=uid-payment-1"
	recorder := doRequest(t, newServer(api), http.MethodGet, target, "")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", recorder.Code, recorder.Body.String())
	}
	if api.lastProfileRef.UID != "uid-payment-1" {
		t.Fatalf("workload UID passed to Profile = %q, want uid-payment-1", api.lastProfileRef.UID)
	}
}

func TestWorkloadAnalysisHistoryRequiresUIDAndUsesBoundedQuery(t *testing.T) {
	api := &fakeAPI{}
	base := "/api/v1/workloads/demo-cluster/payment/Deployment/payment-api/analysis-runs"
	missingUID := doRequest(t, newServer(api), http.MethodGet, base, "")
	if missingUID.Code != http.StatusBadRequest {
		t.Fatalf("missing UID status = %d, want 400", missingUID.Code)
	}

	recorder := doRequest(t, newServer(api), http.MethodGet,
		base+"?workload_uid=uid-payment-1&run_id_prefix=run_01&page=2&page_size=5", "")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", recorder.Code, recorder.Body.String())
	}
	if api.lastHistoryRef.UID != "uid-payment-1" || api.lastHistoryPrefix != "run_01" || api.lastHistoryPage != 2 || api.lastHistoryPageSize != 5 {
		t.Fatalf("history query was not passed intact: ref=%+v prefix=%q page=%d size=%d", api.lastHistoryRef, api.lastHistoryPrefix, api.lastHistoryPage, api.lastHistoryPageSize)
	}
	if !strings.Contains(recorder.Body.String(), `"snapshot_available":true`) || !strings.Contains(recorder.Body.String(), `"analysis_run_id":"run-history-1"`) {
		t.Fatalf("history response omitted persisted metadata: %s", recorder.Body.String())
	}
}

func TestAgentEndpointRequiresIndependentBearerAndBindsRunFromPath(t *testing.T) {
	fake := &fakeAgentAPI{record: agent.Record{RequestID: "agent_test", AnalysisRunID: "run_test", Status: "SUCCEEDED", AIGenerated: true, NonAuthoritative: true, Result: &agent.Result{SchemaVersion: "1.0", Summary: "可信摘要", AIAdvisory: &agent.AIAdvisory{Status: "UNVERIFIED", Language: "zh-CN", Text: "AI 自由说明"}}}}
	handler := httpapi.New(httpapi.Options{API: &fakeAPI{}, Agent: fake, AgentBearerToken: "independent-test-token"}).Routes()
	call := func(auth, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/analyses/run_test/agent", strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder
	}
	if got := call("", `{"task":"EXPLAIN_POSTURE"}`); got.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status=%d body=%s", got.Code, got.Body)
	}
	if got := call("Bearer wrong-token", `{"task":"EXPLAIN_POSTURE"}`); got.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status=%d", got.Code)
	}
	if got := call("Bearer independent-test-token", `{"task":"EXPLAIN_POSTURE","run_id":"other"}`); got.Code != http.StatusBadRequest {
		t.Fatalf("extra scope parameter status=%d body=%s", got.Code, got.Body)
	}
	got := call("Bearer independent-test-token", `{"task":"EXPLAIN_POSTURE"}`)
	if got.Code != http.StatusOK || fake.runID != "run_test" || fake.task != agent.TaskExplainPosture {
		t.Fatalf("authorized request not bound to URL run: status=%d id=%s task=%s body=%s", got.Code, fake.runID, fake.task, got.Body)
	}
	if strings.Contains(got.Body.String(), "independent-test-token") {
		t.Fatal("API bearer token leaked in response")
	}
	if !strings.Contains(got.Body.String(), `"ai_advisory":{"status":"UNVERIFIED","language":"zh-CN","text":"AI 自由说明"}`) {
		t.Fatalf("additive AI advisory field was omitted from API response: %s", got.Body)
	}
}

func TestAgentChatRequiresExistingBearerAndBindsValidatedScopeFromPath(t *testing.T) {
	const bearer = "agent-chat-bearer-token"
	fake := &fakeAgentAPI{record: agent.Record{
		RequestID: "agent_chat_request", AnalysisRunID: "run_test", WorkloadUID: "workload-test", Status: "SUCCEEDED", AIGenerated: true, NonAuthoritative: true,
		Result: &agent.Result{Summary: "Q5 非权威。", AIAdvisory: &agent.AIAdvisory{Status: "UNVERIFIED", Language: "zh-CN", Text: "建议人工复核。", Citations: []agent.Citation{{Kind: "FINDING", ID: "fnd_test"}}}},
	}}
	handler := httpapi.New(httpapi.Options{Agent: fake, AgentBearerToken: bearer}).Routes()
	call := func(auth, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/analyses/run_test/agent/chat", strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	if got := call("", `{"message":"问题"}`); got.Code != http.StatusUnauthorized || fake.chatCalls != 0 {
		t.Fatalf("chat bypassed Bearer authentication: status=%d body=%s calls=%d", got.Code, got.Body, fake.chatCalls)
	}
	if got := call("Bearer wrong", `{"message":"问题"}`); got.Code != http.StatusUnauthorized || fake.chatCalls != 0 {
		t.Fatalf("chat accepted an invalid Bearer token: status=%d body=%s", got.Code, got.Body)
	}
	if got := call("Bearer "+bearer, `{"message":"问题","analysis_run_id":"run_other"}`); got.Code != http.StatusBadRequest || fake.chatCalls != 0 {
		t.Fatalf("client-supplied Run scope was accepted: status=%d body=%s", got.Code, got.Body)
	}
	got := call("Bearer "+bearer, `{"message":"Q2 有什么发现？","history":[{"role":"user","content":"上一轮问题"},{"role":"assistant","content":"未验证建议"}]}`)
	if got.Code != http.StatusOK || fake.chatCalls != 1 || fake.runID != "run_test" || fake.chatMessage != "Q2 有什么发现？" || len(fake.chatHistory) != 2 {
		t.Fatalf("authorized chat did not bind URL Run and preserve bounded history: status=%d body=%s fake=%+v", got.Code, got.Body, fake)
	}
	if !strings.Contains(got.Body.String(), `"advisory_status":"UNVERIFIED"`) || !strings.Contains(got.Body.String(), `"non_authoritative":true`) || !strings.Contains(got.Body.String(), `"scope_notice":"Q5 非权威。"`) {
		t.Fatalf("chat response omitted non-authoritative scope contract: %s", got.Body)
	}
}

func TestAgentChatBYOKUsesSameOriginLoopbackAndTransportChecks(t *testing.T) {
	const bearer = "agent-chat-bearer-token"
	const providerKey = "deepseek-chat-provider-key"
	fake := &fakeAgentAPI{record: agent.Record{RequestID: "agent_chat_byok", AnalysisRunID: "run_test", Status: "SUCCEEDED", AIGenerated: true, NonAuthoritative: true}}
	handler := httpapi.New(httpapi.Options{Agent: fake, AgentBearerToken: bearer}).Routes()
	call := func(remote, host string, secure bool) *httptest.ResponseRecorder {
		body, _ := json.Marshal(httpapi.AgentChatRequest{Message: "问题", ProviderAPIKey: providerKey})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/analyses/run_test/agent/chat", strings.NewReader(string(body)))
		req.RemoteAddr, req.Host = remote, host
		req.Header.Set("Authorization", "Bearer "+bearer)
		if secure {
			req.TLS = &tls.ConnectionState{}
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	if got := call("203.0.113.50:5100", "api.example.com", false); got.Code != http.StatusForbidden || fake.chatCalls != 0 {
		t.Fatalf("remote plaintext BYOK was accepted: status=%d body=%s", got.Code, got.Body)
	}
	if got := call("127.0.0.1:5100", "localhost:8080", false); got.Code != http.StatusOK || fake.chatCalls != 1 || fake.chatProviderKey != providerKey {
		t.Fatalf("loopback BYOK failed: status=%d body=%s calls=%d", got.Code, got.Body, fake.chatCalls)
	}
	if got := call("203.0.113.50:5100", "api.example.com", true); got.Code != http.StatusOK || fake.chatCalls != 2 {
		t.Fatalf("TLS BYOK failed: status=%d body=%s calls=%d", got.Code, got.Body, fake.chatCalls)
	}
	if strings.Contains(fake.record.RequestID, providerKey) {
		t.Fatal("test audit record unexpectedly contains Provider credentials")
	}
}

func TestAgentChatLocalDemoRequiresSameOriginLoopback(t *testing.T) {
	fake := &fakeAgentAPI{record: agent.Record{RequestID: "agent_chat_local", Status: "SUCCEEDED", AIGenerated: true, NonAuthoritative: true}}
	handler := httpapi.New(httpapi.Options{Agent: fake, AgentLocalDemoMode: true}).Routes()
	call := func(remote, host, origin, marker string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/analyses/run_test/agent/chat", strings.NewReader(`{"message":"问题"}`))
		req.RemoteAddr, req.Host = remote, host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if marker != "" {
			req.Header.Set("X-KGF-Agent-Request", marker)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	if got := call("203.0.113.9:5100", "localhost:5173", "http://localhost:5173", "browser"); got.Code != http.StatusForbidden || fake.chatCalls != 0 {
		t.Fatalf("remote client passed local demo guard: status=%d body=%s", got.Code, got.Body)
	}
	if got := call("127.0.0.1:5100", "localhost:5173", "http://localhost:5174", "browser"); got.Code != http.StatusForbidden || fake.chatCalls != 0 {
		t.Fatalf("cross-origin request passed local demo guard: status=%d body=%s", got.Code, got.Body)
	}
	if got := call("127.0.0.1:5100", "localhost:5173", "http://localhost:5173", "browser"); got.Code != http.StatusOK || fake.chatCalls != 1 {
		t.Fatalf("same-origin loopback request was rejected: status=%d body=%s", got.Code, got.Body)
	}
}

func TestAgentBYOKRequiresAgentBearerAndTLSOrLoopback(t *testing.T) {
	const bearer = "agent-bearer-token-0123456789-abcdef"
	const providerKey = "deepseek-provider-key-secret"
	fake := &fakeAgentAPI{record: agent.Record{RequestID: "agent_byok", AnalysisRunID: "run_test", Status: "SUCCEEDED", AIGenerated: true, NonAuthoritative: true}}
	handler := httpapi.New(httpapi.Options{Agent: fake, AgentBearerToken: bearer}).Routes()
	call := func(auth, remote string, secure bool, key string, forwarded, host string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"task": "EXPLAIN_POSTURE", "provider_api_key": key})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/analyses/run_test/agent", strings.NewReader(string(body)))
		req.RemoteAddr = remote
		req.Host = host
		if secure {
			req.TLS = &tls.ConnectionState{}
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if forwarded != "" {
			req.Header.Set("X-Forwarded-Proto", forwarded)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	if got := call("", "127.0.0.1:5100", false, providerKey, "", "localhost:8080"); got.Code != http.StatusUnauthorized || fake.byokCalls != 0 {
		t.Fatalf("Provider key bypassed Agent authentication: status=%d body=%s", got.Code, got.Body)
	}
	if got := call("Bearer "+bearer, "203.0.113.20:5100", false, providerKey, "https", "api.example.com"); got.Code != http.StatusForbidden || fake.byokCalls != 0 {
		t.Fatalf("forwarded proto bypassed HTTPS requirement: status=%d body=%s", got.Code, got.Body)
	}
	if got := call("Bearer "+bearer, "127.0.0.1:5100", false, providerKey, "", "localhost:8080"); got.Code != http.StatusOK || fake.byokCalls != 1 || fake.providerAPIKey != providerKey {
		t.Fatalf("loopback BYOK request failed: status=%d body=%s calls=%d", got.Code, got.Body, fake.byokCalls)
	}
	if got := call("Bearer "+bearer, "127.0.0.1:5100", false, providerKey, "", "api.example.com"); got.Code != http.StatusForbidden || fake.byokCalls != 1 {
		t.Fatalf("loopback connection with a public Host was accepted: status=%d body=%s calls=%d", got.Code, got.Body, fake.byokCalls)
	}
	if got := call("Bearer "+bearer, "203.0.113.20:5100", true, providerKey, "", "api.example.com"); got.Code != http.StatusOK || fake.byokCalls != 2 {
		t.Fatalf("TLS BYOK request failed: status=%d body=%s calls=%d", got.Code, got.Body, fake.byokCalls)
	}
	if got := call("Bearer "+bearer, "127.0.0.1:5100", false, bearer, "", "localhost:8080"); got.Code != http.StatusBadRequest || fake.byokCalls != 2 {
		t.Fatalf("shared Agent/Provider credential was accepted: status=%d body=%s", got.Code, got.Body)
	}
	for _, key := range []string{providerKey, bearer} {
		if strings.Contains(fake.record.RequestID, key) {
			t.Fatal("test record unexpectedly includes credentials")
		}
	}
	response := call("Bearer "+bearer, "127.0.0.1:5100", false, providerKey, "", "localhost:8080")
	if strings.Contains(response.Body.String(), providerKey) || strings.Contains(response.Body.String(), bearer) {
		t.Fatalf("Agent response leaked credentials: %s", response.Body)
	}
}

func TestAgentLocalDemoRequiresLoopbackSameOriginBrowserRequest(t *testing.T) {
	const providerKey = "deepseek-provider-key-secret"
	fake := &fakeAgentAPI{record: agent.Record{RequestID: "agent_local_demo", AnalysisRunID: "run_test", Status: "SUCCEEDED", AIGenerated: true, NonAuthoritative: true}}
	handler := httpapi.New(httpapi.Options{Agent: fake, AgentLocalDemoMode: true}).Routes()
	call := func(remote, host, origin, fetchSite, marker string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"task": "EXPLAIN_POSTURE", "provider_api_key": providerKey})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/analyses/run_test/agent", strings.NewReader(string(body)))
		req.RemoteAddr = remote
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if fetchSite != "" {
			req.Header.Set("Sec-Fetch-Site", fetchSite)
		}
		if marker != "" {
			req.Header.Set("X-KGF-Agent-Request", marker)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	blocked := []struct {
		name, remote, host, origin, fetchSite, marker string
	}{
		{name: "missing origin", remote: "127.0.0.1:5100", host: "localhost:5173", marker: "browser"},
		{name: "different origin port", remote: "127.0.0.1:5100", host: "localhost:5173", origin: "http://localhost:5174", marker: "browser"},
		{name: "untrusted origin", remote: "127.0.0.1:5100", host: "localhost:5173", origin: "http://attacker.example", marker: "browser"},
		{name: "remote client", remote: "203.0.113.20:5100", host: "localhost:5173", origin: "http://localhost:5173", marker: "browser"},
		{name: "public host", remote: "127.0.0.1:5100", host: "api.example.com", origin: "http://api.example.com", marker: "browser"},
		{name: "missing request marker", remote: "127.0.0.1:5100", host: "localhost:5173", origin: "http://localhost:5173"},
		{name: "cross-site fetch metadata", remote: "127.0.0.1:5100", host: "localhost:5173", origin: "http://localhost:5173", fetchSite: "cross-site", marker: "browser"},
	}
	for _, tc := range blocked {
		t.Run(tc.name, func(t *testing.T) {
			got := call(tc.remote, tc.host, tc.origin, tc.fetchSite, tc.marker)
			if got.Code != http.StatusForbidden || fake.byokCalls != 0 {
				t.Fatalf("unsafe local Agent request passed: status=%d body=%s calls=%d", got.Code, got.Body, fake.byokCalls)
			}
		})
	}
	got := call("127.0.0.1:5100", "localhost:5173", "http://localhost:5173", "same-origin", "browser")
	if got.Code != http.StatusOK || fake.byokCalls != 1 || fake.providerAPIKey != providerKey {
		t.Fatalf("same-origin loopback BYOK request failed: status=%d body=%s calls=%d", got.Code, got.Body, fake.byokCalls)
	}
}

func TestAgentBYOKProviderAuthenticationFailureReturnsSafeAuditCode(t *testing.T) {
	const bearer = "agent-bearer-token-0123456789-abcdef"
	const providerKey = "deepseek-invalid-key"
	fake := &fakeAgentAPI{record: agent.Record{RequestID: "agent_failed_auth", AnalysisRunID: "run_test", Status: "FAILED", ErrorCode: "PROVIDER_AUTHENTICATION_FAILED"}, err: errors.New("provider rejected secret response body")}
	handler := httpapi.New(httpapi.Options{Agent: fake, AgentBearerToken: bearer}).Routes()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/analyses/run_test/agent", strings.NewReader(`{"task":"EXPLAIN_POSTURE","provider_api_key":"deepseek-invalid-key"}`))
	req.RemoteAddr = "127.0.0.1:5100"
	req.Host = "localhost:8080"
	req.Header.Set("Authorization", "Bearer "+bearer)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "PROVIDER_AUTHENTICATION_FAILED") || strings.Contains(response.Body.String(), providerKey) || strings.Contains(response.Body.String(), "provider rejected") {
		t.Fatalf("Provider auth failure was not safely represented: status=%d body=%s", response.Code, response.Body)
	}
}

// TestHealthinessOfEmptyWorkloadList 验证空列表仍然返回 200 与 supported_kinds。
//
// 空列表与“读不到集群”是两件事：前者是有效结论，后者必须报错。
func TestHealthinessOfEmptyWorkloadList(t *testing.T) {
	recorder := doRequest(t, newServer(&fakeAPI{}), http.MethodGet, "/api/v1/workloads", "")

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}

	var response struct {
		Items          []any    `json:"items"`
		SupportedKinds []string `json:"supported_kinds"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Items == nil {
		t.Error("items must be an empty array, not null")
	}
	if len(response.SupportedKinds) != 1 {
		t.Errorf("supported_kinds = %v", response.SupportedKinds)
	}
}

// guard: 确保测试替身完整实现接口。
var _ httpapi.AnalysisAPI = (*fakeAPI)(nil)

// guard: 上下文类型在测试中可用（避免未使用导入）。
var _ = workloadcontext.WorkloadContext{}
