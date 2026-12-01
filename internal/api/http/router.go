// Package http 实现 KubeGuard Fusion 的 HTTP Transport 层。
//
// 架构边界（05 §30, §48）：
//
//	HTTP Handler 只调用 Application Service。
//	禁止：HTTP Handler → Trivy Adapter
//	禁止：HTTP Handler → Kubernetes Client
//	禁止：HTTP Handler → SQLite SQL
//
// 错误返回要求：绝不泄露 kubeconfig、token、内部路径、Secret 或原始 client-go 错误。
//
// 说明：05 §30 建议的 handlers/ 与 dto/ 子目录本次未拆分，全部放在本包内。
// 原因见最终报告的“与冻结架构的偏差”一节：本阶段只有 4 个端点，
// 拆包只会增加一层无意义的间接；如果后续端点数量增长，再按 05 §30 拆分。
package http

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/agent"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
)

// AnalysisAPI 是 HTTP 层需要的应用服务能力。
//
// 采用消费方拥有的窄接口：Handler 不依赖 AnalysisService 的全部实现细节，
// 也让 HTTP 层可以在没有真实集群的情况下被完整测试。
type AnalysisAPI interface {
	ListWorkloads(ctx context.Context, namespace string) ([]workload.Discovery, error)
	ListHistory(ctx context.Context, ref domain.WorkloadRef, runIDPrefix string, page, pageSize int) (analysis.HistoryPage, error)
	Create(ctx context.Context, req analysis.CreateRequest) (analysis.CreateResult, error)
	Get(ctx context.Context, analysisRunID string) (domain.AnalysisRun, error)
	Profile(ctx context.Context, ref domain.WorkloadRef) (analysis.ProfileSkeleton, error)
	ProfileByRun(ctx context.Context, analysisRunID string) (analysis.ProfileSkeleton, error)
	ProfileForWorkloadRun(ctx context.Context, ref domain.WorkloadRef, analysisRunID string) (analysis.ProfileSkeleton, error)
}

// Options 配置 HTTP Handler。
type Options struct {
	// API 是应用服务。为 nil 时所有业务端点返回 503。
	API AnalysisAPI
	// Agent is an optional, separately authenticated read-only assistant.
	Agent AgentAPI
	// AgentBearerToken is independent from any Provider API key.
	AgentBearerToken string
	// AgentLocalDemoMode enables the loopback-only, same-origin browser
	// authentication path. It is intended only for a locally bound demo server.
	AgentLocalDemoMode bool
	// Response is the trusted, operator-controlled response gateway. It is
	// independent from the read-only Agent service.
	Response ResponseGateway
	// OperatorBearerToken is never logged or persisted. Empty disables the
	// Operator entry point (fail-closed).
	OperatorBearerToken string

	// Logger 结构化日志。
	Logger *slog.Logger
}

type AgentAPI interface {
	Analyze(context.Context, string, agent.Task) (agent.Record, error)
}

type AgentAPIWithProviderAPIKey interface {
	AnalyzeWithProviderAPIKey(context.Context, string, agent.Task, string) (agent.Record, error)
}

type AgentChatAPI interface {
	Chat(context.Context, string, string, []agent.ChatMessage) (agent.Record, error)
}

type AgentChatAPIWithProviderAPIKey interface {
	ChatWithProviderAPIKey(context.Context, string, string, []agent.ChatMessage, string) (agent.Record, error)
}

// Handlers 持有 HTTP 层依赖。
type Handlers struct {
	api                 AnalysisAPI
	agent               AgentAPI
	agentBearerToken    string
	agentLocalDemoMode  bool
	response            ResponseGateway
	operatorBearerToken string
	logger              *slog.Logger
}

// New 构造 Handlers。
func New(opts Options) *Handlers {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{api: opts.API, agent: opts.Agent, agentBearerToken: opts.AgentBearerToken, agentLocalDemoMode: opts.AgentLocalDemoMode, response: opts.Response, operatorBearerToken: opts.OperatorBearerToken, logger: logger}
}

// Routes 返回挂载了 API 路径的 mux。
//
// 路径遵循 05 §31 冻结的资源边界，未自行发明重复 API：
//
//	GET  /api/v1/workloads
//	POST /api/v1/analyses
//	GET  /api/v1/analyses/{id}
//
// 另外补充两个 profile 读取端点：
//
//	GET  /api/v1/workloads/{cluster}/{namespace}/{kind}/{name}/profile
//	GET  /api/v1/workloads/{cluster}/{namespace}/{kind}/{name}/profile?analysis_run_id={id}
//
// 第二个端点复用同一路径上的查询参数，而不是再造一条 /analyses/{id}/profile，
// 以保持“Profile 挂在 Workload 之下”的 Workload-centric 语义。
func (h *Handlers) Routes() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/workloads", h.handleWorkloads)
	mux.HandleFunc("/api/v1/workloads/", h.handleWorkloadProfile)

	mux.HandleFunc("/api/v1/analyses", h.handleAnalyses)
	mux.HandleFunc("/api/v1/analyses/", h.handleAnalysisByID)
	mux.HandleFunc("/api/v1/response-actions", h.handleResponseActions)
	mux.HandleFunc("/api/v1/response-actions/", h.handleResponseActions)

	return mux
}

// handleWorkloads 处理 GET /api/v1/workloads。
func (h *Handlers) handleWorkloads(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if h.api == nil {
		writeError(w, http.StatusServiceUnavailable, "analysis service is unavailable")
		return
	}

	namespace := strings.TrimSpace(r.URL.Query().Get("namespace"))

	items, err := h.api.ListWorkloads(r.Context(), namespace)
	if err != nil {
		if errors.Is(err, cluster.ErrUnauthorized) || errors.Is(err, cluster.ErrForbidden) {
			code := "PERMISSION_INCOMPLETE"
			if errors.Is(err, cluster.ErrUnauthorized) {
				code = "AUTHENTICATION_FAILED"
			}
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "kubernetes read plane is unavailable", "code": code,
			})
			return
		}
		h.writeServiceError(w, r, err)
		return
	}

	response := ListWorkloadsResponse{
		Items: make([]WorkloadSummary, 0, len(items)),
		// SupportedKinds 让前端明确知道本阶段只支持 Deployment，
		// 而不是让用户以为其它 kind 被静默忽略了。
		SupportedKinds: workload.SupportedKinds(),
	}
	for i := range items {
		response.Items = append(response.Items, toWorkloadSummary(items[i]))
	}
	writeJSON(w, http.StatusOK, response)
}

// handleWorkloadProfile 处理 GET /api/v1/workloads/{cluster}/{namespace}/{kind}/{name}/profile。
func (h *Handlers) handleWorkloadProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if h.api == nil {
		writeError(w, http.StatusServiceUnavailable, "analysis service is unavailable")
		return
	}

	segments := splitPath(strings.TrimPrefix(r.URL.Path, "/api/v1/workloads/"))
	if len(segments) != 5 {
		writeError(w, http.StatusNotFound, "unknown path")
		return
	}

	ref := domain.WorkloadRef{
		Cluster:   segments[0],
		Namespace: segments[1],
		Kind:      segments[2],
		Name:      segments[3],
		UID:       strings.TrimSpace(r.URL.Query().Get("workload_uid")),
	}
	if segments[4] == "analysis-runs" {
		h.handleWorkloadAnalysisHistory(w, r, ref)
		return
	}
	if segments[4] != "profile" {
		writeError(w, http.StatusNotFound, "unknown path")
		return
	}

	var (
		profile analysis.ProfileSkeleton
		err     error
	)
	if runID := strings.TrimSpace(r.URL.Query().Get("analysis_run_id")); runID != "" {
		if ref.UID == "" {
			writeError(w, http.StatusBadRequest, "workload_uid is required for historical Profile reads")
			return
		}
		profile, err = h.api.ProfileForWorkloadRun(r.Context(), ref, runID)
	} else {
		profile, err = h.api.Profile(r.Context(), ref)
	}
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, profile)
}

func (h *Handlers) handleWorkloadAnalysisHistory(w http.ResponseWriter, r *http.Request, ref domain.WorkloadRef) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if h.api == nil {
		writeError(w, http.StatusServiceUnavailable, "analysis service is unavailable")
		return
	}
	if ref.UID == "" {
		writeError(w, http.StatusBadRequest, "workload_uid is required for AnalysisRun history")
		return
	}

	query := r.URL.Query()
	page, pageSize := 1, 10
	var err error
	if raw := query.Get("page"); raw != "" {
		page, err = strconv.Atoi(raw)
		if err != nil || page < 1 {
			writeError(w, http.StatusBadRequest, "page must be a positive integer")
			return
		}
	}
	if raw := query.Get("page_size"); raw != "" {
		pageSize, err = strconv.Atoi(raw)
		if err != nil || pageSize < 1 || pageSize > analysis.MaxHistoryPageSize {
			writeError(w, http.StatusBadRequest, "page_size must be between 1 and 100")
			return
		}
	}
	runIDPrefix := strings.TrimSpace(query.Get("run_id_prefix"))
	if len([]rune(runIDPrefix)) > 128 {
		writeError(w, http.StatusBadRequest, "run_id_prefix is too long")
		return
	}

	pageResult, err := h.api.ListHistory(r.Context(), ref, runIDPrefix, page, pageSize)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	response := AnalysisRunHistoryResponse{
		Items:      make([]AnalysisRunHistoryItem, 0, len(pageResult.Items)),
		TotalCount: pageResult.TotalCount,
		Page:       pageResult.Page,
		PageSize:   pageResult.PageSize,
	}
	for _, item := range pageResult.Items {
		run := item.Run
		response.Items = append(response.Items, AnalysisRunHistoryItem{
			AnalysisRunID:     run.AnalysisRunID,
			RunType:           run.RunType,
			WorkloadRef:       run.WorkloadRef,
			StartedAt:         run.StartedAt,
			CompletedAt:       run.CompletedAt,
			Status:            run.Status,
			StageStatuses:     run.StageStatuses,
			FailureReason:     run.Error,
			SnapshotAvailable: item.SnapshotAvailable,
		})
	}
	writeJSON(w, http.StatusOK, response)
}

// handleAnalyses 处理 POST /api/v1/analyses。
func (h *Handlers) handleAnalyses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if h.api == nil {
		writeError(w, http.StatusServiceUnavailable, "analysis service is unavailable")
		return
	}

	var req CreateAnalysisRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}

	result, err := h.api.Create(r.Context(), analysis.CreateRequest{
		Ref:         req.WorkloadRef(),
		RequestedBy: req.RequestedBy,
	})
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}

	// 立即返回 analysis_run_id，不阻塞等待分析完成（05 §5.1）。
	writeJSON(w, http.StatusAccepted, result)
}

// handleAnalysisByID 处理 GET /api/v1/analyses/{id}。
func (h *Handlers) handleAnalysisByID(w http.ResponseWriter, r *http.Request) {
	segments := splitPath(strings.TrimPrefix(r.URL.Path, "/api/v1/analyses/"))
	if len(segments) == 3 && segments[1] == "agent" && segments[2] == "chat" {
		h.handleAgentChat(w, r, segments[0])
		return
	}
	if len(segments) == 2 && segments[1] == "agent" {
		h.handleAgent(w, r, segments[0])
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if h.api == nil {
		writeError(w, http.StatusServiceUnavailable, "analysis service is unavailable")
		return
	}
	if len(segments) == 2 && segments[1] == "incidents" {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		profile, err := h.api.ProfileByRun(r.Context(), segments[0])
		if err != nil {
			h.writeServiceError(w, r, err)
			return
		}
		if profile.Q4Scan == nil {
			writeError(w, http.StatusNotFound, "Q4 incident analysis is not available for this run")
			return
		}
		writeJSON(w, http.StatusOK, profile.Q4Scan)
		return
	}
	if len(segments) != 1 {
		writeError(w, http.StatusNotFound, "unknown path")
		return
	}
	runID := segments[0]

	run, err := h.api.Get(r.Context(), runID)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}

	response := AnalysisRunResponse{
		AnalysisRunID: run.AnalysisRunID,
		RunType:       run.RunType,
		WorkloadRef:   run.WorkloadRef,
		Status:        run.Status,
		StartedAt:     run.StartedAt,
		CompletedAt:   run.CompletedAt,
		FailureReason: run.Error,
		StageStatuses: run.StageStatuses,
		AnalysisBasis: run.InputBasis,
	}

	// 运行到达终态时附带 Profile，前端轮询到终态即可直接渲染。
	if run.Status.IsTerminal() {
		if profile, profileErr := h.api.ProfileByRun(r.Context(), runID); profileErr == nil {
			response.Profile = &profile
		}
	}

	writeJSON(w, http.StatusOK, response)
}

func (h *Handlers) handleAgent(w http.ResponseWriter, r *http.Request, runID string) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authorizeAgent(w, r) {
		return
	}
	var request struct {
		Task           agent.Task `json:"task"`
		ProviderAPIKey string     `json:"provider_api_key,omitempty"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	decodeErr := decoder.Decode(&request)
	var trailing any
	if decodeErr != nil || decoder.Decode(&trailing) != io.EOF || !request.Task.Valid() || request.Task == agent.TaskChatAdvisory {
		writeError(w, http.StatusBadRequest, "invalid Agent task")
		return
	}
	var record agent.Record
	var err error
	if request.ProviderAPIKey != "" {
		if !validProviderAPIKey(request.ProviderAPIKey) {
			writeError(w, http.StatusBadRequest, "invalid Provider API key")
			return
		}
		if !providerKeyTransportAllowed(r) {
			writeError(w, http.StatusForbidden, "Provider API keys require HTTPS or a localhost connection")
			return
		}
		if len(request.ProviderAPIKey) == len(h.agentBearerToken) && subtle.ConstantTimeCompare([]byte(request.ProviderAPIKey), []byte(h.agentBearerToken)) == 1 {
			writeError(w, http.StatusBadRequest, "Agent and Provider credentials must be different")
			return
		}
		byok, ok := h.agent.(AgentAPIWithProviderAPIKey)
		if !ok {
			writeError(w, http.StatusBadRequest, "request-scoped Provider credentials are unavailable")
			return
		}
		record, err = byok.AnalyzeWithProviderAPIKey(r.Context(), runID, request.Task, request.ProviderAPIKey)
	} else {
		record, err = h.agent.Analyze(r.Context(), runID, request.Task)
	}
	if err != nil {
		if record.RequestID != "" {
			writeJSON(w, http.StatusUnprocessableEntity, record)
			return
		}
		switch {
		case errors.Is(err, agent.ErrInvalidRequest):
			writeError(w, http.StatusBadRequest, "invalid Agent request")
		case errors.Is(err, agent.ErrRunUnavailable):
			writeError(w, http.StatusNotFound, "analysis run is unavailable")
		case errors.Is(err, agent.ErrScopeMismatch):
			writeError(w, http.StatusConflict, "analysis identity or basis validation failed")
		case errors.Is(err, agent.ErrPersistence):
			writeError(w, http.StatusInternalServerError, "Agent audit persistence failed")
		case errors.Is(err, agent.ErrUnavailable):
			writeError(w, http.StatusServiceUnavailable, "read-only Agent is unavailable")
		default:
			writeError(w, http.StatusUnprocessableEntity, "Agent analysis failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, record)
}

func (h *Handlers) handleAgentChat(w http.ResponseWriter, r *http.Request, runID string) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authorizeAgent(w, r) {
		return
	}
	chatAPI, ok := h.agent.(AgentChatAPI)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "read-only Agent chat is unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request AgentChatRequest
	decodeErr := decoder.Decode(&request)
	var trailing any
	if decodeErr != nil || decoder.Decode(&trailing) != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid Agent chat request")
		return
	}
	if request.ProviderAPIKey != "" {
		if !validProviderAPIKey(request.ProviderAPIKey) {
			writeError(w, http.StatusBadRequest, "invalid Provider API key")
			return
		}
		if !providerKeyTransportAllowed(r) {
			writeError(w, http.StatusForbidden, "Provider API keys require HTTPS or a localhost connection")
			return
		}
		if len(request.ProviderAPIKey) == len(h.agentBearerToken) && subtle.ConstantTimeCompare([]byte(request.ProviderAPIKey), []byte(h.agentBearerToken)) == 1 {
			writeError(w, http.StatusBadRequest, "Agent and Provider credentials must be different")
			return
		}
		byok, supportsBYOK := h.agent.(AgentChatAPIWithProviderAPIKey)
		if !supportsBYOK {
			writeError(w, http.StatusBadRequest, "request-scoped Provider credentials are unavailable")
			return
		}
		record, err := byok.ChatWithProviderAPIKey(r.Context(), runID, request.Message, request.History, request.ProviderAPIKey)
		h.writeAgentChatResult(w, record, err)
		return
	}
	record, err := chatAPI.Chat(r.Context(), runID, request.Message, request.History)
	h.writeAgentChatResult(w, record, err)
}

func (h *Handlers) authorizeAgent(w http.ResponseWriter, r *http.Request) bool {
	if h.agent == nil || (!h.agentLocalDemoMode && h.agentBearerToken == "") {
		writeError(w, http.StatusServiceUnavailable, "read-only Agent is unavailable")
		return false
	}
	if h.agentLocalDemoMode {
		if !isSameOriginLoopbackAgentRequest(r) {
			writeError(w, http.StatusForbidden, "local Agent requests require a same-origin loopback browser request")
			return false
		}
		return true
	}
	provided := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if !strings.HasPrefix(provided, prefix) {
		writeError(w, http.StatusUnauthorized, "Agent bearer token is required")
		return false
	}
	providedToken := strings.TrimSpace(strings.TrimPrefix(provided, prefix))
	if len(providedToken) != len(h.agentBearerToken) || subtle.ConstantTimeCompare([]byte(providedToken), []byte(h.agentBearerToken)) != 1 {
		writeError(w, http.StatusUnauthorized, "Agent bearer token is invalid")
		return false
	}
	return true
}

func validProviderAPIKey(key string) bool {
	return strings.TrimSpace(key) != "" && len(key) <= 8192 && !strings.ContainsAny(key, "\r\n\x00")
}

func providerKeyTransportAllowed(r *http.Request) bool {
	return r != nil && (r.TLS != nil || (isLoopbackRemoteAddr(r.RemoteAddr) && isLocalRequestHost(r.Host)))
}

func (h *Handlers) writeAgentChatResult(w http.ResponseWriter, record agent.Record, err error) {
	if err != nil {
		if record.RequestID != "" {
			writeJSON(w, http.StatusUnprocessableEntity, toAgentChatResponse(record))
			return
		}
		switch {
		case errors.Is(err, agent.ErrInvalidRequest):
			writeError(w, http.StatusBadRequest, "invalid Agent chat request")
		case errors.Is(err, agent.ErrRunUnavailable):
			writeError(w, http.StatusNotFound, "analysis run is unavailable")
		case errors.Is(err, agent.ErrScopeMismatch):
			writeError(w, http.StatusConflict, "analysis identity or basis validation failed")
		case errors.Is(err, agent.ErrPersistence):
			writeError(w, http.StatusInternalServerError, "Agent audit persistence failed")
		case errors.Is(err, agent.ErrUnavailable):
			writeError(w, http.StatusServiceUnavailable, "read-only Agent chat is unavailable")
		default:
			writeError(w, http.StatusUnprocessableEntity, "Agent chat failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, toAgentChatResponse(record))
}

func toAgentChatResponse(record agent.Record) AgentChatResponse {
	response := AgentChatResponse{
		RequestID: record.RequestID, AnalysisRunID: record.AnalysisRunID, WorkloadUID: record.WorkloadUID,
		Status: record.Status, Citations: []agent.Citation{}, AdvisoryStatus: agent.AIAdvisoryStatusUnverified,
		Usage: record.Usage, ErrorCode: record.ErrorCode, AIGenerated: record.AIGenerated, NonAuthoritative: record.NonAuthoritative,
	}
	if record.Result != nil {
		response.ScopeNotice = record.Result.Summary
		if advisory := record.Result.AIAdvisory; advisory != nil {
			response.Answer = advisory.Text
			response.Citations = append(response.Citations[:0], advisory.Citations...)
			response.AdvisoryStatus = advisory.Status
		}
	}
	return response
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func isSameOriginLoopbackAgentRequest(r *http.Request) bool {
	if r == nil || !isLoopbackRemoteAddr(r.RemoteAddr) || !isLocalRequestHost(r.Host) ||
		r.Header.Get("X-KGF-Agent-Request") != "browser" {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Opaque != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.Host == "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if !strings.EqualFold(parsed.Scheme, scheme) || !isLocalRequestHost(parsed.Host) || !sameOriginAuthority(parsed.Host, r.Host, scheme) {
		return false
	}
	if fetchSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); fetchSite != "" && !strings.EqualFold(fetchSite, "same-origin") {
		return false
	}
	return true
}

func sameOriginAuthority(left, right, scheme string) bool {
	leftHost, leftPort, leftOK := parseOriginAuthority(left, scheme)
	rightHost, rightPort, rightOK := parseOriginAuthority(right, scheme)
	return leftOK && rightOK && leftHost == rightHost && leftPort == rightPort
}

func parseOriginAuthority(authority, scheme string) (host, port string, ok bool) {
	parsed, err := url.Parse("//" + authority)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", false
	}
	host = strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	port = parsed.Port()
	if port == "" {
		if strings.HasSuffix(parsed.Host, ":") {
			return "", "", false
		}
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return "", "", false
		}
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return "", "", false
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	return host, strconv.Itoa(portNumber), true
}

func isLocalRequestHost(hostport string) bool {
	host := hostport
	if parsed, _, err := net.SplitHostPort(hostport); err == nil {
		host = parsed
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// writeServiceError 把应用层错误映射为 HTTP 状态码与安全错误消息。
//
// 关键安全点：绝不把内部错误细节返回给客户端。
// 只有 ErrInvalidRequest 这一类的参数错误信息是面向调用者设计的，可以透出；
// 其余一律返回通用文案，内部细节只进日志。
func (h *Handlers) writeServiceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, analysis.ErrInvalidHistoryRequest):
		writeError(w, http.StatusBadRequest, "invalid AnalysisRun history request")
	case errors.Is(err, analysis.ErrHistoryUnavailable):
		writeError(w, http.StatusServiceUnavailable, "AnalysisRun history is unavailable")
	case errors.Is(err, analysis.ErrInvalidRequest):
		writeError(w, http.StatusBadRequest, "invalid request: workload cluster, namespace, kind and name are required")
	case errors.Is(err, analysis.ErrWorkloadNotFound):
		writeError(w, http.StatusNotFound, "workload not found")
	case errors.Is(err, analysis.ErrRunNotFound):
		writeError(w, http.StatusNotFound, "analysis run not found")
	case errors.Is(err, analysis.ErrProfileNotReady):
		writeError(w, http.StatusNotFound, "profile is not available yet")
	case errors.Is(err, analysis.ErrQueueFull):
		writeError(w, http.StatusServiceUnavailable, "analysis queue is full, retry later")
	case errors.Is(err, analysis.ErrReadPlaneUnavailable):
		writeError(w, http.StatusServiceUnavailable, "kubernetes read plane is unavailable")
	default:
		// 内部错误：只记录日志，返回通用消息，避免泄露实现细节。
		h.logger.Error("unhandled api error", "path", r.URL.Path, "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
	}
}

// splitPath 把 URL 路径切成非空片段。
func splitPath(path string) []string {
	raw := strings.Split(path, "/")
	out := make([]string, 0, len(raw))
	for _, segment := range raw {
		if segment != "" {
			out = append(out, segment)
		}
	}
	return out
}
