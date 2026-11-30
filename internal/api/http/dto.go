package http

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/agent"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
)

// AgentChatRequest is a single non-persistent conversation turn. The URL
// AnalysisRun is authoritative for scope; client history is untrusted context.
type AgentChatRequest struct {
	Message        string              `json:"message"`
	History        []agent.ChatMessage `json:"history,omitempty"`
	ProviderAPIKey string              `json:"provider_api_key,omitempty"`
}

// AgentChatResponse keeps the model answer separate from verified snapshot
// references. Citation membership is validated server-side; answer text stays
// AI-generated and non-authoritative.
type AgentChatResponse struct {
	RequestID        string           `json:"request_id"`
	AnalysisRunID    string           `json:"analysis_run_id"`
	WorkloadUID      string           `json:"workload_uid"`
	Status           string           `json:"status"`
	Answer           string           `json:"answer,omitempty"`
	Citations        []agent.Citation `json:"citations"`
	ScopeNotice      string           `json:"scope_notice,omitempty"`
	AdvisoryStatus   string           `json:"advisory_status"`
	Usage            agent.Usage      `json:"usage"`
	ErrorCode        string           `json:"error_code,omitempty"`
	AIGenerated      bool             `json:"ai_generated"`
	NonAuthoritative bool             `json:"non_authoritative"`
}

// 本文件定义 HTTP 传输 DTO 与通用编解码工具。
//
// 命名规则：JSON 字段一律 snake_case，枚举值保持 canonical 英文值
// （CRITICAL / ACTIVE / PREVENTED 等）。中文化只发生在展示层，
// 不得为了中文界面修改后端 Domain enum 或 API contract。

// maxRequestBodyBytes 限制请求体大小，防止异常请求耗尽内存。
const maxRequestBodyBytes = 64 << 10 // 64 KiB

// WorkloadSummary 是 Workload 列表项。
type WorkloadSummary struct {
	Ref domain.WorkloadRef `json:"workload_ref"`

	UID             string `json:"uid,omitempty"`
	Generation      int64  `json:"generation,omitempty"`
	ResourceVersion string `json:"resource_version,omitempty"`

	ReplicasDesired int32 `json:"replicas_desired,omitempty"`
	ReplicasReady   int32 `json:"replicas_ready,omitempty"`

	ServiceAccountName string `json:"service_account_name,omitempty"`

	// RequestedImages 是 Pod 模板声明的镜像引用。
	//
	// 注意它不等于运行时 digest：列表接口不访问 Pod status，
	// 因此这里只表达“期望运行什么”，不表达“实际在跑什么”。
	RequestedImages []string `json:"requested_images,omitempty"`

	Labels map[string]string `json:"labels,omitempty"`

	CreatedAt string `json:"created_at,omitempty"`
}

// ListWorkloadsResponse 是 GET /api/v1/workloads 的响应。
type ListWorkloadsResponse struct {
	Items []WorkloadSummary `json:"items"`

	// SupportedKinds 明确声明本阶段支持的 Workload kind。
	//
	// 这样前端可以显示“当前仅支持 Deployment”，
	// 而不是让用户以为 StatefulSet / DaemonSet 被静默忽略了。
	SupportedKinds []string `json:"supported_kinds"`
}

// CreateAnalysisRequest 是 POST /api/v1/analyses 的请求体。
//
// 支持两种写法：
//
//	扁平：{"cluster":"...","namespace":"...","kind":"Deployment","name":"..."}
//	嵌套：{"workload_ref":{...},"requested_by":"USER"}
type CreateAnalysisRequest struct {
	Cluster   string `json:"cluster,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name,omitempty"`

	// Ref 是嵌套写法使用的 Workload 引用。
	Ref *domain.WorkloadRef `json:"workload_ref,omitempty"`

	RequestedBy string `json:"requested_by,omitempty"`
}

// WorkloadRef 归一化请求中的 Workload 定位信息。
//
// 扁平字段优先；未提供时回退到嵌套的 workload_ref。
func (r CreateAnalysisRequest) WorkloadRef() domain.WorkloadRef {
	if r.Cluster != "" || r.Namespace != "" || r.Kind != "" || r.Name != "" {
		return domain.WorkloadRef{
			Cluster:   r.Cluster,
			Namespace: r.Namespace,
			Kind:      r.Kind,
			Name:      r.Name,
		}
	}
	if r.Ref != nil {
		return *r.Ref
	}
	return domain.WorkloadRef{}
}

// AnalysisRunResponse 是 GET /api/v1/analyses/{id} 的响应。
//
// 运行状态只有一份真相：canonical 的 Status（domain.AnalysisRunStatus）。
// 不再提供平行的 analysis_state 字段。
type AnalysisRunResponse struct {
	AnalysisRunID string                   `json:"analysis_run_id"`
	RunType       domain.AnalysisRunType   `json:"run_type"`
	WorkloadRef   domain.WorkloadRef       `json:"workload_ref"`
	Status        domain.AnalysisRunStatus `json:"status"`

	StartedAt   time.Time  `json:"started_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`

	// FailureReason 是已经过脱敏的简短失败原因。
	FailureReason string `json:"failure_reason,omitempty"`

	StageStatuses []domain.StageRunStatus `json:"stage_statuses"`

	AnalysisBasis *domain.AnalysisBasis `json:"analysis_basis,omitempty"`

	// Profile 在运行到达终态后附带，前端无需二次请求。
	Profile *analysis.ProfileSkeleton `json:"profile,omitempty"`
}

type AnalysisRunHistoryItem struct {
	AnalysisRunID     string                   `json:"analysis_run_id"`
	RunType           domain.AnalysisRunType   `json:"run_type"`
	WorkloadRef       domain.WorkloadRef       `json:"workload_ref"`
	StartedAt         time.Time                `json:"started_at"`
	CompletedAt       *time.Time               `json:"completed_at,omitempty"`
	Status            domain.AnalysisRunStatus `json:"status"`
	StageStatuses     []domain.StageRunStatus  `json:"stage_statuses"`
	FailureReason     string                   `json:"failure_reason,omitempty"`
	SnapshotAvailable bool                     `json:"snapshot_available"`
}

type AnalysisRunHistoryResponse struct {
	Items      []AnalysisRunHistoryItem `json:"items"`
	TotalCount int                      `json:"total_count"`
	Page       int                      `json:"page"`
	PageSize   int                      `json:"page_size"`
}

// ErrorResponse 是统一的错误响应。
//
// Error 只包含安全的通用描述，永远不包含原始 err.Error()。
type ErrorResponse struct {
	Error string `json:"error"`
}

// toWorkloadSummary 把发现结果转换为列表项。
func toWorkloadSummary(item workload.Discovery) WorkloadSummary {
	images := make([]string, 0, len(item.TemplateImages))
	for i := range item.TemplateImages {
		images = append(images, item.TemplateImages[i].StableIdentity())
	}

	return WorkloadSummary{
		Ref:                item.Ref,
		UID:                item.Ref.UID,
		Generation:         item.Generation,
		ResourceVersion:    item.ResourceVersion,
		ReplicasDesired:    item.ReplicasDesired,
		ReplicasReady:      item.ReplicasReady,
		ServiceAccountName: item.ServiceAccountName,
		RequestedImages:    images,
		Labels:             item.Labels,
		CreatedAt:          item.CreatedAt,
	}
}

// decodeJSON 严格解析请求体：拒绝未知字段与超大请求体。
func decodeJSON(r *http.Request, target any) error {
	if r == nil || r.Body == nil {
		return fmt.Errorf("missing request body")
	}
	limited := io.LimitReader(r.Body, maxRequestBodyBytes)

	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode request body: %w", err)
	}
	return nil
}

// writeJSON 输出 JSON 响应。
func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)

	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	// 编码失败时状态码已经写出，无法再改写；通常意味着连接已断开。
	_ = encoder.Encode(payload)
}

// writeError 输出统一错误响应。
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, ErrorResponse{Error: message})
}
