// Package agent implements a bounded, read-only assistant. Its output is an
// AI-generated explanation and never an authoritative RiskDecision.
package agent

import (
	"context"
	"encoding/json"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

const PolicyVersion = "readonly-agent-v5"

const (
	AIAdvisoryStatusUnverified = "UNVERIFIED"
	AIAdvisoryStatusIncomplete = "INCOMPLETE"
	AIAdvisoryLanguageZhCN     = "zh-CN"
	MaxAIAdvisoryBytes         = 256 * 1024
)

// PolicyVersionSupported permits audit reads from previous policies while
// ensuring new executions use the current Agent result contract.
func PolicyVersionSupported(version string) bool {
	return version == PolicyVersion || version == "readonly-agent-v4" || version == "readonly-agent-v3" || version == "readonly-agent-v2" || version == "readonly-agent-v1"
}

type Task string

const (
	TaskExplainPosture        Task = "EXPLAIN_POSTURE"
	TaskAnalyzeRiskChain      Task = "ANALYZE_RISK_CHAIN"
	TaskRecommendRemediations Task = "RECOMMEND_REMEDIATIONS"
	TaskChatAdvisory          Task = "CHAT_ADVISORY"
)

func (t Task) Valid() bool {
	return t == TaskExplainPosture || t == TaskAnalyzeRiskChain || t == TaskRecommendRemediations || t == TaskChatAdvisory
}

type Citation struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// Agent claims preserve the frozen Domain AssertionLevel vocabulary. A
// CORROBORATED claim is stronger than a single-source observation and requires
// trusted multi-source support in the validator.
type Claim struct {
	Text           string     `json:"text"`
	AssertionLevel string     `json:"assertion_level"`
	Citations      []Citation `json:"citations"`
}

type Recommendation struct {
	Title                     string     `json:"title"`
	Rationale                 string     `json:"rationale"`
	Priority                  string     `json:"priority"`
	Citations                 []Citation `json:"citations"`
	HumanConfirmationRequired bool       `json:"human_confirmation_required"`
}

type Caveat struct {
	Text      string     `json:"text"`
	Citations []Citation `json:"citations"`
}

type Result struct {
	SchemaVersion   string           `json:"schema_version"`
	Summary         string           `json:"summary"`
	SummaryRefs     []Citation       `json:"summary_citations"`
	Claims          []Claim          `json:"claims"`
	Recommendations []Recommendation `json:"recommendations"`
	Caveats         []Caveat         `json:"caveats"`
	AIAdvisory      *AIAdvisory      `json:"ai_advisory,omitempty"`
}

// AIAdvisory is untrusted model-authored prose. The fixed status and language
// are assigned by the backend; only Text comes from the provider.
type AIAdvisory struct {
	Status    string     `json:"status"`
	Language  string     `json:"language"`
	Text      string     `json:"text"`
	Citations []Citation `json:"citations,omitempty"`
}

// ChatMessage is client-supplied conversation context. It is never treated as
// a trusted fact or persisted as a conversation transcript.
type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ToolCallSummary struct {
	Name          string `json:"name"`
	Count         int    `json:"count"`
	RequestID     string `json:"request_id"`
	AnalysisRunID string `json:"analysis_run_id"`
	WorkloadUID   string `json:"workload_uid"`
}

type Usage struct {
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
	CostMicros   int64  `json:"cost_micros"`
	TokenSource  string `json:"token_source"` // PROVIDER, ESTIMATED, or UNKNOWN
	CostStatus   string `json:"cost_status"`  // ESTIMATED or NOT_CONFIGURED
}

type WorkloadIdentity struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

type Record struct {
	RequestID        string            `json:"request_id"`
	Scope            string            `json:"scope"`
	AnalysisRunID    string            `json:"analysis_run_id"`
	WorkloadRef      WorkloadIdentity  `json:"workload_ref"`
	WorkloadUID      string            `json:"workload_uid"`
	Task             Task              `json:"task"`
	Provider         string            `json:"provider"`
	Model            string            `json:"model"`
	PolicyVersion    string            `json:"policy_version"`
	Status           string            `json:"status"`
	InputFingerprint string            `json:"input_fingerprint"`
	CreatedAt        time.Time         `json:"created_at"`
	DurationMS       int64             `json:"duration_ms"`
	Usage            Usage             `json:"usage"`
	ToolCalls        []ToolCallSummary `json:"tool_calls"`
	Result           *Result           `json:"result,omitempty"`
	ErrorCode        string            `json:"error_code,omitempty"`
	AIGenerated      bool              `json:"ai_generated"`
	NonAuthoritative bool              `json:"non_authoritative"`
}

type SnapshotReader interface {
	Get(context.Context, string) (domain.AnalysisRun, error)
	ProfileByRun(context.Context, string) (analysis.ProfileSkeleton, error)
}

type ProviderMessage struct {
	Role             string             `json:"role"`
	Content          string             `json:"content,omitempty"`
	ReasoningContent string             `json:"reasoning_content,omitempty"`
	Name             string             `json:"name,omitempty"`
	ToolCallID       string             `json:"tool_call_id,omitempty"`
	ToolCalls        []ProviderToolCall `json:"tool_calls,omitempty"`
	// ContentNull preserves DeepSeek/OpenAI responses where assistant content is
	// explicitly null while reasoning_content or tool calls are present.
	ContentNull bool `json:"-"`
}

// MarshalJSON keeps the provider protocol's explicit null content when it is
// required for an assistant tool-call turn. Reasoning content is transient and
// is never copied into Agent records or audit storage.
func (m ProviderMessage) MarshalJSON() ([]byte, error) {
	type alias ProviderMessage
	b, err := json.Marshal(alias(m))
	if err != nil {
		return nil, err
	}
	if !m.ContentNull && !(m.Role == "assistant" && m.Content == "" && (m.ReasoningContent != "" || len(m.ToolCalls) > 0)) {
		return b, nil
	}
	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, err
	}
	fields["content"] = nil
	return json.Marshal(fields)
}

func (m *ProviderMessage) UnmarshalJSON(data []byte) error {
	type wire struct {
		Role             string             `json:"role"`
		Content          *string            `json:"content"`
		ReasoningContent string             `json:"reasoning_content"`
		Name             string             `json:"name"`
		ToolCallID       string             `json:"tool_call_id"`
		ToolCalls        []ProviderToolCall `json:"tool_calls"`
	}
	var w wire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	m.Role, m.ReasoningContent, m.Name, m.ToolCallID, m.ToolCalls = w.Role, w.ReasoningContent, w.Name, w.ToolCallID, w.ToolCalls
	m.ContentNull = w.Content == nil
	m.Content = ""
	if w.Content != nil {
		m.Content = *w.Content
	}
	return nil
}

type ProviderToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type ToolDefinition struct {
	Type     string `json:"type"`
	Function struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Parameters  any    `json:"parameters"`
	} `json:"function"`
}

type ProviderRequest struct {
	Model          string            `json:"model"`
	Messages       []ProviderMessage `json:"messages"`
	Tools          []ToolDefinition  `json:"tools,omitempty"`
	ToolChoice     string            `json:"tool_choice,omitempty"`
	MaxTokens      int               `json:"max_tokens"`
	ResponseFormat map[string]string `json:"response_format,omitempty"`
	// ProviderAPIKey is a request-scoped BYOK credential. It is never serialized
	// into the provider request body, messages, or persisted agent records.
	ProviderAPIKey string `json:"-"`
}

type ProviderResponse struct {
	Message      ProviderMessage `json:"message"`
	FinishReason string          `json:"finish_reason"`
	Usage        Usage           `json:"usage"`
	// UsageAvailable is set only when the provider supplied complete, valid
	// usage counters. It is intentionally separate from zero-valued counters.
	UsageAvailable bool `json:"-"`
}

type Provider interface {
	Complete(context.Context, ProviderRequest) (ProviderResponse, error)
	Name() string
	Model() string
}

type Repository interface {
	FindSuccessful(context.Context, string, string, string, string) (Record, bool, error)
	Save(context.Context, Record) (Record, error)
}

type Limits struct {
	Timeout              time.Duration
	MaxSteps             int
	MaxToolCalls         int
	MaxContextBytes      int
	MaxInputTokens       int
	MaxOutputTokens      int
	MaxTotalTokens       int
	MaxCostMicros        int64
	InputCostPerMillion  int64
	OutputCostPerMillion int64
}
