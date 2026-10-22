// 本文件定义 M1 阶段的 Profile Skeleton 视图。
//
// 职责边界（05 §5）：
//
//	AnalysisService 只负责“把已经冻结的数据流串起来”：
//	Create AnalysisRun → Resolve Workload → Collect WorkloadContext
//	→ Build AnalysisBasis → Build Profile Skeleton → Basis Re-check
//	→ Persist → 终态
//
// 它不直接解析工具 JSON、不计算 RBAC / NetworkPolicy、不调用 LLM。
// Q1-Q5 的 Analyzer 在后续 Milestone 接入。
package analysis

import (
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q5/risk"
)

// StageAnalysisState 描述某个 Q1-Q5 阶段在本 Profile 中的状态。
//
// 阶段状态与运行状态是**不同层次**的事实，因此不是重复真相：
//   - AnalysisRunStatus 描述"这一次分析事务"走到哪一步；
//   - StageAnalysisState 描述"某一个阶段"是否已经产出结论。
//
// 一个 SUCCEEDED 的 M1 运行，其 Q1-Q5 全部是 NOT_ANALYZED。
type StageAnalysisState string

const (
	// StageAnalysisNotAnalyzed 表示该阶段尚未实现或尚未运行。
	//
	// 这是 M1 的默认值，也是唯一诚实的值：绝不能显示为 LOW / SAFE。
	StageAnalysisNotAnalyzed StageAnalysisState = "NOT_ANALYZED"
	// StageAnalysisPending 表示该阶段已排队。
	StageAnalysisPending StageAnalysisState = "PENDING"
	// StageAnalysisRunning 表示该阶段正在执行。
	StageAnalysisRunning StageAnalysisState = "RUNNING"
	// StageAnalysisSucceeded 表示该阶段完成并产出了结果。
	StageAnalysisSucceeded StageAnalysisState = "SUCCEEDED"
	// StageAnalysisFailed 表示该阶段执行失败。
	StageAnalysisFailed StageAnalysisState = "FAILED"
	// StageAnalysisStale 表示该阶段结果对应的上下文已过期（03 §2.2）。
	StageAnalysisStale StageAnalysisState = "STALE"
	// StageAnalysisSkipped 表示该阶段被本次运行跳过。
	StageAnalysisSkipped StageAnalysisState = "SKIPPED"
)

// StageAnalysis 是单个阶段的占位状态。
type StageAnalysis struct {
	// Stage 是 Q1 / Q2 / Q3 / Q4 / Q5。
	Stage string `json:"stage"`
	// Label 是前端展示用的中英混合名称，例如“统一风险 Unified Risk”。
	Label string `json:"label"`
	// State 是该阶段的真实状态。
	State StageAnalysisState `json:"state"`
	// RiskLevel 只有在该阶段真正产出结论时才存在。
	//
	// nil（JSON 缺失）表示"尚无风险结论"，而不是 LOW。
	RiskLevel *domain.RiskLevel `json:"risk_level,omitempty"`
	// Note 是简短说明，不得包含敏感信息。
	Note string `json:"note,omitempty"`
}

// StageLabels 是 Q1-Q5 的展示名称（中文主界面 + 英文专业术语）。
var StageLabels = map[string]string{
	"Q1": "供应链 Supply Chain",
	"Q2": "部署安全 Deployment",
	"Q3": "攻击面 Attack Surface",
	"Q4": "运行时 Runtime",
	"Q5": "统一风险 Unified Risk",
}

// StageOrder 是阶段展示顺序。
var StageOrder = []string{"Q1", "Q2", "Q3", "Q4", "Q5"}

// ProfileSkeleton 是 M1 阶段的 Profile 视图。
//
// 它由两部分组成：
//
//	Profile —— 冻结的 WorkloadSecurityProfile 读模型（01 §12）
//	其余字段 —— 本次分析的上下文骨架与阶段占位
//
// 运行状态只有一份真相：
//
//	RunStatus 直接来自 canonical domain.AnalysisRunStatus。
//	本类型**不再**维护平行的 analysis_state，避免两套表达同一生命周期的状态。
//
// 风险结论的可空语义：
//
//	Profile 中的 UnifiedRiskLevel / Confidence / DecisionState / PriorityScore
//	以及每个 StageAnalysis.RiskLevel 都是 optional（nil = 尚无结论）。
//	绝不能因为“Q1 还没实现”就填 LOW —— 那会把“不知道”伪装成“安全”。
type ProfileSkeleton struct {
	SchemaVersion string `json:"schema_version"`

	// Profile 是冻结的读模型本体。
	Profile domain.WorkloadSecurityProfile `json:"profile"`

	// RunStatus 是 canonical 的运行状态，也是本视图唯一的运行状态真相。
	RunStatus domain.AnalysisRunStatus `json:"run_status"`
	// AnalysisRunID 是产出这份 Profile 的分析运行。
	AnalysisRunID string `json:"analysis_run_id"`
	// StartedAt / CompletedAt 是运行时间边界。
	StartedAt   time.Time  `json:"started_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	// FailureReason 是失败/过期的简短原因，绝不包含敏感信息。
	FailureReason string `json:"failure_reason,omitempty"`

	// AnalysisBasis 是这次分析所依据的版本（03 §5）。
	AnalysisBasis *domain.AnalysisBasis `json:"analysis_basis,omitempty"`

	// Context 是本次采集到的 Workload 上下文骨架。
	// 它是“本次分析看到了什么”的快照，不是新的真值来源。
	Context *context.WorkloadContext `json:"context,omitempty"`

	// StageAnalysis 是 Q1-Q5 的占位状态列表。
	StageAnalysis []StageAnalysis `json:"stage_analysis"`

	// SourceHealth 是数据源健康度摘要（03 §3）。
	// DEGRADED / UNAVAILABLE / UNKNOWN 都意味着结论的可信范围受限。
	SourceHealth map[string]domain.SourceHealthState `json:"source_health,omitempty"`

	// NotAnalyzedStages 明确列出尚未分析的阶段，供 UI 与报告直接引用。
	NotAnalyzedStages []string `json:"not_analyzed_stages"`

	// Q2Scan 是 Q2 Evidence/Finding 的只读展示投影。nil 表示本次运行没有
	// 持久化 KubeGuard 扫描证据；它不代表扫描通过或没有风险。
	Q2Scan *Q2ScanProfile       `json:"q2_scan,omitempty"`
	Q1Scan *Q1ScanProfile       `json:"q1_scan,omitempty"`
	Q3Scan *Q3ScanProfile       `json:"q3_scan,omitempty"`
	Q4Scan *q4incident.Analysis `json:"q4_scan,omitempty"`
	Q5Risk *Q5RiskProfile       `json:"q5_risk,omitempty"`

	// LastUpdatedAt 是这份 Profile 的生成时间。
	LastUpdatedAt time.Time `json:"last_updated_at"`
}

// Q5RiskProfile is an auditable read projection. A nil Decision means the
// deterministic engine ran but one or more authority gates blocked a new
// RiskDecision; it must not be rendered as LOW or SAFE.
type Q5RiskProfile struct {
	Evaluated              bool                 `json:"evaluated"`
	Authoritative          bool                 `json:"authoritative"`
	RiskDecisionID         string               `json:"risk_decision_id,omitempty"`
	Decision               *domain.RiskDecision `json:"decision,omitempty"`
	ReferenceScore         *risk.ReferenceScore `json:"reference_score,omitempty"`
	Blockers               []risk.GateBlocker   `json:"blockers"`
	StageSummaries         []risk.StageSummary  `json:"stage_summaries"`
	RefreshRecommendations []string             `json:"refresh_recommendations"`
}

// HasRiskConclusion reports whether any unified risk conclusion exists yet.
//
// 它是 UI 与 Agent 判断"能不能显示风险等级"的唯一依据：
// 返回 false 时必须显示“未知（尚未分析）”，不得回退到 LOW。
func (p ProfileSkeleton) HasRiskConclusion() bool {
	return p.Profile.UnifiedRiskLevel != nil
}

// NewNotAnalyzedStages 构造 M1 默认的阶段占位列表。
//
// 全部阶段一律为 NOT_ANALYZED：M1 没有任何真正的安全分析器。
func NewNotAnalyzedStages() []StageAnalysis {
	stages := make([]StageAnalysis, 0, len(StageOrder))
	for _, stage := range StageOrder {
		note := "M1 阶段尚未接入该阶段分析器 / analyzer not implemented yet"
		if stage == string(domain.StageQ3) {
			note = "当前 AnalysisRun 尚未执行 Q3 分析。"
		}
		stages = append(stages, StageAnalysis{
			Stage: stage,
			Label: StageLabels[stage],
			State: StageAnalysisNotAnalyzed,
			Note:  note,
		})
	}
	return stages
}

// NotAnalyzedStageList 返回尚未分析的阶段代号列表。
func NotAnalyzedStageList(stages []StageAnalysis) []string {
	out := make([]string, 0, len(stages))
	for i := range stages {
		if stages[i].State == StageAnalysisNotAnalyzed {
			out = append(out, stages[i].Stage)
		}
	}
	return out
}
