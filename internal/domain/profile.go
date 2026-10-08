package domain

import "time"

// ClusterContextSummary summarizes cluster-level context for the profile.
type ClusterContextSummary struct {
	// CISContextFreshness marks whether the cluster CIS context is current.
	// An expired CIS result may not drive new amplification (03 §12).
	CISContextFreshness FreshnessState `json:"cis_context_freshness"`
	// CISContextSummary is a short human summary of the baseline result.
	CISContextSummary string `json:"cis_context_summary,omitempty"`
	// SourceHealth summarizes degraded/unavailable sources that limit the
	// trustworthiness of this profile (03 §3).
	SourceHealth map[string]SourceHealthState `json:"source_health,omitempty"`
}

// WorkloadSecurityProfile is Q5's derived read model for UI and Agent (01 §12).
//
// It is NOT a new truth database and it MUST NOT recompute risk. It only
// aggregates Finding, AttackPath, RuntimeIncident, RiskDecision and
// ResponseAction.
//
// 可空风险字段（重要语义）：
//
//	UnifiedRiskLevel / PriorityScore / Confidence / DecisionState 在 Q5 尚未运行时
//	**不存在合法取值**。因此它们在这里是 optional（Go 指针，JSON null/缺失），
//	而不是空字符串或额外的 UNKNOWN 枚举值：
//
//	  nil  = 尚无风险结论（不是 LOW，也不是 NORMAL）
//	  非 nil = 该字段已由权威 RiskDecision 产出
//
//	RiskLevel / Confidence / DecisionState 的 canonical 枚举本身**未做任何修改**。
type WorkloadSecurityProfile struct {
	SchemaVersion string `json:"schema_version"`

	WorkloadRef WorkloadRef `json:"workload_ref"`

	// CurrentSnapshotRef points at the snapshot that represents "now".
	CurrentSnapshotRef *SnapshotRef `json:"current_snapshot_ref,omitempty"`

	// UnifiedRiskLevel mirrors the latest authoritative RiskDecision.
	// nil 表示尚无结论，绝不能渲染成 LOW。
	UnifiedRiskLevel *RiskLevel `json:"unified_risk_level,omitempty"`
	// PriorityScore is only meaningful together with UnifiedRiskLevel.
	PriorityScore *int `json:"priority_score,omitempty"`
	// Confidence is evidence strength; nil 表示尚无结论。
	Confidence *Confidence `json:"confidence,omitempty"`
	// DecisionState is the Q5 decision state; nil 表示尚无决策结论。
	DecisionState *DecisionState `json:"decision_state,omitempty"`

	// StageRisks are the per-stage summaries.
	StageRisks []StageRisk `json:"stage_risks"`
	// TopRiskDriverRefs are the leading drivers.
	TopRiskDriverRefs []ObjectRef `json:"top_risk_driver_refs"`

	AttackPathRefs     []AttackPathRef     `json:"attack_path_refs,omitempty"`
	ActiveIncidentRefs []IncidentRef       `json:"active_incident_refs,omitempty"`
	ResponseActionRefs []ResponseActionRef `json:"response_action_refs,omitempty"`

	ClusterContextSummary ClusterContextSummary `json:"cluster_context_summary"`

	// Freshness records whether this profile still represents the current
	// system state (03 §2). UNKNOWN must never be rendered as "safe".
	Freshness FreshnessState `json:"freshness"`

	// LastUpdatedAt is when the profile was last rebuilt.
	LastUpdatedAt time.Time `json:"last_updated_at"`
}

// Optional risk-field helpers.
//
// 这些 helper 让"明确给出结论"成为一个显式动作：
//
//	profile.UnifiedRiskLevel = nil                  → 尚无结论
//	profile.UnifiedRiskLevel = domain.RiskPtr(...)  → 已有权威结论
//
// 之所以不提供 "UnknownRiskLevel()" 之类的默认值 helper，是为了让代码里
// 每一个"填了风险等级"的位置都必须写出具体等级，无法靠默认值蒙混过关。

// RiskPtr returns a pointer to a RiskLevel, for building Optional fields.
func RiskPtr(v RiskLevel) *RiskLevel { return &v }

// ConfidencePtr returns a pointer to a Confidence.
func ConfidencePtr(v Confidence) *Confidence { return &v }

// DecisionStatePtr returns a pointer to a DecisionState.
func DecisionStatePtr(v DecisionState) *DecisionState { return &v }

// IntPtr returns a pointer to an int, used by PriorityScore.
func IntPtr(v int) *int { return &v }
