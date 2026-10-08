package domain

import "time"

// AnalysisRunType classifies what kind of analysis transaction this is
// (03 §4).
type AnalysisRunType string

const (
	RunTypeFullAnalysis           AnalysisRunType = "FULL_ANALYSIS"
	RunTypeTargetedRefresh        AnalysisRunType = "TARGETED_REFRESH"
	RunTypePreActionValidation    AnalysisRunType = "PRE_ACTION_VALIDATION"
	RunTypePostActionVerification AnalysisRunType = "POST_ACTION_VERIFICATION"
	RunTypeIncidentContextRefresh AnalysisRunType = "INCIDENT_CONTEXT_REFRESH"
)

// IsValid reports whether the AnalysisRunType is one of the frozen values.
func (v AnalysisRunType) IsValid() bool {
	return validateEnum("run_type", v,
		RunTypeFullAnalysis, RunTypeTargetedRefresh, RunTypePreActionValidation,
		RunTypePostActionVerification, RunTypeIncidentContextRefresh) == nil
}

// AnalysisRunStatus is the analysis transaction status (03 §4).
//
// 生命周期（已由 Project Owner 与架构负责人批准加入 PENDING）：
//
//	PENDING → RUNNING → SUCCEEDED / PARTIAL / FAILED
//	                  ↘ INVALIDATED
//
// PENDING：AnalysisRun 已创建并持久化，但 bounded worker pool 尚未真正开始执行。
// RUNNING：worker 已取得任务并开始执行。
//
// PARTIAL means the run did not fully cover all stages and therefore MUST NOT
// produce a new authoritative Unified RiskDecision (03 §20).
type AnalysisRunStatus string

const (
	// RunStatusPending 表示运行已落库但还没有被 worker 取走。
	RunStatusPending     AnalysisRunStatus = "PENDING"
	RunStatusRunning     AnalysisRunStatus = "RUNNING"
	RunStatusSucceeded   AnalysisRunStatus = "SUCCEEDED"
	RunStatusPartial     AnalysisRunStatus = "PARTIAL"
	RunStatusFailed      AnalysisRunStatus = "FAILED"
	RunStatusInvalidated AnalysisRunStatus = "INVALIDATED"
)

// IsValid reports whether the AnalysisRunStatus is one of the frozen values.
func (v AnalysisRunStatus) IsValid() bool {
	return validateEnum("status", v,
		RunStatusPending, RunStatusRunning, RunStatusSucceeded,
		RunStatusPartial, RunStatusFailed, RunStatusInvalidated) == nil
}

// IsTerminal reports whether the status is a final state.
//
// PENDING 与 RUNNING 都是非终态：它们可能在进程重启后被 reconciliation 收尾。
func (v AnalysisRunStatus) IsTerminal() bool {
	switch v {
	case RunStatusSucceeded, RunStatusPartial, RunStatusFailed, RunStatusInvalidated:
		return true
	default:
		return false
	}
}

// MayProduceRiskDecision reports whether a run in this state is allowed to
// produce a new authoritative RiskDecision (03 §20).
//
// This is a security-semantics guard, not a convenience helper: PENDING and
// RUNNING runs have not finished, and PARTIAL runs may show staged results but
// must never mint a new Unified Risk.
func (v AnalysisRunStatus) MayProduceRiskDecision() bool {
	return v == RunStatusSucceeded
}

// StageStatus is the per-stage execution state inside an AnalysisRun.
type StageStatus string

const (
	StageStatusPending   StageStatus = "PENDING"
	StageStatusRunning   StageStatus = "RUNNING"
	StageStatusSucceeded StageStatus = "SUCCEEDED"
	StageStatusFailed    StageStatus = "FAILED"
	StageStatusSkipped   StageStatus = "SKIPPED"
	StageStatusStale     StageStatus = "STALE"
)

// IsValid reports whether the StageStatus is one of the known values.
func (v StageStatus) IsValid() bool {
	return validateEnum("stage_status", v,
		StageStatusPending, StageStatusRunning, StageStatusSucceeded,
		StageStatusFailed, StageStatusSkipped, StageStatusStale) == nil
}

// StageRunStatus records the outcome of one stage within a run.
type StageRunStatus struct {
	// Stage is Q1 / Q2 / Q3 / Q4.
	Stage FindingStage `json:"stage"`
	// Status is the stage execution status.
	Status StageStatus `json:"status"`
	// Freshness is the freshness of this stage's context (03 §2).
	Freshness FreshnessState `json:"freshness"`
	// Error is a short, non-sensitive error summary.
	Error string `json:"error,omitempty"`
}

// AnalysisRun is the transaction boundary of one analysis (03 §4).
//
// One run means: for one Workload, within a controlled time window, collect
// inputs, run the stage analyzers and produce results.
type AnalysisRun struct {
	SchemaVersion string `json:"schema_version"`

	AnalysisRunID string `json:"analysis_run_id"`

	RunType     AnalysisRunType `json:"run_type"`
	WorkloadRef WorkloadRef     `json:"workload_ref"`

	StartedAt   time.Time  `json:"started_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`

	Status AnalysisRunStatus `json:"status"`

	// RequestedBy records the trigger origin, e.g. USER / SYSTEM / INCIDENT.
	RequestedBy string `json:"requested_by"`

	StageStatuses []StageRunStatus `json:"stage_statuses"`

	// InputBasis pins what versions this run was based on (03 §5).
	InputBasis *AnalysisBasis `json:"input_basis,omitempty"`

	// OutputRefs reference the canonical objects produced by this run.
	OutputRefs []ObjectRef `json:"output_refs"`

	// Error is a short, non-sensitive failure summary.
	Error string `json:"error,omitempty"`
}

// AnalysisBasis records "what versions did I actually base this judgement on"
// (03 §5). Kubernetes provides no cross-resource transactional snapshot, so the
// platform uses Bounded Coherence and records the versions explicitly.
//
// resourceVersion is treated as an OPAQUE change token: it is only ever
// compared for equality, never parsed as a number or a timestamp.
type AnalysisBasis struct {
	// WorkloadUID / WorkloadGeneration / WorkloadResourceVersion pin the
	// workload desired state.
	WorkloadUID             string `json:"workload_uid,omitempty"`
	WorkloadGeneration      int64  `json:"workload_generation,omitempty"`
	WorkloadResourceVersion string `json:"workload_resource_version,omitempty"`

	// ImageDigests is the set of digests actually running. During a rollout
	// several digests may be active at once and all must be analysed (03 §29).
	ImageDigests []string `json:"image_digests,omitempty"`

	// ServiceAccount / RBAC versions gate Q3 identity freshness (03 §10).
	ServiceAccount *ResourceVersion  `json:"service_account,omitempty"`
	RBACResources  []ResourceVersion `json:"rbac_resources,omitempty"`

	// NetworkPolicy / Service / EndpointSlice versions gate Q3 network
	// freshness (03 §11).
	NetworkPolicies []ResourceVersion `json:"network_policies,omitempty"`
	Services        []ResourceVersion `json:"services,omitempty"`
	EndpointSlices  []ResourceVersion `json:"endpoint_slices,omitempty"`

	// Namespace / Node context versions when analysis depends on them.
	Namespaces []ResourceVersion `json:"namespaces,omitempty"`

	// CollectedAt is when the inputs were collected.
	CollectedAt time.Time `json:"collected_at"`
}

// ResourceVersion pairs a referenced Kubernetes resource with its opaque
// change token (03 §5).
type ResourceVersion struct {
	Ref *K8sResourceRef `json:"ref,omitempty"`
	// UID changes mean the resource was recreated.
	UID string `json:"uid,omitempty"`
	// Generation changes mean desired spec changed.
	Generation int64 `json:"generation,omitempty"`
	// ResourceVersion is an opaque change token, comparable only for equality.
	ResourceVersion string `json:"resource_version,omitempty"`
}
