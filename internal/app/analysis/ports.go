package analysis

import (
	"context"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	// 别名避免与标准库 context 冲突。
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// 本文件定义 AnalysisService 消费的持久化接口。
//
// 依赖方向说明（05 §48）：
//
//	internal/storage 是本次依赖的叶子包，只依赖 domain，
//	因此 app/analysis 可以安全地 import 它。
//	反过来绝对不允许：storage 不能 import app/analysis，
//	否则 ProfileSkeleton 会把依赖方向倒置。
//
// RunRepository 直接复用 internal/storage 中已有的 AnalysisRunRepository，
// 避免为同一个 AnalysisRun 维护两份语义相同的接口定义。

// RunRepository 是 AnalysisService 需要的 AnalysisRun 持久化能力。
//
// 使用类型别名而不是重新声明：接口语义完全一致，重复声明只会在未来
// 修改时产生两份可能漂移的契约。
type RunRepository = storage.AnalysisRunRepository

// ContextStore 持久化每次分析的 WorkloadContext 快照。
//
// 它保存的是“这次分析看到了什么”的历史证据，不是新的安全真值来源。
type ContextStore interface {
	Save(ctx context.Context, analysisRunID string, workloadContext workloadcontext.WorkloadContext) error
	GetByAnalysisRun(ctx context.Context, analysisRunID string) (workloadcontext.WorkloadContext, error)
	GetLatestByWorkload(ctx context.Context, ref domain.WorkloadRef) (workloadcontext.WorkloadContext, error)
}

// ProfileStore 持久化 Profile Skeleton 版本。
//
// Profile 是派生读模型（01 §12）：只聚合已有事实，不重算风险。
// 按 analysis_run_id 保存版本序列，为后续 Before/After 对比留出空间。
type ProfileStore interface {
	Save(ctx context.Context, analysisRunID string, profile ProfileSkeleton) error
	GetByAnalysisRun(ctx context.Context, analysisRunID string) (ProfileSkeleton, error)
	GetLatestByWorkload(ctx context.Context, ref domain.WorkloadRef) (ProfileSkeleton, error)
}

// Q2ProfileReader projects already-persisted Evidence/Finding rows for a
// single AnalysisRun. It never starts a scan and must bind records to the
// Profile's WorkloadRef and AnalysisBasis before returning them.
type Q2ProfileReader interface {
	ReadQ2Profile(ctx context.Context, profile ProfileSkeleton) (*Q2ScanProfile, error)
}

type Q1ProfileReader interface {
	ReadQ1Profile(ctx context.Context, profile ProfileSkeleton) (*Q1ScanProfile, error)
}

type Q3ProfileReader interface {
	ReadQ3Profile(ctx context.Context, profile ProfileSkeleton) (*Q3ScanProfile, error)
}

type Q4IncidentAnalyzer interface {
	AnalyzeAndPersist(ctx context.Context, request q4incident.Request) (q4incident.Analysis, error)
	GetAnalysis(ctx context.Context, analysisRunID string) (q4incident.Analysis, bool, error)
}

// Q5RuntimeEvidenceReader resolves only the raw Event Evidence IDs explicitly
// linked by this run's Q4 Incident Analysis.
type Q5RuntimeEvidenceReader interface {
	ListByIDs(ctx context.Context, evidenceIDs []string) ([]domain.Evidence, error)
}

// Q5Finalizer atomically stores an optional authoritative RiskDecision together
// with the terminal AnalysisRun and its Profile read model. A nil decision is
// a persisted non-authoritative gate result, never a zero-risk conclusion.
type Q5Finalizer interface {
	FinalizeQ5(ctx context.Context, run domain.AnalysisRun, profile ProfileSkeleton, decision *domain.RiskDecision) error
	GetRiskDecisionByAnalysisRun(ctx context.Context, analysisRunID string) (domain.RiskDecision, bool, error)
}

type LiveQ1Scanner interface {
	Scan(ctx context.Context, request Q1ScanRequest) q1.Outcome
}

type Q1ScanRequest struct {
	Run     domain.AnalysisRun
	Context workloadcontext.WorkloadContext
}

type Q1ResultProcessor interface {
	Process(ctx context.Context, run domain.AnalysisRun, outcome q1.Outcome) (Q1PersistedResult, error)
}

type Q1PersistedResult struct {
	Evidence          domain.Evidence
	Findings          []domain.Finding
	Artifact          []byte
	Outcome           q1.Outcome
	MetadataPersisted bool
	CompleteCoverage  bool
}
