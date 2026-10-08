package analysis

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	// 别名避免与标准库 context 冲突：本包同时需要 context.Context 与 WorkloadContext。
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/freshness"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/sourcehealth"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

// 错误定义：HTTP 层据此映射状态码，避免把内部错误直接暴露给用户。
var (
	// ErrWorkloadNotFound 表示请求的 Workload 在集群中不存在。
	ErrWorkloadNotFound = errors.New("analysis: workload not found")
	// ErrRunNotFound 表示找不到指定的 AnalysisRun。
	ErrRunNotFound = errors.New("analysis: analysis run not found")
	// ErrProfileNotReady 表示分析尚未产出 Profile。
	ErrProfileNotReady = errors.New("analysis: profile is not available yet")
	// ErrInvalidRequest 表示请求参数不足或不合法。
	ErrInvalidRequest = errors.New("analysis: invalid request")
	// ErrReadPlaneUnavailable 表示没有可用的 Kubernetes Read Plane。
	ErrReadPlaneUnavailable = errors.New("analysis: kubernetes read plane is unavailable")
)

// Options 构造 AnalysisService 所需依赖。
type Options struct {
	// Discovery 用于发现 Workload（真实集群）。
	Discovery *workload.DiscoveryService

	// Collector 用于采集 WorkloadContext。
	Collector *workloadcontext.Collector

	// BasisBuilder 用于构造 AnalysisBasis。
	BasisBuilder *freshness.Builder

	// BasisChecker 用于 basis re-check。
	BasisChecker *freshness.BasisChecker

	// Runs 持久化 AnalysisRun。
	Runs RunRepository

	// Contexts 持久化 WorkloadContext 快照。
	Contexts ContextStore

	// Profiles 持久化 Profile Skeleton。
	Profiles ProfileStore

	// SourceHealth 提供数据源健康度摘要。
	SourceHealth *sourcehealth.Registry

	// IDs 是集中式 ID 生成器。
	IDs IDGenerator

	// Clock 是平台时间源。
	Clock clock.Clock

	// Logger 结构化日志。
	Logger *slog.Logger

	// Workers / QueueSize 传给 worker pool。
	Workers   int
	QueueSize int
}

// IDGenerator 是分析层需要的最小 ID 能力。
type IDGenerator interface {
	NewID(prefix string) (string, error)
}

// Service 是 M1 阶段的 Application Orchestration。
type Service struct {
	discovery    *workload.DiscoveryService
	collector    *workloadcontext.Collector
	basisBuilder *freshness.Builder
	basisChecker *freshness.BasisChecker

	runs     RunRepository
	contexts ContextStore
	profiles ProfileStore

	sourceHealth *sourcehealth.Registry
	ids          IDGenerator
	clk          clock.Clock
	logger       *slog.Logger

	pool *Pool
}

// NewService 构造 AnalysisService 并启动 worker pool。
func NewService(opts Options) (*Service, error) {
	switch {
	case opts.Discovery == nil:
		return nil, errors.New("analysis: discovery service is required")
	case opts.Collector == nil:
		return nil, errors.New("analysis: context collector is required")
	case opts.BasisBuilder == nil:
		return nil, errors.New("analysis: basis builder is required")
	case opts.BasisChecker == nil:
		return nil, errors.New("analysis: basis checker is required")
	case opts.Runs == nil:
		return nil, errors.New("analysis: run repository is required")
	case opts.IDs == nil:
		return nil, errors.New("analysis: id generator is required")
	}

	clk := opts.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	svc := &Service{
		discovery:    opts.Discovery,
		collector:    opts.Collector,
		basisBuilder: opts.BasisBuilder,
		basisChecker: opts.BasisChecker,
		runs:         opts.Runs,
		contexts:     opts.Contexts,
		profiles:     opts.Profiles,
		sourceHealth: opts.SourceHealth,
		ids:          opts.IDs,
		clk:          clk,
		logger:       logger,
	}

	pool, err := NewPool(PoolOptions{
		Workers:   opts.Workers,
		QueueSize: opts.QueueSize,
		Handler:   svc.execute,
	})
	if err != nil {
		return nil, err
	}
	svc.pool = pool
	return svc, nil
}

// Reconcile 处理进程重启留下的悬挂运行（05 §5.1）。
//
// 规则：数据库里仍是 PENDING 或 RUNNING 的 AnalysisRun 一定来自上一次进程异常退出，
// 因为本进程尚未创建任何运行，其 worker pool 也是空的。
// 它们必须被标记为 FAILED 并写明原因，否则会永远卡住，
// 让 UI 一直显示“排队中”或“分析中”。
func (s *Service) Reconcile(ctx context.Context) (int, error) {
	if s == nil || s.runs == nil {
		return 0, errors.New("analysis: service is not initialized")
	}

	reconciled := 0
	for _, status := range []domain.AnalysisRunStatus{domain.RunStatusPending, domain.RunStatusRunning} {
		runs, err := s.runs.ListByStatus(ctx, status, 500)
		if err != nil {
			return reconciled, fmt.Errorf("analysis: list interrupted runs (%s): %w", status, err)
		}

		for i := range runs {
			run := runs[i]
			completed := s.clk.Now().UTC()
			run.Status = domain.RunStatusFailed
			run.CompletedAt = &completed
			run.Error = reconciliationReason

			// 阶段状态同步收尾：之前仍在 PENDING/RUNNING 的阶段一并落为 FAILED，
			// 避免出现“运行已失败但阶段还在跑”的矛盾状态。
			for j := range run.StageStatuses {
				if run.StageStatuses[j].Status == domain.StageStatusRunning ||
					run.StageStatuses[j].Status == domain.StageStatusPending {
					run.StageStatuses[j].Status = domain.StageStatusFailed
					run.StageStatuses[j].Error = reconciliationReason
				}
			}

			if err := s.runs.Update(ctx, run); err != nil {
				return reconciled, fmt.Errorf("analysis: reconcile run %s: %w", run.AnalysisRunID, err)
			}
			reconciled++
			s.logger.Warn("reconciled interrupted analysis run",
				"analysis_run_id", run.AnalysisRunID,
				"previous_status", string(status),
				"workload", run.WorkloadRef.LogicalKey(),
			)
		}
	}
	return reconciled, nil
}

// reconciliationReason 是重启中断的简短、安全的原因说明。
//
// 它会通过 API 返回给前端，因此不得包含任何路径、凭据或原始错误细节。
const reconciliationReason = "interrupted by server restart"

// CreateRequest 是一次分析请求。
type CreateRequest struct {
	// Ref 唯一定位一个 Workload。四个字段都必须提供。
	Ref domain.WorkloadRef
	// RequestedBy 记录触发来源，默认 USER。
	RequestedBy string
}

// CreateResult 是创建分析后的立即返回结果。
//
// 不阻塞等待分析完成：HTTP 立即返回 analysis_run_id，
// 前端通过 GET /api/v1/analyses/{id} 轮询。
//
// 这里只返回 canonical 的 Status（PENDING），不再维护平行的分析完成度字段。
type CreateResult struct {
	AnalysisRunID string                   `json:"analysis_run_id"`
	Status        domain.AnalysisRunStatus `json:"status"`
	WorkloadRef   domain.WorkloadRef       `json:"workload_ref"`
	StartedAt     time.Time                `json:"started_at"`
	PollAfterMS   int                      `json:"poll_after_ms"`
}

// Create 创建 AnalysisRun 并入队。
//
// 生命周期（本任务第二节）：
//
//	创建时落库 status = PENDING（已持久化但 worker 未开始）
//	→ Submit 成功：worker 取走任务时置为 RUNNING
//	→ Submit 失败：直接落为 FAILED，绝不留下 PENDING
func (s *Service) Create(ctx context.Context, req CreateRequest) (CreateResult, error) {
	if s == nil || s.runs == nil {
		return CreateResult{}, errors.New("analysis: service is not initialized")
	}
	if err := validateRef(req.Ref); err != nil {
		return CreateResult{}, err
	}

	// 先确认 Workload 真实存在：不存在的对象不应该产生一次分析运行。
	discovery, err := s.discovery.Get(ctx, req.Ref)
	if err != nil {
		if errors.Is(err, workload.ErrUnsupportedKind) {
			return CreateResult{}, fmt.Errorf("%w: %s", ErrInvalidRequest, err)
		}
		return CreateResult{}, fmt.Errorf("%w: %s", ErrWorkloadNotFound, req.Ref.LogicalKey())
	}

	runID, err := s.ids.NewID(domain.PrefixAnalysisRun)
	if err != nil {
		return CreateResult{}, fmt.Errorf("analysis: generate run id: %w", err)
	}

	startedAt := s.clk.Now().UTC()
	requestedBy := strings.ToUpper(strings.TrimSpace(req.RequestedBy))
	if requestedBy == "" {
		requestedBy = "USER"
	}

	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: runID,
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   discovery.Ref,
		StartedAt:     startedAt,
		// PENDING：已持久化但 worker 尚未取走。
		Status:      domain.RunStatusPending,
		RequestedBy: requestedBy,
		// M1 阶段没有 Q1-Q5 分析器，阶段状态如实标记为 SKIPPED，
		// 并由 StageAnalysis 进一步表达 NOT_ANALYZED。
		StageStatuses: m1StageStatuses(),
		OutputRefs:    []domain.ObjectRef{},
	}

	if err := s.runs.Save(ctx, run); err != nil {
		return CreateResult{}, fmt.Errorf("analysis: persist run: %w", err)
	}

	if err := s.pool.Submit(Job{AnalysisRunID: runID, WorkloadRef: discovery.Ref}); err != nil {
		// 入队失败必须如实反映：把运行标记为 FAILED，而不是留在 PENDING。
		s.failRun(ctx, run, fmt.Errorf("enqueue analysis: %w", err))
		if errors.Is(err, ErrQueueFull) {
			return CreateResult{}, ErrQueueFull
		}
		return CreateResult{}, fmt.Errorf("analysis: enqueue run: %w", err)
	}

	return CreateResult{
		AnalysisRunID: runID,
		Status:        domain.RunStatusPending,
		WorkloadRef:   discovery.Ref,
		StartedAt:     startedAt,
		PollAfterMS:   1000,
	}, nil
}

// m1StageStatuses 返回 M1 阶段四个 Stage 的占位状态。
//
// 使用 SKIPPED 而不是 SUCCEEDED：这些阶段确实没有运行。
// 把未运行的阶段写成 SUCCEEDED 会让上层误以为安全分析已经完成。
func m1StageStatuses() []domain.StageRunStatus {
	stages := []domain.FindingStage{domain.StageQ1, domain.StageQ2, domain.StageQ3, domain.StageQ4}
	out := make([]domain.StageRunStatus, 0, len(stages))
	for _, stage := range stages {
		out = append(out, domain.StageRunStatus{
			Stage:     stage,
			Status:    domain.StageStatusSkipped,
			Freshness: domain.FreshnessUnknown,
			Error:     "analyzer not implemented in M1",
		})
	}
	return out
}

// Get 返回一次分析的当前状态。
//
// 只返回 canonical AnalysisRun，调用方从 run.Status 派生展示。
// 不再返回平行的 AnalysisState，避免出现两套运行状态真相。
func (s *Service) Get(ctx context.Context, analysisRunID string) (domain.AnalysisRun, error) {
	if s == nil || s.runs == nil {
		return domain.AnalysisRun{}, errors.New("analysis: service is not initialized")
	}
	if strings.TrimSpace(analysisRunID) == "" {
		return domain.AnalysisRun{}, fmt.Errorf("%w: analysis_run_id must not be empty", ErrInvalidRequest)
	}

	run, err := s.runs.GetByID(ctx, analysisRunID)
	if err != nil {
		return domain.AnalysisRun{}, fmt.Errorf("%w: %s", ErrRunNotFound, analysisRunID)
	}
	return run, nil
}

// Profile 返回某个 Workload 当前的 Profile Skeleton。
//
// 优先返回该 Workload 最新的一份 Profile。
// 没有任何 Profile 时返回 ErrProfileNotReady，而不是伪造一份空结论。
func (s *Service) Profile(ctx context.Context, ref domain.WorkloadRef) (ProfileSkeleton, error) {
	if s == nil || s.profiles == nil {
		return ProfileSkeleton{}, ErrProfileNotReady
	}
	if err := validateRef(ref); err != nil {
		return ProfileSkeleton{}, err
	}

	profile, err := s.profiles.GetLatestByWorkload(ctx, ref)
	if err != nil {
		return ProfileSkeleton{}, fmt.Errorf("%w: %s", ErrProfileNotReady, ref.LogicalKey())
	}
	return profile, nil
}

// ProfileByRun 返回某次分析的 Profile。
func (s *Service) ProfileByRun(ctx context.Context, analysisRunID string) (ProfileSkeleton, error) {
	if s == nil || s.profiles == nil {
		return ProfileSkeleton{}, ErrProfileNotReady
	}
	profile, err := s.profiles.GetByAnalysisRun(ctx, analysisRunID)
	if err != nil {
		return ProfileSkeleton{}, fmt.Errorf("%w: %s", ErrProfileNotReady, analysisRunID)
	}
	return profile, nil
}

// ListWorkloads 返回当前发现的 Workload。
func (s *Service) ListWorkloads(ctx context.Context, namespace string) ([]workload.Discovery, error) {
	if s == nil || s.discovery == nil {
		return nil, ErrReadPlaneUnavailable
	}
	return s.discovery.List(ctx, namespace)
}

// Close 停止 worker pool。
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.pool.Close()
}

// execute 是 worker 的实际处理流程。
//
// 流程（本任务第二节）：
//
//	PENDING → RUNNING（worker 真正开始）
//	→ 采集 WorkloadContext → 构造 AnalysisBasis
//	→ 构建 Profile Skeleton → basis re-check → 持久化 → 终态
func (s *Service) execute(ctx context.Context, job Job) error {
	run, err := s.runs.GetByID(ctx, job.AnalysisRunID)
	if err != nil {
		s.logger.Warn("analysis run disappeared before execution", "analysis_run_id", job.AnalysisRunID)
		return nil
	}

	// worker 真正取得任务：PENDING → RUNNING。
	// 这一步必须落库，否则 UI 无法区分“排队中”和“执行中”。
	run.Status = domain.RunStatusRunning
	if err := s.runs.Update(ctx, run); err != nil {
		s.logger.Error("failed to mark analysis run as RUNNING", "analysis_run_id", run.AnalysisRunID, "error", err)
		return nil
	}

	workloadContext, collectErr := s.collector.Collect(ctx, job.WorkloadRef)
	if collectErr != nil {
		s.failRun(ctx, run, collectErr)
		return nil
	}

	// 上下文采集成功即代表 Read Plane 可用。
	if s.sourceHealth != nil {
		_ = s.sourceHealth.RecordSuccess(sourcehealth.SourceKubernetesAPI)
	}

	run.InputBasis = s.basisBuilder.Build(workloadContext)

	// Basis Re-check：运行结束前重新校验关键版本是否变化（03 §22）。
	assessment := s.basisChecker.Check(ctx, job.WorkloadRef, run.InputBasis)

	// 先决定本次运行的终态，再据此构建 Profile，保证 run_status 与运行记录一致。
	finalStatus := domain.RunStatusSucceeded
	if assessment.State == domain.FreshnessStale {
		// 上下文发生变化时，结果不再完全代表当前状态。
		// 运行本身成功完成，但必须显式降级为 PARTIAL 并写明原因（03 §22）。
		finalStatus = domain.RunStatusPartial
	}

	completed := s.clk.Now().UTC()
	run.CompletedAt = &completed
	run.Status = finalStatus
	if finalStatus == domain.RunStatusPartial {
		run.Error = "context changed during analysis: " + assessment.Detail
	}

	profile := s.buildProfile(run, workloadContext, assessment)

	if s.contexts != nil {
		if err := s.contexts.Save(ctx, run.AnalysisRunID, workloadContext); err != nil {
			s.logger.Error("failed to persist workload context", "analysis_run_id", run.AnalysisRunID, "error", err)
		}
	}
	if s.profiles != nil {
		if err := s.profiles.Save(ctx, run.AnalysisRunID, profile); err != nil {
			// Profile 保存失败必须让运行失败：否则 GET /analyses/{id} 会显示成功，
			// 但用户拿不到任何结果。
			s.failRun(ctx, run, fmt.Errorf("persist profile: %w", err))
			return nil
		}
	}

	if err := s.runs.Update(ctx, run); err != nil {
		s.logger.Error("failed to finalize analysis run", "analysis_run_id", run.AnalysisRunID, "error", err)
		return nil
	}

	s.logger.Info("analysis run finished",
		"analysis_run_id", run.AnalysisRunID,
		"workload", run.WorkloadRef.LogicalKey(),
		"status", string(run.Status),
		"freshness", string(assessment.State),
		"pods", workloadContext.PodCount(),
		"digests", len(workloadContext.ResolvedDigests.Digests),
	)
	return nil
}

// failRun 把运行落为 FAILED，并写入非敏感的失败原因。
func (s *Service) failRun(ctx context.Context, run domain.AnalysisRun, cause error) {
	completed := s.clk.Now().UTC()
	run.Status = domain.RunStatusFailed
	run.CompletedAt = &completed
	// 只记录短摘要：client-go 原始错误可能包含请求 URL 等细节，
	// 既不落库也不直接打日志。
	run.Error = sanitizeFailure(cause)
	for i := range run.StageStatuses {
		if run.StageStatuses[i].Status == domain.StageStatusPending ||
			run.StageStatuses[i].Status == domain.StageStatusRunning {
			run.StageStatuses[i].Status = domain.StageStatusFailed
			run.StageStatuses[i].Error = run.Error
		}
	}

	if err := s.runs.Update(ctx, run); err != nil {
		s.logger.Error("failed to record analysis failure", "analysis_run_id", run.AnalysisRunID, "error", err)
	}
	s.logger.Warn("analysis run failed",
		"analysis_run_id", run.AnalysisRunID,
		"workload", run.WorkloadRef.LogicalKey(),
		"reason", run.Error,
	)
}

// buildProfile 构造 Profile Skeleton。
//
// 它只填写真实存在的数据，并对尚未分析的阶段保持 NOT_ANALYZED。
//
// 风险字段一律**不填**（保持 nil）：
// M1 没有任何分析器，因此"没有结论"是唯一诚实的表达。
// 绝不能填 LOW / NORMAL，那会把"不知道"伪装成"安全"。
func (s *Service) buildProfile(run domain.AnalysisRun, workloadContext workloadcontext.WorkloadContext, assessment domain.FreshnessAssessment) ProfileSkeleton {
	now := s.clk.Now().UTC()
	stages := NewNotAnalyzedStages()

	var sourceHealth map[string]domain.SourceHealthState
	if s.sourceHealth != nil {
		sourceHealth = s.sourceHealth.Snapshot()
	}

	return ProfileSkeleton{
		SchemaVersion: domain.SchemaVersion,
		Profile: domain.WorkloadSecurityProfile{
			SchemaVersion: domain.SchemaVersion,
			WorkloadRef:   run.WorkloadRef,
			// 可空风险字段：nil 表示尚无风险结论。
			UnifiedRiskLevel:  nil,
			PriorityScore:     nil,
			Confidence:        nil,
			DecisionState:     nil,
			StageRisks:        []domain.StageRisk{},
			TopRiskDriverRefs: []domain.ObjectRef{},
			Freshness:         assessment.State,
			LastUpdatedAt:     now,
			ClusterContextSummary: domain.ClusterContextSummary{
				CISContextFreshness: domain.FreshnessUnknown,
				SourceHealth:        sourceHealth,
			},
		},
		RunStatus:         run.Status,
		AnalysisRunID:     run.AnalysisRunID,
		StartedAt:         run.StartedAt,
		CompletedAt:       run.CompletedAt,
		FailureReason:     run.Error,
		AnalysisBasis:     run.InputBasis,
		Context:           &workloadContext,
		StageAnalysis:     stages,
		SourceHealth:      sourceHealth,
		NotAnalyzedStages: NotAnalyzedStageList(stages),
		LastUpdatedAt:     now,
	}
}

// sanitizeFailure 把错误压缩为一行短摘要，禁止泄露敏感信息。
//
// 这是安全要求而非美化：AnalysisRun.Error 会通过 API 返回给前端，
// 因此绝不能让 kubeconfig 路径、token、原始 client-go 错误直接进入这里。
func sanitizeFailure(err error) string {
	if err == nil {
		return "analysis failed"
	}
	msg := err.Error()
	if idx := strings.IndexAny(msg, "\r\n"); idx >= 0 {
		msg = msg[:idx]
	}
	for _, needle := range []string{"kubeconfig", "token", "bearer", "password", "secret"} {
		if strings.Contains(strings.ToLower(msg), needle) {
			return "analysis failed: see server logs for a sanitized reason"
		}
	}
	const maxLen = 200
	if len(msg) > maxLen {
		msg = msg[:maxLen] + "..."
	}
	return msg
}

// validateRef 校验定位 Workload 所需的字段。
func validateRef(ref domain.WorkloadRef) error {
	switch {
	case strings.TrimSpace(ref.Cluster) == "":
		return fmt.Errorf("%w: cluster must not be empty", ErrInvalidRequest)
	case strings.TrimSpace(ref.Namespace) == "":
		return fmt.Errorf("%w: namespace must not be empty", ErrInvalidRequest)
	case strings.TrimSpace(ref.Kind) == "":
		return fmt.Errorf("%w: kind must not be empty", ErrInvalidRequest)
	case strings.TrimSpace(ref.Name) == "":
		return fmt.Errorf("%w: name must not be empty", ErrInvalidRequest)
	}
	return nil
}
