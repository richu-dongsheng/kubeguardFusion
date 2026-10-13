package analysis

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q1module "github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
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
	// Q2ProfileReader 只读投影已提交的 Q2 Evidence/Finding；nil 时保留 M1 行为。
	Q2ProfileReader Q2ProfileReader
	Q1ProfileReader Q1ProfileReader
	Q3ProfileReader Q3ProfileReader

	// Q2Scanner / Q2Results 将已有 live scan 与结果持久化接入当前 Worker。
	// 两者同时为空表示保持 M1 的安全退化行为：Q2 明确未分析。
	Q2Scanner LiveQ2Scanner
	Q2Results Q2ResultProcessor
	Q1Scanner LiveQ1Scanner
	Q1Results Q1ResultProcessor
	Q3Scanner LiveQ3Scanner
	Q3Results Q3ResultProcessor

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

	runs            RunRepository
	contexts        ContextStore
	profiles        ProfileStore
	q2ProfileReader Q2ProfileReader
	q1ProfileReader Q1ProfileReader
	q3ProfileReader Q3ProfileReader
	q2Scanner       LiveQ2Scanner
	q2Results       Q2ResultProcessor
	q1Scanner       LiveQ1Scanner
	q1Results       Q1ResultProcessor
	q3Scanner       LiveQ3Scanner
	q3Results       Q3ResultProcessor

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
	case (opts.Q2Scanner == nil) != (opts.Q2Results == nil):
		return nil, errors.New("analysis: Q2 scanner and result processor must be configured together")
	case (opts.Q1Scanner == nil) != (opts.Q1Results == nil):
		return nil, errors.New("analysis: Q1 scanner and result processor must be configured together")
	case (opts.Q3Scanner == nil) != (opts.Q3Results == nil):
		return nil, errors.New("analysis: Q3 scanner and result processor must be configured together")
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
		discovery:       opts.Discovery,
		collector:       opts.Collector,
		basisBuilder:    opts.BasisBuilder,
		basisChecker:    opts.BasisChecker,
		runs:            opts.Runs,
		contexts:        opts.Contexts,
		profiles:        opts.Profiles,
		q2ProfileReader: opts.Q2ProfileReader,
		q1ProfileReader: opts.Q1ProfileReader,
		q3ProfileReader: opts.Q3ProfileReader,
		q2Scanner:       opts.Q2Scanner,
		q2Results:       opts.Q2Results,
		q1Scanner:       opts.Q1Scanner,
		q1Results:       opts.Q1Results,
		q3Scanner:       opts.Q3Scanner,
		q3Results:       opts.Q3Results,
		sourceHealth:    opts.SourceHealth,
		ids:             opts.IDs,
		clk:             clk,
		logger:          logger,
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
		StageStatuses: initialStageStatuses(s.q1Scanner != nil, s.q2Scanner != nil, s.q3Scanner != nil),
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

// initialStageStatuses keeps the existing skipped semantics for stages not
// wired in this task, while marking Q2 as queued only when both Q2 services are
// configured.
func initialStageStatuses(q1Enabled, q2Enabled, q3Enabled bool) []domain.StageRunStatus {
	stages := m1StageStatuses()
	for i := range stages {
		if (stages[i].Stage == domain.StageQ1 && q1Enabled) || (stages[i].Stage == domain.StageQ2 && q2Enabled) || (stages[i].Stage == domain.StageQ3 && q3Enabled) {
			stages[i].Status = domain.StageStatusPending
			stages[i].Error = ""
		}
	}
	return stages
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
	return s.attachQ2Profile(ctx, profile)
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
	return s.attachQ2Profile(ctx, profile)
}

func (s *Service) attachQ2Profile(ctx context.Context, profile ProfileSkeleton) (ProfileSkeleton, error) {
	if s.q2ProfileReader != nil {
		q2Profile, err := s.q2ProfileReader.ReadQ2Profile(ctx, profile)
		if err != nil {
			return ProfileSkeleton{}, errors.New("analysis: Q2 Profile data is unavailable")
		}
		profile.Q2Scan = q2Profile
	}
	if s.q1ProfileReader != nil {
		q1Profile, err := s.q1ProfileReader.ReadQ1Profile(ctx, profile)
		if err != nil {
			return ProfileSkeleton{}, errors.New("analysis: Q1 Profile data is unavailable")
		}
		profile.Q1Scan = q1Profile
	}
	if s.q3ProfileReader != nil {
		q3Profile, err := s.q3ProfileReader.ReadQ3Profile(ctx, profile)
		if err != nil {
			return ProfileSkeleton{}, errors.New("analysis: Q3 Profile data is unavailable")
		}
		profile.Q3Scan = q3Profile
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
	run, claimed, err := s.runs.ClaimPending(ctx, job.AnalysisRunID)
	if err != nil {
		if current, getErr := s.runs.GetByID(ctx, job.AnalysisRunID); getErr == nil && current.Status == domain.RunStatusPending {
			s.failRun(ctx, current, errors.New("worker could not safely claim the pending analysis run"))
		}
		s.logger.Error("failed to claim analysis run", "analysis_run_id", job.AnalysisRunID, "error_class", "claim_failed")
		return nil
	}
	if !claimed {
		// 重复投递、终态 Run 或重启后已收尾的历史 Run 均不得重新扫描。
		s.logger.Debug("analysis run was already claimed or completed", "analysis_run_id", job.AnalysisRunID)
		return nil
	}
	if !sameWorkloadIdentity(run.WorkloadRef, job.WorkloadRef) {
		s.failRun(ctx, run, errors.New("analysis job workload does not match persisted run"))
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
	assessment := s.basisChecker.Check(ctx, job.WorkloadRef, run.InputBasis)
	q1Started := false
	q1Status := ""
	var q1ExecutionErr error
	if s.q1Scanner != nil {
		if assessment.State == domain.FreshnessStale {
			q1ExecutionErr = errors.New("analysis basis changed before Q1 scan")
			setRunStage(run, domain.StageQ1, domain.StageStatusStale, assessment.State, safeExecutionFailure(q1ExecutionErr))
		} else {
			q1Started = true
			setRunStage(run, domain.StageQ1, domain.StageStatusRunning, assessment.State, "")
			if err := s.runs.Update(ctx, run); err != nil {
				s.failRun(ctx, run, errors.New("persist analysis basis before Q1 scan failed"))
				return nil
			}
			outcome := s.q1Scanner.Scan(ctx, Q1ScanRequest{Run: run, Context: workloadContext})
			q1Status = outcome.Status
			persisted, processErr := s.q1Results.Process(ctx, run, outcome)
			if persisted.MetadataPersisted {
				if persisted.Evidence.EvidenceID == "" || persisted.Outcome.AnalysisRunID != run.AnalysisRunID {
					processErr = errors.Join(processErr, errors.New("Q1 persisted result identity is inconsistent"))
				} else {
					appendQ1OutputRefs(&run, persisted)
				}
			}
			if processErr != nil {
				q1ExecutionErr = processErr
			} else if !persisted.MetadataPersisted {
				q1ExecutionErr = errors.New("Q1 result metadata was not persisted")
			} else if outcome.Status == q1module.ScanStatusFailed {
				q1ExecutionErr = errors.New("Trivy scan returned FAILED")
			} else if outcome.Status != q1module.ScanStatusCompleted && outcome.Status != q1module.ScanStatusPartial {
				q1ExecutionErr = errors.New("Q1 scan status is invalid")
			} else if persisted.CompleteCoverage != outcome.CompleteCoverage {
				q1ExecutionErr = errors.New("Q1 coverage does not match persisted result")
			}
			if q1ExecutionErr != nil {
				setRunStage(run, domain.StageQ1, domain.StageStatusFailed, assessment.State, safeExecutionFailure(q1ExecutionErr))
			} else {
				setRunStage(run, domain.StageQ1, domain.StageStatusSucceeded, assessment.State, "")
			}
		}
	}
	q2Started := false
	q2Status := ""
	var executionErr error
	q3Started := false
	var q3ExecutionErr error
	q3CoverageIncomplete := false

	if s.q2Scanner != nil {
		if assessment.State == domain.FreshnessStale {
			setRunStage(run, domain.StageQ2, domain.StageStatusStale, assessment.State,
				"analysis basis changed before Q2 scan")
			executionErr = errors.New("analysis basis changed before Q2 scan")
		} else {
			q2Started = true
			// Q2ResultWriter 校验数据库中的 AnalysisBasis，因此先持久化本次
			// RUNNING 快照，再允许扫描结果进入 Evidence/Finding 持久层。
			if err := s.runs.Update(ctx, run); err != nil {
				s.failRun(ctx, run, fmt.Errorf("persist analysis basis before Q2: %w", err))
				return nil
			}
			outcome := s.q2Scanner.Scan(ctx, Q2ScanRequest{Ref: job.WorkloadRef, Basis: *run.InputBasis})
			if outcome.ResultHandle != nil {
				q2Status = outcome.ScannerStatus
				persisted, processErr := s.q2Results.Process(ctx, run, outcome)
				if persisted.MetadataPersisted {
					if persisted.Evidence.EvidenceID == "" || persisted.ScannerStatus != outcome.ScannerStatus {
						processErr = errors.Join(processErr, errors.New("Q2 persisted result identity or scanner status is inconsistent"))
					} else {
						appendQ2OutputRefs(&run, persisted)
					}
				}
				if processErr != nil {
					executionErr = processErr
				} else if !persisted.MetadataPersisted {
					executionErr = errors.New("Q2 result metadata was not persisted")
				} else if outcome.ScannerStatus == Q2ScannerStatusFailed {
					executionErr = errors.New("KubeGuard-Lite returned structured FAILED")
				} else if (outcome.ScannerStatus == Q2ScannerStatusCompleted) != persisted.CompleteCoverage ||
					(outcome.ScannerStatus != Q2ScannerStatusCompleted && outcome.ScannerStatus != Q2ScannerStatusPartial) {
					executionErr = errors.New("Q2 coverage does not match the KubeGuard-Lite status")
				}
				if executionErr == nil {
					setRunStage(run, domain.StageQ2, domain.StageStatusSucceeded, assessment.State, "")
				}
			} else {
				executionErr = liveQ2Failure(outcome)
			}
			if executionErr != nil && assessment.State != domain.FreshnessStale {
				setRunStage(run, domain.StageQ2, domain.StageStatusFailed, assessment.State, safeExecutionFailure(executionErr))
			}
		}
	}
	if s.q3Scanner != nil {
		if assessment.State == domain.FreshnessStale {
			q3ExecutionErr = errors.New("analysis basis changed before Q3 analysis")
			setRunStage(run, domain.StageQ3, domain.StageStatusStale, assessment.State, safeExecutionFailure(q3ExecutionErr))
		} else {
			q3Started = true
			setRunStage(run, domain.StageQ3, domain.StageStatusRunning, assessment.State, "")
			if err := s.runs.Update(ctx, run); err != nil {
				s.failRun(ctx, run, errors.New("persist analysis basis before Q3 analysis failed"))
				return nil
			}
			q3Request := Q3ScanRequest{Ref: job.WorkloadRef, Basis: *run.InputBasis, ServiceAccountName: workloadContext.ServiceAccountName}
			outcome := s.q3Scanner.ScanQ3(ctx, q3Request)
			q3Freshness := domain.FreshnessAssessment{State: assessment.State, EvaluatedAt: s.clk.Now().UTC()}
			if outcome.ResultHandle == nil {
				q3ExecutionErr = liveQ3Failure(outcome)
			} else if err := mergeQ3Basis(run.InputBasis, outcome, job.WorkloadRef, workloadContext.ServiceAccountName); err != nil {
				q3ExecutionErr = err
			} else if err := s.runs.Update(ctx, run); err != nil {
				q3ExecutionErr = errors.New("persist Q3 AnalysisBasis failed")
			} else {
				persisted, processErr := s.q3Results.ProcessQ3(ctx, run, outcome)
				if persisted.MetadataPersisted {
					processErr = errors.Join(processErr, appendPersistedQ3Outputs(&run, run.AnalysisRunID, persisted))
				}
				if processErr != nil {
					q3ExecutionErr = processErr
				} else if !persisted.MetadataPersisted {
					q3ExecutionErr = errors.New("Q3 result metadata was not persisted")
				} else {
					q3CoverageIncomplete = !persisted.CompleteCoverage
					if checker, ok := s.q3Scanner.(Q3FreshnessChecker); ok {
						q3Freshness = checker.CheckQ3Freshness(ctx, q3Request, outcome)
						if !q3Freshness.State.IsValid() {
							q3Freshness.State = domain.FreshnessUnknown
							q3Freshness.Detail = "current Q3 RBAC state could not be verified"
						}
					}
				}
			}
			if q3ExecutionErr != nil {
				setRunStage(run, domain.StageQ3, domain.StageStatusFailed, assessment.State, safeExecutionFailure(q3ExecutionErr))
			} else if q3Freshness.State == domain.FreshnessStale {
				setRunStage(run, domain.StageQ3, domain.StageStatusStale, q3Freshness.State, q3Freshness.Detail)
			} else {
				// SUCCEEDED records that deterministic Q3 analysis completed.
				// Coverage gaps remain explicit in its Evidence and keep the Run PARTIAL.
				setRunStage(run, domain.StageQ3, domain.StageStatusSucceeded, q3Freshness.State, q3Freshness.Detail)
			}
		}
	}
	if (q1Started || q2Started || q3Started) && executionErr == nil && q1ExecutionErr == nil && q3ExecutionErr == nil {
		// 保留初始 Basis 做扫描输入，并在扫描后再次检查当前版本。
		// 若扫描期间对象变化，持久化结果仍是绑定旧 Basis 的历史证据，
		// 但本次 Run 必须降级为 PARTIAL，Q2 视图标记 STALE。
		assessment = s.basisChecker.Check(ctx, job.WorkloadRef, run.InputBasis)
		if assessment.State == domain.FreshnessStale {
			if q1Started {
				setRunStage(run, domain.StageQ1, domain.StageStatusStale, assessment.State, "analysis basis changed during Q1 scan; persisted result is historical")
			}
			if q2Started {
				setRunStage(run, domain.StageQ2, domain.StageStatusStale, assessment.State, "analysis basis changed during Q2 scan; persisted result is historical")
			}
			if q3Started {
				setRunStage(run, domain.StageQ3, domain.StageStatusStale, assessment.State, "analysis basis changed during Q3 analysis; persisted result is historical")
			}
		}
	}

	// Run status 描述整体计划覆盖；只接入 Q2 时保留已分析阶段，但整体
	// AnalysisRun 必须为 PARTIAL，因为 Q1/Q3/Q4 尚未执行。
	finalStatus := domain.RunStatusSucceeded
	if assessment.State == domain.FreshnessStale {
		finalStatus = domain.RunStatusPartial
	}
	if s.q2Scanner != nil || s.q1Scanner != nil || s.q3Scanner != nil {
		combinedErr := errors.Join(q1ExecutionErr, executionErr, q3ExecutionErr)
		if combinedErr != nil {
			if assessment.State == domain.FreshnessStale {
				finalStatus = domain.RunStatusPartial
			} else {
				finalStatus = domain.RunStatusFailed
			}
		} else {
			finalStatus = domain.RunStatusPartial
		}
	}

	completed := s.clk.Now().UTC()
	run.CompletedAt = &completed
	run.Status = finalStatus
	combinedExecutionErr := errors.Join(q1ExecutionErr, executionErr, q3ExecutionErr)
	if combinedExecutionErr != nil {
		run.Error = safeExecutionFailure(combinedExecutionErr)
	} else if finalStatus == domain.RunStatusPartial && assessment.State == domain.FreshnessStale {
		run.Error = "context changed during analysis: " + assessment.Detail
	} else if (s.q2Scanner != nil || s.q1Scanner != nil || s.q3Scanner != nil) && finalStatus == domain.RunStatusPartial {
		run.Error = "analysis is partial: stages outside Q1/Q2/Q3 were not executed"
	}

	profile := s.buildProfile(run, workloadContext, assessment)
	if s.q2Scanner != nil {
		applyQ2ProfileState(&profile, run, q2Status, executionErr)
	}
	if s.q1Scanner != nil {
		applyQ1ProfileState(&profile, run, q1Status, q1ExecutionErr)
	}
	if s.q3Scanner != nil {
		applyQ3ProfileState(&profile, run, q3CoverageIncomplete, q3ExecutionErr)
	}
	finalizeCtx, finalizeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer finalizeCancel()

	if s.contexts != nil {
		if err := s.contexts.Save(ctx, run.AnalysisRunID, workloadContext); err != nil {
			s.logger.Error("failed to persist workload context", "analysis_run_id", run.AnalysisRunID, "error", err)
		}
	}
	if s.profiles != nil {
		if err := s.profiles.Save(finalizeCtx, run.AnalysisRunID, profile); err != nil {
			// Profile 保存失败必须让运行失败：否则 GET /analyses/{id} 会显示成功，
			// 但用户拿不到任何结果。
			s.failRun(ctx, run, fmt.Errorf("persist profile: %w", err))
			return nil
		}
	}

	if err := s.runs.Update(finalizeCtx, run); err != nil {
		// A transient final metadata failure must not leave the claimed Run in
		// RUNNING until the next process restart. Record a bounded FAILED fact;
		// Q2 Evidence/Finding remain historical outputs and are never rescanned.
		s.logger.Error("failed to finalize analysis run", "analysis_run_id", run.AnalysisRunID,
			"error_class", "terminal_state_persist_failed")
		s.failRun(finalizeCtx, run, errors.New("analysis terminal state persistence failed"))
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

func appendPersistedQ3Outputs(run *domain.AnalysisRun, analysisRunID string, result Q3PersistedResult) error {
	if run == nil || analysisRunID == "" || result.Evidence.EvidenceID == "" || result.Evidence.Source != "RBAC_ANALYZER" || result.Evidence.AnalysisRunID != analysisRunID {
		return errors.New("Q3 persisted result identity is inconsistent")
	}
	evidenceByID := map[string]domain.Evidence{result.Evidence.EvidenceID: result.Evidence}
	var outputErr error
	for _, evidence := range result.AdditionalEvidence {
		if evidence.EvidenceID == "" || evidence.Source != "NETWORK_ANALYZER" || evidence.AnalysisRunID != analysisRunID {
			outputErr = errors.Join(outputErr, errors.New("Q3 additional Evidence identity is inconsistent"))
			continue
		}
		if _, duplicate := evidenceByID[evidence.EvidenceID]; duplicate {
			outputErr = errors.Join(outputErr, errors.New("Q3 persisted result repeats an Evidence ID"))
			continue
		}
		evidenceByID[evidence.EvidenceID] = evidence
	}
	findingsByEvidence := map[string][]domain.Finding{}
	seenFindings := map[string]bool{}
	for _, finding := range result.Findings {
		if finding.FindingID == "" || finding.AnalysisRunID != analysisRunID || len(finding.EvidenceRefs) != 1 {
			outputErr = errors.Join(outputErr, errors.New("Q3 persisted Finding identity is inconsistent"))
			continue
		}
		evidenceID := finding.EvidenceRefs[0].EvidenceID
		if _, ok := evidenceByID[evidenceID]; !ok || seenFindings[finding.FindingID] {
			outputErr = errors.Join(outputErr, errors.New("Q3 persisted Finding has no unique supporting Evidence"))
			continue
		}
		seenFindings[finding.FindingID] = true
		findingsByEvidence[evidenceID] = append(findingsByEvidence[evidenceID], finding)
	}
	appendQ3OutputRefs(run, Q3PersistedResult{Evidence: result.Evidence, Findings: findingsByEvidence[result.Evidence.EvidenceID]})
	for _, evidence := range result.AdditionalEvidence {
		if stored, ok := evidenceByID[evidence.EvidenceID]; ok {
			appendQ3OutputRefs(run, Q3PersistedResult{Evidence: stored, Findings: findingsByEvidence[stored.EvidenceID]})
		}
	}
	return outputErr
}

func safeExecutionFailure(err error) string {
	if errors.Is(err, q1module.ErrUnknownSeverity) {
		return "Q1 result mapping failed: UNKNOWN_SEVERITY"
	}
	if code := q1module.ResultErrorCode(err); code == "UNKNOWN_SEVERITY" {
		return "Q1 result mapping failed: UNKNOWN_SEVERITY"
	}
	if errors.Is(err, ErrQ2UnknownSeverity) {
		return "Q2 result mapping failed: UNKNOWN_SEVERITY"
	}
	var q2ProcessingErr *Q2ProcessingError
	if errors.As(err, &q2ProcessingErr) && q2ProcessingErr.Code != "" {
		return "Q2 result processing failed: " + q2ProcessingErr.Code
	}
	var q3ProcessingErr *Q3ProcessingError
	if errors.As(err, &q3ProcessingErr) && q3ProcessingErr.Code != "" {
		return "Q3 result processing failed: " + q3ProcessingErr.Code
	}
	return sanitizeFailure(err)
}

func appendQ1OutputRefs(run *domain.AnalysisRun, result Q1PersistedResult) {
	if run == nil {
		return
	}
	add := func(ref domain.ObjectRef) {
		for _, existing := range run.OutputRefs {
			if existing.Type == ref.Type && existing.ID == ref.ID {
				return
			}
		}
		run.OutputRefs = append(run.OutputRefs, ref)
	}
	add(domain.ObjectRef{Type: domain.RefTypeEvidence, ID: result.Evidence.EvidenceID})
	for _, finding := range result.Findings {
		add(domain.ObjectRef{Type: domain.RefTypeFinding, ID: finding.FindingID})
	}
}

func applyQ1ProfileState(profile *ProfileSkeleton, run domain.AnalysisRun, scanStatus string, executionErr error) {
	if profile == nil {
		return
	}
	for i := range profile.StageAnalysis {
		if profile.StageAnalysis[i].Stage != string(domain.StageQ1) {
			continue
		}
		for _, stage := range run.StageStatuses {
			if stage.Stage == domain.StageQ1 {
				switch stage.Status {
				case domain.StageStatusSucceeded:
					profile.StageAnalysis[i].State = StageAnalysisSucceeded
				case domain.StageStatusFailed, domain.StageStatusStale:
					profile.StageAnalysis[i].State = StageAnalysisFailed
				default:
					profile.StageAnalysis[i].State = StageAnalysisNotAnalyzed
				}
				if scanStatus == "PARTIAL" {
					profile.StageAnalysis[i].Note = "Trivy/Cosign 扫描覆盖不足；已知结果保留，未覆盖镜像不代表安全。"
				}
				if executionErr != nil {
					profile.StageAnalysis[i].Note = safeExecutionFailure(executionErr)
				}
				break
			}
		}
	}
}

func applyQ3ProfileState(profile *ProfileSkeleton, run domain.AnalysisRun, coverageIncomplete bool, executionErr error) {
	if profile == nil {
		return
	}
	for i := range profile.StageAnalysis {
		if profile.StageAnalysis[i].Stage != string(domain.StageQ3) {
			continue
		}
		for _, stage := range run.StageStatuses {
			if stage.Stage != domain.StageQ3 {
				continue
			}
			switch stage.Status {
			case domain.StageStatusSucceeded:
				profile.StageAnalysis[i].State = StageAnalysisSucceeded
			case domain.StageStatusFailed:
				profile.StageAnalysis[i].State = StageAnalysisFailed
			case domain.StageStatusStale:
				profile.StageAnalysis[i].State = StageAnalysisStale
			case domain.StageStatusRunning:
				profile.StageAnalysis[i].State = StageAnalysisRunning
			}
			if stage.Error != "" {
				profile.StageAnalysis[i].Note = stage.Error
			}
			break
		}
		if coverageIncomplete {
			profile.StageAnalysis[i].Note = "Q3 RBAC 或网络分析存在覆盖不足；请查看各类 Evidence 诊断，未覆盖部分不能解释为无风险。"
		}
		if executionErr != nil {
			profile.StageAnalysis[i].Note = safeExecutionFailure(executionErr)
		}
		break
	}
	profile.NotAnalyzedStages = NotAnalyzedStageList(profile.StageAnalysis)
}

func sameWorkloadIdentity(left, right domain.WorkloadRef) bool {
	return left.Cluster == right.Cluster && left.Namespace == right.Namespace && left.Kind == right.Kind &&
		left.Name == right.Name && left.UID == right.UID && left.APIVersion == right.APIVersion
}

func setRunStage(run domain.AnalysisRun, stage domain.FindingStage, status domain.StageStatus, freshness domain.FreshnessState, safeError string) {
	for i := range run.StageStatuses {
		if run.StageStatuses[i].Stage == stage {
			run.StageStatuses[i].Status = status
			run.StageStatuses[i].Freshness = freshness
			run.StageStatuses[i].Error = safeError
			return
		}
	}
	run.StageStatuses = append(run.StageStatuses, domain.StageRunStatus{
		Stage: stage, Status: status, Freshness: freshness, Error: safeError,
	})
}

func liveQ2Failure(outcome Q2ScanOutcome) error {
	if outcome.Failure == nil {
		return errors.New("Q2 live scan returned no result")
	}
	return fmt.Errorf("Q2 %s: %s", outcome.Failure.Stage, outcome.Failure.Code)
}

func appendQ2OutputRefs(run *domain.AnalysisRun, result Q2PersistedResult) {
	if run == nil {
		return
	}
	add := func(ref domain.ObjectRef) {
		for _, existing := range run.OutputRefs {
			if existing.Type == ref.Type && existing.ID == ref.ID {
				return
			}
		}
		run.OutputRefs = append(run.OutputRefs, ref)
	}
	add(domain.ObjectRef{Type: domain.RefTypeEvidence, ID: result.Evidence.EvidenceID})
	for _, finding := range result.Findings {
		add(domain.ObjectRef{Type: domain.RefTypeFinding, ID: finding.FindingID})
	}
}

func appendQ3OutputRefs(run *domain.AnalysisRun, result Q3PersistedResult) {
	if run == nil {
		return
	}
	add := func(ref domain.ObjectRef) {
		for _, old := range run.OutputRefs {
			if old.Type == ref.Type && old.ID == ref.ID {
				return
			}
		}
		run.OutputRefs = append(run.OutputRefs, ref)
	}
	add(domain.ObjectRef{Type: domain.RefTypeEvidence, ID: result.Evidence.EvidenceID})
	for _, evidence := range result.AdditionalEvidence {
		if evidence.EvidenceID != "" {
			add(domain.ObjectRef{Type: domain.RefTypeEvidence, ID: evidence.EvidenceID})
		}
	}
	for _, finding := range result.Findings {
		add(domain.ObjectRef{Type: domain.RefTypeFinding, ID: finding.FindingID})
	}
}

func liveQ3Failure(outcome Q3ScanOutcome) error {
	if outcome.Failure == nil || outcome.Failure.Code == "" {
		return errors.New("Q3 analyzer returned no usable result")
	}
	return fmt.Errorf("Q3 analysis failed: %s", outcome.Failure.Code)
}

func mergeQ3Basis(basis *domain.AnalysisBasis, outcome Q3ScanOutcome, ref domain.WorkloadRef, serviceAccount string) error {
	if basis == nil || outcome.ServiceAccountBasis == nil || ref.Kind != "Deployment" || basis.WorkloadUID == "" || basis.WorkloadUID != ref.UID || basis.WorkloadGeneration == 0 || basis.WorkloadResourceVersion == "" {
		return errors.New("Q3 AnalysisBasis does not match Workload identity")
	}
	name := serviceAccount
	if name == "" {
		name = "default"
	}
	sa := *outcome.ServiceAccountBasis
	if sa.Ref == nil || sa.Ref.Cluster != ref.Cluster || sa.Ref.Namespace != ref.Namespace || sa.Ref.Kind != "ServiceAccount" || sa.Ref.APIVersion != "v1" || sa.Ref.Name != name || sa.UID == "" || sa.ResourceVersion == "" || sa.UID != sa.Ref.UID {
		return errors.New("Q3 ServiceAccount basis is invalid")
	}
	if basis.ServiceAccount != nil && (basis.ServiceAccount.UID != sa.UID || basis.ServiceAccount.ResourceVersion != sa.ResourceVersion) {
		return errors.New("Q3 ServiceAccount basis changed during AnalysisRun")
	}
	seen := map[string]bool{}
	resources := make([]domain.ResourceVersion, 0, len(outcome.RBACBasis))
	for _, v := range outcome.RBACBasis {
		if v.Ref == nil || v.Ref.Cluster != ref.Cluster || v.UID == "" || v.Ref.UID != v.UID || v.ResourceVersion == "" {
			return errors.New("Q3 RBAC resource basis is invalid")
		}
		switch v.Ref.Kind {
		case "Role", "RoleBinding":
			if v.Ref.Namespace != ref.Namespace || v.Ref.APIVersion != "rbac.authorization.k8s.io/v1" {
				return errors.New("Q3 namespaced RBAC basis is invalid")
			}
		case "ClusterRole", "ClusterRoleBinding":
			if v.Ref.Namespace != "" || v.Ref.APIVersion != "rbac.authorization.k8s.io/v1" {
				return errors.New("Q3 cluster RBAC basis is invalid")
			}
		default:
			return errors.New("Q3 RBAC basis contains unsupported resource")
		}
		key := v.Ref.LogicalKey()
		if seen[key] {
			return errors.New("Q3 RBAC basis contains duplicate resource")
		}
		seen[key] = true
		resources = append(resources, v)
	}
	basis.ServiceAccount = &sa
	basis.RBACResources = resources
	basis.NetworkPolicies = append([]domain.ResourceVersion(nil), outcome.NetworkPolicyBasis...)
	basis.Services = append([]domain.ResourceVersion(nil), outcome.ServiceBasis...)
	basis.EndpointSlices = append([]domain.ResourceVersion(nil), outcome.EndpointSliceBasis...)
	basis.Namespaces = append([]domain.ResourceVersion(nil), outcome.NamespaceBasis...)
	if err := validateQ3NetworkBasis(ref, basis.NetworkPolicies, basis.Services, basis.EndpointSlices, basis.Namespaces); err != nil {
		return err
	}
	return nil
}

func validateQ3NetworkBasis(ref domain.WorkloadRef, policies, services, endpointSlices, namespaces []domain.ResourceVersion) error {
	seen := map[string]bool{}
	sets := []struct {
		values []domain.ResourceVersion
		kind   string
		api    string
	}{
		{policies, "NetworkPolicy", "networking.k8s.io/v1"},
		{services, "Service", "v1"},
		{endpointSlices, "EndpointSlice", "discovery.k8s.io/v1"},
		{namespaces, "Namespace", "v1"},
	}
	for _, set := range sets {
		for _, version := range set.values {
			if version.Ref == nil || version.Ref.Cluster != ref.Cluster || version.UID == "" || version.Ref.UID != version.UID || version.ResourceVersion == "" || seen[version.Ref.LogicalKey()] {
				return errors.New("Q3 network resource basis is invalid")
			}
			seen[version.Ref.LogicalKey()] = true
			if version.Ref.Kind == "CiliumNetworkPolicy" {
				if version.Ref.APIVersion != "cilium.io/v2" || version.Ref.Namespace == "" {
					return errors.New("Q3 namespaced Cilium basis is invalid")
				}
				continue
			}
			if version.Ref.Kind == "CiliumClusterwideNetworkPolicy" {
				if version.Ref.APIVersion != "cilium.io/v2" || version.Ref.Namespace != "" {
					return errors.New("Q3 clusterwide Cilium basis is invalid")
				}
				continue
			}
			if version.Ref.Kind != set.kind || version.Ref.APIVersion != set.api {
				return errors.New("Q3 network resource basis type is invalid")
			}
			if set.kind == "Namespace" {
				if version.Ref.Namespace != "" {
					return errors.New("Q3 Namespace basis is invalid")
				}
			} else if version.Ref.Namespace != ref.Namespace {
				return errors.New("Q3 namespaced network basis is invalid")
			}
		}
	}
	return nil
}

func applyQ2ProfileState(profile *ProfileSkeleton, run domain.AnalysisRun, scannerStatus string, executionErr error) {
	if profile == nil {
		return
	}
	var status domain.StageStatus
	var note string
	for _, stage := range run.StageStatuses {
		if stage.Stage == domain.StageQ2 {
			status = stage.Status
			note = stage.Error
			break
		}
	}
	for i := range profile.StageAnalysis {
		if profile.StageAnalysis[i].Stage != string(domain.StageQ2) {
			continue
		}
		switch status {
		case domain.StageStatusSucceeded:
			profile.StageAnalysis[i].State = StageAnalysisSucceeded
			if scannerStatus == Q2ScannerStatusPartial {
				profile.StageAnalysis[i].Note = "KubeGuard-Lite 返回 PARTIAL，已保留已知结果；覆盖范围不完整。"
			} else {
				profile.StageAnalysis[i].Note = "KubeGuard-Lite 扫描已完成；本阶段不生成融合风险决策。"
			}
		case domain.StageStatusFailed:
			profile.StageAnalysis[i].State = StageAnalysisFailed
			if note == "" && executionErr != nil {
				note = sanitizeFailure(executionErr)
			}
			profile.StageAnalysis[i].Note = note
		case domain.StageStatusStale:
			profile.StageAnalysis[i].State = StageAnalysisStale
			if strings.Contains(note, "during Q2 scan") {
				profile.StageAnalysis[i].Note = "分析基线在 Q2 扫描期间发生变化；证据保留为历史快照，当前结论已标记过期。"
			} else {
				profile.StageAnalysis[i].Note = "分析基线在 Q2 扫描前已变化，未使用旧快照扫描。"
			}
		case domain.StageStatusPending:
			profile.StageAnalysis[i].State = StageAnalysisPending
		case domain.StageStatusRunning:
			profile.StageAnalysis[i].State = StageAnalysisRunning
		case domain.StageStatusSkipped:
			profile.StageAnalysis[i].State = StageAnalysisNotAnalyzed
			profile.StageAnalysis[i].Note = "KubeGuard-Lite 未配置，Q2 未分析。"
		}
		break
	}
	profile.NotAnalyzedStages = NotAnalyzedStageList(profile.StageAnalysis)
}

// failRun 把运行落为 FAILED，并写入非敏感的失败原因。
func (s *Service) failRun(_ context.Context, run domain.AnalysisRun, cause error) {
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

	// Worker cancellation must stop scanners and readers, but must not prevent
	// the terminal lifecycle fact from being recorded. Use a short bounded
	// cleanup context for this final metadata write.
	writeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.runs.Update(writeCtx, run); err != nil {
		s.logger.Error("failed to record analysis failure", "analysis_run_id", run.AnalysisRunID,
			"error_class", "terminal_state_persist_failed")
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
