// Package bootstrap is the platform composition root.
//
// It is the ONLY place allowed to know about concrete infrastructure:
// configuration, the SQLite store, the evidence filesystem store, the
// Kubernetes read-plane adapter and the ID generator. Everything downstream
// receives interfaces.
//
// Startup order follows 05 §47:
//
//  1. load config     2. init logging   3. open SQLite / migrate
//  4. init repositories                 5. init read plane
//  6. init adapters                     9. init agent provider (not in M1-001)
//  10. start runtime supervisor (not in M1-001)   11. start HTTP server
//
// Degradation rules implemented here (05 §47):
//
//   - a missing or unreachable cluster must NOT prevent startup: live analysis is
//     simply disabled and the read plane reports UNKNOWN rather than "clean";
//   - a missing LLM provider is irrelevant in M1-001 and never blocks startup.
package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	llmadapter "github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/agent/openai"
	cosignadapter "github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/cosign"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	k8sadapter "github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubernetes"
	trivyadapter "github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/trivy"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/agent"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/config"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/freshness"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/sourcehealth"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	q1module "github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
	q2module "github.com/richu-dongsheng/kubeguard-fusion/internal/q2"
	q3module "github.com/richu-dongsheng/kubeguard-fusion/internal/q3"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q5/risk"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/response"
	responseexecutor "github.com/richu-dongsheng/kubeguard-fusion/internal/response/executor"
	responsepolicy "github.com/richu-dongsheng/kubeguard-fusion/internal/response/policy"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

// Options configures application startup.
type Options struct {
	// Config is the already-loaded configuration. ResolvePaths must have been
	// applied by the caller so storage paths are absolute and stable.
	Config config.Config

	// Logger receives structured startup logs. A nil logger falls back to the
	// default slog logger.
	Logger *slog.Logger

	// Clock is the platform time source. Nil means the system clock.
	Clock clock.Clock

	// Strict makes any infrastructure failure fatal instead of degraded.
	//
	// The competition default is false so that a machine with no cluster and no
	// database still serves /health (05 §47). Tests and CI use true to make
	// failures loud.
	Strict bool

	// HealthProbeInterval 是后台 Read Plane 健康探测周期。
	//
	// 为什么需要它（TASK-M1-005）：
	//
	//	"ClusterReader 已构造" ≠ "Kubernetes API 当前可访问"。
	//	credential 可能在运行期过期，API Server 也可能变得不可达。
	//	如果 /health 只看对象是否构造，就会把"代码对象存在"错报成"真实运行能力可用"。
	//
	// 因此真实运行健康由**缓存的 SourceHealth**表达，并由后台探测器定期刷新，
	// 这样 GET /health 永不阻塞在 Kubernetes 调用上。
	//
	// <= 0 表示使用 DefaultHealthProbeInterval；负数表示不启动后台探测
	// （仅用于测试或明确禁用）。
	HealthProbeInterval time.Duration

	// ClusterReader 允许调用方注入已经构造好的 Read Plane。
	//
	// 生产路径不使用它（由 initReadPlane 依据配置构造）；
	// 它存在是为了让测试可以注入 fake reader 来验证 health 语义，
	// 而不需要真实集群。注入时跳过基于 kubeconfig 的构造。
	ClusterReader cluster.Reader
}

// DefaultHealthProbeInterval 是后台健康探测的默认周期。
//
// 取值权衡：比 SourceHealth 的"新鲜窗口"短，保证 /health 读到的基本是当前状态；
// 又不至于对实验集群造成压力（每 15 秒一次 discovery 请求）。
const DefaultHealthProbeInterval = 15 * time.Second

// healthStaleAfter 是判定缓存的 health 结果是否仍然可信的窗口。
//
// 超过该窗口未成功刷新时，Read Plane 状态降级为 UNKNOWN ——
// 而不是继续沿用旧的 AVAILABLE。
const healthStaleAfter = 3 * time.Minute

// App is the wired application. Infrastructure fields are injected by the
// composition root; feature modules are added in later milestones.
type App struct {
	Config config.Config
	Logger *slog.Logger
	Clock  clock.Clock
	IDs    *idgen.Generator

	// SourceHealth tracks data-source health so a blind sensor is never reported
	// as a clean result (03 §3).
	SourceHealth *sourcehealth.Registry

	// SQLite is nil when persistence is unavailable.
	SQLite *sqlite.Store
	// Repos holds the repository interfaces, nil when persistence is unavailable.
	Repos *storage.Repositories

	// Contexts / Profiles are the M1-002 repositories. Their interfaces are owned
	// by internal/app/analysis, so they are held as concrete store types here and
	// handed to the analysis service during wiring.
	Contexts *sqlite.WorkloadContextRepo
	Profiles *sqlite.WorkloadProfileRepo

	// Evidence is the raw evidence filesystem store.
	Evidence *evidence.Store

	// Cluster is the Kubernetes read plane, nil when it is not configured or
	// could not be constructed. A nil reader means live analysis is disabled.
	Cluster cluster.Reader

	// Discovery / OwnerResolver / Collector are the M1-002 Workload foundation.
	Discovery     *workload.DiscoveryService
	OwnerResolver *workload.OwnerResolver
	Collector     *workloadcontext.Collector

	// Analysis is the M1-002 application orchestration service
	// (AnalysisRun → WorkloadContext → Profile Skeleton).
	Analysis         *analysis.Service
	Replay           *ReplayArchive
	trivyAdapter     *trivyadapter.Adapter
	Agent            *agent.Service
	AgentBearerToken string
	// AgentDiagnostic is a fixed, non-sensitive startup diagnosis. It never
	// contains provider URLs, credentials, or underlying error text.
	AgentDiagnostic     string
	Response            *response.Gateway
	OperatorBearerToken string

	// healthState 是**当前**Read Plane 的运行健康，来自缓存的 SourceHealth。
	//
	// 真正的健康真值仍然是 SourceHealth registry（03 §3）；
	// 这里只是为 HTTP 读取准备的一份快照，避免每次 GET /health 都访问 Kubernetes。
	healthMu        sync.RWMutex
	healthState     domain.SourceHealthState
	healthCheckedAt time.Time

	// healthInterval 是后台探测周期。
	healthInterval time.Duration

	trivyMaintenanceMu     sync.Mutex
	trivyMaintenanceCancel context.CancelFunc
	trivyMaintenanceDone   chan struct{}
}

// KubernetesHealth 是 Read Plane 的运行健康快照。
//
// 它回答的是"Kubernetes API 现在到底能不能用"，而不是"代码对象有没有构造出来"。
type KubernetesHealth struct {
	// State 是 canonical SourceHealthState，取值：
	// HEALTHY / DEGRADED / UNAVAILABLE / UNKNOWN
	State domain.SourceHealthState `json:"state"`
	// CheckedAt 是最近一次探测/成功采集的时间。
	CheckedAt time.Time `json:"checked_at,omitempty"`
	// Configured 表示 kubeconfig 是否已配置、ClusterReader 是否已构造。
	//
	// 它只表达"配置层面准备好了"，**绝不**等于运行能力可用。
	Configured bool `json:"configured"`
}

// Healthy reports whether the read plane is currently usable.
//
// 只有 HEALTHY 才算健康。DEGRADED / UNAVAILABLE / UNKNOWN 都不能被当作可用：
// "configured != healthy"（TASK-M1-005 正式原则）。
func (h KubernetesHealth) Healthy() bool {
	return h.State == domain.SourceHealthHealthy
}

// PersistenceAvailable reports whether SQLite persistence initialized.
func (a *App) PersistenceAvailable() bool { return a != nil && a.SQLite != nil }

// ReadPlaneConfigured reports whether a ClusterReader was constructed.
//
// 注意：这是**配置/构造**层面的判断。运行健康请使用 KubernetesHealth。
func (a *App) ReadPlaneConfigured() bool { return a != nil && a.Cluster != nil }

// AnalysisAvailable reports whether the analysis service was constructed.
//
// 这是"能力是否存在"的判断；它可用还要求 Read Plane 与持久化都健康，
// 因此不能单独用来回答运行健康问题（见 KubernetesHealth）。
func (a *App) AnalysisAvailable() bool { return a != nil && a.Analysis != nil }

// TrivyDatabaseMaintenanceStatus returns a non-sensitive operational snapshot.
func (a *App) TrivyDatabaseMaintenanceStatus() *trivyadapter.DatabaseMaintenanceSnapshot {
	if a == nil || a.trivyAdapter == nil {
		return nil
	}
	snapshot := a.trivyAdapter.Snapshot()
	return &snapshot
}

// SafeProbeError 把一次 Read Plane 探测的失败原因归类为**可安全记录**的固定文案。
//
// 为什么需要它（TASK-M1-005 安全边界）：
//
//	ClusterInfo.Error 的契约是"short, non-sensitive failure summary"，
//	但 bootstrap 不能假设每个 reader 都遵守该契约。
//	SourceHealth 的 sanitizeError 只截断、不脱敏，
//	所以任何原始错误文本都可能在流入日志或 UI 时携带
//	Bearer Token / kubeconfig 路径 / 证书片段。
//
// 本函数采用"白名单分类"：只有识别为已知故障类别时才给出对应文案，
// 其余一律返回通用文案。**原始错误文本永远不会被透传**。
func SafeProbeError(info cluster.ClusterInfo) string {
	return safeProbeError(info)
}

func safeProbeError(info cluster.ClusterInfo) string {
	if info.Status == cluster.ConnectivityReachable {
		return ""
	}

	// 只读取 Error 中的特征词做分类，不保留原文。
	reason := strings.ToLower(info.Error)

	switch {
	case containsAny(reason, "forbidden", "unauthorized", "cannot list resource",
		"cannot get resource", "authentication", "credentials"):
		return "the read credential lacks the required permission"
	case containsAny(reason, "timeout", "timed out", "deadline exceeded",
		"connection refused", "no such host", "i/o timeout", "unreachable", "dial tcp"):
		return "the API server is unreachable"
	case containsAny(reason, "not initialized", "not configured"):
		return "the read plane is not configured"
	default:
		// 未知失败：不复述原文，避免任何形式的凭据泄露。
		return "the Kubernetes API probe failed"
	}
}

// containsAny 报告 haystack 是否包含任一 needle（调用方保证已小写化）。
func containsAny(haystack string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(haystack, needle) {
			return true
		}
	}
	return false
}

// KubernetesHealth 返回 Read Plane 的当前运行健康。
//
// 判定顺序：
//
//  1. 没有 ClusterReader → UNAVAILABLE（kubeconfig 未配置或构造失败）；
//  2. 有缓存的 SourceHealth → 直接使用（不访问 Kubernetes，因此不阻塞）；
//  3. 缓存结果过旧（超过 healthStaleAfter）→ 降级为 UNKNOWN，
//     而不是继续沿用旧的 AVAILABLE；
//  4. 从未探测过 → UNKNOWN。
func (a *App) KubernetesHealth() KubernetesHealth {
	if a == nil {
		return KubernetesHealth{State: domain.SourceHealthUnavailable}
	}

	health := KubernetesHealth{
		State:      domain.SourceHealthUnavailable,
		Configured: a.ReadPlaneConfigured(),
	}
	if !health.Configured {
		return health
	}

	a.healthMu.RLock()
	state := a.healthState
	checkedAt := a.healthCheckedAt
	a.healthMu.RUnlock()

	health.CheckedAt = checkedAt
	health.State = state

	switch {
	case state == "":
		// 尚未完成任何探测。
		health.State = domain.SourceHealthUnknown
	case a.healthExpired(checkedAt):
		// 缓存过旧：不能继续声称健康。
		health.State = domain.SourceHealthUnknown
	}
	return health
}

// healthExpired 判断缓存的探测结果是否已经超出可信窗口。
func (a *App) healthExpired(checkedAt time.Time) bool {
	if checkedAt.IsZero() {
		return false
	}
	return a.now().Sub(checkedAt) > healthStaleAfter
}

// StartHealthProbe 启动后台健康探测循环。
//
// 它**不**执行首次探测，也不阻塞调用方：
// 调用方应先用一个有超时的 context 调用 ProbeReadPlane 取得初始结论，
// 再启动本循环做周期性刷新。
//
// 这样 GET /health 永远只读缓存状态，不会因为 Kubernetes 不可达而挂住。
//
// 返回的 stop 函数可安全重复调用，并会等待后台 goroutine 退出。
func (a *App) StartHealthProbe(ctx context.Context) (stop func()) {
	if a == nil || a.healthInterval <= 0 || a.Cluster == nil {
		// 未配置集群或明确禁用后台探测时不启动任何 goroutine。
		return func() {}
	}

	probeCtx, cancel := context.WithCancel(ctx)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()

		ticker := time.NewTicker(a.healthInterval)
		defer ticker.Stop()

		for {
			select {
			case <-probeCtx.Done():
				return
			case <-ticker.C:
				a.probeOnce(probeCtx)
			}
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			wg.Wait()
		})
	}
}

// probeOnce 执行一次 Read Plane 探测并刷新缓存的 health 状态。
func (a *App) probeOnce(ctx context.Context) {
	if a == nil || a.Cluster == nil || a.SourceHealth == nil {
		return
	}
	a.recordProbe(a.Cluster.Health(ctx))
}

// recordProbe 把一次探测结果写入 SourceHealth 并刷新缓存的 health 快照。
//
// 这是 health 状态传播的**唯一**入口：
//
//   - REACHABLE  → HEALTHY
//   - UNKNOWN    → UNKNOWN（credential 过期、RBAC 不足、超时、网络不可达）
//   - 其它       → UNAVAILABLE
//
// 任何非 HEALTHY 结果都**不会**被表达成 AVAILABLE。
func (a *App) recordProbe(info cluster.ClusterInfo) {
	if a == nil {
		return
	}

	if a.SourceHealth != nil {
		switch info.Status {
		case cluster.ConnectivityReachable:
			_ = a.SourceHealth.RecordSuccess(sourcehealth.SourceKubernetesAPI)
		default:
			// 关键安全边界（TASK-M1-005）：
			//
			// SourceHealth 的 sanitizeError 只做"截断成一行 + 限长"，
			// **不做内容脱敏**。因此绝不能把 info.Error 原文写进去 ——
			// 上游 reader 一旦把 token / kubeconfig 路径 / 证书片段放进错误文本，
			// 就会经由 SourceHealth 流入日志或 UI。
			//
			// 这里只写入**分类后的固定安全文案**，原始文本一律丢弃。
			_ = a.SourceHealth.RecordFailure(sourcehealth.SourceKubernetesAPI,
				errors.New(safeProbeError(info)))
		}
	}

	switch info.Status {
	case cluster.ConnectivityReachable:
		a.setHealthState(domain.SourceHealthHealthy, info.CheckedAt)
	case cluster.ConnectivityUnknown:
		// UNKNOWN 绝不能被解释成"可用"。
		a.setHealthState(domain.SourceHealthUnknown, info.CheckedAt)
	default:
		a.setHealthState(domain.SourceHealthUnavailable, info.CheckedAt)
	}
}

// setHealthState 更新缓存的 Read Plane 健康快照。
func (a *App) setHealthState(state domain.SourceHealthState, checkedAt time.Time) {
	if a == nil {
		return
	}
	a.healthMu.Lock()
	a.healthState = state
	a.healthCheckedAt = checkedAt
	a.healthMu.Unlock()
}

// WorkloadDiscoveryAvailable reports whether live Workload discovery works.
//
// 它要求 Read Plane 与持久化同时可用：没有持久化就无法记录 AnalysisRun，
// 没有 Read Plane 就无法读取真实集群。
func (a *App) WorkloadDiscoveryAvailable() bool {
	return a != nil && a.Analysis != nil && a.Cluster != nil
}

// New wires the M1-001 infrastructure.
func New(ctx context.Context, opts Options) (*App, error) {
	if opts.Config.ReplayMode() {
		return newReplay(ctx, opts)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.System{}
	}

	app := &App{
		Config: opts.Config,
		Logger: logger,
		Clock:  clk,
		IDs:    idgen.New(clk),
		AgentDiagnostic: func() string {
			if opts.Config.Agent.Enabled {
				return "INITIALIZING"
			}
			return "AGENT_DISABLED"
		}(),
		// 允许调用方注入已构造的 Read Plane（测试用 fake reader）。
		Cluster: opts.ClusterReader,
	}

	// 后台健康探测周期：<=0 使用默认值；显式负数表示不启动后台探测。
	switch {
	case opts.HealthProbeInterval < 0:
		app.healthInterval = 0
	case opts.HealthProbeInterval == 0:
		app.healthInterval = DefaultHealthProbeInterval
	default:
		app.healthInterval = opts.HealthProbeInterval
	}

	// Any failure below must release whatever was already opened, so a failed
	// startup never leaves a database handle or file lock behind.
	ok := false
	defer func() {
		if !ok {
			if closeErr := app.Close(); closeErr != nil {
				logger.Warn("failed to release partially initialized resources", "error", closeErr)
			}
		}
	}()

	// ---------------------------------------------------------------------
	// Source health registry
	//
	// Every source the platform depends on is registered up front in the UNKNOWN
	// state, because "not yet probed" is not "healthy" and must never be read as
	// "no risk" (03 §3).
	// ---------------------------------------------------------------------
	app.SourceHealth = sourcehealth.NewRegistry(clk)
	for _, source := range []string{
		sourcehealth.SourceKubernetesAPI,
		sourcehealth.SourceKubeGuard,
		sourcehealth.SourceTrivy,
		sourcehealth.SourceCosign,
		sourcehealth.SourceKubeBench,
		sourcehealth.SourceHubble,
		sourcehealth.SourceAudit,
		sourcehealth.SourceFalco,
		sourcehealth.SourceTetragon,
		sourcehealth.SourceLLMProvider,
	} {
		if err := app.SourceHealth.Register(source); err != nil {
			return nil, fmt.Errorf("bootstrap: register source health for %s: %w", source, err)
		}
	}

	// ---------------------------------------------------------------------
	// Evidence filesystem store (raw artifacts; SQLite stores only metadata)
	// ---------------------------------------------------------------------
	evidenceStore, err := evidence.New(evidence.Options{
		Root:     opts.Config.Storage.EvidenceDir,
		MaxBytes: opts.Config.EvidenceStore.MaxBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("bootstrap: initialize evidence store: %w", err)
	}
	app.Evidence = evidenceStore

	// ---------------------------------------------------------------------
	// SQLite metadata store
	// ---------------------------------------------------------------------
	if err := app.initPersistence(ctx, opts); err != nil {
		return nil, err
	}
	if err := app.initResponse(); err != nil {
		if opts.Strict {
			return nil, err
		}
		logger.Warn("operator response plane unavailable; write actions remain fail-closed")
	}
	if app.Config.Q1.Configured() {
		if err := app.initTrivyAdapter(); err != nil {
			logger.Warn("Trivy database maintenance unavailable", "diagnostic", "TRIVY_UNAVAILABLE")
		}
	}

	// ---------------------------------------------------------------------
	// Kubernetes read plane
	// ---------------------------------------------------------------------
	if err := app.initReadPlane(); err != nil {
		if opts.Strict {
			return nil, err
		}
		// Degraded startup: the platform runs, live analysis is disabled, and the
		// read plane is honestly reported as unavailable rather than clean.
		logger.Warn("kubernetes read plane unavailable; live analysis disabled", "reason", err)
		_ = app.SourceHealth.MarkUnavailable(sourcehealth.SourceKubernetesAPI, err)
	}

	// ---------------------------------------------------------------------
	// M1-002 Workload foundation + AnalysisService
	//
	// 只有 Read Plane 与持久化都就绪时才装配：
	//   - 没有 Read Plane  → 无法读取真实 Workload；
	//   - 没有持久化      → 无法记录 AnalysisRun。
	// 任一缺失时 Analysis 保持 nil，HTTP 层会如实返回 503，而不是假装可用。
	// ---------------------------------------------------------------------
	if err := app.initAnalysis(ctx); err != nil {
		if opts.Strict {
			return nil, err
		}
		logger.Warn("analysis service unavailable; analysis endpoints disabled", "reason", err)
	}
	if err := app.initAgent(); err != nil {
		// Agent provider failure is isolated from deterministic analysis.
		diagnostic := agentInitDiagnostic(err)
		app.AgentDiagnostic = diagnostic.Code
		logger.Warn("read-only Agent unavailable; analysis services remain enabled",
			"component", "agent", "code", diagnostic.Code, "reason", diagnostic.Reason)
	} else if app.Config.Agent.Enabled {
		app.AgentDiagnostic = "AVAILABLE"
	}
	app.startTrivyDatabaseMaintenance(ctx)

	ok = true
	return app, nil
}

// initAnalysis 装配 Workload Discovery / OwnerResolver / Collector / AnalysisService。
func (a *App) initAgent() error {
	if a == nil || !a.Config.Agent.Enabled {
		return nil
	}
	if err := a.Config.Agent.Validate(); err != nil {
		return &agentInitError{code: "AGENT_CONFIG_INVALID", reason: "agent configuration failed validation"}
	}
	if a.Config.Agent.LocalDemoMode && !config.IsLoopbackListenHost(a.Config.Server.Host) {
		return &agentInitError{code: "AGENT_LOCAL_DEMO_REQUIRES_LOOPBACK", reason: "local demo mode requires a loopback server bind address"}
	}
	if a.Analysis == nil || a.SQLite == nil {
		return &agentInitError{code: "AGENT_DEPENDENCY_UNAVAILABLE", reason: "analysis or persistence dependency is unavailable"}
	}
	providerKey := ""
	if !a.Config.Agent.LocalDemoMode && strings.TrimSpace(a.Config.Agent.ProviderAPIKeyEnv) != "" {
		providerKey = os.Getenv(a.Config.Agent.ProviderAPIKeyEnv)
	}
	apiToken := ""
	if !a.Config.Agent.LocalDemoMode {
		apiToken = os.Getenv(a.Config.Agent.APIBearerTokenEnv)
		if strings.TrimSpace(apiToken) == "" || len(apiToken) < 32 {
			return &agentInitError{code: "AGENT_CREDENTIAL_MISSING", reason: "Agent API bearer credential must be configured"}
		}
		if strings.TrimSpace(providerKey) != "" && providerKey == apiToken {
			return &agentInitError{code: "AGENT_CREDENTIALS_NOT_INDEPENDENT", reason: "provider and Agent credentials must be different"}
		}
	}
	provider, err := llmadapter.New(llmadapter.Config{
		BaseURL:        a.Config.Agent.ProviderURL,
		Model:          a.Config.Agent.ProviderModel,
		APIKey:         providerKey,
		AllowedDomains: append([]string(nil), a.Config.Agent.ProviderAllowedDomains...),
		Timeout:        time.Duration(a.Config.Agent.RequestTimeoutSeconds) * time.Second,
	})
	if err != nil {
		return &agentInitError{code: "AGENT_PROVIDER_INVALID", reason: "provider configuration failed validation"}
	}
	service, err := agent.NewService(a.Analysis, provider, a.SQLite.AgentRuns(), agent.Limits{
		Timeout:              time.Duration(a.Config.Agent.RequestTimeoutSeconds) * time.Second,
		MaxSteps:             a.Config.Agent.MaxSteps,
		MaxToolCalls:         a.Config.Agent.MaxToolCalls,
		MaxContextBytes:      a.Config.Agent.MaxContextBytes,
		MaxInputTokens:       a.Config.Agent.MaxInputTokens,
		MaxOutputTokens:      a.Config.Agent.MaxOutputTokens,
		MaxTotalTokens:       a.Config.Agent.MaxTotalTokens,
		MaxCostMicros:        a.Config.Agent.MaxCostMicros,
		InputCostPerMillion:  a.Config.Agent.InputCostPerMillionMicros,
		OutputCostPerMillion: a.Config.Agent.OutputCostPerMillionMicros,
	})
	if err != nil {
		return &agentInitError{code: "AGENT_INIT_FAILED", reason: "read-only Agent service could not be initialized"}
	}
	a.Agent = service
	a.AgentBearerToken = apiToken
	return nil
}

type agentInitError struct {
	code   string
	reason string
}

func (e *agentInitError) Error() string { return e.code + ": " + e.reason }

type agentDiagnostic struct {
	Code   string
	Reason string
}

func agentInitDiagnostic(err error) agentDiagnostic {
	var initErr *agentInitError
	if errors.As(err, &initErr) && initErr != nil {
		return agentDiagnostic{Code: initErr.code, Reason: initErr.reason}
	}
	return agentDiagnostic{Code: "AGENT_INIT_FAILED", Reason: "read-only Agent service could not be initialized"}
}

// initResponse wires the operator-controlled response gateway. The gateway is
// deliberately created even when mutation is disabled so preview/status
// queries can remain explicit; the Executor and operator token are only
// installed after every independent Write Plane prerequisite is present.
func (a *App) initResponse() error {
	if a == nil || a.SQLite == nil {
		return errors.New("response dependencies are unavailable")
	}
	lease := time.Duration(a.Config.Response.LeaseDurationSeconds) * time.Second
	if lease <= 0 {
		lease = 5 * time.Minute
	}
	gateway := &response.Gateway{
		Repo: a.SQLite.ResponseActions(),
		Now:  a.now,
		Policy: responsepolicy.Options{
			WriteEnabled:     a.Config.Response.Enabled && a.Config.Cluster.WriteEnabled,
			DelegatedEnabled: a.Config.Response.DelegatedEnabled,
			AllowedCluster:   a.Config.Cluster.WriteClusterIdentity,
			AllowedNamespace: a.Config.Cluster.WriteAllowedNamespace,
			AllowedName:      a.Config.Cluster.WriteAllowedDeploymentName,
			AllowedUID:       a.Config.Cluster.WriteAllowedDeploymentUID,
			LeaseDuration:    lease,
		},
	}
	a.Response = gateway
	if !a.Config.Response.Enabled || !a.Config.Cluster.WriteEnabled {
		return nil
	}
	token := strings.TrimSpace(os.Getenv(a.Config.Response.OperatorTokenEnv))
	if len(token) < 32 {
		return errors.New("operator credentials are unavailable")
	}
	if a.Config.Agent.Enabled && !a.Config.Agent.LocalDemoMode && strings.TrimSpace(os.Getenv(a.Config.Agent.APIBearerTokenEnv)) == token {
		return errors.New("operator and Agent credentials are not independent")
	}
	writer, err := responseexecutor.New(responseexecutor.Options{
		KubeconfigPath: a.Config.Cluster.WriteKubeconfigPath,
		// The Write Plane is independently credentialed and may select a
		// different kubeconfig context from the read-only analysis plane.
		Context:         a.Config.Cluster.WriteContext,
		ClusterIdentity: a.Config.Cluster.WriteClusterIdentity,
		ClusterServer:   a.Config.Cluster.WriteClusterServer,
		Timeout:         10 * time.Second,
	})
	if err != nil {
		return err
	}
	ex := &responseexecutor.Executor{Repo: gateway.Repo, Writer: writer, Now: a.now}
	gateway.Executor = ex
	gateway.Verifier = ex
	gateway.Previewer = ex
	a.OperatorBearerToken = token
	return nil
}

func (a *App) initAnalysis(_ context.Context) error {
	if a.Cluster == nil {
		return errors.New("bootstrap: analysis requires the kubernetes read plane")
	}
	if a.SQLite == nil || a.Repos == nil {
		return errors.New("bootstrap: analysis requires the sqlite metadata store")
	}

	// Discovery 只需要只读能力。
	discovery, err := workload.NewDiscoveryService(a.Cluster)
	if err != nil {
		return fmt.Errorf("bootstrap: init workload discovery: %w", err)
	}
	a.Discovery = discovery

	// PodOwnerCache 只用于归属解析，不做安全真值（03 §16）。
	ownerResolver, err := workload.NewOwnerResolver(a.Cluster, workload.NewPodOwnerCache(a.Clock, 0, 0))
	if err != nil {
		return fmt.Errorf("bootstrap: init owner resolver: %w", err)
	}
	a.OwnerResolver = ownerResolver

	collector, err := workloadcontext.NewCollector(workloadcontext.Options{
		Reader:   a.Cluster,
		Resolver: ownerResolver,
		Clock:    a.Clock,
	})
	if err != nil {
		return fmt.Errorf("bootstrap: init context collector: %w", err)
	}
	a.Collector = collector

	basisChecker, err := freshness.NewBasisChecker(a.Cluster, a.Clock)
	if err != nil {
		return fmt.Errorf("bootstrap: init basis checker: %w", err)
	}

	a.Contexts = a.SQLite.WorkloadContexts()
	a.Profiles = a.SQLite.WorkloadProfiles()
	q2Scanner, q2Results, err := a.initQ2Services()
	if err != nil {
		return err
	}
	q1Scanner, q1Results, err := a.initQ1Services()
	if err != nil {
		return err
	}
	q3Scanner, q3Results, err := a.initQ3Services()
	if err != nil {
		return err
	}
	q4Incidents, err := q4incident.NewService(a.SQLite.RuntimeEvents(), a.SQLite.RuntimeIncidents(), q4incident.DefaultLookback, a.IDs)
	if err != nil {
		return fmt.Errorf("bootstrap: init Q4 incident service: %w", err)
	}
	q5Engine := risk.NewEngine()

	service, err := analysis.NewService(analysis.Options{
		Discovery:    discovery,
		Collector:    collector,
		BasisBuilder: freshness.NewBuilder(a.Clock),
		BasisChecker: basisChecker,
		Runs:         a.Repos.AnalysisRuns,
		Contexts:     a.Contexts,
		Profiles:     a.Profiles,
		Q2ProfileReader: q2ProfileReaderAdapter{
			evidence: a.Repos.Evidence,
			findings: a.Repos.Findings,
		},
		Q1ProfileReader:   q1ProfileReaderAdapter{evidence: a.Repos.Evidence, findings: a.Repos.Findings},
		Q3ProfileReader:   q3ProfileReaderAdapter{evidence: a.Repos.Evidence, findings: a.Repos.Findings, raw: a.Evidence},
		Q2Scanner:         q2Scanner,
		Q2Results:         q2Results,
		Q1Scanner:         q1Scanner,
		Q1Results:         q1Results,
		Q3Scanner:         q3Scanner,
		Q3Results:         q3Results,
		Q4Incidents:       q4Incidents,
		Q5Engine:          &q5Engine,
		Q5RuntimeEvidence: a.Repos.Evidence,
		Q5Finalizer:       a.SQLite.Q5Finalizer(),
		SourceHealth:      a.SourceHealth,
		IDs:               a.IDs,
		Clock:             a.Clock,
		Logger:            a.Logger,
	})
	if err != nil {
		return fmt.Errorf("bootstrap: init analysis service: %w", err)
	}
	a.Analysis = service

	// 启动 reconciliation：上一次进程异常退出留下的 RUNNING 运行必须收尾，
	// 否则 UI 会永远显示“分析中”（05 §5.1）。
	reconciled, err := service.Reconcile(context.Background())
	if err != nil {
		return fmt.Errorf("bootstrap: reconcile interrupted runs: %w", err)
	}
	if reconciled > 0 {
		a.Logger.Warn("reconciled interrupted analysis runs", "count", reconciled)
	}
	return nil
}

func (a *App) initQ3Services() (analysis.LiveQ3Scanner, analysis.Q3ResultProcessor, error) {
	mapper := q3module.ResultMapper{IDs: a.IDs, Clock: a.Clock}
	results := q3module.ResultService{Mapper: mapper, Raw: a.Evidence, Writer: a.SQLite}
	networkResults := q3module.NetworkResultService{Mapper: q3module.NetworkResultMapper{IDs: a.IDs, Clock: a.Clock}, Raw: a.Evidence, Writer: a.SQLite}
	reader, ok := a.Cluster.(cluster.RBACReader)
	if !ok {
		return unavailableLiveQ3Scanner{code: "RBAC_READ_UNAVAILABLE"}, q3ResultProcessorAdapter{service: results}, nil
	}
	networkReader, _ := a.Cluster.(cluster.NetworkReader)
	hubbleOptions := q3module.HubbleOptions{Enabled: a.Config.Hubble.Enabled, Window: time.Duration(a.Config.Hubble.WindowSeconds) * time.Second, Timeout: time.Duration(a.Config.Hubble.TimeoutSeconds) * time.Second, MaxFlows: a.Config.Hubble.MaxFlows, Clock: a.Clock}
	networkAnalyzer := q3module.NetworkAnalyzer{Reader: networkReader, HubbleOwners: a.OwnerResolver, Hubble: hubbleOptions, Logger: a.Logger}
	return q3ScannerAdapter{analyzer: q3module.Analyzer{Reader: reader}, networkAnalyzer: networkAnalyzer, clock: a.Clock}, q3ResultProcessorAdapter{service: results, networkService: networkResults}, nil
}

type unavailableLiveQ3Scanner struct{ code string }

func (s unavailableLiveQ3Scanner) ScanQ3(context.Context, analysis.Q3ScanRequest) analysis.Q3ScanOutcome {
	return analysis.Q3ScanOutcome{Failure: &analysis.Q3ScanFailure{Code: s.code}}
}

type q3ScannerAdapter struct {
	analyzer        q3module.Analyzer
	networkAnalyzer q3module.NetworkAnalyzer
	clock           clock.Clock
}

type q3ScanHandle struct {
	RBAC               q3module.Outcome
	Network            *q3module.NetworkOutcome
	NetworkFailureCode string
}

func (a q3ScannerAdapter) ScanQ3(ctx context.Context, request analysis.Q3ScanRequest) analysis.Q3ScanOutcome {
	if request.Basis.WorkloadUID == "" || request.Basis.WorkloadUID != request.Ref.UID || request.Basis.WorkloadGeneration == 0 || request.Basis.WorkloadResourceVersion == "" {
		return analysis.Q3ScanOutcome{Failure: &analysis.Q3ScanFailure{Code: "WORKLOAD_BASIS_MISMATCH"}}
	}
	outcome, err := a.analyzer.Analyze(ctx, request.Ref, request.ServiceAccountName)
	if err != nil {
		code := "RBAC_ANALYSIS_FAILED"
		if errors.Is(err, q3module.ErrReadFailed) {
			code = "RBAC_READ_FAILED"
		}
		if ctx != nil && ctx.Err() != nil {
			code = "CONTEXT_CANCELLED"
		}
		return analysis.Q3ScanOutcome{Failure: &analysis.Q3ScanFailure{Code: code}}
	}
	if ctx == nil || ctx.Err() != nil {
		code := "CONTEXT_CANCELLED"
		return analysis.Q3ScanOutcome{Failure: &analysis.Q3ScanFailure{Code: code}}
	}
	network, networkErr := a.networkAnalyzer.Analyze(ctx, q3module.NetworkRequest{Ref: request.Ref, Basis: request.Basis, RBAC: &outcome, CollectHubble: a.networkAnalyzer.Hubble.Enabled})
	if networkErr != nil {
		code := "NETWORK_ANALYSIS_FAILED"
		if errors.Is(networkErr, q3module.ErrNetworkBasisMismatch) {
			code = "NETWORK_BASIS_MISMATCH"
		}
		if ctx != nil && ctx.Err() != nil {
			code = "CONTEXT_CANCELLED"
		}
		sa := outcome.ServiceAccountVersion
		return analysis.Q3ScanOutcome{ResultHandle: q3ScanHandle{RBAC: outcome, NetworkFailureCode: code}, ServiceAccountBasis: &sa, RBACBasis: append([]domain.ResourceVersion(nil), outcome.RBACVersions...), Failure: &analysis.Q3ScanFailure{Code: code}}
	}
	sa := outcome.ServiceAccountVersion
	return analysis.Q3ScanOutcome{ResultHandle: q3ScanHandle{RBAC: outcome, Network: &network}, ServiceAccountBasis: &sa,
		RBACBasis:          append([]domain.ResourceVersion(nil), outcome.RBACVersions...),
		NetworkPolicyBasis: append([]domain.ResourceVersion(nil), network.NetworkPolicies...), ServiceBasis: append([]domain.ResourceVersion(nil), network.Services...),
		EndpointSliceBasis: append([]domain.ResourceVersion(nil), network.EndpointSlices...), NamespaceBasis: append([]domain.ResourceVersion(nil), network.Namespaces...),
	}
}

// CheckQ3Freshness repeats the read-only identity calculation after persistence
// and compares the observed UID/resourceVersion set. A changed dependency makes
// the stored result historical; a failed re-read stays UNKNOWN.
func (a q3ScannerAdapter) CheckQ3Freshness(ctx context.Context, request analysis.Q3ScanRequest, previous analysis.Q3ScanOutcome) domain.FreshnessAssessment {
	now := time.Now().UTC()
	if a.clock != nil {
		now = a.clock.Now().UTC()
	}
	unknown := domain.FreshnessAssessment{State: domain.FreshnessUnknown, Detail: "current Q3 RBAC/network state is unavailable", EvaluatedAt: now}
	prior, ok := previous.ResultHandle.(q3ScanHandle)
	if !ok || prior.Network == nil || ctx == nil || ctx.Err() != nil {
		return unknown
	}
	current, err := a.analyzer.Analyze(ctx, request.Ref, request.ServiceAccountName)
	if errors.Is(err, q3module.ErrServiceAccountNotFound) {
		return domain.FreshnessAssessment{State: domain.FreshnessStale, Reasons: []domain.FreshnessReason{domain.FreshnessReasonResourceChanged}, Detail: "Q3 ServiceAccount was removed during analysis", EvaluatedAt: now}
	}
	if err != nil {
		return unknown
	}
	if !q3module.SameReadBasis(prior.RBAC, current) {
		return domain.FreshnessAssessment{State: domain.FreshnessStale, Reasons: []domain.FreshnessReason{domain.FreshnessReasonResourceChanged}, Detail: "Q3 ServiceAccount or RBAC resources changed during analysis", EvaluatedAt: now}
	}
	currentNetwork, networkErr := a.networkAnalyzer.Analyze(ctx, q3module.NetworkRequest{Ref: request.Ref, Basis: request.Basis, RBAC: &current})
	if networkErr != nil {
		return unknown
	}
	if !q3module.SameNetworkReadCoverage(*prior.Network, currentNetwork) {
		return unknown
	}
	if !q3module.SameNetworkReadBasis(*prior.Network, currentNetwork) {
		return domain.FreshnessAssessment{State: domain.FreshnessStale, Reasons: []domain.FreshnessReason{domain.FreshnessReasonResourceChanged}, Detail: "Q3 network resource versions changed during analysis", EvaluatedAt: now}
	}
	return domain.FreshnessAssessment{State: domain.FreshnessFresh, EvaluatedAt: now}
}

type q3ResultProcessorAdapter struct {
	service        q3module.ResultService
	networkService q3module.NetworkResultService
}

func (a q3ResultProcessorAdapter) ProcessQ3(ctx context.Context, run domain.AnalysisRun, outcome analysis.Q3ScanOutcome) (analysis.Q3PersistedResult, error) {
	if ctx == nil || ctx.Err() != nil {
		return analysis.Q3PersistedResult{}, analysis.NewQ3ProcessingError("CONTEXT_CANCELLED", nil)
	}
	result, ok := outcome.ResultHandle.(q3ScanHandle)
	if !ok {
		return analysis.Q3PersistedResult{}, analysis.NewQ3ProcessingError("INVALID_RESULT_HANDLE", nil)
	}
	persisted, err := a.service.Process(ctx, run, result.RBAC)
	if err != nil {
		code := "RESULT_PROCESSING_FAILED"
		if errors.Is(err, q3module.ErrDuplicateResult) {
			code = "ANALYSIS_RUN_RESULT_CONFLICT"
		}
		if errors.Is(err, q3module.ErrPersistence) {
			code = "PERSISTENCE_FAILED"
		}
		if errors.Is(err, q3module.ErrInvalidResult) {
			code = "INVALID_RESULT"
		}
		return analysis.Q3PersistedResult{Evidence: persisted.Evidence, Findings: persisted.Findings, MetadataPersisted: persisted.MetadataPersisted, CompleteCoverage: false}, analysis.NewQ3ProcessingError(code, err)
	}
	combined := analysis.Q3PersistedResult{Evidence: persisted.Evidence, Findings: append([]domain.Finding(nil), persisted.Findings...), MetadataPersisted: persisted.MetadataPersisted, CompleteCoverage: false}
	riskContext := risk.Q3Context{
		RBACEvidenceID:          persisted.Evidence.EvidenceID,
		ServiceAccountName:      result.RBAC.ServiceAccount.Name,
		ServiceAccountNamespace: result.RBAC.ServiceAccount.Namespace,
		ServiceAccountAutomount: cloneBool(result.RBAC.ServiceAccount.AutomountServiceAccountToken),
		RBACCompleteCoverage:    persisted.CompleteCoverage,
	}
	for _, permission := range result.RBAC.Permissions {
		riskContext.Permissions = append(riskContext.Permissions, risk.Permission{
			APIGroups: append([]string(nil), permission.APIGroups...), Resources: append([]string(nil), permission.Resources...),
			Verbs: append([]string(nil), permission.Verbs...), ResourceNames: append([]string(nil), permission.ResourceNames...),
			NonResourceURLs: append([]string(nil), permission.NonResourceURLs...), BindingKind: permission.BindingKind,
			Binding: permission.Binding, Role: permission.Role, Namespace: permission.Namespace,
		})
	}
	combined.RiskContext = riskContext
	if result.NetworkFailureCode != "" || result.Network == nil {
		code := result.NetworkFailureCode
		if code == "" {
			code = "NETWORK_RESULT_UNAVAILABLE"
		}
		return combined, analysis.NewQ3ProcessingError(code, nil)
	}
	result.Network.RBACEvidenceID = persisted.Evidence.EvidenceID
	networkPersisted, networkErr := a.networkService.Process(ctx, run, *result.Network)
	combined.CompleteCoverage = persisted.CompleteCoverage && networkPersisted.CompleteCoverage
	combined.RiskContext.CompleteCoverage = combined.CompleteCoverage
	combined.RiskContext.NetworkCompleteCoverage = networkPersisted.CompleteCoverage
	combined.RiskContext.NetworkEvidenceID = networkPersisted.Evidence.EvidenceID
	for _, service := range result.Network.ServiceAssessments {
		combined.RiskContext.Services = append(combined.RiskContext.Services, risk.NetworkService{
			ServiceName: service.ServiceName, ExposureClass: service.ExposureClass,
			EndpointCount: service.EndpointCount, IngressState: string(service.IngressState),
		})
	}
	if networkPersisted.MetadataPersisted {
		combined.AdditionalEvidence = []domain.Evidence{networkPersisted.Evidence}
		if networkPersisted.HubbleEvidence != nil {
			combined.OutputOnlyEvidence = append(combined.OutputOnlyEvidence, *networkPersisted.HubbleEvidence)
		}
		combined.Findings = append(combined.Findings, networkPersisted.Findings...)
	}
	if networkErr != nil {
		code := "NETWORK_RESULT_PROCESSING_FAILED"
		if errors.Is(networkErr, q3module.ErrNetworkDuplicateResult) {
			code = "ANALYSIS_RUN_NETWORK_RESULT_CONFLICT"
		}
		if errors.Is(networkErr, q3module.ErrPersistence) {
			code = "PERSISTENCE_FAILED"
		}
		if errors.Is(networkErr, q3module.ErrInvalidNetworkResult) {
			code = "INVALID_NETWORK_RESULT"
		}
		return combined, analysis.NewQ3ProcessingError(code, networkErr)
	}
	return combined, nil
}

func cloneBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

// initQ2Services optionally wires the existing KubeGuard adapter and Q2
// services into the AnalysisRun worker. Missing or unusable scanner setup is
// represented as a per-run safe failure when Q2 was explicitly configured;
// it never makes Q2 appear successful or prevents the frozen M1 service from
// starting.
func (a *App) initQ2Services() (analysis.LiveQ2Scanner, analysis.Q2ResultProcessor, error) {
	if !a.Config.Q2.Configured() {
		return nil, nil, nil
	}

	mapper, err := q2module.NewResultMapper(a.IDs, a.Clock)
	if err != nil {
		return nil, nil, fmt.Errorf("bootstrap: initialize Q2 result mapper: %w", err)
	}
	results, err := q2module.NewResultService(mapper, a.Evidence, a.SQLite)
	if err != nil {
		return nil, nil, fmt.Errorf("bootstrap: initialize Q2 result service: %w", err)
	}

	var scanner analysis.LiveQ2Scanner
	reader, ok := a.Cluster.(q2module.DeploymentReader)
	if !ok {
		scanner = unavailableLiveQ2Scanner{stage: q2module.FailureStageRead, code: "DEPLOYMENT_READ_UNAVAILABLE"}
	} else if err := os.MkdirAll(a.Config.Q2.SnapshotDir, 0o700); err != nil {
		scanner = unavailableLiveQ2Scanner{stage: q2module.FailureStageSnapshot, code: "SNAPSHOT_ROOT_UNAVAILABLE"}
	} else if adapter, adapterErr := kubeguard.New(kubeguard.Config{
		PythonExecutable: a.Config.Q2.PythonExecutable,
		EngineDir:        a.Config.Q2.EngineDir,
		AllowedRoot:      a.Config.Q2.SnapshotDir,
	}); adapterErr != nil {
		scanner = unavailableLiveQ2Scanner{stage: q2module.FailureStageScanner, code: "SCANNER_UNAVAILABLE"}
	} else if live, liveErr := q2module.NewLiveScanService(reader, q2module.NewManifestNormalizer(), adapter, a.Config.Q2.SnapshotDir); liveErr != nil {
		scanner = unavailableLiveQ2Scanner{stage: q2module.FailureStageSnapshot, code: "SNAPSHOT_ROOT_UNAVAILABLE"}
	} else {
		scanner = liveQ2ScannerAdapter{service: live}
	}
	return scanner, q2ResultProcessorAdapter{service: results}, nil
}

func (a *App) initQ1Services() (analysis.LiveQ1Scanner, analysis.Q1ResultProcessor, error) {
	if !a.Config.Q1.Configured() {
		return nil, nil, nil
	}
	mapper, err := q1module.NewResultMapper(a.IDs)
	if err != nil {
		return nil, nil, fmt.Errorf("bootstrap: initialize Q1 result mapper: %w", err)
	}
	results, err := q1module.NewResultService(mapper, a.Evidence, a.SQLite)
	if err != nil {
		return nil, nil, fmt.Errorf("bootstrap: initialize Q1 result service: %w", err)
	}
	if err := a.initTrivyAdapter(); err != nil {
		return nil, nil, fmt.Errorf("bootstrap: initialize Trivy adapter: %w", err)
	}
	policy := q1module.TrustPolicy{
		PublicKeyPath: a.Config.Q1.CosignPublicKeyPath, CertificateIdentity: a.Config.Q1.CertificateIdentity,
		OIDCIssuer: a.Config.Q1.OIDCIssuer, CosignRepository: a.Config.Q1.CosignRepository,
		TrustedImageRepositories: append([]string(nil), a.Config.Q1.CosignTrustedImageRepositories...),
	}
	var verifier q1module.SignatureVerifier
	if policy.Configured() && strings.TrimSpace(a.Config.Q1.CosignExecutable) != "" {
		verifier, _ = cosignadapter.New(cosignadapter.Config{Executable: a.Config.Q1.CosignExecutable, Policy: policy})
	}
	return q1ScannerAdapter{analyzer: q1module.NewAnalyzer(a.trivyAdapter, verifier, policy)}, q1ResultProcessorAdapter{service: results}, nil
}

func (a *App) initTrivyAdapter() error {
	if a.trivyAdapter != nil {
		return nil
	}
	scanner, err := trivyadapter.New(trivyadapter.Config{
		Executable: a.Config.Q1.TrivyExecutable, CacheDir: a.Config.Q1.TrivyCacheDir,
		DBRepositories: a.Config.Q1.TrivyDBRepositories,
	})
	if err != nil {
		return err
	}
	a.trivyAdapter = scanner
	return nil
}

func (a *App) startTrivyDatabaseMaintenance(parent context.Context) {
	if a == nil || a.trivyAdapter == nil || parent == nil {
		return
	}
	intervalSeconds := a.Config.Q1.TrivyDBCheckIntervalSeconds
	if intervalSeconds <= 0 {
		intervalSeconds = config.DefaultTrivyDBCheckIntervalSeconds
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	a.trivyMaintenanceMu.Lock()
	if a.trivyMaintenanceDone != nil {
		a.trivyMaintenanceMu.Unlock()
		cancel()
		return
	}
	a.trivyMaintenanceCancel = cancel
	a.trivyMaintenanceDone = done
	a.trivyMaintenanceMu.Unlock()

	go func() {
		defer close(done)
		a.trivyAdapter.RunMaintenanceLoop(ctx, time.Duration(intervalSeconds)*time.Second, func(err error) {
			snapshot := a.trivyAdapter.Snapshot()
			if err != nil {
				a.Logger.Warn("Trivy vulnerability database is not ready", "diagnostic", snapshot.DiagnosticCode)
				return
			}
			a.Logger.Info("Trivy vulnerability database is ready", "database_version", snapshot.DatabaseVersion)
		})
	}()
}

func (a *App) stopTrivyDatabaseMaintenance() {
	if a == nil {
		return
	}
	a.trivyMaintenanceMu.Lock()
	cancel, done := a.trivyMaintenanceCancel, a.trivyMaintenanceDone
	a.trivyMaintenanceCancel = nil
	a.trivyMaintenanceDone = nil
	a.trivyMaintenanceMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

type q1ScannerAdapter struct{ analyzer *q1module.Analyzer }

func (a q1ScannerAdapter) Scan(ctx context.Context, request analysis.Q1ScanRequest) q1module.Outcome {
	return a.analyzer.Analyze(ctx, q1module.Request{Run: request.Run, Context: request.Context})
}

type q1ResultProcessorAdapter struct{ service *q1module.ResultService }

func (a q1ResultProcessorAdapter) Process(ctx context.Context, run domain.AnalysisRun, outcome q1module.Outcome) (analysis.Q1PersistedResult, error) {
	persisted, err := a.service.Process(ctx, run, outcome)
	return analysis.Q1PersistedResult{Evidence: persisted.Evidence, Findings: persisted.Findings, Artifact: persisted.Artifact, Outcome: persisted.Outcome, MetadataPersisted: persisted.MetadataPersisted, CompleteCoverage: persisted.CompleteCoverage}, err
}

type unavailableLiveQ2Scanner struct {
	stage q2module.ScanFailureStage
	code  string
}

func (s unavailableLiveQ2Scanner) Scan(context.Context, analysis.Q2ScanRequest) analysis.Q2ScanOutcome {
	return analysis.Q2ScanOutcome{Failure: &analysis.Q2ScanFailure{Stage: string(s.stage), Code: s.code}}
}

type liveQ2ScannerAdapter struct {
	service *q2module.LiveScanService
}

func (a liveQ2ScannerAdapter) Scan(ctx context.Context, request analysis.Q2ScanRequest) analysis.Q2ScanOutcome {
	outcome := a.service.Scan(ctx, q2module.LiveScanRequest{Ref: request.Ref, Basis: request.Basis})
	adapted := analysis.Q2ScanOutcome{}
	if outcome.Result != nil {
		adapted.ScannerStatus = string(outcome.Result.Status)
		adapted.ResultHandle = outcome
	}
	if outcome.Failure != nil {
		adapted.Failure = &analysis.Q2ScanFailure{Stage: string(outcome.Failure.Stage), Code: outcome.Failure.Code}
	}
	return adapted
}

type q2ResultProcessorAdapter struct {
	service *q2module.ResultService
}

func (a q2ResultProcessorAdapter) Process(ctx context.Context, run domain.AnalysisRun, outcome analysis.Q2ScanOutcome) (analysis.Q2PersistedResult, error) {
	adapted, ok := outcome.ResultHandle.(q2module.LiveScanOutcome)
	if !ok {
		return analysis.Q2PersistedResult{}, analysis.NewQ2ProcessingError("INVALID_SCANNER_RESULT_HANDLE", nil)
	}
	persisted, err := a.service.Process(ctx, run, adapted)
	if errors.Is(err, q2module.ErrUnknownSeverity) {
		err = analysis.NewQ2ProcessingError("UNKNOWN_SEVERITY", err)
	} else {
		var persistenceErr *q2module.ResultPersistenceError
		if errors.As(err, &persistenceErr) {
			err = analysis.NewQ2ProcessingError(persistenceErr.Code, err)
		}
	}
	return analysis.Q2PersistedResult{
		Evidence: persisted.Evidence, Findings: persisted.Findings,
		ScannerStatus: string(persisted.ScannerStatus), CompleteCoverage: persisted.CompleteCoverage,
		MetadataPersisted: persisted.MetadataPersisted,
	}, err
}

// initPersistence opens SQLite and applies migrations.
func (a *App) initPersistence(ctx context.Context, opts Options) error {
	store, err := sqlite.Open(ctx, sqlite.Options{Path: opts.Config.Storage.SQLitePath})
	if err != nil {
		if opts.Strict {
			return fmt.Errorf("bootstrap: initialize sqlite store: %w", err)
		}
		a.Logger.Warn("sqlite metadata store unavailable; persistence disabled", "reason", err)
		return nil
	}

	repos := store.Repositories()
	a.SQLite = store
	a.Repos = &repos
	return nil
}

// initReadPlane constructs the Kubernetes read-plane reader when configured.
//
// 如果调用方已经注入 ClusterReader（测试或未来的 in-cluster 装配），
// 则直接采用它，不基于 kubeconfig 再构造一份。
func (a *App) initReadPlane() error {
	if a.Cluster != nil {
		if a.SourceHealth != nil {
			_ = a.SourceHealth.Register(a.Cluster.Cluster())
		}
		return nil
	}

	cfg := a.Config.Cluster
	if !cfg.ReadPlaneConfigured() {
		return fmt.Errorf("%w: cluster.read_kubeconfig_path is empty", cluster.ErrNotConfigured)
	}

	reader, err := k8sadapter.Open(k8sadapter.Options{
		KubeconfigPath: cfg.ReadKubeconfigPath,
		Context:        cfg.Context,
	})
	if err != nil {
		return err
	}
	a.Cluster = reader

	if err := a.SourceHealth.Register(reader.Cluster()); err != nil {
		// A dynamic cluster name is registered on top of the static list so the
		// registry always has an entry for the configured cluster.
		a.Logger.Debug("cluster source already registered", "cluster", reader.Cluster())
	}
	return nil
}

// ProbeReadPlane 执行一次 Read Plane 探测，并把结果写入 SourceHealth 与缓存的 health 状态。
//
// 它同时返回探测详情（供启动日志使用）。运行期请优先使用 StartHealthProbe，
// 以免 GET /health 阻塞在 Kubernetes 调用上。
func (a *App) ProbeReadPlane(ctx context.Context) cluster.ClusterInfo {
	if a == nil || a.Cluster == nil {
		info := cluster.ClusterInfo{
			Status:    cluster.ConnectivityUnknown,
			CheckedAt: a.now(),
			Error:     "read plane is not configured",
		}
		// 未配置时明确记为 UNAVAILABLE：这不是"未知"，而是"没有能力"。
		a.setHealthState(domain.SourceHealthUnavailable, info.CheckedAt)
		return info
	}

	info := a.Cluster.Health(ctx)
	// 只探测一次：把本次结果同时写入 SourceHealth 与缓存的 health 快照。
	a.recordProbe(info)
	return info
}

// Close releases infrastructure resources in reverse startup order.
func (a *App) Close() error {
	if a == nil {
		return nil
	}
	a.stopTrivyDatabaseMaintenance()
	// 先停 worker pool：让正在执行的分析有机会把 AnalysisRun 落为终态，
	// 再关闭数据库句柄。
	if a.Analysis != nil {
		a.Analysis.Close()
		a.Analysis = nil
	}
	var errs []error
	if a.Replay != nil {
		for _, store := range a.Replay.stores[1:] {
			errs = append(errs, store.Close())
		}
		a.Replay = nil
	}
	if a.SQLite != nil {
		if err := a.SQLite.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close sqlite store: %w", err))
		}
		a.SQLite = nil
		a.Repos = nil
		a.Contexts = nil
		a.Profiles = nil
	}
	a.Response = nil
	a.OperatorBearerToken = ""
	return errors.Join(errs...)
}

// now returns the platform clock's current time.
func (a *App) now() time.Time {
	if a == nil || a.Clock == nil {
		return clock.System{}.Now()
	}
	return a.Clock.Now()
}
