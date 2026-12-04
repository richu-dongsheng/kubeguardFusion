// Command server starts the KubeGuard Fusion modular monolith.
//
// Startup order (05 §47):
//
//  1. load configuration
//  2. initialize structured logging
//  3. open SQLite and run migrations
//  4. initialize repositories
//  5. initialize the Kubernetes read plane
//  6. start the HTTP server
//
// Degradation (05 §47): a missing cluster or an unavailable database must not
// prevent the process from starting. Live analysis is then disabled and honestly
// reported as unavailable rather than as "no risk".
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	trivyadapter "github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/trivy"
	httpapi "github.com/richu-dongsheng/kubeguard-fusion/internal/api/http"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/bootstrap"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/config"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/connection"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/cachelock"
)

// defaultConfigPath is used when KUBEGUARD_CONFIG is not set.
//
// configs/local/ is gitignored, so this file is a local development artifact; the
// committed template is configs/app.example.yaml.
const defaultConfigPath = "configs/local/app.yaml"

// configEnvVar lets a local run point at a different configuration file without
// adding a new configuration schema field for it.
const configEnvVar = "KUBEGUARD_CONFIG"

// probeTimeout bounds a single connectivity probe.
const probeTimeout = 5 * time.Second

var releaseVersion = "dev"
var releaseRevision = ""

// healthResponse 是 /health 的响应体。
//
// 语义（TASK-M1-005）：
//
//	/health 表达的是**运行健康**，不是"代码对象构造成功"。
//	read_plane 只有在 Kubernetes API 当前真正可访问时才是 AVAILABLE。
//
// 状态取值复用 canonical SourceHealthState 语义：
//
//	HEALTHY / DEGRADED / UNAVAILABLE / UNKNOWN
//
// 其中 AVAILABLE 是"当前可用"的表达，绝不能由"已配置"推导出来。
type healthResponse struct {
	Status   string `json:"status"`
	Service  string `json:"service"`
	Version  string `json:"version"`
	Revision string `json:"revision,omitempty"`
	Mode     string `json:"mode"`

	// Persistence 报告 SQLite 是否初始化成功。
	Persistence string `json:"persistence"`

	// ReadPlane 报告 Kubernetes API 的**当前运行可用性**。
	ReadPlane string `json:"read_plane"`

	// Analysis 报告分析能力是否可用。
	//
	// M1 的 AnalysisService 完全依赖 Kubernetes Read Plane
	// （Workload Discovery → WorkloadContext 都要求读取集群），
	// 因此 Read Plane 不健康时 Analysis 必须一并降级。
	Analysis string `json:"analysis"`

	// ReadPlaneConfigured 区分"已配置"与"可用"。
	//
	// 它存在的唯一目的是让调用方看清：configured=true 且
	// read_plane != AVAILABLE 意味着凭据/RBAC/网络出了问题，
	// 而不是没有配置集群。
	ReadPlaneConfigured  bool                                      `json:"read_plane_configured"`
	Agent                string                                    `json:"agent"`
	AgentDiagnostic      string                                    `json:"agent_diagnostic"`
	TrivyDatabase        *trivyadapter.DatabaseMaintenanceSnapshot `json:"trivy_db_maintenance,omitempty"`
	Connection           *connection.Selection                     `json:"connection,omitempty"`
	ConnectionManagement bool                                      `json:"connection_management,omitempty"`
	LiveAddress          string                                    `json:"live_address,omitempty"`
	ArchiveAvailable     bool                                      `json:"archive_available,omitempty"`
}

func main() {
	logger := newLogger()
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) == 2 && (os.Args[1] == "--supervise" || os.Args[1] == "--prepare-browser") {
		if err := superviseCommand(ctx, os.Args[1]); err != nil {
			logger.Error("connection supervisor failed", "code", err.Error())
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		logger.Error("unsupported server invocation")
		os.Exit(1)
	}

	cfg, err := loadConfig()
	if err != nil {
		logger.Error("failed to load configuration", "error", err)
		os.Exit(1)
	}

	// 说明：配置文件内部的相对路径（storage.*、cluster.*_kubeconfig_path）
	// 已经由 config.Load 相对**配置文件所在目录**解析为绝对路径。
	// 这里再调用一次 ResolvePaths 是幂等的，作用是让"路径语义"在启动流程中
	// 显式可见：无论进程工作目录是什么，解析结果都一致。
	cfg, err = cfg.ResolvePaths(configDir(cfg))
	if err != nil {
		logger.Error("failed to resolve configuration paths", "error", err)
		os.Exit(1)
	}

	logger.Info("configuration loaded",
		"config", cfg.SourcePath(),
		"server_addr", cfg.Server.Addr(),
		"cluster_configured", cfg.Cluster.ReadPlaneConfigured(),
	)

	listener, err := net.Listen("tcp", cfg.Server.Addr())
	if err != nil {
		logger.Error("cannot bind HTTP listener", "error", err)
		os.Exit(1)
	}
	defer listener.Close()
	ctx, cancelLaunch, err := managedLaunch(ctx, listener)
	if err != nil {
		logger.Error("invalid desktop launch", "error", err)
		os.Exit(1)
	}
	defer cancelLaunch()
	if !cfg.ReplayMode() && cfg.Q1.Configured() {
		dir, release, err := cachelock.Trivy(cfg.Q1.TrivyCacheDir)
		if err != nil {
			logger.Error("Q1 cannot reserve the shared Trivy cache", "error", err)
			os.Exit(1)
		}
		defer release()
		cfg.Q1.TrivyCacheDir = dir
	}
	manager, managedReader, managedClient, err := managedConnection(ctx, &cfg)
	if err != nil {
		logger.Error("managed connection startup failed", "code", err.Error())
		os.Exit(1)
	}
	var reader cluster.Reader
	if managedReader != nil {
		reader = managedReader
		defer managedClient.CloseIdleConnections()
	}
	app, err := bootstrap.New(ctx, bootstrap.Options{Config: cfg, Logger: logger, ClusterReader: reader})
	if err != nil {
		logger.Error("failed to initialize application", "error", err)
		os.Exit(1)
	}
	defer func() {
		if err := app.Close(); err != nil {
			logger.Warn("failed to close application cleanly", "error", err)
		}
	}()

	// ---------------------------------------------------------------------
	// Kubernetes read plane 运行健康
	//
	// 为什么不能只探测一次（TASK-M1-005）：
	//   credential 会在运行期过期，API Server 也可能变得不可达。
	//   一次性探测之后 /health 会永远返回启动时的结论，
	//   于是"对象已构造"被错报成"真实运行能力可用"。
	//
	// 做法：
	//   1. 先用有超时的 context 探测一次，得到初始结论（startup 最多等待 probeTimeout）；
	//   2. 再启动后台探测器周期性刷新缓存状态；
	//   3. GET /health 只读缓存，永不阻塞在 Kubernetes 调用上。
	// ---------------------------------------------------------------------
	if app.ReadPlaneConfigured() {
		probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		info := app.ProbeReadPlane(probeCtx)
		cancel()

		// 只记录结论与**分类后的安全文案**：
		// info.Error 属于上游 reader 的原始文本，可能携带 token / 路径 / 证书片段，
		// 因此绝不直接写进日志（TASK-M1-005 安全边界）。
		logger.Info("kubernetes read plane probe",
			"cluster", info.Cluster,
			"status", string(info.Status),
			"health", string(app.KubernetesHealth().State),
			"reason", bootstrap.SafeProbeError(info),
			"server_version", info.ServerVersion,
			"latency_ms", info.LatencyMS,
		)
	}

	stopProbe := app.StartHealthProbe(ctx)
	defer stopProbe()

	archive := openAttachedArchive(ctx, cfg, logger)
	if archive != nil {
		defer archive.Close()
	}
	handler := newRouterWithArchive(app, manager, archive)
	if manager != nil {
		manager.app = app
		handler = manager.guard(handler)
	}
	server := &http.Server{
		Addr:              cfg.Server.Addr(),
		Handler:           withStaticUI(handler, filepath.Join("web", "dist")),
		ReadHeaderTimeout: 10 * time.Second,
	}
	serverErrors := make(chan error, 1)
	go func() {
		logger.Info("KubeGuard Fusion server listening", "addr", cfg.Server.Addr())
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErrors <- err
		}
	}()

	select {
	case err := <-serverErrors:
		logger.Error("http server failed", "error", err)
		os.Exit(1)
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Warn("http server shutdown did not complete cleanly", "error", err)
	}
	if manager != nil {
		manager.finishInterruptedRuns()
	}
}

// newRouter builds the HTTP router.
//
// 结构：
//
//	/health              —— 运行健康状态（TASK-M1-005 修正语义）
//	/api/v1/workloads    —— Workload 列表
//	/api/v1/analyses     —— 创建分析 / 查询分析
//	/api/v1/workloads/{cluster}/{namespace}/{kind}/{name}/profile —— Profile
//
// M1 HTTP 业务端点全部通过 internal/api/http 提供，避免传输层逻辑散落在 main。
func newRouter(app *bootstrap.App) http.Handler {
	return newRouterWithConnection(app, nil)
}

func newRouterWithConnection(app *bootstrap.App, manager *connectionManager) http.Handler {
	return newRouterWithArchive(app, manager, nil)
}

func newRouterWithArchive(app *bootstrap.App, manager *connectionManager, archive *bootstrap.App) http.Handler {
	mux := http.NewServeMux()
	mode := "LIVE"
	if app != nil && app.Replay != nil {
		mode = "REPLAY"
	}
	if archive != nil {
		mux.Handle("/archive/api/v1/", http.StripPrefix("/archive", newRouter(archive)))
	}

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		w.Header().Set("Content-Type", "application/json")

		// 只读缓存的运行健康，不在这里访问 Kubernetes：
		// 否则集群不可达时 /health 会挂住，健康检查本身反而成为故障点。
		k8s := app.KubernetesHealth()

		response := healthResponse{
			Status:              "ok",
			Service:             "kubeguard-fusion",
			Version:             releaseVersion,
			Revision:            releaseRevision,
			Mode:                mode,
			Persistence:         availability(app.PersistenceAvailable()),
			ReadPlane:           readPlaneState(k8s),
			Analysis:            analysisState(app, k8s),
			ReadPlaneConfigured: k8s.Configured,
			Agent:               agentState(app),
			AgentDiagnostic:     agentDiagnostic(app),
			ArchiveAvailable:    archive != nil,
			TrivyDatabase:       app.TrivyDatabaseMaintenanceStatus(),
			// 注意：响应体绝不包含底层 error、kubeconfig 路径或凭据信息。
		}
		if manager != nil && mode == "LIVE" {
			response.ConnectionManagement = true
			response.Connection = &manager.selected
			response.LiveAddress = "http://" + manager.operator.host
		}
		if err := json.NewEncoder(w).Encode(response); err != nil {
			log.Printf("encode health response: %v", err)
		}
	})

	// API 层：Analysis 为 nil 时所有业务端点如实返回 503，
	// 而不是返回空列表让调用方误以为“集群里什么都没有”。
	//
	// nil App 也必须能提供 /health（degraded 启动的语义），
	// 因此这里对 app 做空值保护，而不是直接解引用。
	var analysisAPI httpapi.AnalysisAPI
	var logger *slog.Logger
	if app != nil {
		analysisAPI = app.Analysis
		logger = app.Logger
		if app.Replay != nil {
			analysisAPI = app.Replay
		}
	}
	var agentAPI httpapi.AgentAPI
	agentToken := ""
	var responseAPI httpapi.ResponseGateway
	operatorToken := ""
	if app != nil && app.Replay == nil {
		agentAPI = app.Agent
		agentToken = app.AgentBearerToken
		responseAPI = app.Response
		operatorToken = app.OperatorBearerToken
	}
	localAgentDemoMode := app != nil && app.Config.Agent.LocalDemoMode
	api := httpapi.New(httpapi.Options{API: analysisAPI, Agent: agentAPI, AgentBearerToken: agentToken, AgentLocalDemoMode: localAgentDemoMode, Response: responseAPI, OperatorBearerToken: operatorToken, Logger: logger})
	if mode == "REPLAY" {
		replay := http.NewServeMux()
		replay.Handle("/api/v1/", api.Routes())
		mountReplayProjections(replay, filepath.Dir(app.Config.Storage.SQLitePath))
		mux.Handle("/api/v1/", replayReadOnly(replay))
	} else {
		mux.Handle("/api/v1/", api.Routes())
		if manager != nil {
			manager.mount(mux)
		}
	}

	return mux
}

func replayReadOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": "Replay Mode is read-only", "code": "REPLAY_READ_ONLY",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// availability 把一个确定性的基础设施能力渲染为状态字符串。
func availability(available bool) string {
	if available {
		return "AVAILABLE"
	}
	return "UNAVAILABLE"
}

func agentState(app *bootstrap.App) string {
	if app == nil || !app.Config.Agent.Enabled {
		return "DISABLED"
	}
	if app.Agent != nil {
		return "AVAILABLE"
	}
	return "UNAVAILABLE"
}

func agentDiagnostic(app *bootstrap.App) string {
	if app == nil || app.AgentDiagnostic == "" {
		return "AGENT_UNAVAILABLE"
	}
	return app.AgentDiagnostic
}

// readPlaneState 把 Kubernetes 运行健康渲染为 /health 的状态字符串。
//
// 映射规则（不新增 canonical 健康枚举）：
//
//	HEALTHY     → AVAILABLE
//	DEGRADED    → DEGRADED    （曾经可用，当前可能过期）
//	UNAVAILABLE → UNAVAILABLE （未配置 / 明确不可达）
//	UNKNOWN     → UNKNOWN     （无法判定：认证失败、RBAC 不足、超时、网络问题）
//
// 关键约束：只有 HEALTHY 才能映射为 AVAILABLE。
func readPlaneState(k8s bootstrap.KubernetesHealth) string {
	switch k8s.State {
	case domain.SourceHealthHealthy:
		return "AVAILABLE"
	case domain.SourceHealthDegraded:
		return "DEGRADED"
	case domain.SourceHealthUnknown:
		return "UNKNOWN"
	default:
		return "UNAVAILABLE"
	}
}

// analysisState 计算分析能力的运行可用性。
//
// M1 的 AnalysisService 依赖 Kubernetes Read Plane 与持久化，因此：
//
//	任一缺失            → UNAVAILABLE（没有能力，不是"无法判定"）
//	Read Plane 不 HEALTHY → 绝不能显示 AVAILABLE
//	Read Plane 健康但服务未就绪 → UNAVAILABLE
func analysisState(app *bootstrap.App, k8s bootstrap.KubernetesHealth) string {
	// AnalysisService 未构造 = 分析能力根本不存在。
	if !app.AnalysisAvailable() {
		return "UNAVAILABLE"
	}
	// 服务存在但 Read Plane 不健康 = 分析无法真正执行。
	if !k8s.Healthy() {
		return readPlaneState(k8s)
	}
	return "AVAILABLE"
}

// loadConfig loads configuration from KUBEGUARD_CONFIG, then the default path,
// then built-in defaults.
func loadConfig() (config.Config, error) {
	path := strings.TrimSpace(os.Getenv(configEnvVar))
	if path == "" {
		path = defaultConfigPath
	}

	cfg, loaded, err := config.LoadOrDefault(path)
	if err != nil {
		return config.Config{}, err
	}
	if !loaded {
		// Not an error: local development and the existing /health smoke path must
		// work on a machine with no config file yet.
		slog.Default().Warn("no configuration file found; using built-in defaults", "checked", path)
	}
	return cfg, nil
}

// configDir returns the directory to resolve relative paths against.
func configDir(cfg config.Config) string {
	source := cfg.SourcePath()
	if source == "" {
		return ""
	}
	if idx := strings.LastIndexAny(source, `/\`); idx > 0 {
		return source[:idx]
	}
	return ""
}

// newLogger builds the structured JSON logger required by 05 §46.
func newLogger() *slog.Logger {
	handler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	return slog.New(handler)
}
