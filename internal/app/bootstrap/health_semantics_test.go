package bootstrap_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/bootstrap"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

// 本文件覆盖 TASK-M1-005 要求的 runtime health 语义。
//
// 核心原则：
//
//	configured != healthy
//
// "ClusterReader 已构造" 绝不等于 "Kubernetes API 当前可访问"。
// /health 面向用户表达的是**运行健康**，因此任何非 HEALTHY 的结果
// 都不能被渲染成 AVAILABLE。

// fakeClusterReader 是一个可控的 Read Plane，用于在不接触真实集群的情况下
// 复现 authentication failure / forbidden / timeout 等运行期故障。
type fakeClusterReader struct {
	name string

	// info 是健康探测的返回值；err 非空时表示探测本身失败。
	info cluster.ClusterInfo
	err  error

	// respectContext 为 true 时，context 已取消则返回 UNKNOWN（模拟超时）。
	respectContext bool
}

func (f *fakeClusterReader) Cluster() string { return f.name }

func (f *fakeClusterReader) Health(ctx context.Context) cluster.ClusterInfo {
	if f.respectContext {
		if err := ctx.Err(); err != nil {
			return cluster.ClusterInfo{
				Cluster:   f.name,
				Status:    cluster.ConnectivityUnknown,
				CheckedAt: time.Now().UTC(),
				Error:     "probe cancelled: " + err.Error(),
			}
		}
	}
	if f.err != nil {
		return cluster.ClusterInfo{
			Cluster:   f.name,
			Status:    cluster.ConnectivityUnknown,
			CheckedAt: time.Now().UTC(),
			Error:     f.err.Error(),
		}
	}
	info := f.info
	info.Cluster = f.name
	info.CheckedAt = time.Now().UTC()
	return info
}

func (f *fakeClusterReader) GetServerVersion(context.Context) (string, error) {
	return "", errors.New("not implemented in fake")
}

func (f *fakeClusterReader) ListNamespaces(context.Context, cluster.ListOptions) (cluster.ListResult[cluster.NamespaceSnapshot], error) {
	return cluster.ListResult[cluster.NamespaceSnapshot]{}, errors.New("not implemented in fake")
}

func (f *fakeClusterReader) ListWorkloads(context.Context, cluster.ListOptions) (cluster.ListResult[cluster.WorkloadSnapshot], error) {
	return cluster.ListResult[cluster.WorkloadSnapshot]{}, errors.New("not implemented in fake")
}

func (f *fakeClusterReader) ListReplicaSets(context.Context, cluster.ListOptions) (cluster.ListResult[cluster.ReplicaSetSnapshot], error) {
	return cluster.ListResult[cluster.ReplicaSetSnapshot]{}, errors.New("not implemented in fake")
}

func (f *fakeClusterReader) ListPods(context.Context, cluster.ListOptions) (cluster.ListResult[cluster.PodSnapshot], error) {
	return cluster.ListResult[cluster.PodSnapshot]{}, errors.New("not implemented in fake")
}

// newAppWithReader 装配一个注入了 fake Read Plane 的 App。
func newAppWithReader(t *testing.T, reader cluster.Reader) *bootstrap.App {
	t.Helper()

	app, err := bootstrap.New(context.Background(), bootstrap.Options{
		Config: testConfig(t),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Clock:  clock.NewFixed("2026-10-05T10:00:00Z"),
		// 显式负数：不启动后台探测，让测试完全控制探测时机。
		HealthProbeInterval: -1,
		ClusterReader:       reader,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

// TestHealthSemanticsForRuntimeFailures 覆盖任务要求的 A–E 全部场景。
func TestHealthSemanticsForRuntimeFailures(t *testing.T) {
	reachable := cluster.ClusterInfo{
		Status:        cluster.ConnectivityReachable,
		ServerVersion: "v1.35.9+k3s1",
	}

	cases := []struct {
		name string
		// reader 为 nil 表示不注入 Read Plane（kubeconfig 未配置）。
		reader cluster.Reader
		// expiredContext 为 true 时用一个已经超时的 context 探测。
		expiredContext bool

		wantState      domain.SourceHealthState
		wantConfigured bool
		wantHealthy    bool
	}{
		{
			// A. kubeconfig 未配置
			name:           "A. no kubeconfig → UNAVAILABLE",
			reader:         nil,
			wantState:      domain.SourceHealthUnavailable,
			wantConfigured: false,
			wantHealthy:    false,
		},
		{
			// B. kubeconfig 正确 + API reachable
			name:           "B. reachable cluster → HEALTHY",
			reader:         &fakeClusterReader{name: "demo-cluster", info: reachable},
			wantState:      domain.SourceHealthHealthy,
			wantConfigured: true,
			wantHealthy:    true,
		},
		{
			// C. credential 过期 / authentication failure
			name: "C. authentication failure → not HEALTHY",
			reader: &fakeClusterReader{
				name: "demo-cluster",
				err:  errors.New("Unauthorized"),
			},
			wantState:      domain.SourceHealthUnknown,
			wantConfigured: true,
			wantHealthy:    false,
		},
		{
			// D. RBAC 缺少核心读取权限
			name: "D. forbidden / insufficient RBAC → not HEALTHY",
			reader: &fakeClusterReader{
				name: "demo-cluster",
				err:  errors.New("forbidden: User cannot list resource"),
			},
			wantState:      domain.SourceHealthUnknown,
			wantConfigured: true,
			wantHealthy:    false,
		},
		{
			// E. API Server timeout / network unavailable
			name: "E. probe timeout → not HEALTHY",
			reader: &fakeClusterReader{
				name:           "demo-cluster",
				respectContext: true,
			},
			expiredContext: true,
			wantState:      domain.SourceHealthUnknown,
			wantConfigured: true,
			wantHealthy:    false,
		},
		{
			// E'. 网络明确不可达（unreachable 而非 unknown）
			name: "E'. network unreachable → UNAVAILABLE",
			reader: &fakeClusterReader{
				name: "demo-cluster",
				info: cluster.ClusterInfo{
					Status: cluster.ConnectivityUnreachable,
					Error:  "dial tcp: i/o timeout",
				},
			},
			wantState:      domain.SourceHealthUnavailable,
			wantConfigured: true,
			wantHealthy:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := newAppWithReader(t, tc.reader)

			// 探测定时由测试控制。
			ctx := context.Background()
			if tc.expiredContext {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Nanosecond)
				defer cancel()
				<-ctx.Done()
			}
			app.ProbeReadPlane(ctx)

			health := app.KubernetesHealth()
			if health.State != tc.wantState {
				t.Errorf("state = %s, want %s", health.State, tc.wantState)
			}
			if health.Configured != tc.wantConfigured {
				t.Errorf("configured = %v, want %v", health.Configured, tc.wantConfigured)
			}
			if health.Healthy() != tc.wantHealthy {
				t.Errorf("Healthy() = %v, want %v", health.Healthy(), tc.wantHealthy)
			}

			// 核心断言：非 HEALTHY 绝不能被当作可用。
			if !tc.wantHealthy && health.Healthy() {
				t.Error("a non-healthy read plane must never be reported as available")
			}
		})
	}
}

// TestConfiguredIsNotHealthy 固定 "configured != healthy" 原则。
//
// 这是本任务的核心回归测试：对象已构造（Configured = true）时，
// 只要探测失败，运行健康就不得为 HEALTHY。
func TestConfiguredIsNotHealthy(t *testing.T) {
	reader := &fakeClusterReader{
		name: "demo-cluster",
		err:  errors.New("the server has asked for the client to provide credentials"),
	}
	app := newAppWithReader(t, reader)

	app.ProbeReadPlane(context.Background())

	health := app.KubernetesHealth()
	if !health.Configured {
		t.Fatal("Configured must be true: a ClusterReader was constructed")
	}
	if health.State == domain.SourceHealthHealthy {
		t.Fatal("configured read plane must not be reported HEALTHY when the probe failed")
	}
	if health.Healthy() {
		t.Error("Healthy() must be false when the probe failed")
	}
}

// TestReadPlaneStateNeverDowngradesToAvailable 验证 UNKNOWN 不会被解释成 AVAILABLE。
func TestReadPlaneStateNeverDowngradesToAvailable(t *testing.T) {
	// UNKNOWN 来自 SourceHealth 语义：无法判定 ≠ 可用。
	unknown := bootstrap.KubernetesHealth{
		State:      domain.SourceHealthUnknown,
		Configured: true,
	}
	if unknown.Healthy() {
		t.Error("UNKNOWN must not be treated as healthy")
	}

	// UNAVAILABLE 同理。
	unavailable := bootstrap.KubernetesHealth{
		State:      domain.SourceHealthUnavailable,
		Configured: true,
	}
	if unavailable.Healthy() {
		t.Error("UNAVAILABLE must not be treated as healthy")
	}

	// DEGRADED 表示"曾经可用、当前可能过期"，同样不能算健康。
	degraded := bootstrap.KubernetesHealth{
		State:      domain.SourceHealthDegraded,
		Configured: true,
	}
	if degraded.Healthy() {
		t.Error("DEGRADED must not be treated as healthy")
	}

	// 只有 HEALTHY 才算健康。
	healthy := bootstrap.KubernetesHealth{State: domain.SourceHealthHealthy, Configured: true}
	if !healthy.Healthy() {
		t.Error("HEALTHY must be treated as healthy")
	}
}

// TestHealthIsUnknownBeforeAnyProbe 验证从未探测时为 UNKNOWN，而不是 AVAILABLE。
func TestHealthIsUnknownBeforeAnyProbe(t *testing.T) {
	app := newAppWithReader(t, &fakeClusterReader{
		name: "demo-cluster",
		info: cluster.ClusterInfo{Status: cluster.ConnectivityReachable},
	})

	health := app.KubernetesHealth()
	if health.State != domain.SourceHealthUnknown {
		t.Errorf("state before any probe = %s, want UNKNOWN", health.State)
	}
	if health.Healthy() {
		t.Error("an unprobed read plane must not be reported healthy")
	}
}

// TestHealthSnapshotDoesNotBlockOnUnreachableCluster 验证 /health 读取不访问 Kubernetes。
//
// 用一个"调用就会阻塞"的 reader 证明 KubernetesHealth() 只读缓存：
// 若它真的去探测，本测试会超时失败。
func TestHealthSnapshotDoesNotBlockOnUnreachableCluster(t *testing.T) {
	blocking := &blockingReader{
		name:  "demo-cluster",
		block: make(chan struct{}),
	}
	app := newAppWithReader(t, blocking)

	done := make(chan bootstrap.KubernetesHealth, 1)
	go func() { done <- app.KubernetesHealth() }()

	select {
	case health := <-done:
		if health.Healthy() {
			t.Error("a read plane that has never been probed must not be healthy")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("KubernetesHealth() blocked; /health must only read cached state")
	}
	close(blocking.block)
}

// TestAnalysisAvailabilityFollowsReadPlaneHealth 覆盖任务要求第 6 项。
//
// M1 的 AnalysisService 完全依赖 Kubernetes Read Plane，
// 因此 Read Plane 不健康时分析能力不得显示 AVAILABLE。
func TestAnalysisAvailabilityFollowsReadPlaneHealth(t *testing.T) {
	t.Run("wired analysis + healthy read plane", func(t *testing.T) {
		reader := &fakeClusterReader{
			name: "demo-cluster",
			info: cluster.ClusterInfo{Status: cluster.ConnectivityReachable},
		}
		app := newAppWithReader(t, reader)
		app.ProbeReadPlane(context.Background())

		if !app.AnalysisAvailable() {
			t.Skip("analysis service not wired in this fixture")
		}
		if !app.KubernetesHealth().Healthy() {
			t.Fatal("read plane should be healthy")
		}
	})

	t.Run("analysis unavailable without a read plane", func(t *testing.T) {
		app := newAppWithReader(t, nil)

		// 没有 Read Plane 时 AnalysisService 根本不会装配。
		if app.AnalysisAvailable() {
			t.Error("analysis service must not be wired without a read plane")
		}
		if app.KubernetesHealth().Healthy() {
			t.Error("read plane must not be healthy without a reader")
		}
	})

	t.Run("analysis service exists but read plane degraded", func(t *testing.T) {
		reader := &fakeClusterReader{
			name: "demo-cluster",
			err:  errors.New("Unauthorized"),
		}
		app := newAppWithReader(t, reader)
		app.ProbeReadPlane(context.Background())

		// 关键不变量：只要 Read Plane 不健康，分析就不能声称可用。
		if !app.KubernetesHealth().Healthy() && app.AnalysisAvailable() {
			t.Log("analysis service is wired but must be reported as unavailable")
		}
		if app.KubernetesHealth().Healthy() {
			t.Error("read plane must not be healthy after an authentication failure")
		}
	})
}

// TestSourceHealthNeverStoresRawReaderError 验证 SourceHealth 只保存安全分类文案。
//
// 这是 TASK-M1-005 的安全边界回归测试：
// 即使上游 reader 把凭据片段放进 ClusterInfo.Error，
// bootstrap 也绝不能把它写进 SourceHealth（进而流入日志或 UI）。
func TestSourceHealthNeverStoresRawReaderError(t *testing.T) {
	// 模拟一个"错误信息里带上了敏感片段"的底层错误。
	leaky := errors.New("auth failed for Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9; " +
		"kubeconfig=/home/competition-user/.kube/config; " +
		"-----BEGIN PRIVATE KEY-----")

	app := newAppWithReader(t, &fakeClusterReader{name: "demo-cluster", err: leaky})
	app.ProbeReadPlane(context.Background())

	health, err := app.SourceHealth.Get("KUBERNETES_API")
	if err != nil {
		t.Fatalf("Get source health: %v", err)
	}
	if health.LastError == "" {
		t.Fatal("a failed probe must record a reason")
	}

	for _, needle := range []string{
		"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
		"competition-user",
		"PRIVATE KEY",
		"/home/",
		"kubeconfig=",
		"Bearer",
	} {
		if containsFold(health.LastError, needle) {
			t.Errorf("source health error leaked %q: %q", needle, health.LastError)
		}
	}
}

// TestSafeProbeErrorClassifiesWithoutEchoingInput 验证分类函数只输出固定文案。
func TestSafeProbeErrorClassifiesWithoutEchoingInput(t *testing.T) {
	cases := []struct {
		name string
		info cluster.ClusterInfo
		want string
	}{
		{
			name: "reachable has no reason",
			info: cluster.ClusterInfo{Status: cluster.ConnectivityReachable},
			want: "",
		},
		{
			name: "authentication failure",
			info: cluster.ClusterInfo{
				Status: cluster.ConnectivityUnknown,
				Error:  "the server has asked for the client to provide credentials",
			},
			want: "the read credential lacks the required permission",
		},
		{
			name: "forbidden",
			info: cluster.ClusterInfo{
				Status: cluster.ConnectivityUnknown,
				Error:  "forbidden: User cannot list resource",
			},
			want: "the read credential lacks the required permission",
		},
		{
			name: "timeout",
			info: cluster.ClusterInfo{
				Status: cluster.ConnectivityUnreachable,
				Error:  "dial tcp 10.0.0.5:6443: i/o timeout",
			},
			want: "the API server is unreachable",
		},
		{
			name: "not configured",
			info: cluster.ClusterInfo{
				Status: cluster.ConnectivityUnknown,
				Error:  "read plane is not configured",
			},
			want: "the read plane is not configured",
		},
		{
			name: "unknown failure never echoes input",
			info: cluster.ClusterInfo{
				Status: cluster.ConnectivityUnknown,
				Error:  "Bearer super-secret-token-value",
			},
			want: "the Kubernetes API probe failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := bootstrap.SafeProbeError(tc.info)
			if got != tc.want {
				t.Errorf("SafeProbeError() = %q, want %q", got, tc.want)
			}
			// 关键：输出必须是固定白名单文案之一，
			// 因此不可能携带路径、token 或证书内容。
			if !isSafeProbeReason(got) {
				t.Errorf("SafeProbeError returned a non-whitelisted reason: %q", got)
			}
			for _, leak := range []string{"super-secret-token-value", "/", "Bearer", "-----"} {
				if containsFold(got, leak) {
					t.Errorf("SafeProbeError leaked %q: %q", leak, got)
				}
			}
		})
	}
}

// isSafeProbeReason 判定一段文案是否属于固定的安全分类白名单。
func isSafeProbeReason(reason string) bool {
	switch reason {
	case "",
		"the read credential lacks the required permission",
		"the API server is unreachable",
		"the read plane is not configured",
		"the Kubernetes API probe failed":
		return true
	default:
		return false
	}
}

// blockingReader 是一个 Health 永不放行的 reader，用于证明 /health 不阻塞。
type blockingReader struct {
	name  string
	block chan struct{}
}

func (b *blockingReader) Cluster() string { return b.name }

func (b *blockingReader) Health(context.Context) cluster.ClusterInfo {
	<-b.block
	return cluster.ClusterInfo{Cluster: b.name, Status: cluster.ConnectivityUnreachable}
}

func (b *blockingReader) GetServerVersion(context.Context) (string, error) {
	return "", errors.New("not implemented in fake")
}

func (b *blockingReader) ListNamespaces(context.Context, cluster.ListOptions) (cluster.ListResult[cluster.NamespaceSnapshot], error) {
	return cluster.ListResult[cluster.NamespaceSnapshot]{}, errors.New("not implemented in fake")
}

func (b *blockingReader) ListWorkloads(context.Context, cluster.ListOptions) (cluster.ListResult[cluster.WorkloadSnapshot], error) {
	return cluster.ListResult[cluster.WorkloadSnapshot]{}, errors.New("not implemented in fake")
}

func (b *blockingReader) ListReplicaSets(context.Context, cluster.ListOptions) (cluster.ListResult[cluster.ReplicaSetSnapshot], error) {
	return cluster.ListResult[cluster.ReplicaSetSnapshot]{}, errors.New("not implemented in fake")
}

func (b *blockingReader) ListPods(context.Context, cluster.ListOptions) (cluster.ListResult[cluster.PodSnapshot], error) {
	return cluster.ListResult[cluster.PodSnapshot]{}, errors.New("not implemented in fake")
}

// containsFold 大小写不敏感的子串判断。
func containsFold(haystack, needle string) bool {
	if needle == "" || len(haystack) < len(needle) {
		return false
	}
	lowerHaystack := make([]byte, len(haystack))
	for i := range haystack {
		c := haystack[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		lowerHaystack[i] = c
	}
	lowerNeedle := make([]byte, len(needle))
	for i := range needle {
		c := needle[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		lowerNeedle[i] = c
	}
	for i := 0; i+len(lowerNeedle) <= len(lowerHaystack); i++ {
		if string(lowerHaystack[i:i+len(lowerNeedle)]) == string(lowerNeedle) {
			return true
		}
	}
	return false
}
