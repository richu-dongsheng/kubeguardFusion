package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	trivyadapter "github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/trivy"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/bootstrap"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

// 本文件覆盖 TASK-M1-005 的 /health 运行健康语义。
//
// 核心原则：
//
//	configured != healthy
//
// 只有 Kubernetes API 当前真正可访问（SourceHealthState = HEALTHY）时，
// read_plane 才是 AVAILABLE。

// TestReadPlaneStateMappings 固定 canonical SourceHealthState → /health 字符串的映射。
//
// 只有 HEALTHY 才允许映射为 AVAILABLE。
func TestReadPlaneStateMappings(t *testing.T) {
	cases := []struct {
		state domain.SourceHealthState
		want  string
	}{
		{domain.SourceHealthHealthy, "AVAILABLE"},
		{domain.SourceHealthDegraded, "DEGRADED"},
		{domain.SourceHealthUnavailable, "UNAVAILABLE"},
		{domain.SourceHealthUnknown, "UNKNOWN"},
	}

	for _, tc := range cases {
		t.Run(string(tc.state), func(t *testing.T) {
			got := readPlaneState(bootstrap.KubernetesHealth{State: tc.state, Configured: true})
			if got != tc.want {
				t.Errorf("readPlaneState(%s) = %q, want %q", tc.state, got, tc.want)
			}
			// 关键不变量：非 HEALTHY 绝不能是 AVAILABLE。
			if tc.state != domain.SourceHealthHealthy && got == "AVAILABLE" {
				t.Errorf("%s must never be reported as AVAILABLE", tc.state)
			}
		})
	}
}

// TestAnalysisStateCannotBeAvailableWhenReadPlaneIsNotHealthy 验证核心不变量。
//
// 无论 Read Plane 处于哪种非健康状态，analysis 都不得显示 AVAILABLE。
func TestAnalysisStateCannotBeAvailableWhenReadPlaneIsNotHealthy(t *testing.T) {
	states := []domain.SourceHealthState{
		domain.SourceHealthUnknown,
		domain.SourceHealthUnavailable,
		domain.SourceHealthDegraded,
	}

	for _, state := range states {
		t.Run(string(state), func(t *testing.T) {
			// 这里传入"分析服务已就绪"的 App，
			// 以便验证降级是由 Read Plane 健康驱动的，而不是由 nil 服务驱动的。
			app := &bootstrap.App{Analysis: &analysis.Service{}}
			k8s := bootstrap.KubernetesHealth{State: state, Configured: true}

			got := analysisState(app, k8s)
			if got == "AVAILABLE" {
				t.Errorf("analysis = AVAILABLE while read plane is %s", state)
			}
			// 状态必须如实透传 canonical 健康语义。
			if want := readPlaneState(k8s); got != want {
				t.Errorf("analysis = %q, want %q (must reflect read plane state)", got, want)
			}
		})
	}
}

// TestAnalysisStateIsUnavailableWithoutAnalysisService 覆盖 A 场景：
// 没有 kubeconfig → Read Plane UNAVAILABLE，且分析能力必须同为 UNAVAILABLE。
func TestAnalysisStateIsUnavailableWithoutAnalysisService(t *testing.T) {
	var app *bootstrap.App

	health := bootstrap.KubernetesHealth{
		State:      domain.SourceHealthUnavailable,
		Configured: false,
	}

	if got := readPlaneState(health); got != "UNAVAILABLE" {
		t.Errorf("read_plane = %q, want UNAVAILABLE", got)
	}
	if got := analysisState(app, health); got != "UNAVAILABLE" {
		t.Errorf("analysis = %q, want UNAVAILABLE", got)
	}
}

// TestHealthHandlerMethodAndContentType 验证 /health 的基本 HTTP 契约。
//
// 使用零值 App（无持久化、无集群、无分析服务）：
// 它必须如实报告全部不可用，而不是 panic 或谎报可用。
func TestHealthHandlerMethodAndContentType(t *testing.T) {
	var app *bootstrap.App
	handler := newRouter(app)

	t.Run("GET reports everything unavailable", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/health", nil))

		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", recorder.Code)
		}
		if ct := recorder.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("content-type = %q", ct)
		}

		var response healthResponse
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
			t.Fatalf("decode: %v", err)
		}

		if response.ReadPlane != "UNAVAILABLE" {
			t.Errorf("read_plane = %q, want UNAVAILABLE", response.ReadPlane)
		}
		if response.Analysis != "UNAVAILABLE" {
			t.Errorf("analysis = %q, want UNAVAILABLE", response.Analysis)
		}
		if response.Persistence != "UNAVAILABLE" {
			t.Errorf("persistence = %q, want UNAVAILABLE", response.Persistence)
		}
		if response.ReadPlaneConfigured {
			t.Error("read_plane_configured = true for an App with no cluster")
		}
	})

	t.Run("POST is rejected", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/health", nil))
		if recorder.Code != http.StatusMethodNotAllowed {
			t.Errorf("status = %d, want 405", recorder.Code)
		}
	})

	t.Run("body never leaks internal error details", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/health", nil))

		body := recorder.Body.String()
		for _, forbidden := range []string{
			"Bearer", "token", "kubeconfig", "PRIVATE KEY", "password",
		} {
			if containsFold(body, forbidden) {
				t.Errorf("/health body leaked %q: %s", forbidden, body)
			}
		}
	})
}

// containsFold 大小写不敏感的子串判断。
func TestHealthResponseProjectsTrivyDatabaseMaintenanceWithoutPrivateDetails(t *testing.T) {
	response := healthResponse{TrivyDatabase: &trivyadapter.DatabaseMaintenanceSnapshot{
		State: trivyadapter.DatabaseStateReady, DatabaseVersion: "2",
		UpdatedAt: "2026-10-23T13:13:41Z", NextUpdate: "2026-10-24T13:13:41Z",
		LastCheckedAt: "2026-10-23T15:49:11Z", LastMaintenanceAt: "2026-10-23T15:49:11Z",
		LastSuccessfulUpdateAt: "2026-10-23T15:49:11Z",
	}}
	body, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	trivyDB, ok := decoded["trivy_db_maintenance"].(map[string]any)
	if !ok || trivyDB["state"] != string(trivyadapter.DatabaseStateReady) || trivyDB["database_version"] != "2" || trivyDB["next_update"] != "2026-10-24T13:13:41Z" {
		t.Fatalf("Trivy DB health projection is incomplete: %s", body)
	}
	for _, forbidden := range []string{"cache_dir", "executable", "proxy", "stderr", "password"} {
		if containsFold(string(body), forbidden) {
			t.Fatalf("Trivy DB health projection leaked %q: %s", forbidden, body)
		}
	}
}

func containsFold(haystack, needle string) bool {
	if needle == "" || len(haystack) < len(needle) {
		return false
	}
	lower := func(s string) string {
		out := []byte(s)
		for i := range out {
			if out[i] >= 'A' && out[i] <= 'Z' {
				out[i] += 'a' - 'A'
			}
		}
		return string(out)
	}
	h, n := lower(haystack), lower(needle)
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return true
		}
	}
	return false
}
