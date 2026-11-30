package main

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/bootstrap"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/config"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

func TestReplayServesOnlyArchiveReads(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "中文 archive #1")
	cfg := config.Default()
	cfg.Mode = "replay"
	cfg.Storage.SQLitePath = filepath.Join(root, "history.db")
	cfg.Storage.EvidenceDir = filepath.Join(root, "evidence")
	// Even programmatic Live options must not wire live services in Replay.
	cfg.Cluster.ReadKubeconfigPath = "missing-kubeconfig.yaml"
	cfg.Cluster.WriteEnabled = true
	cfg.Agent.Enabled = true
	cfg.Response.Enabled = true
	cfg.Q1.TrivyExecutable = "missing-trivy"
	store, err := sqlite.Open(ctx, sqlite.Options{Path: cfg.Storage.SQLitePath})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cfg.Storage.EvidenceDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "agent.json"), []byte(`{"request_id":"agent-a","analysis_run_id":"run-a","result":{"ai_advisory":{"status":"UNVERIFIED"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	app, err := bootstrap.New(ctx, bootstrap.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if app.ReadPlaneConfigured() || app.AnalysisAvailable() || app.Agent != nil || app.Response != nil || app.TrivyDatabaseMaintenanceStatus() != nil {
		t.Fatal("a Live service was initialized in Replay")
	}
	if _, err := app.SQLite.DB().ExecContext(ctx, "DELETE FROM analysis_runs"); err == nil {
		t.Fatal("Replay SQLite allowed a write")
	}
	server := newRouter(app)
	for _, test := range []struct {
		method string
		path   string
		status int
		body   string
	}{
		{"GET", "/health", 200, `"mode":"REPLAY"`},
		{"GET", "/api/v1/workloads", 200, `"items":[]`},
		{"POST", "/api/v1/analyses", 403, "REPLAY_READ_ONLY"},
		{"POST", "/api/v1/analyses/run-a/agent", 403, "REPLAY_READ_ONLY"},
		{"POST", "/api/v1/analyses/run-a/agent/chat", 403, "REPLAY_READ_ONLY"},
		{"POST", "/api/v1/response-actions/act-a/execute", 403, "REPLAY_READ_ONLY"},
		{"DELETE", "/api/v1/replay/agent/agent-a", 403, "REPLAY_READ_ONLY"},
		{"GET", "/api/v1/replay/agent/agent-a?analysis_run_id=run-a", 200, "UNVERIFIED"},
		{"GET", "/api/v1/replay/agent/agent-a?analysis_run_id=run-b", 404, ""},
		{"GET", "/api/v1/replay/agent/agent-b?analysis_run_id=run-a", 404, ""},
	} {
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, httptest.NewRequest(test.method, test.path, nil))
		if rec.Code != test.status || !strings.Contains(rec.Body.String(), test.body) {
			t.Errorf("%s %s: status %d, body %q", test.method, test.path, rec.Code, rec.Body.String())
		}
	}
}
