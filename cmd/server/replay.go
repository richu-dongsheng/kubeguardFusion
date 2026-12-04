package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/bootstrap"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/config"
)

func openAttachedArchive(ctx context.Context, cfg config.Config, logger *slog.Logger) *bootstrap.App {
	if cfg.ArchiveConfigPath == "" {
		return nil
	}
	replay, err := config.Load(cfg.ArchiveConfigPath)
	if err != nil || !replay.ReplayMode() {
		logger.Warn("attached history unavailable", "code", "ARCHIVE_CONFIG_INVALID")
		return nil
	}
	app, err := bootstrap.New(ctx, bootstrap.Options{Config: replay, Logger: logger})
	if err != nil {
		logger.Warn("attached history unavailable", "code", "ARCHIVE_OPEN_FAILED")
		return nil
	}
	return app
}

// These projections are assembled from reviewed archives for public local
// playback. They never read Agent credentials or call the Operator Gateway.
func mountReplayProjections(mux *http.ServeMux, archiveDir string) {
	read := func(name string, validate func(*http.Request, []byte) bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			file, err := os.Open(filepath.Join(archiveDir, name))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			defer file.Close()
			info, err := file.Stat()
			if err != nil || !info.Mode().IsRegular() || info.Size() > 256<<10 {
				http.NotFound(w, r)
				return
			}
			data := make([]byte, info.Size())
			if _, err := file.ReadAt(data, 0); err != nil || !json.Valid(data) || !validate(r, data) {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(data)
		}
	}
	mux.HandleFunc("GET /api/v1/replay/catalog", read("catalog.json", func(*http.Request, []byte) bool { return true }))
	mux.HandleFunc("GET /api/v1/replay/agent/{id}", read("agent.json", func(r *http.Request, data []byte) bool {
		var record struct {
			RequestID string `json:"request_id"`
			RunID     string `json:"analysis_run_id"`
		}
		return json.Unmarshal(data, &record) == nil && record.RequestID == r.PathValue("id") &&
			record.RunID != "" && record.RunID == r.URL.Query().Get("analysis_run_id")
	}))
	mux.HandleFunc("GET /api/v1/replay/response/{id}", read("response.json", func(r *http.Request, data []byte) bool {
		var record struct {
			ActionID string `json:"action_id"`
		}
		return json.Unmarshal(data, &record) == nil && record.ActionID == r.PathValue("id")
	}))
}
