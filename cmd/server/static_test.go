package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStaticUIHandlerServesAssetsAndSPAWithoutShadowingAPI(t *testing.T) {
	dist := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dist, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "index.html"), []byte("ui-index"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "assets", "app.js"), []byte("ui-asset"), 0o600); err != nil {
		t.Fatal(err)
	}
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("api:" + r.URL.Path))
	})
	handler := withStaticUI(api, dist)

	tests := []struct {
		name   string
		method string
		path   string
		accept string
		status int
		body   string
	}{
		{name: "root", method: http.MethodGet, path: "/", status: http.StatusOK, body: "ui-index"},
		{name: "spa route", method: http.MethodGet, path: "/history/run-1", accept: "text/html", status: http.StatusOK, body: "ui-index"},
		{name: "asset", method: http.MethodGet, path: "/assets/app.js", status: http.StatusOK, body: "ui-asset"},
		{name: "missing asset", method: http.MethodGet, path: "/assets/missing.js", status: http.StatusNotFound},
		{name: "api route", method: http.MethodGet, path: "/api/v1/workloads", accept: "text/html", status: http.StatusAccepted, body: "api:/api/v1/workloads"},
		{name: "health route", method: http.MethodGet, path: "/health", accept: "text/html", status: http.StatusAccepted, body: "api:/health"},
		{name: "non-get route", method: http.MethodPost, path: "/", status: http.StatusAccepted, body: "api:/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			if tt.accept != "" {
				req.Header.Set("Accept", tt.accept)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d; location=%q body=%q", rec.Code, tt.status, rec.Header().Get("Location"), rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tt.body) {
				t.Fatalf("body = %q, want it to contain %q", rec.Body.String(), tt.body)
			}
		})
	}
}

func TestStaticUIHandlerFallsBackToAPIWhenDistIsMissing(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("api"))
	})
	handler := withStaticUI(api, filepath.Join(t.TempDir(), "missing"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusAccepted || rec.Body.String() != "api" {
		t.Fatalf("response = (%d, %q), want API fallback", rec.Code, rec.Body.String())
	}
}
