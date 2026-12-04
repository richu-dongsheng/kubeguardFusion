package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/bootstrap"
)

func TestAttachedArchiveKeepsLiveModeAndRejectsWrites(t *testing.T) {
	archive := &bootstrap.App{Replay: &bootstrap.ReplayArchive{}}
	router := newRouterWithArchive(&bootstrap.App{}, nil, archive)
	for _, tc := range []struct {
		method, path string
		status       int
		body         string
	}{
		{http.MethodGet, "/health", 200, `"archive_available":true`},
		{http.MethodGet, "/health", 200, `"mode":"LIVE"`},
		{http.MethodPost, "/archive/api/v1/analyses", 403, "REPLAY_READ_ONLY"},
		{http.MethodPost, "/archive/api/v1/connections/apply", 403, "REPLAY_READ_ONLY"},
		{http.MethodPost, "/archive/api/v1/analyses/run_fixture/agent/chat", 403, "REPLAY_READ_ONLY"},
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(tc.method, tc.path, nil))
		if response.Code != tc.status || !strings.Contains(response.Body.String(), tc.body) {
			t.Fatalf("%s %s: got %d %s", tc.method, tc.path, response.Code, response.Body)
		}
	}
}
