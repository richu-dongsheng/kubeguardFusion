package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/bootstrap"
)

func TestConnectionOperatorChecks(t *testing.T) {
	m := &connectionManager{token: "operator-test-value"}
	handler := m.authorize(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(204)
	})
	for _, trial := range []struct {
		name, host, remote, origin, credential string
		status                                 int
	}{
		{"valid", "127.0.0.1:8080", "127.0.0.1:2000", "http://127.0.0.1:8080", m.token, 204},
		{"cross origin", "127.0.0.1:8080", "127.0.0.1:2000", "http://127.0.0.1:3000", m.token, 403},
		{"no origin", "127.0.0.1:8080", "127.0.0.1:2000", "", m.token, 403},
		{"remote", "127.0.0.1:8080", "192.0.2.1:2000", "http://127.0.0.1:8080", m.token, 403},
		{"foreign host", "example.invalid:8080", "127.0.0.1:2000", "http://example.invalid:8080", m.token, 403},
		{"different bearer", "127.0.0.1:8080", "127.0.0.1:2000", "http://127.0.0.1:8080", "agent-or-response-test-value", 401},
	} {
		t.Run(trial.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "http://"+trial.host+"/api/v1/connections/apply", nil)
			request.RemoteAddr = trial.remote
			request.Header.Set("Origin", trial.origin)
			request.Header.Set("X-KGF-Connection-Request", "settings")
			request.Header.Set("Authorization", "Bearer "+trial.credential)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, request)
			if w.Code != trial.status || strings.Contains(w.Body.String(), m.token) {
				t.Fatalf("unexpected status %d", w.Code)
			}
		})
	}
}

func TestReplayDoesNotMountConnectionManagement(t *testing.T) {
	h := newRouterWithConnection(&bootstrap.App{Replay: &bootstrap.ReplayArchive{}}, &connectionManager{})
	for method, expect := range map[string]int{http.MethodGet: 404, http.MethodPost: 403} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, "/api/v1/connections/inspect", nil))
		if w.Code != expect {
			t.Fatalf("%s returned %d", method, w.Code)
		}
	}
}
