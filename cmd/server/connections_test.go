package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/bootstrap"
)

func TestOperatorSessionOriginAndCSRFChecks(t *testing.T) {
	session := operatorSession{host: "127.0.0.1:18087", id: strings.Repeat("a", 32), key: []byte("test-key")}
	handler := session.authorize(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(204)
	})
	for _, trial := range []struct {
		name, host, remote, origin, credential string
		status                                 int
	}{
		{"valid", "127.0.0.1:18087", "127.0.0.1:2000", "http://127.0.0.1:18087", "valid", 204},
		{"cross origin", "127.0.0.1:18087", "127.0.0.1:2000", "http://127.0.0.1:3000", "valid", 403},
		{"no fetch metadata", "127.0.0.1:18087", "127.0.0.1:2000", "http://127.0.0.1:18087", "no-fetch", 403},
		{"remote", "127.0.0.1:18087", "192.0.2.1:2000", "http://127.0.0.1:18087", "valid", 403},
		{"foreign host", "example.invalid:18087", "127.0.0.1:2000", "http://example.invalid:18087", "valid", 403},
		{"expired", "127.0.0.1:18087", "127.0.0.1:2000", "http://127.0.0.1:18087", "expired", 401},
	} {
		t.Run(trial.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "http://"+trial.host+"/api/v1/connections/apply", nil)
			request.RemoteAddr = trial.remote
			request.Header.Set("Origin", trial.origin)
			request.Header.Set("X-KGF-Connection-Request", "settings")
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			if trial.credential == "no-fetch" {
				request.Header.Del("Sec-Fetch-Site")
			}
			if trial.credential == "valid" {
				value := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10) + "." + strings.Repeat("b", 32)
				request.AddCookie(&http.Cookie{Name: operatorCookie, Value: value + "." + session.sign(value)})
			}
			if trial.credential == "expired" {
				value := strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10) + "." + strings.Repeat("b", 32)
				request.AddCookie(&http.Cookie{Name: operatorCookie, Value: value + "." + session.sign(value)})
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, request)
			if w.Code != trial.status {
				t.Fatalf("unexpected status %d", w.Code)
			}
		})
	}
}

func TestOperatorSessionHandoffIsSingleUse(t *testing.T) {
	root := t.TempDir()
	proof := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	id := strings.Repeat("c", 32)
	if err := os.WriteFile(filepath.Join(root, handoffName(id, proof)+".handoff"), []byte(strings.Repeat("d", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "browser-"+strings.Repeat("d", 32)+".html"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	session := operatorSession{root: root, id: id}
	if !session.consume(proof) {
		t.Fatal("expected first handoff to be accepted")
	}
	if session.consume(proof) {
		t.Fatal("handoff was reusable")
	}
	if _, err := os.Stat(filepath.Join(root, "browser-"+strings.Repeat("d", 32)+".html")); !os.IsNotExist(err) {
		t.Fatal("handoff page was not removed")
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
