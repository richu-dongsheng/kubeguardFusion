package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	k8sadapter "github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubernetes"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/bootstrap"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/config"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/connection"
)

type connectionManager struct {
	registry  *connection.Registry
	selected  connection.Selection
	launchID  string
	operator  operatorSession
	app       *bootstrap.App
	admission sync.RWMutex
	switching atomic.Bool
}

func managedConnection(ctx context.Context, cfg *config.Config) (*connectionManager, *k8sadapter.Reader, *http.Client, error) {
	root, launch := os.Getenv("KGF_CONNECTION_ROOT"), os.Getenv("KGF_LAUNCH_ID")
	if root == "" || cfg.ReplayMode() {
		return nil, nil, nil, nil
	}
	supervisorID := os.Getenv("KGF_SUPERVISOR_ID")
	host := os.Getenv("KGF_LIVE_HOST")
	if !launchIDPattern.MatchString(launch) || !launchIDPattern.MatchString(supervisorID) || !loopbackHost(host) ||
		!config.IsLoopbackListenHost(cfg.Server.Host) ||
		cfg.Cluster.WriteEnabled || cfg.Response.Enabled {
		return nil, nil, nil, errors.New("MANAGED_CONNECTION_REQUIRES_LOOPBACK_AND_DISABLED_RESPONSE")
	}
	reg, err := connection.NewRegistry(root)
	if err != nil {
		return nil, nil, nil, err
	}
	token, err := reg.OperatorToken()
	if err != nil {
		return nil, nil, nil, err
	}
	for _, name := range []string{cfg.Agent.APIBearerTokenEnv, cfg.Response.OperatorTokenEnv, cfg.Agent.ProviderAPIKeyEnv} {
		if name != "" && strings.TrimSpace(os.Getenv(name)) == token {
			return nil, nil, nil, errors.New("CONNECTION_OPERATOR_CREDENTIAL_NOT_INDEPENDENT")
		}
	}
	selected := connection.Selection{ID: os.Getenv("KGF_CONNECTION_ID"), Version: os.Getenv("KGF_CONNECTION_VERSION")}
	manager := &connectionManager{
		registry: reg, operator: newOperatorSession(root, host, supervisorID, token), selected: selected, launchID: launch,
	}
	cfg.Cluster.ReadKubeconfigPath = ""
	if selected == (connection.Selection{}) {
		return manager, nil, nil, isolateStorage(cfg, filepath.Join(reg.Root(), "unconnected"))
	}
	check, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	p, err := reg.Validate(check, selected)
	if err != nil || os.Getenv("KGF_CONNECTION_CHECK") == "1" && p.Validation.State != connection.Connected {
		return nil, nil, nil, errors.New("CONNECTION_STARTUP_VALIDATION_FAILED")
	}
	restConfig, err := reg.RESTConfig(p)
	if err != nil {
		return nil, nil, nil, err
	}
	client, err := connection.HTTPClient(restConfig)
	if err != nil {
		return nil, nil, nil, err
	}
	reader, err := k8sadapter.OpenManaged(restConfig, client, p.ID)
	if err != nil {
		client.CloseIdleConnections()
		return nil, nil, nil, err
	}
	if err := isolateStorage(cfg, reg.DataRoot(p)); err != nil {
		client.CloseIdleConnections()
		return nil, nil, nil, err
	}
	return manager, reader, client, nil
}

func isolateStorage(cfg *config.Config, dir string) error {
	cfg.Storage.SQLitePath = filepath.Join(dir, "fusion.db")
	cfg.Storage.EvidenceDir = filepath.Join(dir, "evidence")
	cfg.Q4.RuntimeImportDir = filepath.Join(dir, "runtime-import")
	if cfg.Q2.Configured() {
		cfg.Q2.SnapshotDir = filepath.Join(dir, "q2-snapshots")
		if err := os.MkdirAll(cfg.Q2.SnapshotDir, 0700); err != nil {
			return connection.ErrStorage
		}
	}
	if err := os.MkdirAll(cfg.Q4.RuntimeImportDir, 0700); err != nil {
		return connection.ErrStorage
	}
	return nil
}

func (m *connectionManager) mount(mux *http.ServeMux) {
	mux.HandleFunc("POST "+operatorPath+"/session", m.operator.bootstrap)
	mux.HandleFunc("GET "+operatorPath, m.operator.authorize(m.status))
	mux.HandleFunc("POST "+operatorPath+"/inspect", m.operator.authorize(m.inspect))
	mux.HandleFunc("POST "+operatorPath+"/validate", m.operator.authorize(m.validate))
	mux.HandleFunc("POST "+operatorPath+"/recheck", m.operator.authorize(m.recheck))
	mux.HandleFunc("POST "+operatorPath+"/apply", m.operator.authorize(m.apply))
}

func connectionJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func connectionError(w http.ResponseWriter, status int, code string) {
	connectionJSON(w, status, map[string]string{"code": code, "error": code})
}

func decodeConnection(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 2*connection.MaxKubeconfig)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		connectionError(w, 400, "INVALID_CONNECTION_REQUEST")
		return false
	}
	return true
}

func (m *connectionManager) status(w http.ResponseWriter, _ *http.Request) {
	list, err := m.registry.List()
	switchState, switchErr := m.registry.Switch()
	if err != nil || switchErr != nil {
		connectionError(w, 500, connection.ErrStorage.Error())
		return
	}
	connectionJSON(w, 200, struct {
		Active    connection.Selection `json:"active"`
		Profiles  []connection.Profile `json:"profiles"`
		Switch    connection.Switch    `json:"switch"`
		ReadPlane string               `json:"read_plane"`
	}{m.selected, list, switchState, readPlaneState(m.app.KubernetesHealth())})
}

func (m *connectionManager) recheck(w http.ResponseWriter, r *http.Request) {
	if m.selected == (connection.Selection{}) {
		connectionError(w, 404, "NO_ACTIVE_CONNECTION")
		return
	}
	p, err := m.registry.Get(m.selected)
	if err != nil {
		connectionError(w, 500, connection.ErrStorage.Error())
		return
	}
	cfg, err := m.registry.RESTConfig(p)
	if err != nil {
		connectionError(w, 500, connection.ErrStorage.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
	defer cancel()
	p.Validation = connection.Verify(ctx, cfg)
	m.audit("recheck", p.Selection, p.Validation.State)
	connectionJSON(w, 200, p)
}

func (m *connectionManager) inspect(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Kubeconfig string `json:"kubeconfig"`
	}
	if !decodeConnection(w, r, &input) {
		return
	}
	bundle, err := connection.Parse([]byte(input.Kubeconfig))
	if err != nil {
		connectionError(w, 400, err.Error())
		return
	}
	connectionJSON(w, 200, map[string]any{"contexts": bundle.Contexts(), "current_context": bundle.CurrentContext()})
}

func (m *connectionManager) validate(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Kubeconfig string               `json:"kubeconfig"`
		Display    string               `json:"display_name"`
		Context    string               `json:"context_name"`
		Renew      connection.Selection `json:"renew"`
	}
	if !decodeConnection(w, r, &input) {
		return
	}
	profile, err := m.registry.Save([]byte(input.Kubeconfig), input.Display, input.Context, input.Renew)
	if err != nil {
		connectionError(w, 400, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
	defer cancel()
	profile, err = m.registry.Validate(ctx, profile.Selection)
	if err != nil {
		connectionError(w, 500, err.Error())
		return
	}
	m.audit("validate", profile.Selection, profile.Validation.State)
	connectionJSON(w, 200, profile)
}

func (m *connectionManager) apply(w http.ResponseWriter, r *http.Request) {
	var target connection.Selection
	if !decodeConnection(w, r, &target) {
		return
	}
	p, err := m.registry.Get(target)
	if err != nil || p.Validation.State != connection.Connected || time.Since(p.LastValidatedAt) > 5*time.Minute {
		connectionError(w, 409, "CONNECTION_REVALIDATION_REQUIRED")
		return
	}
	current, err := m.registry.Switch()
	if err != nil || current.State == "STARTING" || current.State == "ROLLING_BACK" ||
		current.State == "RESTARTING" || current.State == "DRAINING" {
		connectionError(w, 409, "CONNECTION_SWITCH_PENDING")
		return
	}
	if !m.switching.CompareAndSwap(false, true) {
		connectionError(w, 409, "CONNECTION_SWITCH_PENDING")
		return
	}
	change := connection.Switch{ID: connection.NewID(), LaunchID: m.launchID, Target: target, Previous: m.selected, State: "DRAINING"}
	if err := m.registry.SaveSwitch(change); err != nil {
		m.switching.Store(false)
		connectionError(w, 500, err.Error())
		return
	}
	m.audit("apply", target, change.State)
	connectionJSON(w, 202, change)
	go m.drain(change, 30*time.Second)
}

func (m *connectionManager) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if version := r.Header.Get("X-KGF-Connection-Version"); version != "" &&
			version != connectionVersion(m.selected) {
			connectionError(w, 409, "CONNECTION_VERSION_CHANGED")
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/analyses" {
			m.admission.RLock()
			defer m.admission.RUnlock()
			change, err := m.registry.Switch()
			if err != nil || m.switching.Load() || change.State == "STARTING" || change.State == "ROLLING_BACK" {
				connectionError(w, 503, "CONNECTION_SWITCH_PENDING")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func connectionVersion(selected connection.Selection) string {
	if selected.Version == "" {
		return "unconnected"
	}
	return selected.Version
}

func (m *connectionManager) activeRuns(ctx context.Context) (int, error) {
	if m.app.SQLite == nil {
		return 0, nil
	}
	var count int
	err := m.app.SQLite.DB().QueryRowContext(ctx,
		"SELECT count(*) FROM analysis_runs WHERE status IN ('PENDING','RUNNING')").Scan(&count)
	return count, err
}

func (m *connectionManager) drain(change connection.Switch, timeout time.Duration) {
	m.admission.Lock()
	m.admission.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		count, err := m.activeRuns(ctx)
		switch {
		case ctx.Err() != nil:
			final, stop := context.WithTimeout(context.Background(), 2*time.Second)
			change.Cancelled, err = m.activeRuns(final)
			stop()
			if err != nil {
				change.State, change.Code = "FAILED", "DRAIN_STATE_UNAVAILABLE"
			} else {
				change.State, change.Code = "RESTARTING", "DRAIN_TIMEOUT_CANCEL_ON_SHUTDOWN"
			}
		case err != nil:
			change.State, change.Code = "FAILED", "DRAIN_STATE_UNAVAILABLE"
		case count == 0:
			change.State = "RESTARTING"
		default:
			select {
			case <-ticker.C:
			case <-ctx.Done():
			}
			continue
		}
		if err := m.registry.SaveSwitch(change); err != nil {
			change.State, change.Code = "FAILED", connection.ErrStorage.Error()
			_ = m.registry.SaveSwitch(change)
		}
		if change.State == "FAILED" {
			m.switching.Store(false)
		}
		m.audit("drain", change.Target, change.State)
		return
	}
}

func (m *connectionManager) audit(action string, selected connection.Selection, state string) {
	m.app.Logger.Info("connection management", "operator", "local-operator", "action", action,
		"connection_id", selected.ID, "config_version", selected.Version, "result", state)
}

func (m *connectionManager) finishInterruptedRuns() {
	change, err := m.registry.Switch()
	if err != nil || change.LaunchID != m.launchID || change.State != "RESTARTING" || change.Cancelled == 0 {
		return
	}
	if m.app.Analysis == nil {
		change.State, change.Code = "FAILED", "DRAIN_RECONCILIATION_FAILED"
	} else {
		m.app.Analysis.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := m.app.Analysis.Reconcile(ctx)
		count, countErr := m.activeRuns(ctx)
		cancel()
		if err != nil || countErr != nil || count != 0 {
			change.State, change.Code = "FAILED", "DRAIN_RECONCILIATION_FAILED"
		}
	}
	_ = m.registry.SaveSwitch(change)
	m.audit("settle_interrupted", change.Target, change.State)
}
