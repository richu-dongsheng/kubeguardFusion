package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/config"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/connection"
)

type childServer struct {
	id   string
	cmd  *exec.Cmd
	done <-chan struct{}
}

type supervisor struct {
	ctx       context.Context
	launchDir string
	launchID  string
	registry  *connection.Registry
	config    config.Config
}

func connectionRoot() (string, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return "", connection.ErrStorage
	}
	install, err := filepath.Abs(".")
	if err != nil {
		return "", connection.ErrStorage
	}
	install, err = filepath.EvalSymlinks(install)
	if err != nil {
		return "", connection.ErrStorage
	}
	hash := sha256.Sum256([]byte(strings.ToLower(install)))
	return filepath.Join(root, "KubeGuardFusion", "connections", hex.EncodeToString(hash[:16])), nil
}

func superviseCommand(ctx context.Context, command string) error {
	root, err := connectionRoot()
	if err != nil {
		return err
	}
	reg, err := connection.NewRegistry(root)
	if err != nil {
		return err
	}
	if command == "--prepare-browser" {
		path, err := prepareBrowser(reg, os.Getenv("KGF_LIVE_ADDRESS"), os.Getenv("KGF_SUPERVISOR_ID"))
		if err == nil {
			fmt.Fprintln(os.Stdout, base64.StdEncoding.EncodeToString([]byte(path)))
		}
		return err
	}
	dir, id := os.Getenv("KGF_LAUNCH_DIR"), os.Getenv("KGF_LAUNCH_ID")
	cfg, err := loadConfig()
	if err != nil || cfg.ReplayMode() || !config.IsLoopbackListenHost(cfg.Server.Host) ||
		cfg.Cluster.WriteEnabled || cfg.Response.Enabled || !filepath.IsAbs(dir) || !launchIDPattern.MatchString(id) {
		return errors.New("SUPERVISOR_CONFIGURATION_INVALID")
	}
	s := supervisor{ctx: ctx, launchDir: dir, launchID: id, registry: reg, config: cfg}
	return s.run()
}

func (s supervisor) start(selection connection.Selection, candidate bool) (*childServer, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, errors.New("SERVER_EXECUTABLE_UNAVAILABLE")
	}
	cmd := exec.Command(exe)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	id := connection.NewID()
	cmd.Env = append(os.Environ(),
		"KGF_LAUNCH_ID="+id,
		"KGF_SUPERVISOR_ID="+s.launchID,
		"KGF_LIVE_HOST="+s.config.Server.Addr(),
		"KGF_CONNECTION_ROOT="+s.registry.Root(),
		"KGF_CONNECTION_ID="+selection.ID,
		"KGF_CONNECTION_VERSION="+selection.Version)
	if candidate {
		cmd.Env = append(cmd.Env, "KGF_CONNECTION_CHECK=1")
	} else {
		cmd.Env = append(cmd.Env, "KGF_CONNECTION_CHECK=0")
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.New("SERVER_START_FAILED")
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	return &childServer{id: id, cmd: cmd, done: done}, nil
}

func (s supervisor) stopping() bool {
	if s.ctx.Err() != nil {
		return true
	}
	info, err := os.Lstat(filepath.Join(s.launchDir, s.launchID+".stop"))
	return err == nil && info.Mode().IsRegular()
}

func (s supervisor) stop(child *childServer) error {
	if child == nil {
		return nil
	}
	_ = os.WriteFile(filepath.Join(s.launchDir, child.id+".stop"), nil, 0600)
	select {
	case <-child.done:
		return nil
	case <-time.After(22 * time.Second):
		return errors.New("SERVER_SHUTDOWN_TIMEOUT")
	}
}

func (s supervisor) ready(child *childServer, selection connection.Selection, candidate bool) (string, error) {
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	address := "http://" + s.config.Server.Addr()
	deadline := time.Now().Add(37 * time.Second)
	for time.Now().Before(deadline) {
		if s.stopping() {
			return "", errors.New("SUPERVISOR_STOP_REQUESTED")
		}
		select {
		case <-child.done:
			return "", errors.New("SERVER_EXITED_DURING_START")
		default:
		}
		// The child creates its own marker only after it binds the listener.
		bound, err := os.ReadFile(filepath.Join(s.launchDir, child.id+".address"))
		if err == nil && string(bound) == address {
			response, err := client.Get(address + "/health")
			if err == nil {
				var health healthResponse
				decodeErr := json.NewDecoder(response.Body).Decode(&health)
				_ = response.Body.Close()
				if response.StatusCode == 200 && decodeErr == nil && health.Service == "kubeguard-fusion" &&
					health.Version == releaseVersion && health.Revision == releaseRevision &&
					health.Mode == "LIVE" && health.Persistence == "AVAILABLE" && health.Connection != nil &&
					*health.Connection == selection && (!candidate ||
					(health.ReadPlane == "AVAILABLE" && health.Analysis == "AVAILABLE")) {
					return address, nil
				}
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return "", errors.New("SERVER_HEALTH_CHECK_FAILED")
}

func (s supervisor) startReady(selection connection.Selection, candidate bool) (*childServer, string, error) {
	child, err := s.start(selection, candidate)
	if err != nil {
		return nil, "", err
	}
	address, err := s.ready(child, selection, candidate)
	if err != nil {
		if stopErr := s.stop(child); stopErr != nil {
			return child, "", stopErr
		}
		return nil, "", err
	}
	return child, address, nil
}

func (s supervisor) run() error {
	active, err := s.registry.Active()
	if err != nil {
		return err
	}
	interrupted, err := s.registry.Switch()
	if err != nil {
		return err
	}
	switch interrupted.State {
	case "DRAINING", "RESTARTING", "STARTING", "ROLLING_BACK":
		interrupted.State, interrupted.Code = "FAILED", "SUPERVISOR_INTERRUPTED"
		if active == interrupted.Target {
			interrupted.State, interrupted.Code = "APPLIED", ""
		}
		if err := s.registry.SaveSwitch(interrupted); err != nil {
			return err
		}
	}
	child, address, err := s.startReady(active, false)
	if err != nil {
		return err
	}
	defer func() { _ = s.stop(child) }()
	if err := os.WriteFile(filepath.Join(s.launchDir, s.launchID+".address"), []byte(address), 0600); err != nil {
		return errors.New("SUPERVISOR_ADDRESS_FAILED")
	}
	for !s.stopping() {
		change, err := s.registry.Switch()
		if err != nil {
			return err
		}
		if change.State == "RESTARTING" && change.LaunchID == child.id && change.Previous == active {
			if err := s.stop(child); err != nil {
				change.State, change.Code = "FAILED", err.Error()
				_ = s.registry.SaveSwitch(change)
				return err
			}
			change, err = s.registry.Switch()
			if err != nil {
				return err
			}
			if change.State == "FAILED" {
				child, _, err = s.startReady(active, false)
				if err != nil {
					return err
				}
				continue
			}
			child, active, err = s.switchConnection(change, active)
			if err != nil {
				return err
			}
		} else {
			select {
			case <-child.done:
				return errors.New("MANAGED_SERVER_EXITED")
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	return s.stop(child)
}

func (s supervisor) switchConnection(change connection.Switch, previous connection.Selection) (*childServer, connection.Selection, error) {
	change.State = "STARTING"
	if err := s.registry.SaveSwitch(change); err != nil {
		return nil, previous, err
	}
	child, _, startErr := s.startReady(change.Target, true)
	if startErr == nil {
		if err := s.registry.SaveActive(change.Target); err == nil {
			change.State = "APPLIED"
			if err := s.registry.SaveSwitch(change); err == nil {
				return child, change.Target, nil
			}
			if err := s.registry.SaveActive(previous); err != nil {
				return child, change.Target, err
			}
		}
		startErr = connection.ErrStorage
		if err := s.stop(child); err != nil {
			return child, previous, err
		}
	}
	if child != nil && startErr.Error() == "SERVER_SHUTDOWN_TIMEOUT" {
		change.State, change.Code = "FAILED", startErr.Error()
		_ = s.registry.SaveSwitch(change)
		return child, previous, startErr
	}
	change.State, change.Code = "ROLLING_BACK", startErr.Error()
	if err := s.registry.SaveSwitch(change); err != nil {
		return nil, previous, err
	}
	child, _, err := s.startReady(previous, false)
	if err != nil {
		change.State, change.Code = "FAILED", "ROLLBACK_START_FAILED"
		_ = s.registry.SaveSwitch(change)
		return child, previous, errors.New(change.Code)
	}
	change.State = "ROLLED_BACK"
	return child, previous, s.registry.SaveSwitch(change)
}
