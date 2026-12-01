//go:build windows

package connection

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestAtomicSwitchWriteSurvivesConcurrentWindowsReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "switch.json")
	if err := WriteJSON(path, Switch{State: "DRAINING"}); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- WriteJSON(path, Switch{State: "RESTARTING"}) }()
	<-time.After(80 * time.Millisecond)
	if err := windows.CloseHandle(reader); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("atomic replacement failed while the destination was briefly shared: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		t.Fatal("replacement was not readable")
	}
	reg := &Registry{root: filepath.Dir(path)}
	if state, err := reg.Switch(); err != nil || state.State != "RESTARTING" {
		t.Fatalf("unexpected final switch state: %s, %v", state.State, err)
	}
}
