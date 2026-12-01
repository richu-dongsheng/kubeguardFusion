//go:build windows

package connection

import (
	"path/filepath"
	"sync"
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
	reg := &Registry{root: filepath.Dir(path)}
	if state, err := reg.Switch(); err != nil || state.State != "RESTARTING" {
		t.Fatalf("unexpected final switch state: %s, %v", state.State, err)
	}
}

func TestSwitchReadersSeeCompleteVersionsDuringAtomicReplacement(t *testing.T) {
	reg := &Registry{root: t.TempDir()}
	if err := reg.SaveSwitch(Switch{State: "DRAINING"}); err != nil {
		t.Fatal(err)
	}
	var readers sync.WaitGroup
	stop := make(chan struct{})
	for range 3 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				value, err := reg.Switch()
				if err != nil || value.State != "DRAINING" && value.State != "RESTARTING" {
					t.Errorf("reader received an incomplete switch: %s, %v", value.State, err)
					return
				}
			}
		})
	}
	defer func() { close(stop); readers.Wait() }()
	for range 20 {
		for _, state := range []string{"DRAINING", "RESTARTING"} {
			if err := reg.SaveSwitch(Switch{State: state}); err != nil {
				t.Fatal(err)
			}
		}
	}
}
