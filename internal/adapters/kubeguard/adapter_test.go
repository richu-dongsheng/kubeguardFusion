package kubeguard

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if code, handled := runAdapterTestChild(); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// The Go test executable stands in for the configured Python interpreter in
// process-boundary tests. The adapter still supplies its fixed three arguments
// directly, without a shell; the real interpreter is exercised separately.
func runAdapterTestChild() (int, bool) {
	args := os.Args
	if len(args) != 4 || filepath.Base(args[1]) != "cli.py" || args[2] != "scan-json" {
		return 0, false
	}
	input, err := readTestInput(args[3])
	if err != nil {
		return 90, true
	}
	mode := strings.TrimSpace(string(input))
	switch mode {
	case "emit-completed":
		_, _ = os.Stdout.Write([]byte(completedContract))
		return 0, true
	case "emit-partial":
		_, _ = os.Stdout.Write([]byte(partialContract))
		return 0, true
	case "emit-failed":
		_, _ = os.Stdout.Write([]byte(failedContract))
		return 1, true
	case "emit-invalid-json":
		_, _ = os.Stdout.Write([]byte("{invalid"))
		return 0, true
	case "emit-exit-mismatch":
		_, _ = os.Stdout.Write([]byte(completedContract))
		return 7, true
	case "emit-large-stdout":
		floodTestOutput(os.Stdout)
		return 0, true
	case "emit-large-stderr":
		floodTestOutput(os.Stderr)
		return 0, true
	case "sleep":
		time.Sleep(30 * time.Second)
		return 0, true
	case "check-filtered-env":
		if os.Getenv("KUBECONFIG") != "" || os.Getenv("PYTHONPATH") != "" {
			_, _ = os.Stderr.Write([]byte("sensitive environment leaked"))
			return 2, true
		}
		_, _ = os.Stdout.Write([]byte(completedContract))
		return 0, true
	default:
		return 91, true
	}
}

func readTestInput(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return os.ReadFile(path)
	}
	var input []byte
	err = filepath.WalkDir(path, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if input == nil && !entry.IsDir() && isYAMLPath(current) {
			input, err = os.ReadFile(current)
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if input == nil {
		return nil, os.ErrNotExist
	}
	return input, nil
}

func floodTestOutput(file *os.File) {
	chunk := bytes.Repeat([]byte("x"), 4096)
	for {
		if _, err := file.Write(chunk); err != nil {
			return
		}
	}
}

func TestScanCompletedAndPartialZeroFindingsRemainDistinct(t *testing.T) {
	adapter, target := newTestAdapter(t, "emit-completed", Config{})
	completed, err := adapter.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("Scan() completed error = %v", err)
	}
	if completed.Status != StatusCompleted || len(completed.Findings) != 0 {
		t.Fatalf("unexpected completed result: %#v", completed)
	}

	writeTarget(t, target, "emit-partial")
	partial, err := adapter.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("Scan() partial error = %v", err)
	}
	if partial.Status != StatusPartial || len(partial.Findings) != 0 {
		t.Fatalf("unexpected partial result: %#v", partial)
	}
}

func TestScanReturnsFailedStatusAndSafeDiagnostics(t *testing.T) {
	adapter, target := newTestAdapter(t, "emit-failed", Config{})
	result, err := adapter.Scan(context.Background(), target)
	if !errors.Is(err, ErrScannerFailed) {
		t.Fatalf("Scan() error = %v, want ErrScannerFailed", err)
	}
	var scannerErr *ScannerFailureError
	if !errors.As(err, &scannerErr) || len(scannerErr.Diagnostics) != 1 || scannerErr.Diagnostics[0].Code != "INPUT_INVALID" {
		t.Fatalf("scanner failure did not preserve safe diagnostics: %#v", scannerErr)
	}
	if result.Status != StatusFailed || result.Diagnostics[0].Code != "INPUT_INVALID" {
		t.Fatalf("unexpected failed result: %#v", result)
	}
}

func TestScanRejectsMalformedJSONAndExitStatusMismatch(t *testing.T) {
	tests := []struct {
		mode string
		want error
	}{
		{mode: "emit-invalid-json", want: ErrInvalidJSON},
		{mode: "emit-exit-mismatch", want: ErrExitStatus},
	}
	for _, test := range tests {
		t.Run(test.mode, func(t *testing.T) {
			adapter, target := newTestAdapter(t, test.mode, Config{})
			_, err := adapter.Scan(context.Background(), target)
			if !errors.Is(err, test.want) {
				t.Fatalf("Scan() error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestScanEnforcesIndependentOutputLimits(t *testing.T) {
	for _, test := range []struct {
		mode  string
		field string
	}{
		{mode: "emit-large-stdout", field: "stdout"},
		{mode: "emit-large-stderr", field: "stderr"},
	} {
		t.Run(test.field, func(t *testing.T) {
			limits := Config{MaxStdoutBytes: 128, MaxStderrBytes: 96}
			adapter, target := newTestAdapter(t, test.mode, limits)
			_, err := adapter.Scan(context.Background(), target)
			if !errors.Is(err, ErrOutputLimit) {
				t.Fatalf("Scan() error = %v, want ErrOutputLimit", err)
			}
		})
	}
}

func TestScanTimeoutAndCallerCancellationStopChild(t *testing.T) {
	t.Run("adapter timeout", func(t *testing.T) {
		adapter, target := newTestAdapter(t, "sleep", Config{Timeout: 150 * time.Millisecond})
		started := time.Now()
		_, err := adapter.Scan(context.Background(), target)
		if !errors.Is(err, ErrTimeout) {
			t.Fatalf("Scan() error = %v, want ErrTimeout", err)
		}
		if time.Since(started) > 5*time.Second {
			t.Fatal("timed out scanner process was not stopped promptly")
		}
	})

	t.Run("caller cancellation", func(t *testing.T) {
		adapter, target := newTestAdapter(t, "sleep", Config{})
		ctx, cancel := context.WithCancel(context.Background())
		finished := make(chan error, 1)
		go func() {
			_, err := adapter.Scan(ctx, target)
			finished <- err
		}()
		time.Sleep(100 * time.Millisecond)
		cancel()
		select {
		case err := <-finished:
			if !errors.Is(err, ErrCancelled) {
				t.Fatalf("Scan() error = %v, want ErrCancelled", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("cancelled scanner process did not stop promptly")
		}
	})
}

func TestScanReportsUnavailableWithoutLeakingExecutablePath(t *testing.T) {
	adapter, target := newTestAdapter(t, "emit-completed", Config{})
	adapter.pythonExecutable = filepath.Join(t.TempDir(), "private-interpreter-secret.exe")
	_, err := adapter.Scan(context.Background(), target)
	if !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("Scan() error = %v, want ErrScannerUnavailable", err)
	}
	if strings.Contains(err.Error(), "private-interpreter-secret") {
		t.Fatalf("error leaked interpreter path: %v", err)
	}
}

func TestScanFiltersCredentialEnvironmentAndStagesInput(t *testing.T) {
	t.Setenv("KUBECONFIG", "private-kubeconfig-secret")
	t.Setenv("PYTHONPATH", "private-python-path")
	adapter, target := newTestAdapter(t, "check-filtered-env", Config{})
	result, err := adapter.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if result.Status != StatusCompleted {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestScanValidatesTargetAuthorizationAndInputLimits(t *testing.T) {
	adapter, target := newTestAdapter(t, "emit-completed", Config{MaxInputBytes: 4})
	writeTarget(t, target, "0123456789")
	if _, err := adapter.Scan(context.Background(), target); !errors.Is(err, ErrInputLimit) {
		t.Fatalf("oversize input error = %v, want ErrInputLimit", err)
	}
	if _, err := adapter.Scan(context.Background(), filepath.Join(filepath.Dir(target), "missing.yaml")); !errors.Is(err, ErrInputNotFound) {
		t.Fatalf("missing input error = %v, want ErrInputNotFound", err)
	}
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	if err := os.WriteFile(outside, []byte("apiVersion: v1\nkind: Pod\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.Scan(context.Background(), outside); !errors.Is(err, ErrInputRejected) {
		t.Fatalf("out-of-root input error = %v, want ErrInputRejected", err)
	}
}

func TestScanAcceptsAuthorizedYAMLDirectory(t *testing.T) {
	adapter, target := newTestAdapter(t, "emit-completed", Config{})
	directory := filepath.Join(filepath.Dir(target), "yaml-set")
	nested := filepath.Join(directory, "nested")
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}
	writeTarget(t, filepath.Join(nested, "one.yml"), "emit-completed")
	if err := os.WriteFile(filepath.Join(directory, "notes.txt"), []byte("ignored"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := adapter.Scan(context.Background(), directory)
	if err != nil {
		t.Fatalf("Scan() directory error = %v", err)
	}
	if result.Status != StatusCompleted {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestNewRejectsUnboundedConfiguration(t *testing.T) {
	engineDir, inputRoot := makeTestRoots(t)
	if _, err := New(Config{
		PythonExecutable: os.Args[0],
		EngineDir:        engineDir,
		AllowedRoot:      inputRoot,
		MaxInputBytes:    maxInputBytes + 1,
	}); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("New() error = %v, want ErrInvalidConfiguration", err)
	}
}

func newTestAdapter(t *testing.T, mode string, limits Config) (*Adapter, string) {
	t.Helper()
	engineDir, inputRoot := makeTestRoots(t)
	target := filepath.Join(inputRoot, "target.yaml")
	writeTarget(t, target, mode)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	limits.PythonExecutable = executable
	limits.EngineDir = engineDir
	limits.AllowedRoot = inputRoot
	if limits.MaxInputBytes == 0 {
		limits.MaxInputBytes = 1 << 20
	}
	if limits.MaxStdoutBytes == 0 {
		limits.MaxStdoutBytes = 1 << 20
	}
	if limits.MaxStderrBytes == 0 {
		limits.MaxStderrBytes = 1 << 20
	}
	adapter, err := New(limits)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return adapter, target
}

func makeTestRoots(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	engineDir := filepath.Join(root, "engine")
	inputRoot := filepath.Join(root, "inputs")
	if err := os.MkdirAll(engineDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(inputRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(engineDir, "cli.py"), []byte("# test process boundary\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return engineDir, inputRoot
}

func writeTarget(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}
