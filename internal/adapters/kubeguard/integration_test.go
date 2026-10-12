package kubeguard

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The test prefers KUBEGUARD_LITE_PYTHON and otherwise discovers the Fusion
// checkout's var/venvs/kgl interpreter. It uses only checked-in YAML fixtures
// and makes no network or Kubernetes calls. Missing prerequisites are reported
// as SKIP with the specific unavailable prerequisite.
func TestPythonScannerJSONContract(t *testing.T) {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate repository fixtures")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(filename), "../../.."))
	python, discoveryErr := integrationPython(repoRoot)
	if discoveryErr != "" {
		t.Skip("real KubeGuard-Lite integration skipped: " + discoveryErr)
	}
	if readinessErr := pythonScannerReadiness(python); readinessErr != "" {
		t.Skip("real KubeGuard-Lite integration skipped: " + readinessErr)
	}

	engineDir := filepath.Join(repoRoot, "engines", "kubeguard-lite")
	fixtureRoot := filepath.Join(engineDir, "tests", "fixtures", "json-contract")
	adapter, err := New(Config{
		PythonExecutable: python,
		EngineDir:        engineDir,
		AllowedRoot:      fixtureRoot,
		Timeout:          30 * time.Second,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	tests := []struct {
		name       string
		file       string
		status     Status
		findings   int
		failedCode string
	}{
		{name: "safe YAML completes with zero findings", file: "safe.yaml", status: StatusCompleted, findings: 0},
		{name: "real risky YAML reports findings", file: "workloads.yaml", status: StatusCompleted, findings: 1},
		{name: "mixed supported and unsupported kinds are partial", file: "mixed.yaml", status: StatusPartial, findings: 0},
		{name: "invalid YAML returns structured failure", file: "invalid.yaml", status: StatusFailed, failedCode: "INPUT_INVALID"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			target := filepath.Join(fixtureRoot, test.file)
			before, err := fileSHA256(target)
			if err != nil {
				t.Fatal("unable to hash scanner fixture")
			}
			result, scanErr := adapter.Scan(context.Background(), target)
			after, hashErr := fileSHA256(target)
			if hashErr != nil || before != after {
				t.Fatal("scanner adapter changed its source fixture")
			}
			if result.SchemaVersion != ContractSchemaVersion || result.ScannerVersion != ScannerVersion {
				t.Fatalf("versions = schema %q scanner %q, want schema %q scanner %q",
					result.SchemaVersion, result.ScannerVersion, ContractSchemaVersion, ScannerVersion)
			}

			if result.Status != test.status {
				t.Fatalf("status = %q, want %q (error: %v)", result.Status, test.status, scanErr)
			}
			if test.status == StatusFailed {
				if !errors.Is(scanErr, ErrScannerFailed) {
					t.Fatalf("error = %v, want ErrScannerFailed", scanErr)
				}
				if len(result.Diagnostics) == 0 || result.Diagnostics[0].Code != test.failedCode {
					t.Fatalf("diagnostics = %#v, want code %q", result.Diagnostics, test.failedCode)
				}
				return
			}
			if scanErr != nil {
				t.Fatalf("Scan() error = %v", scanErr)
			}
			if len(result.Findings) < test.findings {
				t.Fatalf("findings = %d, want at least %d", len(result.Findings), test.findings)
			}
			if test.file == "safe.yaml" && len(result.Findings) != 0 {
				t.Fatalf("safe fixture returned %d findings", len(result.Findings))
			}
			if test.file == "mixed.yaml" && (result.ResourceCounts.Total != 3 || result.ResourceCounts.Scanned != 1 || result.ResourceCounts.Skipped != 2) {
				t.Fatalf("mixed coverage counts = %#v", result.ResourceCounts)
			}
			if test.file == "workloads.yaml" {
				foundPrivileged := false
				for _, finding := range result.Findings {
					if finding.RuleID == "KGL-SEC-001" && finding.Severity == "HIGH" {
						foundPrivileged = true
					}
				}
				if !foundPrivileged {
					t.Fatal("real risk fixture did not return the expected privileged-container finding")
				}
			}
		})
	}
}

func integrationPython(repoRoot string) (string, string) {
	if python := strings.TrimSpace(os.Getenv("KUBEGUARD_LITE_PYTHON")); python != "" {
		return python, ""
	}

	venvPython := filepath.Join("var", "venvs", "kgl", "bin", "python")
	if runtime.GOOS == "windows" {
		venvPython = filepath.Join("var", "venvs", "kgl", "Scripts", "python.exe")
	}
	python := filepath.Join(repoRoot, venvPython)
	info, err := os.Stat(python)
	if err == nil && info.Mode().IsRegular() {
		return python, ""
	}
	return "", "KUBEGUARD_LITE_PYTHON is unset and repository venv var/venvs/kgl was not found"
}

func pythonScannerReadiness(python string) string {
	// On Windows, importing the scanner dependencies can take several seconds
	// on a cold interpreter start. Keep readiness bounded without mistaking a
	// slow but healthy local venv for missing dependencies.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	version, ok := runPythonPreflight(ctx, python, "--version")
	if !ok {
		return "the configured Python interpreter could not be executed"
	}
	if strings.TrimSpace(version) != "Python 3.13.11" {
		return "the KubeGuard-Lite contract test requires Python 3.13.11"
	}
	_, ok = runPythonPreflight(ctx, python, "-c", "import typer, yaml, rich")
	if !ok {
		return "Python 3.13.11 is available, but PyYAML, Typer, or Rich cannot be imported"
	}
	return ""
}

func runPythonPreflight(ctx context.Context, python string, args ...string) (string, bool) {
	command := exec.CommandContext(ctx, python, args...)
	command.Env = scannerEnvironment()
	stdout := newLimitedBuffer(4096, func() {})
	stderr := newLimitedBuffer(4096, func() {})
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil || stdout.overflowed() || stderr.overflowed() || ctx.Err() != nil {
		return "", false
	}
	return string(stdout.Bytes()) + string(stderr.Bytes()), true
}

func fileSHA256(path string) ([32]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(data), nil
}
