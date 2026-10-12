package q2

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestNormalizedDeploymentIsAcceptedByRealKubeGuard(t *testing.T) {
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate repository root for KubeGuard-Lite")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(testFile), "../.."))
	python, reason := integrationPython(repoRoot)
	if reason != "" {
		t.Skip("real KubeGuard-Lite scan skipped: " + reason)
	}
	if reason = scannerReady(python); reason != "" {
		t.Skip("real KubeGuard-Lite scan skipped: " + reason)
	}

	engineDir := filepath.Join(repoRoot, "engines", "kubeguard-lite")
	allowedRoot := t.TempDir()
	deployment := &appsv1.Deployment{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{Name: "privileged-check", Namespace: "test", UID: "integration-uid", Generation: 1, ResourceVersion: "1"},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			HostNetwork: true,
			SecurityContext: &corev1.PodSecurityContext{
				RunAsUser:      int64Ptr(0),
				RunAsNonRoot:   boolPtr(true),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined},
			},
			Containers: []corev1.Container{
				{Name: "inherits", Image: "example/api:v1", SecurityContext: &corev1.SecurityContext{Privileged: boolPtr(true)}},
				{Name: "overrides", Image: "example/worker:v1", SecurityContext: &corev1.SecurityContext{
					RunAsUser:      int64Ptr(1000),
					RunAsNonRoot:   boolPtr(false),
					SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
				}},
			},
			Volumes: []corev1.Volume{
				{Name: "scratch", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
				{Name: "host-runtime", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/containerd/containerd.sock", Type: hostPathType(corev1.HostPathSocket)}}},
			},
		}}},
	}
	ref := testRef()
	ref.Name = deployment.Name
	ref.Namespace = deployment.Namespace
	ref.UID = string(deployment.UID)
	normalized, err := NewManifestNormalizer().Normalize(DeploymentInput{Ref: ref, Deployment: deployment})
	if err != nil {
		t.Fatalf("Normalize() error = %v", err)
	}
	target := filepath.Join(allowedRoot, "normalized.yaml")
	if err := os.WriteFile(target, normalized.YAML, 0600); err != nil {
		t.Fatalf("write normalized fixture: %v", err)
	}
	adapter, err := kubeguard.New(kubeguard.Config{
		PythonExecutable: python,
		EngineDir:        engineDir,
		AllowedRoot:      allowedRoot,
		Timeout:          30 * time.Second,
	})
	if err != nil {
		t.Fatalf("construct KubeGuard adapter: %v", err)
	}
	result, err := adapter.Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("KubeGuard scan failed: %v", err)
	}
	if result.Status != kubeguard.StatusCompleted || result.SchemaVersion != kubeguard.ContractSchemaVersion || result.ScannerVersion != kubeguard.ScannerVersion {
		t.Fatalf("unexpected scanner contract: status=%q schema=%q scanner=%q", result.Status, result.SchemaVersion, result.ScannerVersion)
	}
	foundPrivileged, foundHostNetwork, foundHostPathIndex := false, false, false
	seccompFindings, rootFindings, nonRootOverrides := 0, 0, 0
	for _, finding := range result.Findings {
		if finding.RuleID == "KGL-SEC-001" && finding.Path != nil && *finding.Path == "spec.template.spec.containers[0].securityContext.privileged" {
			foundPrivileged = true
		}
		if finding.RuleID == "KGL-POD-001" && finding.Path != nil && *finding.Path == "spec.template.spec.hostNetwork" {
			foundHostNetwork = true
		}
		if finding.RuleID == "KGL-VOL-001" && finding.Path != nil && *finding.Path == "spec.template.spec.volumes[1].hostPath.path" {
			foundHostPathIndex = true
		}
		if finding.RuleID == "KGL-SEC-009" {
			seccompFindings++
			if finding.Path == nil || *finding.Path != "spec.template.spec.securityContext.seccompProfile" {
				t.Errorf("inherited seccomp finding lost its source path: %#v", finding)
			}
		}
		if finding.RuleID == "KGL-SEC-003" {
			rootFindings++
			if finding.Path == nil || *finding.Path != "spec.template.spec.securityContext.runAsUser" {
				t.Errorf("inherited runAsUser finding lost its source path: %#v", finding)
			}
		}
		if finding.RuleID == "KGL-SEC-004" {
			nonRootOverrides++
			if finding.Path == nil || *finding.Path != "spec.template.spec.containers[1].securityContext.runAsNonRoot" {
				t.Errorf("explicit false runAsNonRoot lost its source path: %#v", finding)
			}
		}
	}
	if !foundPrivileged || !foundHostNetwork || !foundHostPathIndex || seccompFindings != 1 || rootFindings != 1 || nonRootOverrides != 1 {
		t.Fatalf("KubeGuard did not identify projected risk fields: %#v", result.Findings)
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

func scannerReady(python string) string {
	// Windows may need more than five seconds for a cold venv to import
	// PyYAML, Typer, and Rich; avoid a false SKIP for an available scanner.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	version := exec.CommandContext(ctx, python, "--version")
	version.Env = minimalPythonEnvironment()
	output, err := version.CombinedOutput()
	if err != nil {
		return "the selected Python interpreter could not be executed"
	}
	if strings.TrimSpace(string(output)) != "Python 3.13.11" {
		return "the KubeGuard-Lite contract test requires Python 3.13.11"
	}
	imports := exec.CommandContext(ctx, python, "-c", "import typer, yaml, rich")
	imports.Env = minimalPythonEnvironment()
	if err := imports.Run(); err != nil {
		return "Python 3.13.11 is available, but PyYAML, Typer, or Rich cannot be imported"
	}
	return ""
}

func minimalPythonEnvironment() []string {
	allowed := []string{"PATH"}
	if runtime.GOOS == "windows" {
		allowed = append(allowed, "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP")
	} else {
		allowed = append(allowed, "HOME", "TMPDIR", "LANG", "LC_ALL")
	}
	values := make(map[string]string, len(allowed)+4)
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		for _, allowedKey := range allowed {
			if strings.EqualFold(key, allowedKey) {
				values[allowedKey] = value
			}
		}
	}
	values["PYTHONUTF8"] = "1"
	values["PYTHONIOENCODING"] = "utf-8"
	values["PYTHONDONTWRITEBYTECODE"] = "1"
	values["PYTHONNOUSERSITE"] = "1"
	env := make([]string, 0, len(values))
	for key, value := range values {
		env = append(env, key+"="+value)
	}
	return env
}

func int64Ptr(value int64) *int64 { return &value }
