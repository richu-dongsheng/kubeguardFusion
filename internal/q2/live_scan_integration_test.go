package q2

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// This test crosses the full Q2 boundary: a fake read-only source provides a
// real Kubernetes Deployment object, the real normalizer projects it, and the
// real Go Adapter starts the pinned Python scanner. No kubeconfig or network is
// read or used.
func TestLiveScanThroughRealKubeGuardAdapter(t *testing.T) {
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate repository root for KubeGuard-Lite")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(testFile), "../.."))
	python, reason := integrationPython(repoRoot)
	if reason != "" {
		t.Skip("real Q2 orchestration scan skipped: " + reason)
	}
	if reason = scannerReady(python); reason != "" {
		t.Skip("real Q2 orchestration scan skipped: " + reason)
	}

	engineDir := filepath.Join(repoRoot, "engines", "kubeguard-lite")
	allowedRoot := t.TempDir()
	adapter, err := kubeguard.New(kubeguard.Config{
		PythonExecutable: python,
		EngineDir:        engineDir,
		AllowedRoot:      allowedRoot,
		Timeout:          30 * time.Second,
	})
	if err != nil {
		t.Fatalf("construct KubeGuard adapter: %v", err)
	}

	tests := []struct {
		name        string
		deployment  *appsv1.Deployment
		wantFinding string
	}{
		{name: "safe Deployment completes with zero findings", deployment: integrationDeployment(false)},
		{name: "privileged and host network Deployment returns real findings", deployment: integrationDeployment(true), wantFinding: "KGL-SEC-001"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := &liveReaderFake{clusterName: "demo", deployment: test.deployment}
			service, err := NewLiveScanService(reader, NewManifestNormalizer(), adapter, allowedRoot)
			if err != nil {
				t.Fatalf("construct Q2 scan service: %v", err)
			}
			outcome := service.Scan(context.Background(), requestFor(test.deployment))
			if outcome.Failure != nil {
				t.Fatalf("live Q2 scan failed at %s (%s)", outcome.Failure.Stage, outcome.Failure.Code)
			}
			if outcome.Result == nil || outcome.Result.Status != kubeguard.StatusCompleted ||
				outcome.Result.SchemaVersion != kubeguard.ContractSchemaVersion ||
				outcome.Result.ScannerVersion != kubeguard.ScannerVersion {
				t.Fatalf("unexpected real scanner result: %#v", outcome.Result)
			}
			if test.wantFinding == "" {
				if len(outcome.Result.Findings) != 0 {
					t.Fatalf("safe Deployment returned %d Findings", len(outcome.Result.Findings))
				}
			} else {
				found := false
				for _, finding := range outcome.Result.Findings {
					if finding.RuleID == test.wantFinding {
						found = true
					}
				}
				if !found {
					t.Fatalf("real KubeGuard result did not include %s", test.wantFinding)
				}
			}
			if outcome.Source == nil || outcome.Source.UID != string(test.deployment.UID) ||
				outcome.Source.Generation != test.deployment.Generation || outcome.Source.ResourceVersion != test.deployment.ResourceVersion {
				t.Fatalf("source revision was not bound to the scanned Deployment: %#v", outcome.Source)
			}
			entries, err := os.ReadDir(allowedRoot)
			if err != nil || len(entries) != 0 {
				t.Fatalf("temporary Q2 snapshot not cleaned: entries=%d err=%v", len(entries), err)
			}
		})
	}
}

func integrationDeployment(risky bool) *appsv1.Deployment {
	allowFalse := false
	privileged := false
	if risky {
		privileged = true
	}
	return &appsv1.Deployment{
		TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "q2-integration", Namespace: "test", UID: "integration-deployment-uid",
			Generation: 3, ResourceVersion: "integration-rv-opaque",
		},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			HostNetwork:                  risky,
			AutomountServiceAccountToken: boolPointer(false),
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot:   boolPointer(true),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: []corev1.Container{{
				Name: "app", Image: "nginx:1.27.3",
				SecurityContext: &corev1.SecurityContext{
					Privileged: &privileged, AllowPrivilegeEscalation: &allowFalse,
					RunAsUser: int64Pointer(1000), RunAsNonRoot: boolPointer(true), ReadOnlyRootFilesystem: boolPointer(true),
					SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
					Capabilities:   &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
				Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{
					corev1.ResourceCPU: resource.MustParse("1"), corev1.ResourceMemory: resource.MustParse("256Mi"),
				}},
			}},
		}}},
	}
}

func boolPointer(value bool) *bool { return &value }

func int64Pointer(value int64) *int64 { return &value }
