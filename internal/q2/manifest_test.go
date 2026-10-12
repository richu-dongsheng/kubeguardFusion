package q2

import (
	"errors"
	"strings"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"gopkg.in/yaml.v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestNormalizeDeploymentProjectsOnlyScannerFields(t *testing.T) {
	deployment := testDeployment()
	deployment.Annotations = map[string]string{"owner-note": "TOP_SECRET_DEPLOYMENT_ANNOTATION"}
	deployment.Spec.Template.Annotations = map[string]string{"pod-note": "TOP_SECRET_POD_ANNOTATION"}
	deployment.Spec.Template.Labels = map[string]string{"private-label": "TOP_SECRET_LABEL"}
	deployment.Spec.Template.Spec.ImagePullSecrets = []corev1.LocalObjectReference{{Name: "TOP_SECRET_PULL_SECRET"}}
	deployment.Spec.Template.Spec.Volumes = []corev1.Volume{
		{Name: "private-config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "TOP_SECRET_CONFIGMAP"}}}},
		{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/containerd/containerd.sock", Type: hostPathType(corev1.HostPathSocket)}}},
	}
	deployment.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{
		{Name: "PLAIN_SECRET", Value: "TOP_SECRET_ENV_VALUE"},
		{Name: "FROM_SECRET", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "TOP_SECRET_SECRET_REF"}, Key: "password"}}},
	}
	deployment.Spec.Template.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "TOP_SECRET_ENVFROM"}}}}
	deployment.Spec.Template.Spec.Containers[0].Command = []string{"TOP_SECRET_COMMAND"}
	deployment.Spec.Template.Spec.Containers[0].Args = []string{"TOP_SECRET_ARGUMENT"}
	deployment.Spec.Template.Spec.Containers[0].Resources.Limits = corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("0")}

	result := mustNormalize(t, deployment)
	if !strings.Contains(string(result.YAML), "hostPath:") || !strings.Contains(string(result.YAML), "path: /var/run/containerd/containerd.sock") {
		t.Fatalf("hostPath projection missing: %s", result.YAML)
	}
	var document map[string]any
	if err := yaml.Unmarshal(result.YAML, &document); err != nil {
		t.Fatalf("normalized YAML is invalid: %v", err)
	}
	if document["apiVersion"] != "apps/v1" || document["kind"] != "Deployment" {
		t.Fatalf("unexpected scan manifest GVK: %#v", document)
	}
	metadata := document["metadata"].(map[string]any)
	if len(metadata) != 2 || metadata["name"] != "checkout" || metadata["namespace"] != "payments" {
		t.Fatalf("unexpected projected metadata: %#v", metadata)
	}
	podSpec := document["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	volumes := podSpec["volumes"].([]any)
	if len(volumes) != 2 {
		t.Fatalf("volume positions changed: %#v", volumes)
	}
	hostVolume := volumes[1].(map[string]any)
	if hostVolume["name"] != "host" || hostVolume["hostPath"].(map[string]any)["path"] != "/var/run/containerd/containerd.sock" {
		t.Fatalf("hostPath position or identity changed: %#v", hostVolume)
	}
	container := podSpec["containers"].([]any)[0].(map[string]any)
	if container["resources"].(map[string]any)["limits"].(map[string]any)["cpu"] != "0" {
		t.Fatalf("zero resource quantity was not preserved: %#v", container["resources"])
	}

	text := string(result.YAML)
	for _, secret := range []string{
		"TOP_SECRET_DEPLOYMENT_ANNOTATION", "TOP_SECRET_POD_ANNOTATION", "TOP_SECRET_LABEL",
		"TOP_SECRET_PULL_SECRET", "TOP_SECRET_CONFIGMAP", "TOP_SECRET_ENV_VALUE",
		"TOP_SECRET_SECRET_REF", "TOP_SECRET_ENVFROM", "TOP_SECRET_COMMAND", "TOP_SECRET_ARGUMENT",
		"serviceAccountName:",
	} {
		if strings.Contains(text, secret) {
			t.Errorf("sanitized manifest leaked excluded data %q", secret)
		}
	}
	for _, excludedField := range []string{"env:", "envFrom:", "command:", "args:", "imagePullSecrets:", "annotations:", "managedFields:"} {
		if strings.Contains(text, excludedField) {
			t.Errorf("sanitized manifest contains excluded field %q", excludedField)
		}
	}
	if result.Source.Ref.LogicalKey() != "test-cluster/payments/Deployment/checkout" || result.Source.UID != "uid-checkout" || result.Source.Generation != 7 || result.Source.ResourceVersion != "42" {
		t.Fatalf("source metadata was not retained: %#v", result.Source)
	}
}

func TestNormalizePreservesPointerFalseAndMissingSecurityFields(t *testing.T) {
	deployment := testDeployment()
	falseValue := false
	deployment.Spec.Template.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{AllowPrivilegeEscalation: &falseValue}
	result := mustNormalize(t, deployment)
	container := podSpecMap(t, result.YAML)["containers"].([]any)[0].(map[string]any)
	security := container["securityContext"].(map[string]any)
	if value, exists := security["allowPrivilegeEscalation"]; !exists || value != false {
		t.Fatalf("explicit false was not preserved: %#v", security)
	}

	deployment.Spec.Template.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{}
	result = mustNormalize(t, deployment)
	container = podSpecMap(t, result.YAML)["containers"].([]any)[0].(map[string]any)
	security = container["securityContext"].(map[string]any)
	if _, exists := security["allowPrivilegeEscalation"]; exists {
		t.Fatalf("missing pointer field was synthesized: %#v", security)
	}
	if _, exists := container["securityContext"]; !exists {
		t.Fatal("explicit empty container securityContext was dropped")
	}

	deployment.Spec.Template.Spec.Containers[0].Resources.Limits = corev1.ResourceList{}
	result = mustNormalize(t, deployment)
	container = podSpecMap(t, result.YAML)["containers"].([]any)[0].(map[string]any)
	limits, exists := container["resources"].(map[string]any)["limits"]
	if !exists || len(limits.(map[string]any)) != 0 {
		t.Fatalf("explicit empty limits map was lost: %#v", container["resources"])
	}
}

func TestNormalizePreservesPodAndContainerSecurityContextOverrides(t *testing.T) {
	deployment := testDeployment()
	zero, podNonRoot, containerNonRoot := int64(0), true, false
	oneThousand := int64(1000)
	deployment.Spec.Template.Spec.SecurityContext = &corev1.PodSecurityContext{
		RunAsUser: &zero, RunAsNonRoot: &podNonRoot,
		SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined},
	}
	deployment.Spec.Template.Spec.Containers = []corev1.Container{
		{Name: "inherits", Image: "example/inherits:v1"},
		{Name: "overrides", Image: "example/overrides:v1", SecurityContext: &corev1.SecurityContext{
			RunAsUser: &oneThousand, RunAsNonRoot: &containerNonRoot,
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		}},
	}
	result := mustNormalize(t, deployment)
	podSpec := podSpecMap(t, result.YAML)
	podSecurity := podSpec["securityContext"].(map[string]any)
	if podSecurity["runAsUser"] != 0 || podSecurity["runAsNonRoot"] != true || podSecurity["seccompProfile"].(map[string]any)["type"] != "Unconfined" {
		t.Fatalf("pod-level security defaults changed: %#v", podSecurity)
	}
	containers := podSpec["containers"].([]any)
	if _, exists := containers[0].(map[string]any)["securityContext"]; exists {
		t.Fatal("normalizer materialized Pod defaults onto inheriting container")
	}
	override := containers[1].(map[string]any)["securityContext"].(map[string]any)
	if override["runAsUser"] != 1000 || override["runAsNonRoot"] != false || override["seccompProfile"].(map[string]any)["type"] != "RuntimeDefault" {
		t.Fatalf("container overrides changed: %#v", override)
	}
}

func TestNormalizePreservesCapabilitiesAndInitContainerOrder(t *testing.T) {
	deployment := testDeployment()
	deployment.Spec.Template.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{
		Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"SYS_ADMIN", "NET_RAW"}, Drop: []corev1.Capability{"ALL"}},
	}
	deployment.Spec.Template.Spec.InitContainers = []corev1.Container{
		{Name: "migrate-first", Image: "example/migrate:v1", SecurityContext: &corev1.SecurityContext{Privileged: boolPtr(true)}},
		{Name: "migrate-second", Image: "example/prepare:v1"},
	}
	result := mustNormalize(t, deployment)
	podSpec := podSpecMap(t, result.YAML)
	security := podSpec["containers"].([]any)[0].(map[string]any)["securityContext"].(map[string]any)
	caps := security["capabilities"].(map[string]any)
	if !equalAnySlice(caps["add"], []any{"SYS_ADMIN", "NET_RAW"}) || !equalAnySlice(caps["drop"], []any{"ALL"}) {
		t.Fatalf("capabilities changed: %#v", caps)
	}
	initContainers := podSpec["initContainers"].([]any)
	if initContainers[0].(map[string]any)["name"] != "migrate-first" || initContainers[1].(map[string]any)["name"] != "migrate-second" {
		t.Fatalf("initContainer order changed: %#v", initContainers)
	}
	if initContainers[0].(map[string]any)["securityContext"].(map[string]any)["privileged"] != true {
		t.Fatal("initContainer type-specific configuration was lost")
	}
}

func TestNormalizeIsDeterministicAndDoesNotMutateSource(t *testing.T) {
	deployment := testDeployment()
	deployment.Spec.Template.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{
		Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"NET_RAW", "SYS_ADMIN"}},
	}
	before := deployment.DeepCopy()
	first := mustNormalize(t, deployment)
	second := mustNormalize(t, deployment)
	if string(first.YAML) != string(second.YAML) {
		t.Fatalf("normalization is unstable:\n%s\n---\n%s", first.YAML, second.YAML)
	}
	if deployment.Spec.Template.Spec.Containers[0].SecurityContext.Capabilities.Add[0] != before.Spec.Template.Spec.Containers[0].SecurityContext.Capabilities.Add[0] {
		t.Fatal("normalizer mutated the Deployment object")
	}
}

func TestNormalizeRejectsInvalidOrUnsupportedInputs(t *testing.T) {
	normalizer := NewManifestNormalizer()
	ref := testRef()
	if _, err := normalizer.Normalize(DeploymentInput{Ref: ref}); !errors.Is(err, ErrNilDeployment) {
		t.Fatalf("nil Deployment error = %v", err)
	}
	deployment := testDeployment()
	deployment.Kind = "StatefulSet"
	if _, err := normalizer.Normalize(DeploymentInput{Ref: ref, Deployment: deployment}); !errors.Is(err, ErrUnsupportedWorkload) {
		t.Fatalf("unsupported kind error = %v", err)
	}
	deployment = testDeployment()
	if _, err := normalizer.Normalize(DeploymentInput{Ref: domain.WorkloadRef{Cluster: "test-cluster", Namespace: "other", Kind: "Deployment", Name: "checkout"}, Deployment: deployment}); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("mismatched WorkloadRef error = %v", err)
	}
	deployment.Namespace = " "
	if _, err := normalizer.Normalize(DeploymentInput{Ref: ref, Deployment: deployment}); !errors.Is(err, ErrMissingIdentity) {
		t.Fatalf("missing namespace error = %v", err)
	}
	deployment = testDeployment()
	deployment.Spec.Template.Spec.Containers = nil
	if _, err := normalizer.Normalize(DeploymentInput{Ref: ref, Deployment: deployment}); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("missing containers error = %v", err)
	}
}

func TestNormalizeHostNamespacesAndOS(t *testing.T) {
	deployment := testDeployment()
	deployment.Spec.Template.Spec.HostNetwork = true
	deployment.Spec.Template.Spec.HostPID = true
	deployment.Spec.Template.Spec.HostIPC = true
	deployment.Spec.Template.Spec.AutomountServiceAccountToken = boolPtr(false)
	deployment.Spec.Template.Spec.OS = &corev1.PodOS{Name: "windows"}
	result := mustNormalize(t, deployment)
	podSpec := podSpecMap(t, result.YAML)
	if podSpec["hostNetwork"] != true || podSpec["hostPID"] != true || podSpec["hostIPC"] != true || podSpec["automountServiceAccountToken"] != false {
		t.Fatalf("pod security fields changed: %#v", podSpec)
	}
	if podSpec["os"].(map[string]any)["name"] != "windows" {
		t.Fatalf("Pod OS was lost: %#v", podSpec["os"])
	}
}

func testDeployment() *appsv1.Deployment {
	return &appsv1.Deployment{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{Name: "checkout", Namespace: "payments", UID: "uid-checkout", Generation: 7, ResourceVersion: "42"},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "api", Image: "example/checkout:v1"}},
		}}},
	}
}

func testRef() domain.WorkloadRef {
	return domain.WorkloadRef{Cluster: "test-cluster", Namespace: "payments", Kind: "Deployment", Name: "checkout", UID: "uid-checkout", APIVersion: "apps/v1"}
}

func mustNormalize(t *testing.T, deployment *appsv1.Deployment) NormalizedManifest {
	t.Helper()
	result, err := NewManifestNormalizer().Normalize(DeploymentInput{Ref: testRef(), Deployment: deployment})
	if err != nil {
		t.Fatalf("Normalize() error = %v", err)
	}
	return result
}

func podSpecMap(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatalf("invalid normalized YAML: %v", err)
	}
	return document["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
}

func hostPathType(value corev1.HostPathType) *corev1.HostPathType { return &value }

func equalAnySlice(actual any, expected []any) bool {
	values, ok := actual.([]any)
	if !ok || len(values) != len(expected) {
		return false
	}
	for i := range values {
		if values[i] != expected[i] {
			return false
		}
	}
	return true
}
