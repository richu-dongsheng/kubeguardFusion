package q3

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
)

func TestPathDemoManifestDecodesOfflineAndMatchesAnalyzerInputs(t *testing.T) {
	file, err := os.Open(filepath.Join("..", "..", "docs", "experiments", "kgf-path-demo.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		appsv1.AddToScheme,
		rbacv1.AddToScheme,
		networkingv1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	decoder := utilyaml.NewYAMLReader(bufio.NewReader(file))
	codec := serializer.NewCodecFactory(scheme, serializer.EnableStrict).UniversalDeserializer()
	objects := make(map[string]runtime.Object)
	for {
		document, err := decoder.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read YAML document: %v", err)
		}
		if len(bytes.TrimSpace(document)) == 0 {
			continue
		}
		jsonDocument, err := utilyaml.ToJSON(document)
		if err != nil {
			t.Fatalf("convert YAML document to JSON: %v", err)
		}
		object, gvk, err := codec.Decode(jsonDocument, nil, nil)
		if err != nil {
			t.Fatalf("decode Kubernetes object: %v", err)
		}
		if gvk == nil || objects[gvk.Kind] != nil {
			t.Fatalf("missing or duplicate kind %v", gvk)
		}
		objects[gvk.Kind] = object
	}
	if len(objects) != 7 {
		t.Fatalf("decoded %d resources, want 7: %v", len(objects), objectKinds(objects))
	}

	namespace := objects["Namespace"].(*corev1.Namespace)
	if namespace.Name != "kgf-path-demo" {
		t.Fatalf("namespace=%q", namespace.Name)
	}
	serviceAccount := objects["ServiceAccount"].(*corev1.ServiceAccount)
	role := objects["Role"].(*rbacv1.Role)
	roleBinding := objects["RoleBinding"].(*rbacv1.RoleBinding)
	deployment := objects["Deployment"].(*appsv1.Deployment)
	service := objects["Service"].(*corev1.Service)
	policy := objects["NetworkPolicy"].(*networkingv1.NetworkPolicy)
	const namespaceName = "kgf-path-demo"
	const workloadLabel = "kgf-path-demo"
	if serviceAccount.Namespace != namespaceName || serviceAccount.Name != "kgf-path-demo-reader" {
		t.Fatalf("unexpected ServiceAccount identity: %s/%s", serviceAccount.Namespace, serviceAccount.Name)
	}
	if len(role.Rules) != 1 || !reflect.DeepEqual(role.Rules[0].APIGroups, []string{""}) || !reflect.DeepEqual(role.Rules[0].Resources, []string{"secrets"}) || !reflect.DeepEqual(role.Rules[0].Verbs, []string{"get"}) || role.Namespace != namespaceName {
		t.Fatalf("Role must contain only namespaced get secrets: %+v", role)
	}
	if roleBinding.Namespace != namespaceName || roleBinding.RoleRef.Kind != "Role" || roleBinding.RoleRef.Name != role.Name || len(roleBinding.Subjects) != 1 || roleBinding.Subjects[0].Kind != "ServiceAccount" || roleBinding.Subjects[0].Name != serviceAccount.Name || roleBinding.Subjects[0].Namespace != namespaceName {
		t.Fatalf("RoleBinding does not bind the demo ServiceAccount to the namespaced Role: %+v", roleBinding)
	}
	if deployment.Namespace != namespaceName || deployment.Spec.Template.Spec.ServiceAccountName != serviceAccount.Name || !reflect.DeepEqual(deployment.Spec.Selector.MatchLabels, map[string]string{"app.kubernetes.io/name": workloadLabel}) || !reflect.DeepEqual(deployment.Spec.Template.Labels, deployment.Spec.Selector.MatchLabels) {
		t.Fatalf("Deployment identity, labels, or ServiceAccount do not match: %+v", deployment.Spec)
	}
	if service.Namespace != namespaceName || service.Spec.Type != corev1.ServiceTypeNodePort || !reflect.DeepEqual(service.Spec.Selector, deployment.Spec.Selector.MatchLabels) || len(service.Spec.Ports) != 1 || service.Spec.Ports[0].Port != 8080 || service.Spec.Ports[0].NodePort != 30080 || service.Spec.Ports[0].TargetPort.String() != "http" {
		t.Fatalf("Service does not match the analyzer's NodePort/selector/port inputs: %+v", service.Spec)
	}
	if policy.Namespace != namespaceName || !reflect.DeepEqual(policy.Spec.PodSelector.MatchLabels, deployment.Spec.Selector.MatchLabels) || len(policy.Spec.PolicyTypes) != 1 || policy.Spec.PolicyTypes[0] != networkingv1.PolicyTypeIngress || len(policy.Spec.Ingress) != 1 || len(policy.Spec.Ingress[0].From) != 0 || len(policy.Spec.Ingress[0].Ports) != 1 || policy.Spec.Ingress[0].Ports[0].Protocol == nil || *policy.Spec.Ingress[0].Ports[0].Protocol != corev1.ProtocolTCP || policy.Spec.Ingress[0].Ports[0].Port == nil || policy.Spec.Ingress[0].Ports[0].Port.IntValue() != 8080 {
		t.Fatalf("NetworkPolicy does not match the demo workload's TCP/8080 ingress input: %+v", policy.Spec)
	}
}

func objectKinds(objects map[string]runtime.Object) []string {
	kinds := make([]string, 0, len(objects))
	for kind := range objects {
		kinds = append(kinds, kind)
	}
	return kinds
}
