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

func TestPathGeneralizationManifestDecodesOfflineAndMatchesAnalyzerInputs(t *testing.T) {
	file, err := os.Open(filepath.Join("..", "..", "docs", "experiments", "kgf-path-generalization.yaml"))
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
		t.Fatalf("decoded %d resources, want 7: %v", len(objects), objects)
	}

	const namespaceName = "kgf-path-generalization"
	const serviceAccountName = "kgf-generalization-runtime"
	const deploymentName = "kgf-generalization-web"
	const serviceName = "kgf-generalization-ingress"
	namespace := objects["Namespace"].(*corev1.Namespace)
	serviceAccount := objects["ServiceAccount"].(*corev1.ServiceAccount)
	role := objects["Role"].(*rbacv1.Role)
	roleBinding := objects["RoleBinding"].(*rbacv1.RoleBinding)
	deployment := objects["Deployment"].(*appsv1.Deployment)
	service := objects["Service"].(*corev1.Service)
	policy := objects["NetworkPolicy"].(*networkingv1.NetworkPolicy)

	if namespace.Name != namespaceName || namespace.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		t.Fatalf("unexpected namespace or Pod Security label: %+v", namespace)
	}
	if serviceAccount.Namespace != namespaceName || serviceAccount.Name != serviceAccountName || serviceAccount.AutomountServiceAccountToken == nil || !*serviceAccount.AutomountServiceAccountToken {
		t.Fatalf("unexpected ServiceAccount: %+v", serviceAccount)
	}
	if role.Namespace != namespaceName || len(role.Rules) != 1 ||
		!reflect.DeepEqual(role.Rules[0].APIGroups, []string{""}) ||
		!reflect.DeepEqual(role.Rules[0].Resources, []string{"secrets"}) ||
		!reflect.DeepEqual(role.Rules[0].Verbs, []string{"get"}) {
		t.Fatalf("Role must grant only namespaced get secrets: %+v", role)
	}
	if roleBinding.Namespace != namespaceName || roleBinding.RoleRef.Kind != "Role" || roleBinding.RoleRef.Name != role.Name ||
		len(roleBinding.Subjects) != 1 || roleBinding.Subjects[0].Kind != "ServiceAccount" ||
		roleBinding.Subjects[0].Name != serviceAccountName || roleBinding.Subjects[0].Namespace != namespaceName {
		t.Fatalf("RoleBinding does not bind the lab ServiceAccount to the namespaced Role: %+v", roleBinding)
	}
	if deployment.Namespace != namespaceName || deployment.Name != deploymentName || deployment.Spec.Replicas == nil || *deployment.Spec.Replicas != 1 ||
		deployment.Spec.Template.Spec.ServiceAccountName != serviceAccountName || deployment.Spec.Selector == nil ||
		!reflect.DeepEqual(deployment.Spec.Selector.MatchLabels, deployment.Spec.Template.Labels) {
		t.Fatalf("Deployment identity, replica count, ServiceAccount, or selector is invalid: %+v", deployment)
	}
	if len(deployment.Spec.Template.Spec.Containers) != 1 || len(deployment.Spec.Template.Spec.Containers[0].Ports) != 1 {
		t.Fatalf("expected one HTTP container and port: %+v", deployment.Spec.Template.Spec.Containers)
	}
	containerPort := deployment.Spec.Template.Spec.Containers[0].Ports[0]
	if containerPort.Name != "web" || containerPort.ContainerPort != 8080 || containerPort.Protocol != corev1.ProtocolTCP {
		t.Fatalf("unexpected workload port: %+v", containerPort)
	}

	if service.Namespace != namespaceName || service.Name != serviceName || service.Spec.Type != corev1.ServiceTypeNodePort ||
		!reflect.DeepEqual(service.Spec.Selector, deployment.Spec.Template.Labels) || len(service.Spec.Ports) != 1 {
		t.Fatalf("Service must be an independent NodePort selecting the Deployment Pods: %+v", service)
	}
	servicePort := service.Spec.Ports[0]
	if servicePort.Name != containerPort.Name || servicePort.Protocol != corev1.ProtocolTCP || servicePort.Port != 8080 ||
		servicePort.TargetPort.String() != containerPort.Name || servicePort.NodePort < 30000 || servicePort.NodePort > 32767 || servicePort.NodePort == 30080 {
		t.Fatalf("Service port must map TCP/8080 to the named container port using a distinct NodePort: %+v", servicePort)
	}

	if policy.Namespace != namespaceName || !reflect.DeepEqual(policy.Spec.PodSelector.MatchLabels, deployment.Spec.Template.Labels) ||
		!reflect.DeepEqual(policy.Spec.PolicyTypes, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}) || len(policy.Spec.Ingress) != 1 ||
		len(policy.Spec.Ingress[0].From) != 0 || len(policy.Spec.Ingress[0].Ports) != 1 {
		t.Fatalf("NetworkPolicy must select this workload and allow the modeled ingress port: %+v", policy)
	}
	policyPort := policy.Spec.Ingress[0].Ports[0]
	if policyPort.Protocol == nil || *policyPort.Protocol != corev1.ProtocolTCP || policyPort.Port == nil || policyPort.Port.IntVal != 8080 {
		t.Fatalf("NetworkPolicy must allow TCP/8080: %+v", policyPort)
	}
}
