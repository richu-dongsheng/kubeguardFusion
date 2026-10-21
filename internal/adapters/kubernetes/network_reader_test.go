package kubernetes

import (
	"context"
	"errors"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	discoveryfake "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	fake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

func TestGetNetworkSnapshotReportsCoverageAndMinimizesObjects(t *testing.T) {
	client := networkFakeClientset()
	reader, err := NewReaderWithClientset(client, "lab", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ref := networkReaderTestRef()
	snapshot, err := reader.GetNetworkSnapshot(context.Background(), ref)
	if err != nil {
		t.Fatalf("GetNetworkSnapshot: %v", err)
	}
	if snapshot.Workload == nil || snapshot.Workload.Ref.UID != ref.UID || len(snapshot.Services) != 1 || len(snapshot.EndpointSlices) != 1 || len(snapshot.Policies) != 1 || len(snapshot.Pods) != 1 {
		t.Fatalf("network snapshot missed required Kubernetes resources: %+v", snapshot)
	}
	for _, name := range []string{"deployment", "namespace", "namespaces", "pods", "replicasets", "services", "endpointslices", "networkpolicies", "cilium_policies"} {
		found := false
		for _, status := range snapshot.ReadStatus {
			if status.Resource == name && status.Complete {
				found = true
			}
		}
		if !found {
			t.Errorf("resource %q has no complete read status: %+v", name, snapshot.ReadStatus)
		}
	}
	if snapshot.Services[0].Selector["app"] != "web" || snapshot.Pods[0].Labels["app"] != "web" {
		t.Fatal("read plane did not retain only intended selector/label data")
	}
	wantCreatedAt := time.Date(2026, time.October, 21, 8, 0, 0, 0, time.UTC)
	if snapshot.Pods[0].NodeName != "node-1" || !snapshot.Pods[0].CreatedAt.Equal(wantCreatedAt) {
		t.Fatalf("Pod node and creation identity required by Hubble attribution were lost: %+v", snapshot.Pods[0])
	}
}

func TestGetNetworkSnapshotDoesNotTurnForbiddenNetworkListsIntoEmptyCoverage(t *testing.T) {
	client := networkFakeClientset()
	for _, resource := range []string{"services", "endpointslices", "networkpolicies"} {
		resource := resource
		client.PrependReactor("list", resource, func(action ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: resource}, "", errors.New("test denied"))
		})
	}
	reader, err := NewReaderWithClientset(client, "lab", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := reader.GetNetworkSnapshot(context.Background(), networkReaderTestRef())
	if err != nil {
		t.Fatalf("GetNetworkSnapshot should return partial snapshot: %v", err)
	}
	wantCodes := map[string]string{"services": "SERVICES_READ_FORBIDDEN", "endpointslices": "ENDPOINTSLICES_READ_FORBIDDEN", "networkpolicies": "NETWORKPOLICIES_READ_FORBIDDEN"}
	for resource, wantCode := range wantCodes {
		found := false
		for _, status := range snapshot.ReadStatus {
			if status.Resource == resource {
				found = true
				if status.Complete || status.Code != wantCode {
					t.Errorf("%s status incorrectly represented: %+v", resource, status)
				}
			}
		}
		if !found {
			t.Errorf("forbidden %s read has no coverage status", resource)
		}
	}
}

func TestGetNetworkSnapshotReportsForbiddenCiliumPolicyRead(t *testing.T) {
	client := networkFakeClientset()
	client.Discovery().(*discoveryfake.FakeDiscovery).Resources = []*metav1.APIResourceList{{
		GroupVersion: "cilium.io/v2",
		APIResources: []metav1.APIResource{{Name: "ciliumnetworkpolicies", Kind: "CiliumNetworkPolicy", Namespaced: true}},
	}}
	reader, err := NewReaderWithClientset(client, "lab", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}: "CiliumNetworkPolicyList",
	})
	dynamicClient.PrependReactor("list", "ciliumnetworkpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "cilium.io", Resource: "ciliumnetworkpolicies"}, "", errors.New("test denied"))
	})
	reader.dynamicClient = dynamicClient
	snapshot, err := reader.GetNetworkSnapshot(context.Background(), networkReaderTestRef())
	if err != nil {
		t.Fatalf("GetNetworkSnapshot: %v", err)
	}
	for _, status := range snapshot.ReadStatus {
		if status.Resource == "cilium_policies" && !status.Complete && status.Code == "CILIUM_POLICY_READ_FORBIDDEN" {
			return
		}
	}
	t.Fatalf("forbidden Cilium policy must be incomplete: %+v", snapshot.ReadStatus)
}

func networkReaderTestRef() domain.WorkloadRef {
	return domain.WorkloadRef{Cluster: "lab", Namespace: "app", Kind: "Deployment", Name: "web", UID: "deploy-1", APIVersion: "apps/v1"}
}

func networkFakeClientset() *fake.Clientset {
	ref := networkReaderTestRef()
	controller := true
	ready := true
	protocol := corev1.ProtocolTCP
	port := int32(8080)
	templateSelector := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}
	policyType := networkingv1.PolicyTypeIngress
	return fake.NewSimpleClientset(
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: ref.Name, Namespace: ref.Namespace, UID: types.UID(ref.UID), ResourceVersion: "deployment-rv", Generation: 3}, Spec: appsv1.DeploymentSpec{Selector: templateSelector, Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "web"}}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "example/web", Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080, Protocol: protocol}}}}}}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ref.Namespace, UID: types.UID("ns-uid"), ResourceVersion: "namespace-rv", Labels: map[string]string{"team": "payments"}}},
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "web-rs", Namespace: ref.Namespace, UID: types.UID("rs-uid"), ResourceVersion: "rs-rv", OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: ref.Name, UID: types.UID(ref.UID), Controller: &controller}}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-0", Namespace: ref.Namespace, UID: types.UID("pod-uid"), ResourceVersion: "pod-rv", CreationTimestamp: metav1.NewTime(time.Date(2026, time.October, 21, 8, 0, 0, 0, time.UTC)), Labels: map[string]string{"app": "web"}, OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-rs", UID: types.UID("rs-uid"), Controller: &controller}}}, Spec: corev1.PodSpec{NodeName: "node-1"}, Status: corev1.PodStatus{PodIP: "10.0.0.5"}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: ref.Namespace, UID: types.UID("svc-uid"), ResourceVersion: "svc-rv"}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeNodePort, Selector: map[string]string{"app": "web"}, Ports: []corev1.ServicePort{{Name: "http", Protocol: protocol, Port: 80, TargetPort: intstr.FromString("http"), NodePort: 30080}}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Name: "web-abc", Namespace: ref.Namespace, UID: types.UID("slice-uid"), ResourceVersion: "slice-rv", Labels: map[string]string{discoveryv1.LabelServiceName: "web"}}, AddressType: discoveryv1.AddressTypeIPv4, Ports: []discoveryv1.EndpointPort{{Name: ptrString("http"), Protocol: &protocol, Port: &port}}, Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.5"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "web-0", UID: types.UID("pod-uid")}}}},
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "default-deny", Namespace: ref.Namespace, UID: types.UID("np-uid"), ResourceVersion: "np-rv"}, Spec: networkingv1.NetworkPolicySpec{PodSelector: *templateSelector, PolicyTypes: []networkingv1.PolicyType{policyType}}},
	)
}

func ptrString(value string) *string { return &value }
