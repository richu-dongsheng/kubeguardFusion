// Package cluster_test verifies the read-plane contract through the boundary the
// rest of the platform actually consumes.
//
// It is an external test package, so it can import the client-go adapter and
// drive it with a fake clientset. That keeps the contract tests (construction,
// error classification, mapping) at the point where the dependency direction is
// defined: internal/foundation/cluster owns the port, and this test proves the
// port behaves as the architecture requires without a real cluster
// (TASK-M1-001 Part H item 10).
package cluster_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/version"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	k8sadapter "github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubernetes"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
)

// newReader builds a cluster.Reader implementation around a fake clientset.
func newReader(t *testing.T, objects ...runtime.Object) (cluster.Reader, *fake.Clientset) {
	t.Helper()

	clientset := fake.NewClientset(objects...)
	reader, err := k8sadapter.NewReaderWithClientset(clientset, "demo-cluster", 2*time.Second)
	if err != nil {
		t.Fatalf("NewReaderWithClientset: %v", err)
	}
	return reader, clientset
}

// TestReaderConstructionRejectsNilClientset covers construction validation.
func TestReaderConstructionRejectsNilClientset(t *testing.T) {
	if _, err := k8sadapter.NewReaderWithClientset(nil, "demo-cluster", time.Second); err == nil {
		t.Error("constructing a reader with a nil clientset must fail")
	}
}

// TestOpenWithoutUsableKubeconfigFailsClearly verifies construction fails with a
// clear error and never echoes credential-bearing paths (agent.md §14).
func TestOpenWithoutUsableKubeconfigFailsClearly(t *testing.T) {
	const secretPath = "/home/competition-user/secret-kubeconfig.yaml"

	_, err := k8sadapter.Open(k8sadapter.Options{
		Cluster:        "demo-cluster",
		KubeconfigPath: secretPath,
		Context:        "demo",
	})
	if err == nil {
		t.Fatal("Open succeeded with a non-existent kubeconfig")
	}
	if strings.Contains(err.Error(), secretPath) || strings.Contains(err.Error(), "competition-user") {
		t.Errorf("Open error leaked the kubeconfig path: %v", err)
	}
	if !strings.Contains(err.Error(), "kubeconfig") {
		t.Errorf("Open error should mention kubeconfig, got: %v", err)
	}
}

// TestClusterIdentityDefaults verifies an empty cluster name still yields a usable
// logical identity rather than an empty string in every WorkloadRef.
func TestClusterIdentityDefaults(t *testing.T) {
	reader, err := k8sadapter.NewReaderWithClientset(fake.NewClientset(), "   ", 0)
	if err != nil {
		t.Fatalf("NewReaderWithClientset: %v", err)
	}
	if got, want := reader.Cluster(), "default"; got != want {
		t.Errorf("Cluster() = %q, want %q", got, want)
	}
}

// TestHealthReportsReachable verifies the connectivity probe reports the server
// version when the API server answers.
func TestHealthReportsReachable(t *testing.T) {
	reader, clientset := newReader(t)

	discovery, ok := clientset.Discovery().(*fakediscovery.FakeDiscovery)
	if !ok {
		t.Fatal("fake clientset discovery has an unexpected type")
	}
	discovery.FakedServerVersion = &version.Info{Major: "1", Minor: "35", GitVersion: "v1.35.9+k3s1"}

	info := reader.Health(context.Background())

	if info.Status != cluster.ConnectivityReachable {
		t.Errorf("status = %s, want REACHABLE (error: %s)", info.Status, info.Error)
	}
	if info.Cluster != "demo-cluster" {
		t.Errorf("cluster = %q, want demo-cluster", info.Cluster)
	}
	if info.GitVersion != "v1.35.9+k3s1" {
		t.Errorf("git_version = %q", info.GitVersion)
	}
	if info.CheckedAt.IsZero() {
		t.Error("checked_at must be set")
	}
}

// TestHealthIsUnknownWhenUnreachable verifies Health never returns an error for an
// unreachable cluster: the verdict travels in the result so callers can record
// SourceHealth without branching on error types, and UNKNOWN must not be rendered
// as healthy.
func TestHealthIsUnknownWhenUnreachable(t *testing.T) {
	reader, clientset := newReader(t)
	clientset.PrependReactor("get", "version", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("connection refused")
	})

	info := reader.Health(context.Background())

	if info.Status != cluster.ConnectivityUnknown {
		t.Errorf("status = %s, want UNKNOWN", info.Status)
	}
	if info.Error == "" {
		t.Error("an unreachable cluster must carry a non-sensitive error summary")
	}
}

// TestUninitializedReaderIsHonest verifies an uninitialized reader degrades to
// UNKNOWN and refuses to return empty lists that would look like "nothing found".
//
// A typed nil pointer is used so the call still reaches the implementation's nil
// guard, which is the situation the platform actually has when the read plane
// could not be constructed.
func TestUninitializedReaderIsHonest(t *testing.T) {
	var reader *k8sadapter.Reader

	info := reader.Health(context.Background())
	if info.Status != cluster.ConnectivityUnknown {
		t.Errorf("status = %s, want UNKNOWN", info.Status)
	}
	if info.Error == "" {
		t.Error("an uninitialized reader must explain itself")
	}
	if reader.Cluster() != "" {
		t.Errorf("nil reader Cluster() = %q, want empty", reader.Cluster())
	}

	ctx := context.Background()
	if _, err := reader.GetServerVersion(ctx); err == nil {
		t.Error("GetServerVersion on a nil reader succeeded")
	}
	if _, err := reader.ListNamespaces(ctx, cluster.ListOptions{}); err == nil {
		t.Error("ListNamespaces on a nil reader succeeded")
	}
	if _, err := reader.ListWorkloads(ctx, cluster.ListOptions{}); err == nil {
		t.Error("ListWorkloads on a nil reader succeeded")
	}
	if _, err := reader.ListPods(ctx, cluster.ListOptions{}); err == nil {
		t.Error("ListPods on a nil reader succeeded")
	}
}

// TestListWorkloadsMapsDeployment verifies the Deployment mapping, including the
// AnalysisBasis fields that decide whether an earlier Q2/Q3 result is still valid
// (03 §5, §9).
func TestListWorkloadsMapsDeployment(t *testing.T) {
	replicas := int32(3)
	created := metav1.NewTime(time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC))

	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "payment-api",
			Namespace:         "payment",
			UID:               "dep-uid-1",
			ResourceVersion:   "918273",
			Generation:        7,
			Labels:            map[string]string{"app": "payment-api", "tier": "backend"},
			CreationTimestamp: created,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "payment-api"}},
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					ServiceAccountName: "payment-sa",
					Containers: []corev1.Container{
						{Name: "api", Image: "ghcr.io/demo/payment-api@sha256:abcdef"},
					},
				},
			},
		},
		Status: appsv1.DeploymentStatus{ReadyReplicas: 2},
	}

	reader, _ := newReader(t, deployment)

	result, err := reader.ListWorkloads(context.Background(), cluster.ListOptions{Namespace: "payment"})
	if err != nil {
		t.Fatalf("ListWorkloads: %v", err)
	}
	if len(result.Items) != 1 {
		t.Fatalf("got %d workloads, want 1", len(result.Items))
	}

	snapshot := result.Items[0]

	if got, want := snapshot.Ref.LogicalKey(), "demo-cluster/payment/Deployment/payment-api"; got != want {
		t.Errorf("LogicalKey() = %q, want %q", got, want)
	}
	if snapshot.Ref.UID != "dep-uid-1" {
		t.Errorf("uid = %q, want dep-uid-1", snapshot.Ref.UID)
	}
	if snapshot.Generation != 7 || snapshot.ResourceVersion != "918273" {
		t.Errorf("generation/resourceVersion = %d/%q", snapshot.Generation, snapshot.ResourceVersion)
	}
	if snapshot.ReplicasDesired != 3 || snapshot.ReplicasReady != 2 {
		t.Errorf("replicas = %d/%d, want 3/2", snapshot.ReplicasDesired, snapshot.ReplicasReady)
	}
	if snapshot.ServiceAccountName != "payment-sa" {
		t.Errorf("service_account_name = %q, want payment-sa", snapshot.ServiceAccountName)
	}
	if !snapshot.CreatedAt.Equal(created.UTC()) {
		t.Errorf("created_at = %v, want %v", snapshot.CreatedAt, created.UTC())
	}
	if len(snapshot.TemplateImages) != 1 || !snapshot.TemplateImages[0].HasStableIdentity() {
		t.Errorf("template images = %+v, want one digest-pinned image", snapshot.TemplateImages)
	}
}

// TestListPodsMapsLiveDigestIdentity is the Q1 identity test.
//
// The kubelet-reported imageID (not the declared image) is the authoritative live
// identity, and the Pod UID plus owner chain are what runtime events correlate on
// (03 §7, §15, §29).
func TestListPodsMapsLiveDigestIdentity(t *testing.T) {
	controller := true
	const liveImageID = "ghcr.io/demo/payment-api@sha256:1111111111111111111111111111111111111111111111111111111111111111"

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "payment-api-7d9f8b6c5-x2k4m",
			Namespace:       "payment",
			UID:             "pod-uid-abc",
			ResourceVersion: "551122",
			Labels:          map[string]string{"app": "payment-api"},
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion: "apps/v1",
					Kind:       "ReplicaSet",
					Name:       "payment-api-7d9f8b6c5",
					UID:        "rs-uid-1",
					Controller: &controller,
				},
			},
		},
		Spec: corev1.PodSpec{NodeName: "lab-node-1", ServiceAccountName: "payment-sa"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name:         "api",
					Image:        "ghcr.io/demo/payment-api:v1.2.3",
					ImageID:      liveImageID,
					ContainerID:  "containerd://deadbeef",
					Ready:        true,
					RestartCount: 3,
				},
			},
		},
	}

	reader, _ := newReader(t, pod)

	result, err := reader.ListPods(context.Background(), cluster.ListOptions{
		Namespace:     "payment",
		LabelSelector: "app=payment-api",
	})
	if err != nil {
		t.Fatalf("ListPods: %v", err)
	}
	if len(result.Items) != 1 {
		t.Fatalf("got %d pods, want 1", len(result.Items))
	}

	snapshot := result.Items[0]

	if snapshot.UID != "pod-uid-abc" {
		t.Errorf("pod uid = %q, want pod-uid-abc", snapshot.UID)
	}
	if snapshot.Phase != "Running" || snapshot.ServiceAccountName != "payment-sa" {
		t.Errorf("phase/service account = %q/%q", snapshot.Phase, snapshot.ServiceAccountName)
	}
	if len(snapshot.ImageIDs) != 1 || snapshot.ImageIDs[0] != liveImageID {
		t.Errorf("live image ids = %v, want the kubelet-reported imageID", snapshot.ImageIDs)
	}
	if len(snapshot.Statuses) != 1 || snapshot.Statuses[0].RestartCount != 3 {
		t.Errorf("container statuses = %+v", snapshot.Statuses)
	}
	if len(snapshot.OwnerRefs) != 1 {
		t.Fatalf("owner refs = %d, want 1", len(snapshot.OwnerRefs))
	}
	if owner := snapshot.OwnerRefs[0]; owner.Kind != "ReplicaSet" || !owner.Controller {
		t.Errorf("owner ref = %+v, want a ReplicaSet controller", owner)
	}
}

// TestListNamespacesMapsMetadata covers the smoke-validation read path.
func TestListNamespacesMapsMetadata(t *testing.T) {
	namespace := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "payment",
			UID:             "ns-uid-1",
			ResourceVersion: "1010",
			Labels:          map[string]string{"kubernetes.io/metadata.name": "payment"},
		},
	}

	reader, _ := newReader(t, namespace)

	result, err := reader.ListNamespaces(context.Background(), cluster.ListOptions{})
	if err != nil {
		t.Fatalf("ListNamespaces: %v", err)
	}
	if len(result.Items) != 1 {
		t.Fatalf("got %d namespaces, want 1", len(result.Items))
	}

	got := result.Items[0]
	if got.Name != "payment" || got.Cluster != "demo-cluster" {
		t.Errorf("namespace snapshot = %+v", got)
	}
	if got.UID != "ns-uid-1" || got.ResourceVersion != "1010" {
		t.Errorf("namespace identity = %+v", got)
	}
	if got.Labels["kubernetes.io/metadata.name"] != "payment" {
		t.Errorf("namespace labels = %v", got.Labels)
	}
}

// TestNamespaceScoping verifies an empty namespace lists across all namespaces
// rather than silently returning nothing.
func TestNamespaceScoping(t *testing.T) {
	podA := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "payment"}}
	podB := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "frontend"}}

	reader, _ := newReader(t, podA, podB)

	all, err := reader.ListPods(context.Background(), cluster.ListOptions{})
	if err != nil {
		t.Fatalf("ListPods all namespaces: %v", err)
	}
	if len(all.Items) != 2 {
		t.Errorf("all-namespace list returned %d pods, want 2", len(all.Items))
	}

	scoped, err := reader.ListPods(context.Background(), cluster.ListOptions{Namespace: "payment"})
	if err != nil {
		t.Fatalf("ListPods scoped: %v", err)
	}
	if len(scoped.Items) != 1 || scoped.Items[0].Namespace != "payment" {
		t.Errorf("scoped list = %+v, want only the payment pod", scoped.Items)
	}
}

// TestForbiddenIsClassifiedNotReportedAsEmpty is a security-semantics test.
//
// A permissions failure must never look like an empty successful list, because
// that would read as "no risky workloads" (03 §40). It covers both the
// API-machinery StatusError path and the plain-error path.
func TestForbiddenIsClassifiedNotReportedAsEmpty(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{
			name: "status error",
			err: apierrors.NewForbidden(
				schema.GroupResource{Group: "apps", Resource: "deployments"},
				"payment-api",
				errors.New("RBAC: access denied"),
			),
		},
		{
			name: "plain error from a transport or proxy",
			err:  errors.New(`forbidden: User "system:anonymous" cannot list resource "deployments"`),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader, clientset := newReader(t)
			clientset.PrependReactor("list", "deployments", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, tc.err
			})

			_, err := reader.ListWorkloads(context.Background(), cluster.ListOptions{})
			if !errors.Is(err, cluster.ErrForbidden) {
				t.Fatalf("error = %v, want ErrForbidden", err)
			}
			// The raw client-go text must not be echoed verbatim.
			if strings.Contains(err.Error(), "system:anonymous") || strings.Contains(err.Error(), "RBAC: access denied") {
				t.Errorf("error leaked raw API server detail: %v", err)
			}
		})
	}
}

// TestNotFoundIsClassified covers the not-found mapping.
func TestNotFoundIsClassified(t *testing.T) {
	reader, clientset := newReader(t)
	clientset.PrependReactor("list", "deployments", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(
			schema.GroupResource{Group: "apps", Resource: "deployments"}, "payment-api")
	})

	_, err := reader.ListWorkloads(context.Background(), cluster.ListOptions{})
	if !errors.Is(err, cluster.ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
}

func TestUnauthorizedForbiddenAndTimeoutRemainDistinct(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want error
	}{
		{name: "unauthorized", err: apierrors.NewUnauthorized("sensitive authentication detail"), want: cluster.ErrUnauthorized},
		{name: "forbidden", err: apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "pod", errors.New("sensitive policy detail")), want: cluster.ErrForbidden},
		{name: "deadline", err: context.DeadlineExceeded, want: cluster.ErrTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader, clientset := newReader(t)
			clientset.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, tc.err
			})
			_, err := reader.ListPods(context.Background(), cluster.ListOptions{Namespace: "payments"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("classified error leaked API detail: %v", err)
			}
		})
	}
}

// TestUnreachableIsClassifiedWithoutLeakingAddresses verifies a transport failure
// is classified as unreachable and never exposes the API server address.
func TestUnreachableIsClassifiedWithoutLeakingAddresses(t *testing.T) {
	reader, clientset := newReader(t)
	clientset.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("dial tcp 10.0.0.1:6443: connect: connection refused")
	})

	_, err := reader.ListPods(context.Background(), cluster.ListOptions{})
	if !errors.Is(err, cluster.ErrUnreachable) {
		t.Fatalf("error = %v, want ErrUnreachable", err)
	}
	if strings.Contains(err.Error(), "10.0.0.1") {
		t.Errorf("error leaked the API server address: %v", err)
	}
}

// TestListReplicaSetsMapsOwnerChain 验证 ReplicaSet 映射。
//
// 这是 Pod → ReplicaSet → Deployment 归属解析的必需能力：
// Pod 的 ownerReferences 只指向 ReplicaSet，必须真正读取 ReplicaSet
// 才能拿到指向 Deployment 的那一跳，禁止用名字推断（03 §15, 05 §10）。
func TestListReplicaSetsMapsOwnerChain(t *testing.T) {
	controller := true

	replicaSet := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "payment-api-7d9f8b6c5",
			Namespace:       "payment",
			UID:             "rs-uid-1",
			ResourceVersion: "424242",
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion: "apps/v1",
					Kind:       "Deployment",
					Name:       "payment-api",
					UID:        "dep-uid-1",
					Controller: &controller,
				},
			},
		},
		Spec: appsv1.ReplicaSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "payment-api"}},
		},
		Status: appsv1.ReplicaSetStatus{Replicas: 2, ReadyReplicas: 2},
	}

	reader, _ := newReader(t, replicaSet)

	result, err := reader.ListReplicaSets(context.Background(), cluster.ListOptions{Namespace: "payment"})
	if err != nil {
		t.Fatalf("ListReplicaSets: %v", err)
	}
	if len(result.Items) != 1 {
		t.Fatalf("got %d replicasets, want 1", len(result.Items))
	}

	got := result.Items[0]
	if got.Name != "payment-api-7d9f8b6c5" || got.UID != "rs-uid-1" {
		t.Errorf("replicaset identity = %s/%s", got.Name, got.UID)
	}
	if got.Cluster != "demo-cluster" || got.Namespace != "payment" {
		t.Errorf("replicaset scope = %s/%s", got.Cluster, got.Namespace)
	}
	if got.Replicas != 2 || got.ReadyReplicas != 2 {
		t.Errorf("replicas = %d/%d", got.Replicas, got.ReadyReplicas)
	}
	if len(got.OwnerRefs) != 1 {
		t.Fatalf("owner refs = %d, want 1", len(got.OwnerRefs))
	}
	owner := got.OwnerRefs[0]
	if owner.Kind != "Deployment" || owner.UID != "dep-uid-1" || !owner.Controller {
		t.Errorf("owner ref = %+v, want the owning Deployment", owner)
	}
}

// TestAdapterSatisfiesPort verifies the wiring is through the interface, not a
// concrete type.
func TestAdapterSatisfiesPort(t *testing.T) {
	reader, _ := newReader(t)

	var port cluster.Reader = reader
	if port.Cluster() != "demo-cluster" {
		t.Errorf("port.Cluster() = %q", port.Cluster())
	}
}

// TestSentinelErrorsAreDistinct guards against accidental aliasing of the
// read-plane error classes, which callers branch on with errors.Is.
func TestSentinelErrorsAreDistinct(t *testing.T) {
	sentinels := map[string]error{
		"ErrNotConfigured": cluster.ErrNotConfigured,
		"ErrUnreachable":   cluster.ErrUnreachable,
		"ErrNotFound":      cluster.ErrNotFound,
		"ErrUnauthorized":  cluster.ErrUnauthorized,
		"ErrForbidden":     cluster.ErrForbidden,
		"ErrTimeout":       cluster.ErrTimeout,
	}

	seen := map[string]string{}
	for name, err := range sentinels {
		if err == nil {
			t.Fatalf("%s is nil", name)
		}
		if other, dup := seen[err.Error()]; dup {
			t.Errorf("%s and %s share the message %q", name, other, err.Error())
		}
		seen[err.Error()] = name
	}
}

// TestConnectivityStatusValues locks the frozen connectivity vocabulary.
func TestConnectivityStatusValues(t *testing.T) {
	for _, status := range []cluster.ConnectivityStatus{
		cluster.ConnectivityUnknown, cluster.ConnectivityReachable, cluster.ConnectivityUnreachable,
	} {
		if status == "" {
			t.Error("connectivity status must not be empty")
		}
	}
}
