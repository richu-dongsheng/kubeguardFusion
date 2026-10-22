package kubernetes

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// The read-plane contract itself (construction, connectivity, mapping, error
// classification) is tested in internal/foundation/cluster/reader_test.go, which
// is the package that owns the port. This file covers adapter-local logic.

// TestParseImageRef covers the image reference parser.
//
// The important rule is from 01 §3.4 / 03 §7.1: a digest is the stable identity
// and a tag alone means the identity is NOT stable, which Q1 must treat as an
// explicit fact rather than a detail.
func TestParseImageRef(t *testing.T) {
	cases := []struct {
		name     string
		image    string
		registry string
		repo     string
		tag      string
		digest   string
		stable   bool
	}{
		{
			name:     "registry repository and tag",
			image:    "ghcr.io/demo/payment-api:v1.2.3",
			registry: "ghcr.io", repo: "demo/payment-api", tag: "v1.2.3", stable: false,
		},
		{
			name:     "digest only",
			image:    "ghcr.io/demo/payment-api@sha256:abc123",
			registry: "ghcr.io", repo: "demo/payment-api", digest: "sha256:abc123", stable: true,
		},
		{
			name:     "tag and digest",
			image:    "ghcr.io/demo/payment-api:v1@sha256:abc123",
			registry: "ghcr.io", repo: "demo/payment-api", tag: "v1", digest: "sha256:abc123", stable: true,
		},
		{
			// Docker Hub 隐式引用：registry 规范化为 docker.io，单段补 library/。
			name:     "docker hub short form",
			image:    "nginx:1.27",
			registry: "docker.io", repo: "library/nginx", tag: "1.27", stable: false,
		},
		{
			name:     "localhost registry with port",
			image:    "localhost:5000/demo/api:latest",
			registry: "localhost:5000", repo: "demo/api", tag: "latest", stable: false,
		},
		{
			// 第一段 "demo" 不是 registry host，因此是 Docker Hub namespace。
			name:     "no tag and no digest",
			image:    "demo/api",
			registry: "docker.io", repo: "demo/api", stable: false,
		},
		{
			name:     "explicit docker.io does not gain library prefix",
			image:    "docker.io/repo:v1",
			registry: "docker.io", repo: "repo", tag: "v1", stable: false,
		},
		{
			// 真实的 CoreDNS 形态：修复 registry 不一致的那一条。
			name:     "rancher mirrored coredns",
			image:    "rancher/mirrored-coredns-coredns:1.11.1",
			registry: "docker.io", repo: "rancher/mirrored-coredns-coredns", tag: "1.11.1", stable: false,
		},
		{
			name:     "registry with port and digest",
			image:    "registry.local:5000/demo/api@sha256:ff00",
			registry: "registry.local:5000", repo: "demo/api", digest: "sha256:ff00", stable: true,
		},
		{
			name:     "leading and trailing whitespace",
			image:    "  ghcr.io/demo/api:v2  ",
			registry: "ghcr.io", repo: "demo/api", tag: "v2", stable: false,
		},
		{
			name:  "empty reference",
			image: "   ",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref := ParseImageRef(tc.image)

			if ref.Registry != tc.registry {
				t.Errorf("registry = %q, want %q", ref.Registry, tc.registry)
			}
			if ref.Repository != tc.repo {
				t.Errorf("repository = %q, want %q", ref.Repository, tc.repo)
			}
			if ref.Tag != tc.tag {
				t.Errorf("tag = %q, want %q", ref.Tag, tc.tag)
			}
			if ref.Digest != tc.digest {
				t.Errorf("digest = %q, want %q", ref.Digest, tc.digest)
			}
			if ref.HasStableIdentity() != tc.stable {
				t.Errorf("HasStableIdentity() = %v, want %v", ref.HasStableIdentity(), tc.stable)
			}
		})
	}
}

// TestAdapterFullySatisfiesPort is a compile-time contract check that the adapter
// implements every method of the foundation port, so adding a method to the port
// cannot silently leave the adapter incomplete.
func TestAdapterFullySatisfiesPort(t *testing.T) {
	var _ cluster.Reader = (*Reader)(nil)
}

func TestGetDeploymentUsesReadOnlyGetAndClassifiesErrors(t *testing.T) {
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "payment", UID: "uid-1", Generation: 2, ResourceVersion: "rv-opaque"},
	}
	clientset := fake.NewSimpleClientset(deployment)
	reader, err := NewReaderWithClientset(clientset, "demo", time.Second)
	if err != nil {
		t.Fatalf("NewReaderWithClientset() error = %v", err)
	}
	got, err := reader.GetDeployment(context.Background(), "payment", "api")
	if err != nil {
		t.Fatalf("GetDeployment() error = %v", err)
	}
	if got.UID != deployment.UID || got.Generation != deployment.Generation || got.ResourceVersion != deployment.ResourceVersion {
		t.Fatalf("GetDeployment() lost source identity metadata: %#v", got.ObjectMeta)
	}
	actions := clientset.Actions()
	if len(actions) != 1 || actions[0].GetVerb() != "get" || actions[0].GetResource().Resource != "deployments" {
		t.Fatalf("unexpected Kubernetes operations: %#v", actions)
	}

	missingClient := fake.NewSimpleClientset()
	missingReader, _ := NewReaderWithClientset(missingClient, "demo", time.Second)
	if _, err := missingReader.GetDeployment(context.Background(), "payment", "missing"); !errors.Is(err, cluster.ErrNotFound) {
		t.Fatalf("not found error = %v, want cluster.ErrNotFound", err)
	}

	forbiddenClient := fake.NewSimpleClientset()
	forbiddenClient.PrependReactor("get", "deployments", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "deployments"}, "api", errors.New("sensitive transport detail"))
	})
	forbiddenReader, _ := NewReaderWithClientset(forbiddenClient, "demo", time.Second)
	if _, err := forbiddenReader.GetDeployment(context.Background(), "payment", "api"); !errors.Is(err, cluster.ErrForbidden) {
		t.Fatalf("forbidden error = %v, want cluster.ErrForbidden", err)
	} else if strings.Contains(err.Error(), "sensitive transport detail") {
		t.Fatal("read error leaked underlying Kubernetes error text")
	}
}

func TestRBACReadPlanePreservesRulesBindingsAndAggregatedRole(t *testing.T) {
	objects := []runtime.Object{
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "runtime", Namespace: "payments", UID: "sa-uid", ResourceVersion: "sa-rv"}},
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "reader", Namespace: "payments", UID: "role-uid", ResourceVersion: "role-rv"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: []string{"db"}}}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "aggregated", UID: "cr-uid", ResourceVersion: "cr-rv", Labels: map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}}, AggregationRule: &rbacv1.AggregationRule{}, Rules: []rbacv1.PolicyRule{{Resources: []string{"pods"}, Verbs: []string{"get"}}}},
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "rb", Namespace: "payments", UID: "rb-uid", ResourceVersion: "rb-rv"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "reader"}, Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "runtime", Namespace: "payments"}}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "crb", UID: "crb-uid", ResourceVersion: "crb-rv", Labels: map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "aggregated"}, Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "runtime", Namespace: "payments"}}},
	}
	clientset := fake.NewSimpleClientset(objects...)
	reader, err := NewReaderWithClientset(clientset, "demo", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rbacReader := cluster.RBACReader(reader)
	sas, err := rbacReader.ListServiceAccounts(context.Background(), "payments")
	if err != nil || len(sas) != 1 || sas[0].UID != "sa-uid" {
		t.Fatalf("service accounts=%+v err=%v", sas, err)
	}
	roles, err := rbacReader.ListRoles(context.Background(), "payments")
	if err != nil || len(roles) != 1 || roles[0].Rules[0].ResourceNames[0] != "db" {
		t.Fatalf("roles=%+v err=%v", roles, err)
	}
	clusterRoles, err := rbacReader.ListClusterRoles(context.Background())
	if err != nil || len(clusterRoles) != 1 || !clusterRoles[0].Aggregated || clusterRoles[0].Labels["kubernetes.io/bootstrapping"] != "rbac-defaults" {
		t.Fatalf("cluster roles=%+v err=%v", clusterRoles, err)
	}
	bindings, err := rbacReader.ListRoleBindings(context.Background(), "payments")
	if err != nil || len(bindings) != 1 || bindings[0].Subjects[0].Namespace != "payments" {
		t.Fatalf("role bindings=%+v err=%v", bindings, err)
	}
	clusterBindings, err := rbacReader.ListClusterRoleBindings(context.Background())
	if err != nil || len(clusterBindings) != 1 || clusterBindings[0].RoleRefKind != "ClusterRole" || clusterBindings[0].Labels["kubernetes.io/bootstrapping"] != "rbac-defaults" {
		t.Fatalf("cluster role bindings=%+v err=%v", clusterBindings, err)
	}
	for _, action := range clientset.Actions() {
		if action.GetVerb() != "list" {
			t.Fatalf("RBAC adapter performed non-read operation %q", action.GetVerb())
		}
	}
}
