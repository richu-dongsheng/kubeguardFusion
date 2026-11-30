package q3

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
)

type fakeRBAC struct {
	sas                       []cluster.ServiceAccountSnapshot
	roles, clusters           []cluster.RoleSnapshot
	bindings, clusterBindings []cluster.RoleBindingSnapshot
	fail                      error
}

func (f fakeRBAC) ListServiceAccounts(context.Context, string) ([]cluster.ServiceAccountSnapshot, error) {
	return f.sas, f.fail
}
func (f fakeRBAC) ListRoles(context.Context, string) ([]cluster.RoleSnapshot, error) {
	return f.roles, f.fail
}
func (f fakeRBAC) ListClusterRoles(context.Context) ([]cluster.RoleSnapshot, error) {
	return f.clusters, f.fail
}
func (f fakeRBAC) ListRoleBindings(context.Context, string) ([]cluster.RoleBindingSnapshot, error) {
	return f.bindings, f.fail
}
func (f fakeRBAC) ListClusterRoleBindings(context.Context) ([]cluster.RoleBindingSnapshot, error) {
	return f.clusterBindings, f.fail
}
func TestAnalyzeBindingScopeAndRisks(t *testing.T) {
	ref := domain.WorkloadRef{Cluster: "c", Namespace: "ns", Kind: "Deployment", Name: "app", UID: "u"}
	r := fakeRBAC{sas: []cluster.ServiceAccountSnapshot{{Name: "default", Namespace: "ns", UID: "sa-uid", ResourceVersion: "sa-rv"}}, roles: []cluster.RoleSnapshot{{Name: "reader", Namespace: "ns", UID: "role-uid", ResourceVersion: "role-rv", Rules: []cluster.RBACRuleSnapshot{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: []string{"db-creds"}}}}}, clusters: []cluster.RoleSnapshot{{Name: "wild", Cluster: true, UID: "cr-uid", ResourceVersion: "cr-rv", Rules: []cluster.RBACRuleSnapshot{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}}}, bindings: []cluster.RoleBindingSnapshot{{Name: "rb", Namespace: "ns", UID: "rb-uid", ResourceVersion: "rb-rv", RoleRefKind: "Role", RoleRefName: "reader", Subjects: []cluster.RBACSubjectSnapshot{{Kind: "ServiceAccount", Name: "default", Namespace: "ns"}}}}, clusterBindings: []cluster.RoleBindingSnapshot{{Name: "crb", UID: "crb-uid", ResourceVersion: "crb-rv", RoleRefKind: "ClusterRole", RoleRefName: "wild", Subjects: []cluster.RBACSubjectSnapshot{{Kind: "ServiceAccount", Name: "default", Namespace: "ns"}}}}}
	out, err := (Analyzer{Reader: r}).Analyze(context.Background(), ref, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Permissions) != 2 || len(out.Risks) < 2 {
		t.Fatalf("permissions/risks=%d/%d", len(out.Permissions), len(out.Risks))
	}
	var namespaced, clusterWide bool
	for _, p := range out.Permissions {
		if p.Binding == "rb" {
			namespaced = p.Namespace == "ns" && len(p.ResourceNames) == 1 && p.ResourceNames[0] == "db-creds"
		}
		if p.Binding == "crb" {
			clusterWide = p.Namespace == ""
		}
	}
	if !out.Complete || !namespaced || !clusterWide {
		t.Fatalf("resourceNames/binding scope/coverage lost: %#v", out)
	}
}

func TestAnalyzeClusterRoleThroughNamespacedRoleBindingIsNamespaceScoped(t *testing.T) {
	ref := domain.WorkloadRef{Cluster: "c", Namespace: "blue", Kind: "Deployment", Name: "app"}
	r := fakeRBAC{sas: []cluster.ServiceAccountSnapshot{{Name: "worker", Namespace: "blue", UID: "sa", ResourceVersion: "1"}}, clusters: []cluster.RoleSnapshot{{Name: "read-pods", Cluster: true, UID: "role", ResourceVersion: "2", Rules: []cluster.RBACRuleSnapshot{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}}}, bindings: []cluster.RoleBindingSnapshot{{Name: "pods", Namespace: "blue", UID: "binding", ResourceVersion: "3", RoleRefKind: "ClusterRole", RoleRefName: "read-pods", Subjects: []cluster.RBACSubjectSnapshot{{Kind: "ServiceAccount", Name: "worker"}}}}}
	out, err := (Analyzer{Reader: r}).Analyze(context.Background(), ref, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Permissions) != 1 || out.Permissions[0].Namespace != "blue" || !out.Complete {
		t.Fatalf("ClusterRole grant should remain namespaced: %#v", out)
	}
}

func TestNamespacedRoleBindingDoesNotGrantNonResourceURLs(t *testing.T) {
	ref := domain.WorkloadRef{Cluster: "c", Namespace: "blue", Kind: "Deployment", Name: "app"}
	r := fakeRBAC{
		sas:      []cluster.ServiceAccountSnapshot{{Name: "worker", Namespace: "blue", UID: "sa", ResourceVersion: "1"}},
		clusters: []cluster.RoleSnapshot{{Name: "debug", Cluster: true, UID: "role", ResourceVersion: "2", Rules: []cluster.RBACRuleSnapshot{{Verbs: []string{"get"}, NonResourceURLs: []string{"/debug/*"}}}}},
		bindings: []cluster.RoleBindingSnapshot{{Name: "debug", Namespace: "blue", UID: "binding", ResourceVersion: "3", RoleRefKind: "ClusterRole", RoleRefName: "debug", Subjects: []cluster.RBACSubjectSnapshot{{Kind: "ServiceAccount", Name: "worker", Namespace: "blue"}}}},
	}
	out, err := (Analyzer{Reader: r}).Analyze(context.Background(), ref, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Permissions) != 0 || len(out.Risks) != 0 {
		t.Fatalf("RoleBinding must not grant cluster-scoped non-resource URLs: %#v", out)
	}
}

func TestAnalyzeDefaultServiceAccountWithoutBindingsIsCompleteButEmpty(t *testing.T) {
	ref := domain.WorkloadRef{Cluster: "c", Namespace: "blue", Kind: "Deployment", Name: "app"}
	r := fakeRBAC{sas: []cluster.ServiceAccountSnapshot{{Name: "default", Namespace: "blue", UID: "sa", ResourceVersion: "1"}}}
	out, err := (Analyzer{Reader: r}).Analyze(context.Background(), ref, "")
	if err != nil {
		t.Fatal(err)
	}
	if !out.Complete || len(out.Permissions) != 0 || len(out.Risks) != 0 {
		t.Fatalf("no binding should be a complete empty permission set, not a risk conclusion: %#v", out)
	}
}

func TestAnalyzeAggregatedRoleIsExplicitlyPartial(t *testing.T) {
	ref := domain.WorkloadRef{Cluster: "c", Namespace: "blue", Kind: "Deployment", Name: "app"}
	r := fakeRBAC{sas: []cluster.ServiceAccountSnapshot{{Name: "sa", Namespace: "blue", UID: "sa", ResourceVersion: "1"}}, clusters: []cluster.RoleSnapshot{{Name: "agg", Cluster: true, Aggregated: true, UID: "role", ResourceVersion: "2", Rules: []cluster.RBACRuleSnapshot{{Resources: []string{"pods"}, Verbs: []string{"get"}}}}}, clusterBindings: []cluster.RoleBindingSnapshot{{Name: "b", UID: "b", ResourceVersion: "3", RoleRefKind: "ClusterRole", RoleRefName: "agg", Subjects: []cluster.RBACSubjectSnapshot{{Kind: "ServiceAccount", Name: "sa", Namespace: "blue"}}}}}
	out, err := (Analyzer{Reader: r}).Analyze(context.Background(), ref, "sa")
	if err != nil {
		t.Fatal(err)
	}
	if out.Complete {
		t.Fatal("aggregated ClusterRole must report unsupported coverage")
	}
	if len(out.Permissions) != 1 || !hasDiagnostic(out, "AGGREGATED_CLUSTERROLE_UNSUPPORTED") {
		t.Fatalf("known rules/coverage diagnostic lost: %#v", out)
	}
}

func TestAnalyzeRBACReadFailureIsNotEmptySuccess(t *testing.T) {
	_, err := (Analyzer{Reader: fakeRBAC{fail: errors.New("private api detail")}}).Analyze(context.Background(), domain.WorkloadRef{Cluster: "c", Namespace: "ns", Kind: "Deployment", Name: "app"}, "")
	if !errors.Is(err, ErrReadFailed) {
		t.Fatalf("error=%v, want safe read failure", err)
	}
}

func TestSameReadBasisDetectsRBACResourceVersionChange(t *testing.T) {
	ref := domain.WorkloadRef{Cluster: "c", Namespace: "ns", Kind: "Deployment", Name: "app"}
	reader := fakeRBAC{
		sas:             []cluster.ServiceAccountSnapshot{{Name: "default", Namespace: "ns", UID: "sa", ResourceVersion: "1"}},
		clusters:        []cluster.RoleSnapshot{{Name: "read", Cluster: true, UID: "role", ResourceVersion: "2", Rules: []cluster.RBACRuleSnapshot{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}}},
		clusterBindings: []cluster.RoleBindingSnapshot{{Name: "b", UID: "binding", ResourceVersion: "3", RoleRefKind: "ClusterRole", RoleRefName: "read", Subjects: []cluster.RBACSubjectSnapshot{{Kind: "ServiceAccount", Name: "default", Namespace: "ns"}}}},
	}
	first, err := (Analyzer{Reader: reader}).Analyze(context.Background(), ref, "")
	if err != nil {
		t.Fatal(err)
	}
	if !SameReadBasis(first, first) {
		t.Fatal("identical Q3 snapshots should retain FRESH basis")
	}
	changed := first
	changed.RBACVersions = append([]domain.ResourceVersion(nil), first.RBACVersions...)
	changed.RBACVersions[0].ResourceVersion = "changed"
	if SameReadBasis(first, changed) {
		t.Fatal("changed RBAC resourceVersion must invalidate Q3 basis")
	}
}
func TestCrossNamespaceSubjectIgnored(t *testing.T) {
	ref := domain.WorkloadRef{Cluster: "c", Namespace: "ns", Kind: "Deployment", Name: "app"}
	r := fakeRBAC{
		sas:             []cluster.ServiceAccountSnapshot{{Name: "sa", Namespace: "ns"}},
		roles:           []cluster.RoleSnapshot{{Name: "r", Namespace: "ns", Rules: []cluster.RBACRuleSnapshot{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}}}},
		clusters:        []cluster.RoleSnapshot{{Name: "cr", Cluster: true, Rules: []cluster.RBACRuleSnapshot{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}}}},
		bindings:        []cluster.RoleBindingSnapshot{{Name: "x", Namespace: "ns", RoleRefKind: "Role", RoleRefName: "r", Subjects: []cluster.RBACSubjectSnapshot{{Kind: "ServiceAccount", Name: "sa", Namespace: "other"}}}},
		clusterBindings: []cluster.RoleBindingSnapshot{{Name: "y", RoleRefKind: "ClusterRole", RoleRefName: "cr", Subjects: []cluster.RBACSubjectSnapshot{{Kind: "ServiceAccount", Name: "sa", Namespace: "other"}}}},
	}
	out, err := (Analyzer{Reader: r}).Analyze(context.Background(), ref, "sa")
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Permissions) != 0 {
		t.Fatal("cross namespace binding must be ignored")
	}
}

func TestAnalyzeIncludesServiceAccountUserAndStandardGroupBindings(t *testing.T) {
	ref := domain.WorkloadRef{Cluster: "c", Namespace: "team-a", Kind: "Deployment", Name: "app"}
	r := fakeRBAC{
		sas:      []cluster.ServiceAccountSnapshot{{Name: "worker", Namespace: "team-a", UID: "sa", ResourceVersion: "1"}},
		clusters: []cluster.RoleSnapshot{{Name: "read", Cluster: true, UID: "role", ResourceVersion: "2", Rules: []cluster.RBACRuleSnapshot{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}}},
		clusterBindings: []cluster.RoleBindingSnapshot{
			{Name: "by-user", UID: "bu", ResourceVersion: "3", RoleRefKind: "ClusterRole", RoleRefName: "read", Subjects: []cluster.RBACSubjectSnapshot{{Kind: "User", Name: "system:serviceaccount:team-a:worker"}}},
			{Name: "by-group", UID: "bg", ResourceVersion: "4", RoleRefKind: "ClusterRole", RoleRefName: "read", Subjects: []cluster.RBACSubjectSnapshot{{Kind: "Group", Name: "system:serviceaccounts:team-a"}}},
		},
	}
	out, err := (Analyzer{Reader: r}).Analyze(context.Background(), ref, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if !out.Complete || len(out.Permissions) != 2 || len(out.RBACVersions) != 3 {
		t.Fatalf("ServiceAccount principal/group grants were omitted: %#v", out)
	}
}

func TestRiskRulesRespectAPIGroupAndResourceNamesForCreate(t *testing.T) {
	wrongGroup := Permission{APIGroups: []string{"example.com"}, Resources: []string{"secrets"}, Verbs: []string{"get"}, Binding: "b", Role: "Role/r"}
	if risks := risksFor(wrongGroup); len(risks) != 0 {
		t.Fatalf("non-core secrets rule reported as a Secret read: %#v", risks)
	}
	limitedCreate := Permission{APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Verbs: []string{"create"}, ResourceNames: []string{"only-this-name"}, Binding: "b", Role: "Role/r"}
	for _, risk := range risksFor(limitedCreate) {
		if risk.ID == "Q3.RBAC.WORKLOAD_MUTATION" {
			t.Fatalf("resourceNames-constrained create cannot authorize collection create: %#v", risk)
		}
	}
	updateNamed := limitedCreate
	updateNamed.Verbs = []string{"update"}
	if risks := risksFor(updateNamed); !hasRisk(risks, "Q3.RBAC.WORKLOAD_MUTATION") {
		t.Fatalf("resourceNames-constrained update should remain a workload mutation risk: %#v", risks)
	}
}

func TestSecretReadFindingDescribesOnlyGrantedVerbs(t *testing.T) {
	tests := []struct {
		name        string
		verbs       []string
		verbSummary string
	}{
		{name: "get only", verbs: []string{"get"}, verbSummary: "get"},
		{name: "all read verbs", verbs: []string{"watch", "get", "list"}, verbSummary: "get/list/watch"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := fakeRBAC{
				sas:      []cluster.ServiceAccountSnapshot{{Name: "reader", Namespace: "app", UID: "sa-uid", ResourceVersion: "sa-rv"}},
				roles:    []cluster.RoleSnapshot{{Name: "secret-reader", Namespace: "app", UID: "role-uid", ResourceVersion: "role-rv", Rules: []cluster.RBACRuleSnapshot{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: test.verbs}}}},
				bindings: []cluster.RoleBindingSnapshot{{Name: "secret-reader", Namespace: "app", UID: "binding-uid", ResourceVersion: "binding-rv", RoleRefKind: "Role", RoleRefName: "secret-reader", Subjects: []cluster.RBACSubjectSnapshot{{Kind: "ServiceAccount", Name: "reader", Namespace: "app"}}}},
			}
			outcome, err := (Analyzer{Reader: reader}).Analyze(context.Background(), domain.WorkloadRef{Cluster: "lab", Namespace: "app", Kind: "Deployment", Name: "demo", UID: "workload-uid"}, "reader")
			if err != nil {
				t.Fatal(err)
			}
			var finding *Risk
			for i := range outcome.Risks {
				if outcome.Risks[i].ID == "Q3.RBAC.SECRET_READ" {
					finding = &outcome.Risks[i]
					break
				}
			}
			if finding == nil {
				t.Fatalf("SECRET_READ finding missing: %+v", outcome.Risks)
			}
			wantReason := "绑定规则授予 secrets 的 " + test.verbSummary + " 能力；该结论表示潜在权限，不证明已读取 Secret。"
			if finding.Reason != wantReason {
				t.Fatalf("finding reason = %q, want %q", finding.Reason, wantReason)
			}
			if !reflect.DeepEqual(finding.Permission.Verbs, test.verbs) || finding.Severity != domain.RiskLevelHigh {
				t.Fatalf("finding changed source verbs or severity: %+v", finding)
			}
			if len(outcome.Permissions) != 1 || !reflect.DeepEqual(outcome.Permissions[0].Verbs, test.verbs) {
				t.Fatalf("effective permission verbs were not preserved: %+v", outcome.Permissions)
			}
			if test.verbSummary == "get" && (strings.Contains(finding.Reason, "list") || strings.Contains(finding.Reason, "watch")) {
				t.Fatalf("get-only grant overstates list/watch: %q", finding.Reason)
			}
		})
	}
}

func TestRiskRulesRespectRoleBindingNamespaceScopeForClusterRBAC(t *testing.T) {
	clusterRolePermission := Permission{APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"clusterroles"}, Verbs: []string{"bind"}, BindingKind: "RoleBinding", Binding: "ns-binding", Namespace: "ns", Role: "ClusterRole/r"}
	if risks := risksFor(clusterRolePermission); hasRisk(risks, "Q3.RBAC.RBAC_MUTATION") {
		t.Fatalf("namespaced RoleBinding cannot bind cluster-scoped ClusterRoles: %#v", risks)
	}
	clusterRolePermission.BindingKind = "ClusterRoleBinding"
	clusterRolePermission.Namespace = ""
	if risks := risksFor(clusterRolePermission); !hasRisk(risks, "Q3.RBAC.RBAC_MUTATION") {
		t.Fatalf("ClusterRoleBinding cluster permission was not reported: %#v", risks)
	}
	impersonation := Permission{APIGroups: []string{""}, Resources: []string{"users"}, Verbs: []string{"impersonate"}, BindingKind: "RoleBinding", Binding: "ns-binding", Namespace: "ns", Role: "ClusterRole/i"}
	if risks := risksFor(impersonation); hasRisk(risks, "Q3.RBAC.IMPERSONATION") {
		t.Fatalf("namespaced RoleBinding cannot authorize cluster-scoped User impersonation: %#v", risks)
	}
}

func TestRiskRulesRecognizeWildcardGroupsResourcesAndNonResourceURLs(t *testing.T) {
	groupWildcard := Permission{APIGroups: []string{"*"}, Resources: []string{"deployments"}, Verbs: []string{"patch"}, Binding: "b", Role: "ClusterRole/r"}
	if risks := risksFor(groupWildcard); !hasRisk(risks, "Q3.RBAC.WORKLOAD_MUTATION") || !hasRisk(risks, "Q3.RBAC.WILDCARD") {
		t.Fatalf("wildcard API group semantics missing: %#v", risks)
	}
	resourceWildcard := Permission{APIGroups: []string{"apps"}, Resources: []string{"deployments/*"}, Verbs: []string{"update"}, Binding: "b", Role: "ClusterRole/r"}
	if risks := risksFor(resourceWildcard); !hasRisk(risks, "Q3.RBAC.WILDCARD") {
		t.Fatalf("resource subresource wildcard not reported: %#v", risks)
	}
	urlWildcard := Permission{Verbs: []string{"get"}, NonResourceURLs: []string{"/debug/*"}, BindingKind: "ClusterRoleBinding", Binding: "b", Role: "ClusterRole/r"}
	if risks := risksFor(urlWildcard); !hasRisk(risks, "Q3.RBAC.WILDCARD") {
		t.Fatalf("non-resource URL wildcard not reported: %#v", risks)
	}
}

func TestDefaultAPIDiscoveryGrantIsNotReportedAsHighRisk(t *testing.T) {
	reader := defaultDiscoveryRBACFixture()
	out, err := (Analyzer{Reader: reader}).Analyze(context.Background(), domain.WorkloadRef{Cluster: "c", Namespace: "ns", Kind: "Deployment", Name: "app", UID: "workload-uid"}, "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Permissions) != 1 || len(out.Permissions[0].NonResourceURLs) != len(defaultDiscoveryURLs) {
		t.Fatalf("default Discovery permission was not preserved in Effective Permissions: %+v", out.Permissions)
	}
	if hasRisk(out.Risks, "Q3.RBAC.WILDCARD") {
		t.Fatalf("exact read-only API Discovery authorization was reported as wildcard risk: %+v", out.Risks)
	}
}

func TestDefaultAPIDiscoveryExemptionRequiresExactAuthorizationContract(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*fakeRBAC)
	}{
		{
			name: "same named role has additional dangerous resource permission",
			mutate: func(reader *fakeRBAC) {
				reader.clusters[0].Rules = append(reader.clusters[0].Rules, cluster.RBACRuleSnapshot{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}})
			},
		},
		{
			name: "bootstrap labels cannot bless a changed rule",
			mutate: func(reader *fakeRBAC) {
				reader.clusters[0].Rules[0].Verbs = []string{"*"}
			},
		},
		{
			name: "custom broad non-resource URL",
			mutate: func(reader *fakeRBAC) {
				reader.clusters[0].Rules[0].NonResourceURLs = []string{"/debug/*"}
			},
		},
		{
			name: "custom resource and verb wildcard",
			mutate: func(reader *fakeRBAC) {
				reader.clusters[0].Rules = []cluster.RBACRuleSnapshot{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := defaultDiscoveryRBACFixture()
			tt.mutate(&reader)
			out, err := (Analyzer{Reader: reader}).Analyze(context.Background(), domain.WorkloadRef{Cluster: "c", Namespace: "ns", Kind: "Deployment", Name: "app", UID: "workload-uid"}, "default")
			if err != nil {
				t.Fatal(err)
			}
			if !hasRisk(out.Risks, "Q3.RBAC.WILDCARD") {
				t.Fatalf("modified or non-default wildcard permission was exempted: %+v", out)
			}
		})
	}
}

func defaultDiscoveryRBACFixture() fakeRBAC {
	return fakeRBAC{
		sas: []cluster.ServiceAccountSnapshot{{Name: "default", Namespace: "ns", UID: "sa-uid", ResourceVersion: "sa-rv"}},
		clusters: []cluster.RoleSnapshot{{
			Name: "system", UID: "role-uid", ResourceVersion: "role-rv", Cluster: true,
			Labels: map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"},
			Rules:  []cluster.RBACRuleSnapshot{{Verbs: []string{"get"}, NonResourceURLs: append([]string(nil), defaultDiscoveryURLs...)}},
		}},
		clusterBindings: []cluster.RoleBindingSnapshot{{
			Name: "system", UID: "binding-uid", ResourceVersion: "binding-rv", RoleRefKind: "ClusterRole", RoleRefName: "system",
			Labels:   map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"},
			Subjects: []cluster.RBACSubjectSnapshot{{Kind: "Group", Name: "system:authenticated"}},
		}},
	}
}

func hasRisk(risks []Risk, id string) bool {
	for _, risk := range risks {
		if risk.ID == id {
			return true
		}
	}
	return false
}

func hasDiagnostic(out Outcome, code string) bool {
	for _, x := range out.Diagnostics {
		if x == code {
			return true
		}
	}
	return false
}
