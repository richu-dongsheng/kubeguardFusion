// Package q3 contains deterministic, read-only RBAC analysis.
package q3

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
)

var (
	ErrReadFailed             = errors.New("q3: RBAC read failed")
	ErrServiceAccountNotFound = errors.New("q3: workload ServiceAccount was not found")
)

const kubernetesBootstrappingLabel = "kubernetes.io/bootstrapping"

var defaultDiscoveryURLs = []string{
	"/api", "/api/*", "/apis", "/apis/*", "/healthz", "/livez",
	"/openapi", "/openapi/*", "/readyz", "/version", "/version/",
}

// Permission preserves each rule's provenance. Rows are not flattened across
// bindings because that would erase both namespace scope and the grant source.
type Permission struct {
	APIGroups       []string `json:"api_groups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	Verbs           []string `json:"verbs,omitempty"`
	ResourceNames   []string `json:"resource_names,omitempty"`
	NonResourceURLs []string `json:"non_resource_urls,omitempty"`
	BindingKind     string   `json:"binding_kind"`
	Binding         string   `json:"binding"`
	Role            string   `json:"role"`
	// Namespace is set for a RoleBinding (including a ClusterRoleRef bound
	// within that namespace); empty means a ClusterRoleBinding grant.
	Namespace string `json:"namespace,omitempty"`
}

type Risk struct {
	ID         string           `json:"rule_id"`
	Title      string           `json:"title"`
	Reason     string           `json:"reason"`
	Severity   domain.RiskLevel `json:"severity"`
	Permission Permission       `json:"permission"`
}

type Outcome struct {
	Workload              domain.WorkloadRef             `json:"workload"`
	ServiceAccount        cluster.ServiceAccountSnapshot `json:"service_account"`
	ServiceAccountVersion domain.ResourceVersion         `json:"service_account_basis"`
	RBACVersions          []domain.ResourceVersion       `json:"rbac_basis,omitempty"`
	Permissions           []Permission                   `json:"effective_permissions"`
	Risks                 []Risk                         `json:"risks"`
	Diagnostics           []string                       `json:"diagnostics,omitempty"`
	Complete              bool                           `json:"complete_coverage"`
}

type Analyzer struct{ Reader cluster.RBACReader }

// Analyze follows the native RBAC binding rules. It reports capabilities only;
// it does not prove that the ServiceAccount exercised any permission.
func (a Analyzer) Analyze(ctx context.Context, ref domain.WorkloadRef, serviceAccount string) (Outcome, error) {
	if ctx == nil || ctx.Err() != nil {
		return Outcome{}, ErrReadFailed
	}
	if a.Reader == nil {
		return Outcome{}, ErrReadFailed
	}
	if ref.Kind != "Deployment" || ref.Namespace == "" || ref.Name == "" || ref.Cluster == "" {
		return Outcome{}, errors.New("q3: only a fully identified namespaced Deployment is supported")
	}
	if serviceAccount == "" {
		serviceAccount = "default"
	}
	accounts, err := a.Reader.ListServiceAccounts(ctx, ref.Namespace)
	if err != nil {
		return Outcome{}, ErrReadFailed
	}
	var sa cluster.ServiceAccountSnapshot
	for _, x := range accounts {
		if x.Namespace == ref.Namespace && x.Name == serviceAccount {
			sa = x
			break
		}
	}
	if sa.Name == "" {
		return Outcome{}, ErrServiceAccountNotFound
	}
	roles, err := a.Reader.ListRoles(ctx, ref.Namespace)
	if err != nil {
		return Outcome{}, ErrReadFailed
	}
	clusterRoles, err := a.Reader.ListClusterRoles(ctx)
	if err != nil {
		return Outcome{}, ErrReadFailed
	}
	roleBindings, err := a.Reader.ListRoleBindings(ctx, ref.Namespace)
	if err != nil {
		return Outcome{}, ErrReadFailed
	}
	clusterRoleBindings, err := a.Reader.ListClusterRoleBindings(ctx)
	if err != nil {
		return Outcome{}, ErrReadFailed
	}
	if ctx.Err() != nil {
		return Outcome{}, ErrReadFailed
	}

	out := Outcome{Workload: cleanWorkloadRef(ref), ServiceAccount: sa, Complete: true, Permissions: []Permission{}, Risks: []Risk{}, Diagnostics: []string{}}
	out.ServiceAccountVersion = resourceVersion(ref.Cluster, sa.Namespace, "ServiceAccount", "v1", sa.Name, sa.UID, 0, sa.ResourceVersion)
	if sa.UID == "" || sa.ResourceVersion == "" {
		out.incomplete("SERVICE_ACCOUNT_VERSION_UNAVAILABLE")
	}
	roleMap := make(map[string]cluster.RoleSnapshot, len(roles)+len(clusterRoles))
	for _, role := range roles {
		if role.Namespace == ref.Namespace && !role.Cluster {
			roleMap["Role/"+role.Name] = role
		}
	}
	for _, role := range clusterRoles {
		if role.Cluster {
			roleMap["ClusterRole/"+role.Name] = role
		}
	}
	seenVersions := map[string]bool{}
	addVersion := func(kind, apiVersion, name, namespace, uid string, generation int64, rv string) {
		v := resourceVersion(ref.Cluster, namespace, kind, apiVersion, name, uid, generation, rv)
		key := v.Ref.LogicalKey()
		if !seenVersions[key] {
			seenVersions[key] = true
			out.RBACVersions = append(out.RBACVersions, v)
		}
		if uid == "" || rv == "" {
			out.incomplete("RBAC_RESOURCE_VERSION_UNAVAILABLE")
		}
	}
	consume := func(b cluster.RoleBindingSnapshot, clusterBinding bool) {
		if clusterBinding && b.Namespace != "" || !clusterBinding && b.Namespace != ref.Namespace {
			return
		}
		matched := false
		for _, subject := range b.Subjects {
			if subjectMatchesServiceAccount(subject, sa, b.Namespace, clusterBinding) {
				matched = true
				break
			}
		}
		if !matched {
			return
		}
		bindingKind, bindingAPIVersion := "RoleBinding", "rbac.authorization.k8s.io/v1"
		if clusterBinding {
			bindingKind = "ClusterRoleBinding"
		}
		addVersion(bindingKind, bindingAPIVersion, b.Name, b.Namespace, b.UID, 0, b.ResourceVersion)
		if (clusterBinding && b.RoleRefKind != "ClusterRole") || (!clusterBinding && b.RoleRefKind != "Role" && b.RoleRefKind != "ClusterRole") {
			out.incomplete("UNSUPPORTED_ROLE_REFERENCE_KIND")
			return
		}
		key := b.RoleRefKind + "/" + b.RoleRefName
		role, ok := roleMap[key]
		if !ok {
			out.incomplete("REFERENCED_ROLE_NOT_FOUND")
			return
		}
		if b.RoleRefKind == "Role" && role.Namespace != ref.Namespace {
			out.incomplete("ROLE_NAMESPACE_MISMATCH")
			return
		}
		if b.RoleRefKind == "ClusterRole" && !role.Cluster {
			out.incomplete("CLUSTER_ROLE_SCOPE_MISMATCH")
			return
		}
		if role.Cluster {
			addVersion("ClusterRole", "rbac.authorization.k8s.io/v1", role.Name, "", role.UID, 0, role.ResourceVersion)
		} else {
			addVersion("Role", "rbac.authorization.k8s.io/v1", role.Name, role.Namespace, role.UID, 0, role.ResourceVersion)
		}
		if role.Aggregated {
			out.incomplete("AGGREGATED_CLUSTERROLE_UNSUPPORTED")
		}
		defaultDiscoveryGrant := isDefaultAPIDiscoveryGrant(role, b, clusterBinding)
		seenRules := map[string]bool{}
		for _, rule := range role.Rules {
			// Non-resource URL authorizations have no namespace and cannot be
			// granted through a namespaced RoleBinding, even for ClusterRoleRef.
			if !clusterBinding && len(rule.NonResourceURLs) > 0 {
				continue
			}
			p := Permission{APIGroups: clone(rule.APIGroups), Resources: clone(rule.Resources), Verbs: clone(rule.Verbs), ResourceNames: clone(rule.ResourceNames), NonResourceURLs: clone(rule.NonResourceURLs), BindingKind: bindingKind, Binding: b.Name, Role: key}
			if !clusterBinding {
				p.Namespace = ref.Namespace
			}
			ruleKey := permissionKey(p)
			if seenRules[ruleKey] {
				continue
			}
			seenRules[ruleKey] = true
			out.Permissions = append(out.Permissions, p)
			out.Risks = append(out.Risks, risksForWithDefaultDiscovery(p, defaultDiscoveryGrant)...)
		}
	}
	for _, b := range roleBindings {
		consume(b, false)
	}
	for _, b := range clusterRoleBindings {
		consume(b, true)
	}
	if len(out.RBACVersions) == 0 {
		out.Diagnostics = append(out.Diagnostics, "NO_BINDINGS")
	}
	sort.Slice(out.Permissions, func(i, j int) bool {
		a, b := out.Permissions[i], out.Permissions[j]
		if a.BindingKind != b.BindingKind {
			return a.BindingKind < b.BindingKind
		}
		if a.Binding != b.Binding {
			return a.Binding < b.Binding
		}
		if a.Role != b.Role {
			return a.Role < b.Role
		}
		return permissionKey(a) < permissionKey(b)
	})
	sort.Slice(out.Risks, func(i, j int) bool {
		a, b := out.Risks[i], out.Risks[j]
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Permission.BindingKind != b.Permission.BindingKind {
			return a.Permission.BindingKind < b.Permission.BindingKind
		}
		if a.Permission.Binding != b.Permission.Binding {
			return a.Permission.Binding < b.Permission.Binding
		}
		return a.Permission.Role < b.Permission.Role
	})
	sort.Slice(out.RBACVersions, func(i, j int) bool {
		return out.RBACVersions[i].Ref.LogicalKey() < out.RBACVersions[j].Ref.LogicalKey()
	})
	sort.Strings(out.Diagnostics)
	return out, nil
}

func (o *Outcome) incomplete(code string) {
	o.Complete = false
	for _, x := range o.Diagnostics {
		if x == code {
			return
		}
	}
	o.Diagnostics = append(o.Diagnostics, code)
}
func resourceVersion(clusterName, namespace, kind, apiVersion, name, uid string, generation int64, rv string) domain.ResourceVersion {
	return domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: clusterName, Namespace: namespace, Kind: kind, APIVersion: apiVersion, Name: name, UID: uid}, UID: uid, Generation: generation, ResourceVersion: rv}
}
func cleanWorkloadRef(ref domain.WorkloadRef) domain.WorkloadRef {
	return domain.WorkloadRef{SchemaVersion: ref.SchemaVersion, Cluster: ref.Cluster, Namespace: ref.Namespace, Kind: ref.Kind, Name: ref.Name, UID: ref.UID, APIVersion: ref.APIVersion}
}
func clone(in []string) []string { return append([]string(nil), in...) }
func permissionKey(p Permission) string {
	return fmt.Sprint(p.BindingKind, "|", p.Namespace, "|", p.APIGroups, "|", p.Resources, "|", p.Verbs, "|", p.ResourceNames, "|", p.NonResourceURLs)
}

func subjectMatchesServiceAccount(subject cluster.RBACSubjectSnapshot, sa cluster.ServiceAccountSnapshot, bindingNamespace string, clusterBinding bool) bool {
	switch subject.Kind {
	case "ServiceAccount":
		if subject.Name != sa.Name {
			return false
		}
		namespace := subject.Namespace
		// RoleBinding ServiceAccount subjects with no namespace inherit the
		// binding namespace. ClusterRoleBinding subjects must name their namespace.
		if namespace == "" && !clusterBinding {
			namespace = bindingNamespace
		}
		return namespace == sa.Namespace
	case "User":
		return subject.Name == "system:serviceaccount:"+sa.Namespace+":"+sa.Name
	case "Group":
		return subject.Name == "system:serviceaccounts" ||
			subject.Name == "system:serviceaccounts:"+sa.Namespace ||
			subject.Name == "system:authenticated"
	default:
		return false
	}
}

func risksFor(p Permission) []Risk {
	return risksForWithDefaultDiscovery(p, false)
}

func risksForWithDefaultDiscovery(p Permission, defaultDiscoveryGrant bool) []Risk {
	contains := func(values []string, target string) bool {
		for _, v := range values {
			if v == target || v == "*" {
				return true
			}
		}
		return false
	}
	any := func(values []string, targets ...string) bool {
		for _, t := range targets {
			if contains(values, t) {
				return true
			}
		}
		return false
	}
	groupMatches := func(target string) bool { return contains(p.APIGroups, target) }
	resourceMatches := func(target string) bool {
		for _, resource := range p.Resources {
			if resource == "*" || resource == target || strings.HasPrefix(resource, target+"/") {
				return true
			}
		}
		return false
	}
	resourceInGroups := func(groups []string, resources ...string) bool {
		for _, group := range groups {
			if groupMatches(group) {
				for _, resource := range resources {
					if resourceMatches(resource) {
						return true
					}
				}
			}
		}
		return false
	}
	verb := func(target string) bool { return contains(p.Verbs, target) }
	mutatesNamed := verb("update") || verb("patch") || verb("delete")
	mutatesCollection := len(p.ResourceNames) == 0 && (verb("create") || verb("deletecollection"))
	mutates := mutatesNamed || mutatesCollection
	var risks []Risk
	if resourceInGroups([]string{""}, "secrets") && any(p.Verbs, "get", "list", "watch") {
		risks = append(risks, Risk{ID: "Q3.RBAC.SECRET_READ", Title: "ServiceAccount 可读取 Secret", Reason: secretReadReason(p), Severity: domain.RiskLevelHigh, Permission: p})
	}
	if resourceInGroups([]string{""}, "serviceaccounts/token") && verb("create") {
		risks = append(risks, Risk{ID: "Q3.RBAC.SERVICEACCOUNT_TOKEN", Title: "ServiceAccount 可创建 ServiceAccount Token", Reason: "绑定规则授予 serviceaccounts/token create 能力。", Severity: domain.RiskLevelHigh, Permission: p})
	}
	clusterBinding := p.BindingKind == "ClusterRoleBinding"
	if clusterBinding && verb("impersonate") && resourceInGroups([]string{""}, "users", "groups", "serviceaccounts") {
		risks = append(risks, Risk{ID: "Q3.RBAC.IMPERSONATION", Title: "ServiceAccount 可模拟其他身份", Reason: "绑定规则授予对用户、组或 ServiceAccount 的 impersonate 能力。", Severity: domain.RiskLevelHigh, Permission: p})
	}
	workloadResource := resourceInGroups([]string{""}, "pods", "replicationcontrollers") ||
		resourceInGroups([]string{"apps"}, "deployments", "replicasets", "statefulsets", "daemonsets") ||
		resourceInGroups([]string{"batch"}, "jobs", "cronjobs")
	if mutates && workloadResource {
		risks = append(risks, Risk{ID: "Q3.RBAC.WORKLOAD_MUTATION", Title: "ServiceAccount 可创建或修改工作负载", Reason: "绑定规则授予工作负载资源的创建、更新、修补或删除能力。", Severity: domain.RiskLevelHigh, Permission: p})
	}
	rbacResource := resourceInGroups([]string{"rbac.authorization.k8s.io"}, "roles", "rolebindings")
	if clusterBinding {
		rbacResource = rbacResource || resourceInGroups([]string{"rbac.authorization.k8s.io"}, "clusterroles", "clusterrolebindings")
	}
	if (mutates || any(p.Verbs, "bind", "escalate")) && rbacResource {
		risks = append(risks, Risk{ID: "Q3.RBAC.RBAC_MUTATION", Title: "ServiceAccount 可修改或委派 RBAC 权限", Reason: "绑定规则授予 RBAC 资源修改、bind 或 escalate 能力。", Severity: domain.RiskLevelHigh, Permission: p})
	}
	wildResource, wildVerb, wildGroup := hasWildcard(p.Resources), hasWildcard(p.Verbs), hasWildcard(p.APIGroups)
	wildURL := clusterBinding && hasWildcard(p.NonResourceURLs)
	defaultDiscoveryURLOnly := defaultDiscoveryGrant && wildURL && !wildResource && !wildVerb && !wildGroup
	if wildResource || wildVerb || wildGroup || (wildURL && !defaultDiscoveryURLOnly) {
		severity := domain.RiskLevelHigh
		if contains(p.Resources, "*") && contains(p.Verbs, "*") && contains(p.APIGroups, "*") {
			severity = domain.RiskLevelCritical
		}
		reason := "绑定规则包含通配符权限；其实际作用范围取决于绑定命名空间和具体 API 资源。"
		if wildURL {
			reason = "绑定规则包含通配符非资源 URL；实际作用范围取决于 URL 模式和授权范围。"
		}
		risks = append(risks, Risk{ID: "Q3.RBAC.WILDCARD", Title: "ServiceAccount 拥有通配 RBAC 权限", Reason: reason, Severity: severity, Permission: p})
	}
	return risks
}

func secretReadReason(permission Permission) string {
	verbs := make([]string, 0, len(permission.Verbs))
	seen := make(map[string]struct{}, len(permission.Verbs))
	for _, verb := range permission.Verbs {
		if _, ok := seen[verb]; ok {
			continue
		}
		seen[verb] = struct{}{}
		verbs = append(verbs, verb)
	}
	sort.Strings(verbs)
	verbSummary := strings.Join(verbs, "/")
	if _, wildcard := seen["*"]; wildcard {
		verbSummary = "*（通配全部动词）"
	}
	return fmt.Sprintf("绑定规则授予 secrets 的 %s 能力；该结论表示潜在权限，不证明已读取 Secret。", verbSummary)
}

// isDefaultAPIDiscoveryGrant recognizes only the exact Kubernetes bootstrap
// API-discovery grant. The labels and familiar identity are necessary hints,
// never sufficient conditions: the complete role rule set, binding relation,
// and sole authenticated-group subject must all match. Effective permissions
// remain in Outcome.Permissions even when the harmless discovery URL patterns
// do not produce a wildcard risk.
func isDefaultAPIDiscoveryGrant(role cluster.RoleSnapshot, binding cluster.RoleBindingSnapshot, clusterBinding bool) bool {
	if !clusterBinding || !role.Cluster || role.Namespace != "" || role.Aggregated || binding.Namespace != "" ||
		binding.RoleRefKind != "ClusterRole" || binding.RoleRefName != role.Name ||
		role.Labels[kubernetesBootstrappingLabel] != "rbac-defaults" ||
		binding.Labels[kubernetesBootstrappingLabel] != "rbac-defaults" ||
		len(role.Rules) != 1 || len(binding.Subjects) != 1 {
		return false
	}

	subject := binding.Subjects[0]
	if subject.Kind != "Group" || subject.Name != "system:authenticated" || subject.Namespace != "" {
		return false
	}

	rule := role.Rules[0]
	return equalStringSet(rule.Verbs, []string{"get"}) &&
		len(rule.APIGroups) == 0 && len(rule.Resources) == 0 && len(rule.ResourceNames) == 0 &&
		equalStringSet(rule.NonResourceURLs, defaultDiscoveryURLs)
}

func equalStringSet(actual, expected []string) bool {
	if len(actual) != len(expected) {
		return false
	}
	values := make(map[string]struct{}, len(actual))
	for _, value := range actual {
		if _, exists := values[value]; exists {
			return false
		}
		values[value] = struct{}{}
	}
	for _, value := range expected {
		if _, exists := values[value]; !exists {
			return false
		}
	}
	return true
}

func hasWildcard(values []string) bool {
	for _, value := range values {
		if strings.Contains(value, "*") {
			return true
		}
	}
	return false
}
