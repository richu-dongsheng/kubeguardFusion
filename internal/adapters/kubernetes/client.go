// Package kubernetes implements the platform's Kubernetes read plane with
// client-go.
//
// Boundary rule (TASK-M1-001, 05 §9, §48): the foundation cluster.Reader stays
// snapshot-only. Q2 additionally consumes the narrow, read-only GetDeployment
// capability because its existing M2 Normalizer accepts apps/v1 Deployment.
// Keep this extension out of the generic foundation interface and do not expose
// the clientset itself; the client-go type boundary is a deliberate Q2 exception
// for owner review, not a platform-wide Kubernetes API.
//
// M1-001 scope is deliberately read-only:
//
//   - no create/update/patch/delete call exists in this package;
//   - no kubectl subprocess is used;
//   - the write plane is a separate credential and a separate future adapter.
package kubernetes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
)

// Options configures the read-plane adapter.
type Options struct {
	// Cluster is the platform-configured logical cluster identifier recorded on
	// every snapshot. When empty, the kubeconfig context name is used.
	Cluster string

	// KubeconfigPath is the kubeconfig file to use. Empty means: use
	// rest.InClusterConfig() when running inside a cluster, otherwise fall back
	// to the standard kubeconfig discovery rules.
	KubeconfigPath string

	// Context selects a kubeconfig context. Empty means the current context.
	Context string

	// Timeout bounds a single API call.
	Timeout time.Duration

	// QPS / Burst bound client-side throttling. The competition platform is
	// single-node and mostly reads on demand, so modest values avoid hammering
	// the lab API server.
	QPS   float32
	Burst int
}

const (
	defaultTimeout = 10 * time.Second
	defaultQPS     = 5
	defaultBurst   = 10
)

// Reader is the client-go implementation of cluster.Reader.
//
// It exposes no client-go type: the underlying clientset is unexported.
type Reader struct {
	clientset     kubernetes.Interface
	dynamicClient dynamic.Interface
	cluster       string
	timeout       time.Duration
}

// Compile-time proof that the adapter satisfies the foundation port.
var _ cluster.Reader = (*Reader)(nil)
var _ cluster.RBACReader = (*Reader)(nil)
var _ cluster.NetworkReader = (*Reader)(nil)

// Open builds a read-plane reader.
//
// Construction errors are explicit and never echo credential material:
// kubeconfig parsing failures are replaced with a generic message because
// client-go errors can embed file paths and credential fragments.
func Open(opts Options) (*Reader, error) {
	cfg, err := buildConfig(opts)
	if err != nil {
		return nil, err
	}

	clientset, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: build clientset: %w", err)
	}
	dynamicClient, _ := dynamic.NewForConfig(cfg)

	name := strings.TrimSpace(opts.Cluster)
	if name == "" {
		name = strings.TrimSpace(opts.Context)
	}
	if name == "" {
		name = "default"
	}

	return &Reader{
		clientset:     clientset,
		dynamicClient: dynamicClient,
		cluster:       name,
		timeout:       resolveTimeout(opts.Timeout),
	}, nil
}

// OpenManaged constructs the same adapter from a validated, in-memory
// credential. Both typed and dynamic clients share its restricted transport.
func OpenManaged(cfg *rest.Config, client *http.Client, identity string) (*Reader, error) {
	clientset, err := kubernetes.NewForConfigAndClient(cfg, client)
	if err != nil {
		return nil, errors.New("kubernetes: managed client initialization failed")
	}
	dynamicClient, err := dynamic.NewForConfigAndClient(cfg, client)
	if err != nil {
		return nil, errors.New("kubernetes: managed dynamic client initialization failed")
	}
	return &Reader{clientset: clientset, dynamicClient: dynamicClient, cluster: identity, timeout: resolveTimeout(cfg.Timeout)}, nil
}

// NewReaderWithClientset builds a reader around a caller-supplied clientset.
//
// It exists so tests can inject a fake clientset, and so future in-cluster wiring
// can reuse an existing client. Application code should call Open instead.
func NewReaderWithClientset(clientset kubernetes.Interface, clusterName string, timeout time.Duration) (*Reader, error) {
	if clientset == nil {
		return nil, errors.New("kubernetes: clientset must not be nil")
	}
	name := strings.TrimSpace(clusterName)
	if name == "" {
		name = "default"
	}
	return &Reader{clientset: clientset, cluster: name, timeout: resolveTimeout(timeout)}, nil
}

// buildConfig assembles the client-go REST configuration.
func buildConfig(opts Options) (*rest.Config, error) {
	// Prefer the explicitly configured kubeconfig. rest.InClusterConfig is only
	// attempted when no kubeconfig path is given, because the competition
	// architecture is out-of-cluster (04 §2).
	if strings.TrimSpace(opts.KubeconfigPath) != "" {
		rules := clientcmd.NewDefaultClientConfigLoadingRules()
		rules.ExplicitPath = opts.KubeconfigPath

		overrides := &clientcmd.ConfigOverrides{}
		if strings.TrimSpace(opts.Context) != "" {
			overrides.CurrentContext = opts.Context
		}

		cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides).ClientConfig()
		if err != nil {
			return nil, errors.New("kubernetes: load kubeconfig failed: check cluster.read_kubeconfig_path and cluster.context")
		}
		return applyLimits(cfg, opts), nil
	}

	if cfg, err := rest.InClusterConfig(); err == nil {
		return applyLimits(cfg, opts), nil
	}

	// Fall back to the standard discovery rules (KUBECONFIG env var, then
	// ~/.kube/config) so local development works without extra configuration.
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{},
	).ClientConfig()
	if err != nil {
		return nil, errors.New("kubernetes: no usable kubeconfig found: set cluster.read_kubeconfig_path")
	}
	return applyLimits(cfg, opts), nil
}

// applyLimits applies the platform's client-side throttling and timeout defaults.
func applyLimits(cfg *rest.Config, opts Options) *rest.Config {
	if cfg == nil {
		return cfg
	}
	cfg.QPS = resolveQPS(opts.QPS)
	cfg.Burst = resolveBurst(opts.Burst)
	// A per-request timeout keeps a hung API server from stalling an analysis run.
	cfg.Timeout = resolveTimeout(opts.Timeout)
	return cfg
}

func resolveTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return defaultTimeout
	}
	return d
}

func resolveQPS(q float32) float32 {
	if q <= 0 {
		return defaultQPS
	}
	return q
}

func resolveBurst(b int) int {
	if b <= 0 {
		return defaultBurst
	}
	return b
}

// ClusterName returns the logical cluster identifier.
func (r *Reader) Cluster() string {
	if r == nil {
		return ""
	}
	return r.cluster
}

// Health probes connectivity and reports server version.
//
// It never returns an error for an unreachable cluster: the result carries the
// status and a non-sensitive error summary instead, so callers can record
// SourceHealth without branching on error types. Classifying the failure matters
// because "we cannot see the cluster" must never be reported as "clean"
// (03 §3, §40).
func (r *Reader) Health(ctx context.Context) cluster.ClusterInfo {
	started := time.Now()

	info := cluster.ClusterInfo{
		Cluster:   r.Cluster(),
		Status:    cluster.ConnectivityUnknown,
		CheckedAt: started.UTC(),
	}

	if r == nil || r.clientset == nil {
		info.Error = "read plane is not initialized"
		info.LatencyMS = time.Since(started).Milliseconds()
		return info
	}

	// 注意：k8s.io/client-go v0.35.x 的 discovery.DiscoveryInterface 没有
	// ServerVersionWithContext，只有 ServerVersion()。
	// 调用超时由 rest.Config.Timeout（见 applyLimits）保证，
	// 因此这里不需要额外包一层 context 超时。
	version, err := r.clientset.Discovery().ServerVersion()
	info.LatencyMS = time.Since(started).Milliseconds()
	if err != nil {
		info.Error = classifyError(err).Error()
		return info
	}

	info.Status = cluster.ConnectivityReachable
	info.GitVersion = version.GitVersion
	info.ServerVersion = strings.TrimPrefix(version.String(), "v")
	return info
}

// GetServerVersion reports the API server version string.
func (r *Reader) GetServerVersion(ctx context.Context) (string, error) {
	if r == nil || r.clientset == nil {
		return "", errors.New("kubernetes: read plane is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("kubernetes: get server version: %w", err)
	}

	// 同上：超时由 rest.Config.Timeout 保证。
	version, err := r.clientset.Discovery().ServerVersion()
	if err != nil {
		return "", fmt.Errorf("kubernetes: get server version: %w", classifyError(err))
	}
	return version.GitVersion, nil
}

// ListNamespaces lists namespaces, used for smoke validation.
func (r *Reader) ListNamespaces(ctx context.Context, opts cluster.ListOptions) (cluster.ListResult[cluster.NamespaceSnapshot], error) {
	var out cluster.ListResult[cluster.NamespaceSnapshot]

	if r == nil || r.clientset == nil {
		return out, errors.New("kubernetes: read plane is not initialized")
	}
	callCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	list, err := r.clientset.CoreV1().Namespaces().List(callCtx, metav1.ListOptions{
		LabelSelector: opts.LabelSelector,
		Limit:         int64(opts.Limit),
		Continue:      opts.Continue,
	})
	if err != nil {
		return out, fmt.Errorf("kubernetes: list namespaces: %w", classifyError(err))
	}

	out.Continue = list.Continue
	out.RemainingItemCount = list.RemainingItemCount
	out.Items = make([]cluster.NamespaceSnapshot, 0, len(list.Items))
	for i := range list.Items {
		out.Items = append(out.Items, r.toNamespaceSnapshot(&list.Items[i]))
	}
	return out, nil
}

// ListWorkloads lists Deployments.
//
// M1 scope covers Deployment only. StatefulSet and DaemonSet are deliberately not
// read yet: the roadmap adds Workload kinds later, and reading them now would
// imply resolver behaviour nobody has asked for.
func (r *Reader) ListWorkloads(ctx context.Context, opts cluster.ListOptions) (cluster.ListResult[cluster.WorkloadSnapshot], error) {
	var out cluster.ListResult[cluster.WorkloadSnapshot]

	if r == nil || r.clientset == nil {
		return out, errors.New("kubernetes: read plane is not initialized")
	}
	namespace := strings.TrimSpace(opts.Namespace)
	if namespace == "" {
		namespace = metav1.NamespaceAll
	}

	callCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	list, err := r.clientset.AppsV1().Deployments(namespace).List(callCtx, metav1.ListOptions{
		LabelSelector: opts.LabelSelector,
		Limit:         int64(opts.Limit),
		Continue:      opts.Continue,
	})
	if err != nil {
		return out, fmt.Errorf("kubernetes: list deployments: %w", classifyError(err))
	}

	out.Continue = list.Continue
	out.RemainingItemCount = list.RemainingItemCount
	out.Items = make([]cluster.WorkloadSnapshot, 0, len(list.Items))
	for i := range list.Items {
		out.Items = append(out.Items, r.toWorkloadSnapshot(&list.Items[i]))
	}
	return out, nil
}

// GetDeployment reads one complete Deployment for Q2 manifest normalization.
// It remains read-only; the clientset write surface is never used here.
func (r *Reader) GetDeployment(ctx context.Context, namespace, name string) (*appsv1.Deployment, error) {
	if r == nil || r.clientset == nil {
		return nil, errors.New("kubernetes: read plane is not initialized")
	}
	namespace = strings.TrimSpace(namespace)
	name = strings.TrimSpace(name)
	if namespace == "" || name == "" {
		return nil, errors.New("kubernetes: deployment namespace and name are required")
	}
	callCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	deployment, err := r.clientset.AppsV1().Deployments(namespace).Get(callCtx, name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("kubernetes: get deployment: %w", classifyError(err))
	}
	return deployment, nil
}

func (r *Reader) rbacContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if r == nil || r.clientset == nil {
		return nil, nil, errors.New("kubernetes: read plane is not initialized")
	}
	c, cancel := context.WithTimeout(ctx, r.timeout)
	return c, cancel, nil
}
func (r *Reader) ListServiceAccounts(ctx context.Context, namespace string) ([]cluster.ServiceAccountSnapshot, error) {
	c, cancel, err := r.rbacContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	list, err := r.clientset.CoreV1().ServiceAccounts(namespace).List(c, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("kubernetes: list service accounts: %w", classifyError(err))
	}
	out := make([]cluster.ServiceAccountSnapshot, 0, len(list.Items))
	for _, x := range list.Items {
		var automount *bool
		if x.AutomountServiceAccountToken != nil {
			value := *x.AutomountServiceAccountToken
			automount = &value
		}
		out = append(out, cluster.ServiceAccountSnapshot{Name: x.Name, Namespace: x.Namespace, UID: string(x.UID), ResourceVersion: x.ResourceVersion, AutomountServiceAccountToken: automount})
	}
	return out, nil
}
func (r *Reader) ListRoles(ctx context.Context, namespace string) ([]cluster.RoleSnapshot, error) {
	c, cancel, err := r.rbacContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	list, err := r.clientset.RbacV1().Roles(namespace).List(c, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("kubernetes: list roles: %w", classifyError(err))
	}
	out := make([]cluster.RoleSnapshot, 0, len(list.Items))
	for _, x := range list.Items {
		out = append(out, roleSnapshot(x.Name, x.Namespace, string(x.UID), x.ResourceVersion, x.Labels, false, false, x.Rules))
	}
	return out, nil
}
func (r *Reader) ListClusterRoles(ctx context.Context) ([]cluster.RoleSnapshot, error) {
	c, cancel, err := r.rbacContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	list, err := r.clientset.RbacV1().ClusterRoles().List(c, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("kubernetes: list cluster roles: %w", classifyError(err))
	}
	out := make([]cluster.RoleSnapshot, 0, len(list.Items))
	for _, x := range list.Items {
		out = append(out, roleSnapshot(x.Name, "", string(x.UID), x.ResourceVersion, x.Labels, true, x.AggregationRule != nil, x.Rules))
	}
	return out, nil
}
func (r *Reader) ListRoleBindings(ctx context.Context, namespace string) ([]cluster.RoleBindingSnapshot, error) {
	c, cancel, err := r.rbacContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	list, err := r.clientset.RbacV1().RoleBindings(namespace).List(c, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("kubernetes: list role bindings: %w", classifyError(err))
	}
	out := make([]cluster.RoleBindingSnapshot, 0, len(list.Items))
	for _, x := range list.Items {
		out = append(out, bindingSnapshot(x.Name, x.Namespace, string(x.UID), x.ResourceVersion, x.Labels, x.RoleRef.Kind, x.RoleRef.Name, x.Subjects))
	}
	return out, nil
}
func (r *Reader) ListClusterRoleBindings(ctx context.Context) ([]cluster.RoleBindingSnapshot, error) {
	c, cancel, err := r.rbacContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	list, err := r.clientset.RbacV1().ClusterRoleBindings().List(c, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("kubernetes: list cluster role bindings: %w", classifyError(err))
	}
	out := make([]cluster.RoleBindingSnapshot, 0, len(list.Items))
	for _, x := range list.Items {
		out = append(out, bindingSnapshot(x.Name, "", string(x.UID), x.ResourceVersion, x.Labels, x.RoleRef.Kind, x.RoleRef.Name, x.Subjects))
	}
	return out, nil
}
func roleSnapshot(name, ns, uid, rv string, labels map[string]string, clusterScoped, aggregated bool, rules []rbacv1.PolicyRule) cluster.RoleSnapshot {
	out := cluster.RoleSnapshot{Name: name, Namespace: ns, UID: uid, ResourceVersion: rv, Labels: cloneStringMap(labels), Cluster: clusterScoped, Aggregated: aggregated}
	for _, x := range rules {
		out.Rules = append(out.Rules, cluster.RBACRuleSnapshot{APIGroups: append([]string(nil), x.APIGroups...), Resources: append([]string(nil), x.Resources...), Verbs: append([]string(nil), x.Verbs...), ResourceNames: append([]string(nil), x.ResourceNames...), NonResourceURLs: append([]string(nil), x.NonResourceURLs...)})
	}
	return out
}
func bindingSnapshot(name, ns, uid, rv string, labels map[string]string, kind, role string, subjects []rbacv1.Subject) cluster.RoleBindingSnapshot {
	out := cluster.RoleBindingSnapshot{Name: name, Namespace: ns, UID: uid, ResourceVersion: rv, Labels: cloneStringMap(labels), RoleRefKind: kind, RoleRefName: role}
	for _, x := range subjects {
		out.Subjects = append(out.Subjects, cluster.RBACSubjectSnapshot{Kind: x.Kind, Name: x.Name, Namespace: x.Namespace})
	}
	return out
}

func cloneStringMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	cloned := make(map[string]string, len(values))
	for key, value := range values {
		cloned[key] = value
	}
	return cloned
}

// ListReplicaSets lists ReplicaSets.
//
// 仍然只读：ReplicaSet 只用于 OwnerReference 解析（Pod → ReplicaSet → Deployment），
// 读取它不代表可以修改它。
func (r *Reader) ListReplicaSets(ctx context.Context, opts cluster.ListOptions) (cluster.ListResult[cluster.ReplicaSetSnapshot], error) {
	var out cluster.ListResult[cluster.ReplicaSetSnapshot]

	if r == nil || r.clientset == nil {
		return out, errors.New("kubernetes: read plane is not initialized")
	}
	namespace := strings.TrimSpace(opts.Namespace)
	if namespace == "" {
		namespace = metav1.NamespaceAll
	}

	callCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	list, err := r.clientset.AppsV1().ReplicaSets(namespace).List(callCtx, metav1.ListOptions{
		LabelSelector: opts.LabelSelector,
		Limit:         int64(opts.Limit),
		Continue:      opts.Continue,
	})
	if err != nil {
		return out, fmt.Errorf("kubernetes: list replicasets: %w", classifyError(err))
	}

	out.Continue = list.Continue
	out.RemainingItemCount = list.RemainingItemCount
	out.Items = make([]cluster.ReplicaSetSnapshot, 0, len(list.Items))
	for i := range list.Items {
		out.Items = append(out.Items, r.toReplicaSetSnapshot(&list.Items[i]))
	}
	return out, nil
}

// ListPods lists pods.
func (r *Reader) ListPods(ctx context.Context, opts cluster.ListOptions) (cluster.ListResult[cluster.PodSnapshot], error) {
	var out cluster.ListResult[cluster.PodSnapshot]

	if r == nil || r.clientset == nil {
		return out, errors.New("kubernetes: read plane is not initialized")
	}
	namespace := strings.TrimSpace(opts.Namespace)
	if namespace == "" {
		namespace = metav1.NamespaceAll
	}

	callCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	list, err := r.clientset.CoreV1().Pods(namespace).List(callCtx, metav1.ListOptions{
		LabelSelector: opts.LabelSelector,
		Limit:         int64(opts.Limit),
		Continue:      opts.Continue,
	})
	if err != nil {
		return out, fmt.Errorf("kubernetes: list pods: %w", classifyError(err))
	}

	out.Continue = list.Continue
	out.RemainingItemCount = list.RemainingItemCount
	out.Items = make([]cluster.PodSnapshot, 0, len(list.Items))
	for i := range list.Items {
		out.Items = append(out.Items, r.toPodSnapshot(&list.Items[i]))
	}
	return out, nil
}

// classifyError maps a client-go error onto a cluster sentinel error.
//
// The message never includes the raw client-go text, because that text can embed
// request URLs, header fragments or credential material.
//
// A string fallback is used in addition to the API-machinery helpers, because a
// transport or proxy layer can surface an authorization failure as a plain error
// rather than a StatusError. Classifying that as "unreachable" would be a
// semantic mistake: a permissions problem must be visible as a permissions
// problem, not as a blind spot (03 §40).
func classifyError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: the Kubernetes API request exceeded its deadline", cluster.ErrTimeout)
	case apierrors.IsUnauthorized(err), mentionsAny(err, "unauthorized", "authentication failed", "authentication required"):
		return fmt.Errorf("%w: the read identity was rejected", cluster.ErrUnauthorized)
	case apierrors.IsForbidden(err), mentionsAny(err, "forbidden", "cannot list resource", "cannot get resource"):
		return fmt.Errorf("%w: the read credential lacks the required permission", cluster.ErrForbidden)
	case apierrors.IsNotFound(err), mentionsAny(err, "not found"):
		return fmt.Errorf("%w: object does not exist", cluster.ErrNotFound)
	case apierrors.IsTimeout(err), apierrors.IsServerTimeout(err), apierrors.IsTooManyRequests(err),
		mentionsAny(err, "timeout", "timed out", "deadline exceeded"):
		return fmt.Errorf("%w: the Kubernetes API request exceeded its deadline", cluster.ErrTimeout)
	case mentionsAny(err, "connection refused", "no such host"):
		return fmt.Errorf("%w: the API server could not be reached", cluster.ErrUnreachable)
	default:
		return fmt.Errorf("%w: request to the Kubernetes API failed", cluster.ErrUnreachable)
	}
}

// mentionsAny reports whether the lower-cased error text contains any needle.
func mentionsAny(err error, needles ...string) bool {
	msg := strings.ToLower(err.Error())
	for _, needle := range needles {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}
