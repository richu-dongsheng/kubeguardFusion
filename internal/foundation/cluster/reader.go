// Package cluster defines the platform's Kubernetes read-plane boundary.
//
// Architecture rules this package exists to enforce:
//
//   - client-go must not leak across the codebase (TASK-M1-001, 05 §9): the
//     foundation exposes high-level read capabilities and its own snapshot types,
//     never *kubernetes.Clientset or k8s.io/api structs;
//   - the competition architecture is out-of-cluster: kubeconfig -> client-go ->
//     Kubernetes API (04 §2);
//   - M1-001 implements READ-ONLY capabilities only. There is deliberately no
//     write method here, and no kubectl subprocess is used for primary reads.
//
// The concrete implementation lives in internal/adapters/kubernetes and is
// injected at bootstrap.
package cluster

import (
	"context"
	"errors"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

// Errors returned by read-plane implementations.
var (
	// ErrNotConfigured means no kubeconfig was configured, so the read plane is
	// intentionally not available. The server must still start in this state
	// (05 §47).
	ErrNotConfigured = errors.New("cluster: read plane is not configured")
	// ErrUnreachable means the API server could not be reached.
	ErrUnreachable = errors.New("cluster: kubernetes API is unreachable")
	// ErrNotFound means the requested object does not exist.
	ErrNotFound = errors.New("cluster: object not found")
	// ErrUnauthorized means the Kubernetes API rejected the supplied identity.
	ErrUnauthorized = errors.New("cluster: authentication rejected")
	// ErrForbidden means the read credential lacks the required permission. This
	// is distinct from "no data": a permissions problem must never be reported as
	// "no risk" (03 §40).
	ErrForbidden = errors.New("cluster: read access denied")
	// ErrTimeout means the Kubernetes API request exceeded its bounded deadline.
	ErrTimeout = errors.New("cluster: request timed out")
)

// ConnectivityStatus describes whether the read plane can currently reach the
// API server.
//
// UNKNOWN is a first-class value: before any probe has run, or when a probe
// cannot classify its failure, the platform must not claim the cluster is
// reachable.
type ConnectivityStatus string

const (
	ConnectivityUnknown     ConnectivityStatus = "UNKNOWN"
	ConnectivityReachable   ConnectivityStatus = "REACHABLE"
	ConnectivityUnreachable ConnectivityStatus = "UNREACHABLE"
)

// ClusterInfo is the result of a health/connectivity probe (Part G).
type ClusterInfo struct {
	// Cluster is the platform-configured logical cluster identifier.
	Cluster string `json:"cluster"`

	// Status is the connectivity verdict.
	Status ConnectivityStatus `json:"status"`

	// ServerVersion is the Kubernetes server version, when obtainable.
	ServerVersion string `json:"server_version,omitempty"`
	// GitVersion is the full git version string, when obtainable.
	GitVersion string `json:"git_version,omitempty"`

	// CheckedAt is when the probe ran.
	CheckedAt time.Time `json:"checked_at"`

	// LatencyMS is how long the probe took.
	LatencyMS int64 `json:"latency_ms"`

	// Error is a short, non-sensitive failure summary. It must never contain
	// credential material (agent.md §14).
	Error string `json:"error,omitempty"`
}

// NamespaceSnapshot is the minimal namespace metadata the platform consumes.
type NamespaceSnapshot struct {
	Cluster string `json:"cluster"`
	Name    string `json:"name"`
	UID     string `json:"uid,omitempty"`
	// Labels is a label snapshot used by analysis (03 §5).
	Labels map[string]string `json:"labels,omitempty"`
	// ResourceVersion is an opaque change token, comparable only for equality.
	ResourceVersion string    `json:"resource_version,omitempty"`
	CreatedAt       time.Time `json:"created_at,omitempty"`
}

// WorkloadSnapshot is the minimal workload metadata M1 needs.
//
// UID, Generation and ResourceVersion are exactly the AnalysisBasis fields that
// decide whether an earlier Q2/Q3 result is still valid (03 §5, §9).
type WorkloadSnapshot struct {
	Ref domain.WorkloadRef `json:"ref"`

	// Generation changes when the desired spec changes.
	Generation int64 `json:"generation,omitempty"`
	// ResourceVersion is an opaque change token, comparable only for equality.
	ResourceVersion string `json:"resource_version,omitempty"`

	// ReplicasDesired / ReplicasReady describe rollout state at a glance.
	ReplicasDesired int32 `json:"replicas_desired,omitempty"`
	ReplicasReady   int32 `json:"replicas_ready,omitempty"`

	// ServiceAccountName is the identity the workload runs as. Q3 identity
	// analysis starts here (00 §8.3), but resolving it is out of M1-001 scope.
	ServiceAccountName string `json:"service_account_name,omitempty"`

	// TemplateImages are the container images in the pod template. They are NOT
	// the live digests: live digests come from actually running pods, because a
	// rollout can have several active digests at once (03 §29).
	TemplateImages []domain.ImageRef `json:"template_images,omitempty"`

	// SelectorLabels is the pod selector used by the owner chain.
	SelectorLabels map[string]string `json:"selector_labels,omitempty"`

	CreatedAt time.Time `json:"created_at,omitempty"`
}

// OwnerRefSnapshot is a lightweight owner reference for the pod -> workload chain
// (03 §15). Full workload resolution belongs to the next task.
type OwnerRefSnapshot struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid,omitempty"`
	Controller bool   `json:"controller,omitempty"`
}

// ContainerStatusSnapshot is the runtime container identity.
//
// Image and ImageID are recorded separately and deliberately: during a rollout a
// pod may be running an older digest than its template declares, and only
// ImageID proves what is actually executing (03 §7, §29).
type ContainerStatusSnapshot struct {
	Name string `json:"name"`

	// Image is the image reference declared for the container.
	Image string `json:"image,omitempty"`
	// ImageID is the resolved image ID reported by the kubelet. This is the
	// authoritative live identity for Q1 association.
	ImageID string `json:"image_id,omitempty"`

	ContainerID string `json:"container_id,omitempty"`

	Ready        bool  `json:"ready"`
	RestartCount int32 `json:"restart_count,omitempty"`
}

// PodSnapshot is the minimal pod metadata M1 needs.
type PodSnapshot struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// UID is the preferred runtime-event correlation key (03 §15).
	UID string `json:"uid"`

	// WorkloadRef is filled in only when the owner chain was already supplied by
	// the caller. Full resolution is WorkloadResolver's job in the next task.
	WorkloadRef *domain.WorkloadRef `json:"workload_ref,omitempty"`

	// OwnerRefs is the raw owner chain (Pod -> ReplicaSet -> Deployment).
	OwnerRefs []OwnerRefSnapshot `json:"owner_refs,omitempty"`

	// NodeName is infrastructure context, never a product object (agent.md §1).
	NodeName string `json:"node_name,omitempty"`

	// Labels 是 Pod 标签快照。它用于把 Pod 缩小到某个 Workload 的 selector 范围，
	// 但最终归属仍然必须以 ownerReferences 为准，不能用标签代替归属判断。
	Labels map[string]string `json:"labels,omitempty"`

	// Phase is the pod phase, e.g. Running / Pending / Succeeded.
	Phase string `json:"phase,omitempty"`

	// Images / ImageIDs are the live digests of the running containers.
	Images   []string                  `json:"images,omitempty"`
	ImageIDs []string                  `json:"image_ids,omitempty"`
	Statuses []ContainerStatusSnapshot `json:"container_statuses,omitempty"`

	ServiceAccountName string `json:"service_account_name,omitempty"`

	ResourceVersion string    `json:"resource_version,omitempty"`
	CreatedAt       time.Time `json:"created_at,omitempty"`
}

// ReplicaSetSnapshot 是 ReplicaSet 的最小元数据。
//
// 它存在的唯一目的是支撑 Pod → ReplicaSet → Deployment 的 OwnerReference 解析
// （03 §15, 05 §10）：ReplicaSet 的 ownerReferences 指向 Deployment，
// 而 Pod 的 ownerReferences 只指向 ReplicaSet。
//
// 禁止用 Pod 名字前缀或 "-xxxxx" 后缀猜控制器名称，因此必须真正读取 ReplicaSet。
type ReplicaSetSnapshot struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`

	// OwnerRefs 是 ReplicaSet 的 owner 链（正常情况下指向 Deployment）。
	OwnerRefs []OwnerRefSnapshot `json:"owner_refs,omitempty"`

	// SelectorLabels 是该 ReplicaSet 的 selector，用于一致性校验。
	SelectorLabels map[string]string `json:"selector_labels,omitempty"`

	// Replicas / ReadyReplicas 描述当前副本状态。
	Replicas      int32 `json:"replicas,omitempty"`
	ReadyReplicas int32 `json:"ready_replicas,omitempty"`

	ResourceVersion string    `json:"resource_version,omitempty"`
	CreatedAt       time.Time `json:"created_at,omitempty"`
}

// ListOptions bounds and scopes a read.
type ListOptions struct {
	// Namespace scopes the read to one namespace. Empty means all namespaces the
	// credential can read.
	Namespace string
	// LabelSelector filters server-side, e.g. "app=payment-api".
	LabelSelector string
	// Limit bounds the returned items. Zero means the implementation default.
	Limit int
	// Continue resumes a paginated list. It is carried so the implementation can
	// page safely on a cluster with many objects.
	Continue string
}

// ListResult carries items plus paging state, so callers can page without the
// implementation leaking client-go's List type.
type ListResult[T any] struct {
	Items []T `json:"items"`
	// Continue is the token for the next page. Empty means the list is complete.
	Continue string `json:"continue,omitempty"`
	// RemainingItemCount is the server's estimate, when provided.
	RemainingItemCount *int64 `json:"remaining_item_count,omitempty"`
}

// Reader is the high-level Kubernetes read-plane boundary.
//
// Every method takes a context so I/O can be cancelled, and returns platform
// snapshot types so client-go stays inside the adapter.
type Reader interface {
	// Cluster returns the logical cluster identifier this reader is bound to.
	Cluster() string

	// Health probes connectivity and, when practical, reports server version.
	// It never returns an error for an unreachable cluster: the result itself
	// carries the status and a non-sensitive error summary, so callers can
	// record SourceHealth without branching on error types.
	Health(ctx context.Context) ClusterInfo

	// GetServerVersion reports the API server version.
	GetServerVersion(ctx context.Context) (string, error)

	// ListNamespaces lists namespaces, used for smoke validation.
	ListNamespaces(ctx context.Context, opts ListOptions) (ListResult[NamespaceSnapshot], error)

	// ListWorkloads lists Deployments in a namespace.
	ListWorkloads(ctx context.Context, opts ListOptions) (ListResult[WorkloadSnapshot], error)

	// ListReplicaSets lists ReplicaSets, which are required to resolve
	// Pod -> ReplicaSet -> Deployment by OwnerReference only (03 §15).
	ListReplicaSets(ctx context.Context, opts ListOptions) (ListResult[ReplicaSetSnapshot], error)

	// ListPods lists pods, optionally scoped and label-filtered.
	ListPods(ctx context.Context, opts ListOptions) (ListResult[PodSnapshot], error)
}

// RBACReader is the optional read-only RBAC capability used by Q3. It is
// intentionally separate from Reader so existing read-plane implementations
// and tests remain compatible while Q3 can fail closed when unavailable.
type RBACReader interface {
	ListServiceAccounts(ctx context.Context, namespace string) ([]ServiceAccountSnapshot, error)
	ListRoles(ctx context.Context, namespace string) ([]RoleSnapshot, error)
	ListClusterRoles(ctx context.Context) ([]RoleSnapshot, error)
	ListRoleBindings(ctx context.Context, namespace string) ([]RoleBindingSnapshot, error)
	ListClusterRoleBindings(ctx context.Context) ([]RoleBindingSnapshot, error)
}

// NetworkReader is an optional read-only capability used by the Q3 network
// analyzer. Its snapshot reports completeness per API resource so forbidden or
// truncated lists can never be interpreted as an empty policy/service set.
type NetworkReader interface {
	GetNetworkSnapshot(ctx context.Context, ref domain.WorkloadRef) (NetworkSnapshot, error)
}

type ServiceAccountSnapshot struct {
	Name                         string `json:"name"`
	Namespace                    string `json:"namespace"`
	UID                          string `json:"uid,omitempty"`
	ResourceVersion              string `json:"resource_version,omitempty"`
	AutomountServiceAccountToken *bool  `json:"automount_service_account_token,omitempty"`
}
type RBACRuleSnapshot struct {
	APIGroups       []string `json:"api_groups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	Verbs           []string `json:"verbs,omitempty"`
	ResourceNames   []string `json:"resource_names,omitempty"`
	NonResourceURLs []string `json:"non_resource_urls,omitempty"`
}
type RoleSnapshot struct {
	Name            string             `json:"name"`
	Namespace       string             `json:"namespace,omitempty"`
	UID             string             `json:"uid,omitempty"`
	ResourceVersion string             `json:"resource_version,omitempty"`
	Labels          map[string]string  `json:"labels,omitempty"`
	Cluster         bool               `json:"cluster_scoped"`
	Aggregated      bool               `json:"aggregated,omitempty"`
	Rules           []RBACRuleSnapshot `json:"rules"`
}
type RBACSubjectSnapshot struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}
type RoleBindingSnapshot struct {
	Name            string                `json:"name"`
	Namespace       string                `json:"namespace,omitempty"`
	UID             string                `json:"uid,omitempty"`
	ResourceVersion string                `json:"resource_version,omitempty"`
	Labels          map[string]string     `json:"labels,omitempty"`
	RoleRefKind     string                `json:"role_ref_kind"`
	RoleRefName     string                `json:"role_ref_name"`
	Subjects        []RBACSubjectSnapshot `json:"subjects"`
}
