package runtime

import (
	"context"
	"errors"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
)

// EventAttributor attaches an event to a Workload only when the Pod UID and
// cluster/namespace identity are proven. Unresolved events remain importable.
type EventAttributor interface {
	Attribute(ctx context.Context, event *RuntimeEvent) (workload *domain.WorkloadRef, method, diagnostic string)
}

type podReader interface {
	Cluster() string
	ListPods(context.Context, cluster.ListOptions) (cluster.ListResult[cluster.PodSnapshot], error)
}

type ownerResolver interface {
	Refresh(context.Context, string) error
	Resolve(context.Context, cluster.PodSnapshot) (domain.WorkloadRef, error)
	ResolveCached(string) (domain.WorkloadRef, bool)
}

// KubernetesAttributor performs read-only Pod UID lookup, then delegates the
// Pod → ReplicaSet → Deployment chain to the existing OwnerResolver.
type KubernetesAttributor struct {
	Reader  podReader
	Owners  ownerResolver
	MaxPods int
}

func (a KubernetesAttributor) Attribute(ctx context.Context, event *RuntimeEvent) (*domain.WorkloadRef, string, string) {
	if event == nil {
		return nil, "", "EVENT_IDENTITY_MISSING"
	}
	if event.PodUID == "" {
		return nil, "", "POD_UID_MISSING"
	}
	if event.Namespace == "" {
		return nil, "", "NAMESPACE_MISSING"
	}
	if event.Cluster == "" {
		return nil, "", "CLUSTER_CONTEXT_MISSING"
	}
	if a.Reader == nil || a.Owners == nil {
		return nil, "", "READ_PLANE_UNAVAILABLE"
	}
	if event.Cluster != a.Reader.Cluster() {
		return nil, "", "CLUSTER_MISMATCH"
	}

	limit := a.MaxPods
	if limit <= 0 {
		limit = 10000
	}
	if limit > 10000 {
		limit = 10000
	}
	var matched *cluster.PodSnapshot
	continueToken := ""
	seen := 0
	for {
		page, err := a.Reader.ListPods(ctx, cluster.ListOptions{Namespace: event.Namespace, Limit: min(limit, 500), Continue: continueToken})
		if err != nil {
			return nil, "", classifyReadFailure(err)
		}
		for i := range page.Items {
			pod := &page.Items[i]
			if pod.Cluster == event.Cluster && pod.Namespace == event.Namespace && pod.UID == event.PodUID {
				copy := *pod
				matched = &copy
				break
			}
		}
		if matched != nil || page.Continue == "" {
			break
		}
		seen += len(page.Items)
		if seen >= limit {
			return nil, "", "POD_LOOKUP_LIMIT_REACHED"
		}
		continueToken = page.Continue
	}

	if matched != nil {
		if event.PodName != "" && event.PodName != matched.Name {
			return nil, "", "POD_NAME_UID_MISMATCH"
		}
		if err := a.Owners.Refresh(ctx, event.Namespace); err != nil {
			return nil, "", classifyOwnerReadFailure(err)
		}
		ref, err := a.Owners.Resolve(ctx, *matched)
		if err != nil {
			return nil, "", "OWNER_CHAIN_UNRESOLVED"
		}
		if !validResolvedWorkload(ref, event) {
			return nil, "", "WORKLOAD_IDENTITY_MISMATCH"
		}
		return &ref, "POD_UID_CURRENT_OWNER_CHAIN", ""
	}

	// A bounded cache keyed by the immutable Pod UID can preserve a recently
	// deleted Pod's owner. It is explicitly labelled historical cache evidence.
	if ref, ok := a.Owners.ResolveCached(event.PodUID); ok && validResolvedWorkload(ref, event) {
		return &ref, "POD_UID_OWNER_CACHE", "POD_NOT_CURRENT_CACHE_OWNER_USED"
	}
	return nil, "", "POD_UID_NOT_FOUND"
}

func validResolvedWorkload(ref domain.WorkloadRef, event *RuntimeEvent) bool {
	return ref.UID != "" && ref.Cluster == event.Cluster && ref.Namespace == event.Namespace &&
		ref.Kind == "Deployment" && ref.APIVersion == "apps/v1"
}

func classifyReadFailure(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "POD_READ_CANCELLED"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, cluster.ErrTimeout):
		return "POD_READ_TIMEOUT"
	case errors.Is(err, cluster.ErrUnauthorized):
		return "POD_READ_UNAUTHORIZED"
	case errors.Is(err, cluster.ErrForbidden):
		return "POD_READ_FORBIDDEN"
	case errors.Is(err, cluster.ErrUnreachable):
		return "POD_READ_UNAVAILABLE"
	case errors.Is(err, cluster.ErrNotFound):
		return "POD_READ_NOT_FOUND"
	default:
		return "POD_READ_FAILED"
	}
}

func classifyOwnerReadFailure(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "OWNER_METADATA_READ_CANCELLED"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, cluster.ErrTimeout):
		return "OWNER_METADATA_READ_TIMEOUT"
	case errors.Is(err, cluster.ErrUnauthorized):
		return "OWNER_METADATA_READ_UNAUTHORIZED"
	case errors.Is(err, cluster.ErrForbidden):
		return "OWNER_METADATA_READ_FORBIDDEN"
	case errors.Is(err, cluster.ErrNotFound):
		return "OWNER_METADATA_NOT_FOUND"
	case errors.Is(err, cluster.ErrUnreachable):
		return "OWNER_METADATA_READ_UNAVAILABLE"
	default:
		return "OWNER_METADATA_READ_FAILED"
	}
}

func appendDiagnostic(values []string, value string) []string {
	if strings.TrimSpace(value) == "" {
		return values
	}
	for _, item := range values {
		if item == value {
			return values
		}
	}
	return append(values, value)
}
