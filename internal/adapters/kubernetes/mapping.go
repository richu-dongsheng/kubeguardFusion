package kubernetes

import (
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
)

// This file maps Kubernetes API types onto platform snapshot types.
//
// The functions are unexported but are unit-tested through
// NewReaderWithClientset with a fake clientset, so the mapping is verified
// without a real cluster (TASK-M1-001 Part H item 10).

// toNamespaceSnapshot maps a Namespace.
func (r *Reader) toNamespaceSnapshot(ns *corev1.Namespace) cluster.NamespaceSnapshot {
	if ns == nil {
		return cluster.NamespaceSnapshot{}
	}
	return cluster.NamespaceSnapshot{
		Cluster:         r.cluster,
		Name:            ns.Name,
		UID:             string(ns.UID),
		Labels:          copyLabels(ns.Labels),
		ResourceVersion: ns.ResourceVersion,
		CreatedAt:       safeTime(ns.CreationTimestamp),
	}
}

// toWorkloadSnapshot maps a Deployment.
func (r *Reader) toWorkloadSnapshot(d *appsv1.Deployment) cluster.WorkloadSnapshot {
	if d == nil {
		return cluster.WorkloadSnapshot{}
	}

	snapshot := cluster.WorkloadSnapshot{
		Ref: domain.WorkloadRef{
			Cluster:    r.cluster,
			Namespace:  d.Namespace,
			Kind:       "Deployment",
			Name:       d.Name,
			UID:        string(d.UID),
			APIVersion: apiVersion(d.APIVersion, "apps/v1"),
			Labels:     copyLabels(d.Labels),
		},
		Generation:         d.Generation,
		ResourceVersion:    d.ResourceVersion,
		ServiceAccountName: d.Spec.Template.Spec.ServiceAccountName,
		CreatedAt:          safeTime(d.CreationTimestamp),
	}

	if d.Spec.Selector != nil {
		snapshot.SelectorLabels = copyLabels(d.Spec.Selector.MatchLabels)
	}
	if d.Spec.Replicas != nil {
		snapshot.ReplicasDesired = *d.Spec.Replicas
	}
	snapshot.ReplicasReady = d.Status.ReadyReplicas

	for i := range d.Spec.Template.Spec.Containers {
		snapshot.TemplateImages = append(snapshot.TemplateImages,
			ParseImageRef(d.Spec.Template.Spec.Containers[i].Image))
	}
	return snapshot
}

// toReplicaSetSnapshot maps a ReplicaSet.
//
// ownerReferences 是 Pod → Workload 归属解析的唯一权威依据（03 §15）：
// 这里必须原样保留，不能做任何“名字推断”式加工。
func (r *Reader) toReplicaSetSnapshot(rs *appsv1.ReplicaSet) cluster.ReplicaSetSnapshot {
	if rs == nil {
		return cluster.ReplicaSetSnapshot{}
	}

	snapshot := cluster.ReplicaSetSnapshot{
		Cluster:         r.cluster,
		Namespace:       rs.Namespace,
		Name:            rs.Name,
		UID:             string(rs.UID),
		Replicas:        rs.Status.Replicas,
		ReadyReplicas:   rs.Status.ReadyReplicas,
		ResourceVersion: rs.ResourceVersion,
		CreatedAt:       safeTime(rs.CreationTimestamp),
	}

	if rs.Spec.Selector != nil {
		snapshot.SelectorLabels = copyLabels(rs.Spec.Selector.MatchLabels)
	}
	snapshot.OwnerRefs = ownerRefs(rs.OwnerReferences)
	return snapshot
}

// toPodSnapshot maps a Pod.
func (r *Reader) toPodSnapshot(pod *corev1.Pod) cluster.PodSnapshot {
	if pod == nil {
		return cluster.PodSnapshot{}
	}

	snapshot := cluster.PodSnapshot{
		Cluster:            r.cluster,
		Namespace:          pod.Namespace,
		Name:               pod.Name,
		UID:                string(pod.UID),
		NodeName:           pod.Spec.NodeName,
		Labels:             copyLabels(pod.Labels),
		Phase:              string(pod.Status.Phase),
		ServiceAccountName: pod.Spec.ServiceAccountName,
		ResourceVersion:    pod.ResourceVersion,
		CreatedAt:          safeTime(pod.CreationTimestamp),
	}

	snapshot.OwnerRefs = ownerRefs(pod.OwnerReferences)

	for i := range pod.Status.ContainerStatuses {
		status := pod.Status.ContainerStatuses[i]
		snapshot.Statuses = append(snapshot.Statuses, cluster.ContainerStatusSnapshot{
			Name:         status.Name,
			Image:        status.Image,
			ImageID:      status.ImageID,
			ContainerID:  status.ContainerID,
			Ready:        status.Ready,
			RestartCount: status.RestartCount,
		})
		// The live identity for Q1 association is the kubelet-reported ImageID,
		// not the template's declared image: during a rollout a pod may still run
		// an older digest than its template declares (03 §7, §29).
		if status.ImageID != "" {
			snapshot.ImageIDs = append(snapshot.ImageIDs, status.ImageID)
		}
		if status.Image != "" {
			snapshot.Images = append(snapshot.Images, status.Image)
		}
	}

	return snapshot
}

// ownerRefs maps a Kubernetes owner reference list into platform snapshots.
//
// 这是 Pod/ReplicaSet 归属解析的原始输入，必须完整保留：任何“从名字推断 owner”
// 的做法都是被禁止的（05 §10）。
func ownerRefs(refs []metav1.OwnerReference) []cluster.OwnerRefSnapshot {
	if len(refs) == 0 {
		return nil
	}
	out := make([]cluster.OwnerRefSnapshot, 0, len(refs))
	for i := range refs {
		ref := cluster.OwnerRefSnapshot{
			Kind: refs[i].Kind,
			Name: refs[i].Name,
			UID:  string(refs[i].UID),
		}
		if refs[i].Controller != nil {
			ref.Controller = *refs[i].Controller
		}
		out = append(out, ref)
	}
	return out
}

// ParseImageRef splits an image reference into a canonical ImageRef.
//
// TASK-M1-004 修正 3：本函数不再自己实现解析，而是委托给
// domain.ParseImageRef（唯一 canonical normalizer）。
//
// 保留这个导出的薄封装是为了：adapter 内部的调用点语义不变，
// 同时保证 Workload template 路径与 Pod requested-image 路径
// 使用**完全相同**的规范化规则（registry 缺失时统一补 docker.io，
// 单段 repository 补 library/）。
func ParseImageRef(image string) domain.ImageRef {
	return domain.ParseImageRef(image)
}

// safeTime normalizes a Kubernetes timestamp into UTC.
//
// metav1.Time marshals to RFC3339 with second precision, which the platform's
// storage layer tolerates. Always converting to UTC keeps stored ordering and
// comparison consistent (03 §1).
func safeTime(ts metav1.Time) time.Time {
	if ts.IsZero() {
		return time.Time{}
	}
	return ts.UTC()
}

// copyLabels copies a label map so callers cannot mutate client-go's object.
func copyLabels(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// apiVersion keeps the live object's apiVersion when present.
func apiVersion(live, fallback string) string {
	if strings.TrimSpace(live) != "" {
		return live
	}
	return fallback
}
