// Package context 实现 WorkloadContext：某个 Workload 在一次分析中临时拼装出来的安全上下文。
//
// 架构定位（03 §6, 05 §11）：
//
//	WorkloadContext 不是新的持久化真值实体，也不是第二个“万能 JSON 真值库”。
//	它是一次 AnalysisRun 的临时对象，分析结束后只有需要长期保留的事实
//	才转换成 Canonical Domain Object / Snapshot。
//
// 本任务只收集当前阶段能安全获得的内容；RBAC / NetworkPolicy / Service graph /
// Hubble / Falco / Tetragon / Trivy / KubeGuard 由后续模块 enrich。
package context

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
)

// ContainerInstance 是一个正在运行的容器实例。
//
// RequestedImage 与 ResolvedImage 必须分开：
//
//	RequestedImage = Pod spec 里声明的镜像引用，例如 nginx:1.27
//	ResolvedImage  = runtime 实际跑的东西，来自 status.containerStatuses[].imageID
//
// 只有 ResolvedImage 才能作为 Q1 供应链证据的关联身份（01 §3.4, 03 §7）。
type ContainerInstance struct {
	Name string `json:"name"`

	// RequestedImageRef 是声明镜像的解析结果。
	RequestedImageRef domain.ImageRef `json:"requested_image_ref"`
	// ResolvedImageID 是 runtime 报告的原始 imageID 字符串。
	ResolvedImageID string `json:"resolved_image_id,omitempty"`
	// ResolvedImageRef 是 runtime imageID 的解析结果。
	// Digest 为空表示无法确认内容身份，此时 Q1 身份必须视为 UNKNOWN。
	ResolvedImageRef domain.ImageRef `json:"resolved_image_ref"`

	// ImageIdentityResolved 表示是否成功解析出 digest。
	ImageIdentityResolved bool `json:"image_identity_resolved"`

	ContainerID  string `json:"container_id,omitempty"`
	Ready        bool   `json:"ready"`
	RestartCount int32  `json:"restart_count,omitempty"`
}

// PodInstance 是一个属于该 Workload 的 Pod 实例。
type PodInstance struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
	// NodeName 只是集群基础设施上下文，不是产品主对象（agent.md §1）。
	NodeName string `json:"node_name,omitempty"`
	Phase    string `json:"phase,omitempty"`

	// Containers 是该 Pod 的容器实例。
	Containers []ContainerInstance `json:"containers"`

	// CreatedAt 是 Pod 创建时间，由集群提供。
	CreatedAt string `json:"created_at,omitempty"`
}

// NodeInstance 是最小化的 Node 元数据。
//
// Node 永远只是上下文：本平台不建立 Node Risk Engine（04 §3.2）。
type NodeInstance struct {
	Name string `json:"name"`
	// PodCount 是本次上下文中该 Node 上属于此 Workload 的 Pod 数量。
	PodCount int `json:"pod_count"`
}

// ImageDigestSet 是本次分析观察到的运行中镜像 digest 集合。
//
// 一个 Workload 在 rollout 期间可能同时运行多个 digest，
// 必须分析全部仍在运行的 digest，而不是只看模板里的新镜像（03 §29）。
type ImageDigestSet struct {
	// Digests 是去重后的 digest 列表，已排序以保证输出稳定。
	Digests []string `json:"digests"`
	// UnresolvedCount 是无法确定内容身份的容器数量。
	//
	// 它必须被显式保留：无法确认内容身份时，Q1 身份是 UNKNOWN，而不是“安全”。
	UnresolvedCount int `json:"unresolved_count"`
}

// IsFullyResolved 表示所有运行中容器都确定了内容身份。
func (s ImageDigestSet) IsFullyResolved() bool {
	return s.UnresolvedCount == 0 && len(s.Digests) > 0
}

// WorkloadContext 是一次分析的临时安全上下文（03 §6）。
type WorkloadContext struct {
	// Ref 是稳定逻辑身份。
	Ref domain.WorkloadRef `json:"ref"`

	// Generation / ResourceVersion 来自 live Deployment 对象。
	// Generation 变化优先表示 desired spec 改变；resourceVersion 是不透明令牌。
	Generation      int64  `json:"generation,omitempty"`
	ResourceVersion string `json:"resource_version,omitempty"`

	// Labels / SelectorLabels 是分析所需的标签快照。
	Labels         map[string]string `json:"labels,omitempty"`
	SelectorLabels map[string]string `json:"selector_labels,omitempty"`

	// ReplicasDesired / ReplicasReady 是 Deployment 报告的副本状态。
	ReplicasDesired int32 `json:"replicas_desired,omitempty"`
	ReplicasReady   int32 `json:"replicas_ready,omitempty"`

	// ServiceAccountName 是 PodSpec 中的身份名。本任务只记录，不做 RBAC 分析。
	ServiceAccountName string `json:"service_account_name,omitempty"`

	// Pods 是归属于该 Workload 的 Pod 实例。
	Pods []PodInstance `json:"pods"`

	// ResolvedDigests 是所有 Pod 的运行中 digest 集合。
	ResolvedDigests ImageDigestSet `json:"resolved_digests"`

	// TemplateImages 是 Pod 模板声明的镜像（requested image）。
	TemplateImages []domain.ImageRef `json:"template_images,omitempty"`

	// Nodes 是本 Workload 涉及的 Node 最小上下文。
	Nodes []NodeInstance `json:"nodes,omitempty"`

	// UnresolvedPodCount 是无法通过 OwnerReference 归属到该 Workload 的 Pod 数量。
	//
	// 归属失败的 Pod 不会被丢弃，而是留在 UnresolvedRuntimeEvidence 语义里；
	// 这里显式计数，避免“看起来 Pod 全部解析成功”的假象（03 §15）。
	UnresolvedPodCount int `json:"unresolved_pod_count"`

	// CollectedAt 是上下文采集时间（03 §1）。
	CollectedAt time.Time `json:"collected_at"`
}

// PodCount 返回上下文中的 Pod 数量。
func (c WorkloadContext) PodCount() int { return len(c.Pods) }

// Collector 负责按 WorkloadRef 拼装 WorkloadContext。
type Collector struct {
	reader   workload.WorkloadReader
	resolver *workload.OwnerResolver
	clk      Clock
}

// Clock 是 Collector 需要的最小时间能力。
type Clock interface {
	Now() time.Time
}

// Options 配置 Collector。
type Options struct {
	Reader   workload.WorkloadReader
	Resolver *workload.OwnerResolver
	Clock    Clock
}

// NewCollector 构造上下文收集器。
func NewCollector(opts Options) (*Collector, error) {
	if opts.Reader == nil {
		return nil, errors.New("context: reader must not be nil")
	}
	if opts.Resolver == nil {
		return nil, errors.New("context: owner resolver must not be nil")
	}
	clk := opts.Clock
	if clk == nil {
		clk = systemClock{}
	}
	return &Collector{reader: opts.Reader, resolver: opts.Resolver, clk: clk}, nil
}

// systemClock 是生产环境的默认时钟，统一返回 UTC。
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now().UTC() }

// Collect 为指定 Workload 收集上下文。
//
// 步骤：
//
//  1. 从集群读取该 Workload 的当前对象（校验 UID / generation / resourceVersion）；
//  2. 列出同 namespace 的 Pod，用 selector + OwnerReference 解析归属；
//  3. 解析每个容器的 requested image 与 runtime resolved imageID；
//  4. 汇总 ActiveImageDigestSet 与 Node 上下文。
//
// 归属失败的 Pod 不会让整体失败：它们被计数并排除，符合“无法归属的运行时事件
// 不得被丢弃、也不得进入某个 Workload 的风险结论”（03 §15）。
func (c *Collector) Collect(ctx context.Context, ref domain.WorkloadRef) (WorkloadContext, error) {
	if c == nil || c.reader == nil || c.resolver == nil {
		return WorkloadContext{}, errors.New("context: collector is not initialized")
	}
	if strings.TrimSpace(ref.Namespace) == "" || strings.TrimSpace(ref.Name) == "" {
		return WorkloadContext{}, errors.New("context: workload ref namespace and name must not be empty")
	}

	// 归属解析所需的 Deployment / ReplicaSet 元数据必须先刷新。
	if err := c.resolver.Refresh(ctx, ref.Namespace); err != nil {
		return WorkloadContext{}, err
	}

	workloads, err := c.reader.ListWorkloads(ctx, cluster.ListOptions{Namespace: ref.Namespace})
	if err != nil {
		return WorkloadContext{}, fmt.Errorf("context: list workloads: %w", err)
	}

	var snapshot *cluster.WorkloadSnapshot
	for i := range workloads.Items {
		if workloads.Items[i].Ref.LogicalKey() == ref.LogicalKey() {
			snapshot = &workloads.Items[i]
			break
		}
	}
	if snapshot == nil {
		return WorkloadContext{}, fmt.Errorf("%w: workload %s", cluster.ErrNotFound, ref.LogicalKey())
	}

	pods, err := c.reader.ListPods(ctx, cluster.ListOptions{Namespace: ref.Namespace})
	if err != nil {
		return WorkloadContext{}, fmt.Errorf("context: list pods: %w", err)
	}

	collected := WorkloadContext{
		Ref:                snapshot.Ref,
		Generation:         snapshot.Generation,
		ResourceVersion:    snapshot.ResourceVersion,
		Labels:             snapshot.Ref.Labels,
		SelectorLabels:     snapshot.SelectorLabels,
		ReplicasDesired:    snapshot.ReplicasDesired,
		ReplicasReady:      snapshot.ReplicasReady,
		ServiceAccountName: snapshot.ServiceAccountName,
		TemplateImages:     snapshot.TemplateImages,
		CollectedAt:        c.clk.Now().UTC(),
	}

	nodeCounts := make(map[string]int)
	digestSet := make(map[string]struct{})
	unresolved := 0
	unresolvedContainers := 0

	for i := range pods.Items {
		pod := pods.Items[i]

		// 只有 selector 命中的 Pod 才可能是这个 Workload 的实例。
		// 这一步只是缩小范围，最终归属仍然必须以 OwnerReference 为准。
		if !matchesSelector(pod, snapshot.SelectorLabels) {
			continue
		}

		ownerRef, err := c.resolver.Resolve(ctx, pod)
		if err != nil {
			if errors.Is(err, workload.ErrOwnerChainBroken) {
				unresolved++
				continue
			}
			return WorkloadContext{}, fmt.Errorf("context: resolve pod %s/%s: %w", pod.Namespace, pod.Name, err)
		}
		if ownerRef.LogicalKey() != ref.LogicalKey() {
			// selector 命中但 owner 属于别的 Workload：以 owner 为准，跳过。
			continue
		}

		instance := toPodInstance(pod, digestSet, &unresolvedContainers)
		collected.Pods = append(collected.Pods, instance)
		if pod.NodeName != "" {
			nodeCounts[pod.NodeName]++
		}
	}

	// Pod 输出排序，保证 API 与测试结果稳定。
	sort.Slice(collected.Pods, func(i, j int) bool { return collected.Pods[i].Name < collected.Pods[j].Name })

	collected.UnresolvedPodCount = unresolved
	collected.ResolvedDigests.UnresolvedCount = unresolvedContainers

	digests := make([]string, 0, len(digestSet))
	for digest := range digestSet {
		digests = append(digests, digest)
	}
	sort.Strings(digests)
	collected.ResolvedDigests.Digests = digests

	collected.Nodes = make([]NodeInstance, 0, len(nodeCounts))
	for name, count := range nodeCounts {
		collected.Nodes = append(collected.Nodes, NodeInstance{Name: name, PodCount: count})
	}
	sort.Slice(collected.Nodes, func(i, j int) bool { return collected.Nodes[i].Name < collected.Nodes[j].Name })

	return collected, nil
}

// toPodInstance 把一个 Pod 快照转换为上下文中的 Pod 实例，
// 同时把确定的内容身份累加进 digest 集合。
//
// unresolvedContainers 统计“无法确定内容身份”的容器数量：
// 这类容器不能算作已解析，也不能让 Workload 看起来“镜像身份已确认”。
func toPodInstance(pod cluster.PodSnapshot, digestSet map[string]struct{}, unresolvedContainers *int) PodInstance {
	instance := PodInstance{
		Name:      pod.Name,
		UID:       pod.UID,
		NodeName:  pod.NodeName,
		Phase:     pod.Phase,
		CreatedAt: formatClusterTime(pod.CreatedAt),
	}

	for i := range pod.Statuses {
		status := pod.Statuses[i]

		container := ContainerInstance{
			Name:              status.Name,
			RequestedImageRef: requestedImageRef(status),
			ResolvedImageID:   status.ImageID,
			ContainerID:       status.ContainerID,
			Ready:             status.Ready,
			RestartCount:      status.RestartCount,
		}

		// 优先使用 runtime 报告的 imageID 来确定内容身份。
		if resolved, ok := ParseResolvedImageID(status.ImageID); ok && resolved.Digest != "" {
			container.ResolvedImageRef = resolved
			container.ImageIdentityResolved = true
			digestSet[resolved.Digest] = struct{}{}
		} else if container.RequestedImageRef.Digest != "" {
			// 声明引用本身带 digest（image@sha256:...）时，它同样是内容身份。
			container.ResolvedImageRef = container.RequestedImageRef
			container.ImageIdentityResolved = true
			digestSet[container.RequestedImageRef.Digest] = struct{}{}
		} else {
			// 拿不到 digest：必须保持 unknown，绝不能伪造或退化成 tag。
			*unresolvedContainers++
		}

		instance.Containers = append(instance.Containers, container)
	}

	// 如果容器没有 status（例如 Pod 尚未拉起），仍然记录声明镜像，
	// 但不能因此声称已确定内容身份。
	if len(instance.Containers) == 0 {
		for i := range pod.Images {
			instance.Containers = append(instance.Containers, ContainerInstance{
				Name:              fmt.Sprintf("container-%d", i+1),
				RequestedImageRef: requestedImageRefFromString(pod.Images[i]),
			})
			*unresolvedContainers++
		}
	}

	return instance
}

// requestedImageRef 返回容器声明的镜像引用。
//
// 以 containerStatuses[].image 为准：它反映当前实际期望运行的镜像引用，
// 与 PodSpec 中的声明在正常滚动更新期间是一致的。
func requestedImageRef(status cluster.ContainerStatusSnapshot) domain.ImageRef {
	return requestedImageRefFromString(status.Image)
}

// formatClusterTime 把集群时间统一渲染为 UTC RFC3339 字符串。
func formatClusterTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// matchesSelector 判断 Pod 标签是否命中 selector。
//
// selector 为空时返回 false：没有 selector 就无法安全地缩小范围，
// 此时宁可依赖 OwnerReference 全量解析，也不要盲目匹配所有 Pod。
func matchesSelector(pod cluster.PodSnapshot, selector map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for key, want := range selector {
		if pod.Labels == nil {
			return false
		}
		if pod.Labels[key] != want {
			return false
		}
	}
	return true
}
