// Package workload 负责 Kubernetes Workload 的发现与归属解析。
//
// 架构边界（05 §10, agent.md §6）：
//
//	Workload 的稳定逻辑身份 = cluster + namespace + kind + name
//	Pod 名称永远不是长期 Workload 主键。
//
// 本包只依赖 internal/foundation/cluster 暴露的只读快照类型，
// 不感知 client-go，也不做任何写入。
//
// 比赛版 P0 只支持 Deployment 一种 Workload kind（PROJECT_STATE.md 已批准决策）。
// StatefulSet / DaemonSet / Job / CronJob 暂不支持，遇到时应显式返回
// 不支持，而不是猜测归属。
package workload

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
)

// WorkloadKindDeployment 是比赛版唯一完整支持的 Workload kind。
//
// 这里使用字符串常量而不是枚举，是为了让“不支持”成为一种显式运行时判断：
// 未来扩展 Workload kind 时不需要改动已冻结的 Domain 枚举。
const (
	WorkloadKindDeployment    = "Deployment"
	WorkloadKindReplicaSet    = "ReplicaSet"
	WorkloadKindStatefulSet   = "StatefulSet"
	WorkloadKindDaemonSet     = "DaemonSet"
	WorkloadKindJob           = "Job"
	WorkloadKindCronJob       = "CronJob"
	workloadDiscoveryPageSize = 500
	maxWorkloadDiscoveryPages = 1000
)

// ErrUnsupportedKind 表示遇到的 Workload kind 不在本阶段支持范围内。
//
// 它必须是一个显式错误，而不是被静默忽略：
// 悄悄跳过会让上层误以为“集群里没有这个 Workload”。
var ErrUnsupportedKind = errors.New("workload: unsupported workload kind")

// ErrOwnerChainBroken 表示 Pod 的 owner 链无法解析到受支持的 Workload。
var ErrOwnerChainBroken = errors.New("workload: owner chain does not resolve to a supported workload")

// Discovery 是被发现出来的 Workload 及其可直接从集群获得的元数据。
//
// 它刻意不包含 Pod 列表：Pod 属于 WorkloadContext（单次分析的临时上下文），
// 不属于“集群里有哪些 Workload”这个发现结果。
type Discovery struct {
	// Ref 是稳定逻辑身份；UID/generation/resourceVersion 用于 AnalysisBasis。
	Ref domain.WorkloadRef

	// Generation 变化表示 desired spec 变化（03 §5）。
	Generation int64
	// ResourceVersion 是 Kubernetes 的不透明变更令牌，只能比较相等性。
	ResourceVersion string
	// CreatedAt 是对象创建时间。
	CreatedAt string

	ReplicasDesired int32
	ReplicasReady   int32

	// ServiceAccountName 是模板中的身份名；本任务只记录，不做 RBAC 分析。
	ServiceAccountName string

	// TemplateImages 是 Pod 模板声明的镜像引用（requested image），
	// 不是运行中的 digest。运行中 digest 必须从 Pod status 解析。
	TemplateImages []domain.ImageRef

	// SelectorLabels 是 Deployment 的 Pod selector。
	SelectorLabels map[string]string

	// Labels 是 Workload 自身的标签快照。
	Labels map[string]string
}

// WorkloadReader 是 Discovery 与 OwnerResolver 需要的只读集群能力。
//
// 消费方拥有接口（05 §48）：这里只声明真正用到的方法，
// 不把整个 cluster.Reader 复制过来，也不依赖 client-go。
type WorkloadReader interface {
	Cluster() string
	ListWorkloads(ctx context.Context, opts cluster.ListOptions) (cluster.ListResult[cluster.WorkloadSnapshot], error)
	// ListReplicaSets 是 OwnerReference 解析的必需能力：
	// Pod 的 owner 只指向 ReplicaSet，必须再读 ReplicaSet 才能找到 Deployment。
	ListReplicaSets(ctx context.Context, opts cluster.ListOptions) (cluster.ListResult[cluster.ReplicaSetSnapshot], error)
	ListPods(ctx context.Context, opts cluster.ListOptions) (cluster.ListResult[cluster.PodSnapshot], error)
}

// DiscoveryService 从集群发现 Workload。
type DiscoveryService struct {
	reader WorkloadReader
}

// NewDiscoveryService 构造发现服务。
func NewDiscoveryService(reader WorkloadReader) (*DiscoveryService, error) {
	if reader == nil {
		return nil, errors.New("workload: reader must not be nil")
	}
	return &DiscoveryService{reader: reader}, nil
}

// List 返回指定 namespace 下的所有 Deployment。
//
// namespace 为空表示列出凭据可读的全部 namespace。结果按
// namespace + name 排序，保证 API 输出稳定、可测试。
func (s *DiscoveryService) List(ctx context.Context, namespace string) ([]Discovery, error) {
	if s == nil || s.reader == nil {
		return nil, errors.New("workload: discovery service is not initialized")
	}

	items := make([]cluster.WorkloadSnapshot, 0)
	continueToken := ""
	seenTokens := make(map[string]struct{})
	for page := 0; ; page++ {
		if page >= maxWorkloadDiscoveryPages {
			return nil, errors.New("workload: discovery exceeded the pagination safety bound")
		}
		result, err := s.reader.ListWorkloads(ctx, cluster.ListOptions{
			Namespace: strings.TrimSpace(namespace),
			Limit:     workloadDiscoveryPageSize,
			Continue:  continueToken,
		})
		if err != nil {
			return nil, fmt.Errorf("workload: list workloads: %w", err)
		}
		items = append(items, result.Items...)
		if result.Continue == "" {
			break
		}
		if _, seen := seenTokens[result.Continue]; seen || result.Continue == continueToken {
			return nil, errors.New("workload: discovery returned a repeated continuation token")
		}
		seenTokens[result.Continue] = struct{}{}
		continueToken = result.Continue
	}

	out := make([]Discovery, 0, len(items))
	for i := range items {
		item := &items[i]
		out = append(out, discoveryFromSnapshot(item))
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Ref.Namespace != out[j].Ref.Namespace {
			return out[i].Ref.Namespace < out[j].Ref.Namespace
		}
		return out[i].Ref.Name < out[j].Ref.Name
	})
	return out, nil
}

// Get 返回一个精确匹配逻辑身份的 Workload。
//
// 定位一律使用 cluster + namespace + kind + name；找不到时返回 ErrNotFound，
// 而不是返回一个空 Workload 让上层误判。
func (s *DiscoveryService) Get(ctx context.Context, ref domain.WorkloadRef) (Discovery, error) {
	if s == nil || s.reader == nil {
		return Discovery{}, errors.New("workload: discovery service is not initialized")
	}
	if err := validateLookupRef(ref); err != nil {
		return Discovery{}, err
	}

	// 精确读取仍然走 List + 过滤：比赛版不需要 informer cache，
	// 而且 List 能同时校验 namespace 是否存在。
	items, err := s.List(ctx, ref.Namespace)
	if err != nil {
		return Discovery{}, err
	}

	for i := range items {
		if items[i].Ref.LogicalKey() == ref.LogicalKey() {
			return items[i], nil
		}
	}
	return Discovery{}, fmt.Errorf("%w: workload %s", cluster.ErrNotFound, ref.LogicalKey())
}

// discoveryFromSnapshot 把集群快照转换为平台自己的发现结果。
func discoveryFromSnapshot(snapshot *cluster.WorkloadSnapshot) Discovery {
	if snapshot == nil {
		return Discovery{}
	}
	return Discovery{
		Ref:                snapshot.Ref,
		Generation:         snapshot.Generation,
		ResourceVersion:    snapshot.ResourceVersion,
		CreatedAt:          formatTime(snapshot.CreatedAt),
		ReplicasDesired:    snapshot.ReplicasDesired,
		ReplicasReady:      snapshot.ReplicasReady,
		ServiceAccountName: snapshot.ServiceAccountName,
		TemplateImages:     snapshot.TemplateImages,
		SelectorLabels:     snapshot.SelectorLabels,
		Labels:             snapshot.Ref.Labels,
	}
}

// validateLookupRef 校验用于定位 Workload 的引用是否足够精确。
//
// cluster 与 namespace 与 kind 与 name 全部必填：
// 缺少任何一项都无法唯一定位一个 Workload，必须报参数错误而不是猜。
func validateLookupRef(ref domain.WorkloadRef) error {
	switch {
	case strings.TrimSpace(ref.Cluster) == "":
		return errors.New("workload: workload ref cluster must not be empty")
	case strings.TrimSpace(ref.Namespace) == "":
		return errors.New("workload: workload ref namespace must not be empty")
	case strings.TrimSpace(ref.Kind) == "":
		return errors.New("workload: workload ref kind must not be empty")
	case strings.TrimSpace(ref.Name) == "":
		return errors.New("workload: workload ref name must not be empty")
	}
	if !isSupportedKind(ref.Kind) {
		return fmt.Errorf("%w: %s", ErrUnsupportedKind, ref.Kind)
	}
	return nil
}

// isSupportedKind 判断 kind 是否属于本阶段支持的 Workload 类型。
func isSupportedKind(kind string) bool {
	return kind == WorkloadKindDeployment
}

// SupportedKinds 返回本阶段支持的 Workload kind 列表，供 API 与文档使用。
func SupportedKinds() []string {
	return []string{WorkloadKindDeployment}
}

// formatTime 把时间统一渲染为 UTC RFC3339 字符串。
//
// Discovery 只用于展示与日志，因此使用字符串而不是 time.Time：
// 真正进入 AnalysisBasis 的时间一律由平台 Clock 提供。
func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
