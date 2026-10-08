package workload

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

// 本文件实现 Pod → Workload 的归属解析。
//
// 架构硬约束（03 §15, 05 §10, agent.md §6）：
//
//	Pod 名称不是稳定 Workload 主键。
//	禁止用 Pod 名字前缀猜测 Deployment。
//	禁止字符串截断、"-xxxxx" 规则、正则猜控制器名。
//
// 唯一权威依据是 Kubernetes metadata.ownerReferences：
//
//	Pod → ownerReplicaSet → ownerDeployment → WorkloadRef
//
// 缓存只用于解析，不进入 Risk Engine，也不是安全真值来源（03 §16, 05 §10）。

// DefaultPodOwnerCacheTTL 是 PodOwnerCache 的默认保留时长。
//
// 目的：Runtime Event 可能在 Pod 被删除之后才到达，短期内仍需要知道
// 这个 Pod UID 当初属于哪个 Workload（03 §16）。
const DefaultPodOwnerCacheTTL = 30 * time.Minute

// DefaultPodOwnerCacheCapacity 是缓存容量上限。
//
// 比赛版是单节点原型，必须有界：无界 map 会在长时间运行或异常事件洪峰下
// 持续增长。超出容量时按最久未更新淘汰。
const DefaultPodOwnerCacheCapacity = 4096

// PodOwnerCache 缓存 Pod UID → WorkloadRef。
//
// 它只服务 Workload Resolution：
//   - 不是安全真值来源；
//   - 不参与风险计算；
//   - 内存实现即可，比赛版不需要 Redis（03 §16, PROJECT_STATE.md 决策）。
type PodOwnerCache struct {
	clk      clock.Clock
	ttl      time.Duration
	capacity int

	mu      sync.RWMutex
	entries map[string]podOwnerEntry
}

// podOwnerEntry 是一条缓存记录。
type podOwnerEntry struct {
	ref        domain.WorkloadRef
	name       string
	namespace  string
	lastSeenAt time.Time
}

// NewPodOwnerCache 构造一个内存缓存。ttl <= 0 使用默认值，capacity <= 0 使用默认值。
func NewPodOwnerCache(clk clock.Clock, ttl time.Duration, capacity int) *PodOwnerCache {
	if clk == nil {
		clk = clock.System{}
	}
	if ttl <= 0 {
		ttl = DefaultPodOwnerCacheTTL
	}
	if capacity <= 0 {
		capacity = DefaultPodOwnerCacheCapacity
	}
	return &PodOwnerCache{
		clk:      clk,
		ttl:      ttl,
		capacity: capacity,
		entries:  make(map[string]podOwnerEntry),
	}
}

// Put 记录 Pod UID 与它的 WorkloadRef。
//
// podUID 为空时直接忽略：没有 UID 就无法作为缓存键，强行写入会造成错误归属。
func (c *PodOwnerCache) Put(podUID string, ref domain.WorkloadRef, podName, namespace string) {
	if c == nil {
		return
	}
	podUID = strings.TrimSpace(podUID)
	if podUID == "" || ref.IsZero() {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.evictExpiredLocked()

	// 触发淘汰：先清过期，再按最久未更新移除，保证缓存有界。
	if len(c.entries) >= c.capacity {
		c.evictOldestLocked()
	}

	c.entries[podUID] = podOwnerEntry{
		ref:        ref,
		name:       podName,
		namespace:  namespace,
		lastSeenAt: c.clk.Now(),
	}
}

// Lookup 返回 Pod UID 对应的 WorkloadRef。
//
// 命中但已过期时视为未命中并清除，避免用陈旧归属去关联新的运行时事件。
func (c *PodOwnerCache) Lookup(podUID string) (domain.WorkloadRef, bool) {
	if c == nil {
		return domain.WorkloadRef{}, false
	}
	podUID = strings.TrimSpace(podUID)
	if podUID == "" {
		return domain.WorkloadRef{}, false
	}

	c.mu.RLock()
	entry, ok := c.entries[podUID]
	c.mu.RUnlock()
	if !ok {
		return domain.WorkloadRef{}, false
	}
	if c.expired(entry) {
		c.mu.Lock()
		delete(c.entries, podUID)
		c.mu.Unlock()
		return domain.WorkloadRef{}, false
	}
	return entry.ref, true
}

// Len 返回当前缓存条数，供测试与健康检查使用。
func (c *PodOwnerCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// expired 判断一条记录是否已超过 TTL。
func (c *PodOwnerCache) expired(entry podOwnerEntry) bool {
	return c.ttl > 0 && c.clk.Now().Sub(entry.lastSeenAt) > c.ttl
}

// evictExpiredLocked 清除所有过期记录。调用方必须持有写锁。
func (c *PodOwnerCache) evictExpiredLocked() {
	for uid, entry := range c.entries {
		if c.expired(entry) {
			delete(c.entries, uid)
		}
	}
}

// evictOldestLocked 淘汰最久未更新的一条记录。调用方必须持有写锁。
func (c *PodOwnerCache) evictOldestLocked() {
	var oldestUID string
	var oldestAt time.Time
	for uid, entry := range c.entries {
		if oldestUID == "" || entry.lastSeenAt.Before(oldestAt) {
			oldestUID = uid
			oldestAt = entry.lastSeenAt
		}
	}
	if oldestUID != "" {
		delete(c.entries, oldestUID)
	}
}

// OwnerResolver 解析 Pod 归属的 Workload。
//
// 它需要 ReplicaSet 的 owner 元数据，因为 Pod 的 ownerReferences 只指向
// ReplicaSet，而 ReplicaSet 的 ownerReferences 才指向 Deployment。
type OwnerResolver struct {
	reader WorkloadReader
	cache  *PodOwnerCache

	// 以下映射由 Refresh 构建，都是“UID → UID”的确定性关系，
	// 不含任何名字推断。
	mu          sync.RWMutex
	deployments map[string]domain.WorkloadRef // Deployment UID → WorkloadRef
	replicaSets map[string]string             // ReplicaSet UID → Deployment UID
}

// NewOwnerResolver 构造归属解析器。
func NewOwnerResolver(reader WorkloadReader, cache *PodOwnerCache) (*OwnerResolver, error) {
	if reader == nil {
		return nil, errors.New("workload: reader must not be nil")
	}
	if cache == nil {
		cache = NewPodOwnerCache(nil, 0, 0)
	}
	return &OwnerResolver{
		reader:      reader,
		cache:       cache,
		deployments: make(map[string]domain.WorkloadRef),
		replicaSets: make(map[string]string),
	}, nil
}

// Cache 返回底层 PodOwnerCache。
func (r *OwnerResolver) Cache() *PodOwnerCache {
	if r == nil {
		return nil
	}
	return r.cache
}

// Refresh 重新加载 owner 解析所需的 Deployment 与 ReplicaSet 元数据。
//
// 每次分析前调用一次即可：比赛版不做 informer watch（03 §23）。
func (r *OwnerResolver) Refresh(ctx context.Context, namespace string) error {
	if r == nil || r.reader == nil {
		return errors.New("workload: owner resolver is not initialized")
	}
	opts := cluster.ListOptions{Namespace: strings.TrimSpace(namespace)}

	workloads, err := r.reader.ListWorkloads(ctx, opts)
	if err != nil {
		return fmt.Errorf("workload: refresh deployments: %w", err)
	}
	replicaSets, err := r.reader.ListReplicaSets(ctx, opts)
	if err != nil {
		return fmt.Errorf("workload: refresh replicasets: %w", err)
	}

	deployments := make(map[string]domain.WorkloadRef, len(workloads.Items))
	for i := range workloads.Items {
		snapshot := &workloads.Items[i]
		if snapshot.Ref.UID == "" {
			// 没有 UID 就无法建立确定性关系；跳过而不是退化成名字匹配。
			continue
		}
		deployments[snapshot.Ref.UID] = snapshot.Ref
	}

	rsToDeployment := make(map[string]string, len(replicaSets.Items))
	for i := range replicaSets.Items {
		snapshot := &replicaSets.Items[i]
		if snapshot.UID == "" {
			continue
		}
		ownerUID := controllerOwnerUID(snapshot.OwnerRefs, WorkloadKindDeployment)
		if ownerUID == "" {
			continue
		}
		rsToDeployment[snapshot.UID] = ownerUID
	}

	r.mu.Lock()
	r.deployments = deployments
	r.replicaSets = rsToDeployment
	r.mu.Unlock()
	return nil
}

// Resolve 返回 Pod 归属的 WorkloadRef。
//
// 解析顺序（03 §15 优先级）：
//
//  1. PodOwnerCache 命中 —— 这是 Pod 已被删除时的 fallback；
//  2. Pod.ownerReferences → ReplicaSet UID → Deployment UID → WorkloadRef；
//  3. 解析成功后写入缓存，供后续运行时事件使用。
//
// 解析失败返回 ErrOwnerChainBroken，绝不猜测。
func (r *OwnerResolver) Resolve(ctx context.Context, pod cluster.PodSnapshot) (domain.WorkloadRef, error) {
	if r == nil {
		return domain.WorkloadRef{}, errors.New("workload: owner resolver is not initialized")
	}

	// 1) 缓存优先：即使 Pod 已经从集群消失也能归属。
	if ref, ok := r.cache.Lookup(pod.UID); ok {
		return ref, nil
	}

	// 2) 通过 ownerReferences 解析。
	ref, ok := r.resolveViaOwnerRefs(pod)
	if !ok {
		return domain.WorkloadRef{}, fmt.Errorf("%w: pod %s/%s has no resolvable owner chain",
			ErrOwnerChainBroken, pod.Namespace, pod.Name)
	}

	// 3) 写回缓存。
	r.cache.Put(pod.UID, ref, pod.Name, pod.Namespace)
	return ref, nil
}

// ResolveOrCached 只使用缓存解析，不访问集群。
//
// 用于 Runtime Event 到达时的快速归属（后续 Q4）：调用方已经拿到 Pod UID，
// 但 Pod 可能早已被删除。
func (r *OwnerResolver) ResolveCached(podUID string) (domain.WorkloadRef, bool) {
	if r == nil {
		return domain.WorkloadRef{}, false
	}
	return r.cache.Lookup(podUID)
}

// resolveViaOwnerRefs 执行纯 metadata 的 owner 链解析。
func (r *OwnerResolver) resolveViaOwnerRefs(pod cluster.PodSnapshot) (domain.WorkloadRef, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	// 情况 A：Pod 的 owner 直接是 Deployment（例如某些控制器场景）。
	if uid := controllerOwnerUID(pod.OwnerRefs, WorkloadKindDeployment); uid != "" {
		if ref, ok := r.deployments[uid]; ok {
			return ref, true
		}
	}

	// 情况 B：标准链路 Pod → ReplicaSet → Deployment。
	rsUID := controllerOwnerUID(pod.OwnerRefs, WorkloadKindReplicaSet)
	if rsUID == "" {
		// 没有 controller owner，或 owner kind 不受支持。
		return domain.WorkloadRef{}, false
	}

	deploymentUID, ok := r.replicaSets[rsUID]
	if !ok {
		// ReplicaSet 存在但它的 owner 不是 Deployment，
		// 或者该 ReplicaSet 不在本次 Refresh 范围内。
		return domain.WorkloadRef{}, false
	}
	ref, ok := r.deployments[deploymentUID]
	if !ok {
		return domain.WorkloadRef{}, false
	}
	return ref, true
}

// controllerOwnerUID 在 ownerReferences 中查找指定 kind 的 controller owner UID。
//
// 只接受 controller=true 的 owner：Kubernetes 允许存在多个 ownerReferences，
// 但只有 controller owner 才真正决定“这个资源属于哪个控制器”。
// 如果没有任何 controller=true，但恰好只有一个同 kind 的 owner，也接受它，
// 这是为了兼容不设置 controller 字段的测试夹具与手工创建的 ReplicaSet。
func controllerOwnerUID(refs []cluster.OwnerRefSnapshot, kind string) string {
	var fallback string
	fallbackCount := 0
	for i := range refs {
		if refs[i].Kind != kind {
			continue
		}
		if refs[i].Controller {
			return refs[i].UID
		}
		fallback = refs[i].UID
		fallbackCount++
	}
	if fallbackCount == 1 {
		return fallback
	}
	return ""
}
