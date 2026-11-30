package workload_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

// fakeReader 是一个只读的假集群。
//
// 它实现 workload.WorkloadReader，用于在没有真实 K3s 的情况下验证
// Discovery 与 OwnerReference 解析（本任务测试要求第 1、2、3、4 项）。
type fakeReader struct {
	cluster     string
	workloads   []cluster.WorkloadSnapshot
	replicaSets []cluster.ReplicaSetSnapshot
	pods        []cluster.PodSnapshot

	listErr error
}

func (f *fakeReader) Cluster() string { return f.cluster }

func (f *fakeReader) ListWorkloads(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.WorkloadSnapshot], error) {
	if f.listErr != nil {
		return cluster.ListResult[cluster.WorkloadSnapshot]{}, f.listErr
	}
	return cluster.ListResult[cluster.WorkloadSnapshot]{Items: f.workloads}, nil
}

func (f *fakeReader) ListReplicaSets(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.ReplicaSetSnapshot], error) {
	if f.listErr != nil {
		return cluster.ListResult[cluster.ReplicaSetSnapshot]{}, f.listErr
	}
	return cluster.ListResult[cluster.ReplicaSetSnapshot]{Items: f.replicaSets}, nil
}

func (f *fakeReader) ListPods(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.PodSnapshot], error) {
	if f.listErr != nil {
		return cluster.ListResult[cluster.PodSnapshot]{}, f.listErr
	}
	return cluster.ListResult[cluster.PodSnapshot]{Items: f.pods}, nil
}

type pagedWorkloadReader struct {
	fakeReader
	pages    map[string]cluster.ListResult[cluster.WorkloadSnapshot]
	requests []cluster.ListOptions
}

func (r *pagedWorkloadReader) ListWorkloads(_ context.Context, opts cluster.ListOptions) (cluster.ListResult[cluster.WorkloadSnapshot], error) {
	r.requests = append(r.requests, opts)
	return r.pages[opts.Continue], nil
}

// 固定测试身份。
const (
	testCluster     = "demo-cluster"
	testNamespace   = "payment"
	deploymentName  = "payment-api"
	deploymentUID   = "dep-uid-0001"
	replicaSetName  = "payment-api-7d9f8b6c5"
	replicaSetUID   = "rs-uid-0001"
	podName         = "payment-api-7d9f8b6c5-x2k4m"
	podUID          = "pod-uid-0001"
	deploymentKind  = "Deployment"
	replicaSetKind  = "ReplicaSet"
	appLabelKey     = "app"
	appLabelValue   = "payment-api"
	otherNamespace  = "frontend"
	otherDeployName = "frontend-web"
	otherDeployUID  = "dep-uid-0002"
	otherRSName     = "frontend-web-5c6d7e8f9"
	otherRSUID      = "rs-uid-0002"
	otherPodName    = "frontend-web-5c6d7e8f9-aaaaa"
	otherPodUID     = "pod-uid-0002"
)

// paymentDeployment 返回比赛主角 Deployment 的快照。
func paymentDeployment() cluster.WorkloadSnapshot {
	return cluster.WorkloadSnapshot{
		Ref: domain.WorkloadRef{
			Cluster:    testCluster,
			Namespace:  testNamespace,
			Kind:       deploymentKind,
			Name:       deploymentName,
			UID:        deploymentUID,
			APIVersion: "apps/v1",
			Labels:     map[string]string{appLabelKey: appLabelValue},
		},
		Generation:         3,
		ResourceVersion:    "918273",
		ReplicasDesired:    2,
		ReplicasReady:      2,
		ServiceAccountName: "payment-sa",
		TemplateImages: []domain.ImageRef{
			{Registry: "ghcr.io", Repository: "demo/payment-api", Tag: "v1.2.3"},
		},
		SelectorLabels: map[string]string{appLabelKey: appLabelValue},
	}
}

// paymentReplicaSet 返回 Deployment 拥有的 ReplicaSet。
//
// 关键：ownerReferences 指向 Deployment 的 UID，而不是通过名字推断。
func paymentReplicaSet() cluster.ReplicaSetSnapshot {
	return cluster.ReplicaSetSnapshot{
		Cluster:   testCluster,
		Namespace: testNamespace,
		Name:      replicaSetName,
		UID:       replicaSetUID,
		OwnerRefs: []cluster.OwnerRefSnapshot{
			{Kind: deploymentKind, Name: deploymentName, UID: deploymentUID, Controller: true},
		},
		SelectorLabels: map[string]string{appLabelKey: appLabelValue},
	}
}

// paymentPod 返回属于该 ReplicaSet 的 Pod。
func paymentPod() cluster.PodSnapshot {
	return cluster.PodSnapshot{
		Cluster:   testCluster,
		Namespace: testNamespace,
		Name:      podName,
		UID:       podUID,
		Labels:    map[string]string{appLabelKey: appLabelValue},
		OwnerRefs: []cluster.OwnerRefSnapshot{
			{Kind: replicaSetKind, Name: replicaSetName, UID: replicaSetUID, Controller: true},
		},
		NodeName: "lab-node-1",
		Phase:    "Running",
		Statuses: []cluster.ContainerStatusSnapshot{
			{
				Name:    "api",
				Image:   "ghcr.io/demo/payment-api:v1.2.3",
				ImageID: "ghcr.io/demo/payment-api@sha256:1111111111111111111111111111111111111111111111111111111111111111",
				Ready:   true,
			},
		},
	}
}

func newFakeReader() *fakeReader {
	return &fakeReader{
		cluster:     testCluster,
		workloads:   []cluster.WorkloadSnapshot{paymentDeployment()},
		replicaSets: []cluster.ReplicaSetSnapshot{paymentReplicaSet()},
		pods:        []cluster.PodSnapshot{paymentPod()},
	}
}

// TestDiscoveryListsDeployments 覆盖测试要求第 1 项。
func TestDiscoveryListsDeployments(t *testing.T) {
	reader := newFakeReader()

	service, err := workload.NewDiscoveryService(reader)
	if err != nil {
		t.Fatalf("NewDiscoveryService: %v", err)
	}

	items, err := service.List(context.Background(), testNamespace)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("got %d workloads, want 1", len(items))
	}

	got := items[0]
	if got.Ref.LogicalKey() != "demo-cluster/payment/Deployment/payment-api" {
		t.Errorf("logical key = %q", got.Ref.LogicalKey())
	}
	if got.Generation != 3 || got.ResourceVersion != "918273" {
		t.Errorf("generation/resourceVersion = %d/%q", got.Generation, got.ResourceVersion)
	}
	if got.ReplicasDesired != 2 || got.ReplicasReady != 2 {
		t.Errorf("replicas = %d/%d", got.ReplicasDesired, got.ReplicasReady)
	}
	if got.ServiceAccountName != "payment-sa" {
		t.Errorf("service account = %q", got.ServiceAccountName)
	}
	if len(got.TemplateImages) != 1 {
		t.Fatalf("template images = %d, want 1", len(got.TemplateImages))
	}
	// 模板镜像只有 tag，没有 digest：身份不稳定必须被保留为事实。
	if got.TemplateImages[0].HasStableIdentity() {
		t.Error("a tag-only template image must not report a stable identity")
	}
}

// TestDiscoveryGetRequiresFullIdentity 验证定位一个 Workload 需要四个字段齐全。
//
// 缺少任一字段都无法唯一定位，必须报参数错误而不是猜一个对象返回。
func TestDiscoveryGetRequiresFullIdentity(t *testing.T) {
	service, err := workload.NewDiscoveryService(newFakeReader())
	if err != nil {
		t.Fatalf("NewDiscoveryService: %v", err)
	}

	cases := map[string]domain.WorkloadRef{
		"missing cluster":   {Namespace: testNamespace, Kind: deploymentKind, Name: deploymentName},
		"missing namespace": {Cluster: testCluster, Kind: deploymentKind, Name: deploymentName},
		"missing kind":      {Cluster: testCluster, Namespace: testNamespace, Name: deploymentName},
		"missing name":      {Cluster: testCluster, Namespace: testNamespace, Kind: deploymentKind},
	}

	for name, ref := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := service.Get(context.Background(), ref); err == nil {
				t.Error("Get accepted an incomplete workload ref")
			}
		})
	}
}

// TestDiscoveryGetRejectsUnsupportedKind 验证本阶段只支持 Deployment。
//
// StatefulSet / DaemonSet / Job / CronJob 必须显式报“不支持”，
// 而不是被静默忽略或按名字猜测。
func TestDiscoveryGetRejectsUnsupportedKind(t *testing.T) {
	service, err := workload.NewDiscoveryService(newFakeReader())
	if err != nil {
		t.Fatalf("NewDiscoveryService: %v", err)
	}

	for _, kind := range []string{"StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"} {
		ref := domain.WorkloadRef{Cluster: testCluster, Namespace: testNamespace, Kind: kind, Name: "x"}

		_, err := service.Get(context.Background(), ref)
		if !errors.Is(err, workload.ErrUnsupportedKind) {
			t.Errorf("kind %s: error = %v, want ErrUnsupportedKind", kind, err)
		}
	}

	if kinds := workload.SupportedKinds(); len(kinds) != 1 || kinds[0] != deploymentKind {
		t.Errorf("SupportedKinds() = %v, want [Deployment]", kinds)
	}
}

// TestDiscoveryGetNotFound 验证找不到时返回明确错误。
func TestDiscoveryGetNotFound(t *testing.T) {
	service, err := workload.NewDiscoveryService(newFakeReader())
	if err != nil {
		t.Fatalf("NewDiscoveryService: %v", err)
	}

	ref := domain.WorkloadRef{Cluster: testCluster, Namespace: testNamespace, Kind: deploymentKind, Name: "absent"}
	if _, err := service.Get(context.Background(), ref); !errors.Is(err, cluster.ErrNotFound) {
		t.Fatalf("error = %v, want cluster.ErrNotFound", err)
	}
}

// TestDiscoveryPropagatesReaderError 验证读取失败不会被当成“没有 Workload”。
func TestDiscoveryPropagatesReaderError(t *testing.T) {
	reader := newFakeReader()
	reader.listErr = cluster.ErrForbidden

	service, err := workload.NewDiscoveryService(reader)
	if err != nil {
		t.Fatalf("NewDiscoveryService: %v", err)
	}

	if _, err := service.List(context.Background(), ""); !errors.Is(err, cluster.ErrForbidden) {
		t.Fatalf("error = %v, want ErrForbidden (权限问题不能被当成空列表)", err)
	}
}

// TestOwnerResolutionPodToReplicaSetToDeployment 覆盖测试要求第 2 项。
//
// 这是归属解析的主路径：Pod → ReplicaSet(ownerReferences) → Deployment(ownerReferences)
// → WorkloadRef。全程只使用 metadata，不做任何名字推断。
func TestOwnerResolutionPodToReplicaSetToDeployment(t *testing.T) {
	reader := newFakeReader()
	cache := workload.NewPodOwnerCache(clock.System{}, time.Minute, 64)

	resolver, err := workload.NewOwnerResolver(reader, cache)
	if err != nil {
		t.Fatalf("NewOwnerResolver: %v", err)
	}
	if err := resolver.Refresh(context.Background(), testNamespace); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	ref, err := resolver.Resolve(context.Background(), paymentPod())
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	want := "demo-cluster/payment/Deployment/payment-api"
	if ref.LogicalKey() != want {
		t.Errorf("resolved %q, want %q", ref.LogicalKey(), want)
	}
	if ref.UID != deploymentUID {
		t.Errorf("resolved UID = %q, want %q", ref.UID, deploymentUID)
	}
}

// TestOwnerResolutionNeverGuessesFromPodName 覆盖测试要求第 3 项。
//
// Pod 名字看起来完全像一个 payment-api 的 Pod，但 ownerReferences 指向了
// 另一个 ReplicaSet / Deployment。解析结果必须以 metadata 为准。
func TestOwnerResolutionNeverGuessesFromPodName(t *testing.T) {
	reader := newFakeReader()
	reader.workloads = append(reader.workloads, cluster.WorkloadSnapshot{
		Ref: domain.WorkloadRef{
			Cluster: testCluster, Namespace: testNamespace, Kind: deploymentKind,
			Name: otherDeployName, UID: otherDeployUID,
		},
	})
	reader.replicaSets = append(reader.replicaSets, cluster.ReplicaSetSnapshot{
		Cluster: testCluster, Namespace: testNamespace, Name: otherRSName, UID: otherRSUID,
		OwnerRefs: []cluster.OwnerRefSnapshot{
			{Kind: deploymentKind, Name: otherDeployName, UID: otherDeployUID, Controller: true},
		},
	})

	// 名字带有 "payment-api-"，但 owner 实际是 frontend 的 ReplicaSet。
	trapPod := paymentPod()
	trapPod.Name = "payment-api-7d9f8b6c5-decoy"
	trapPod.UID = "pod-uid-decoy"
	trapPod.OwnerRefs = []cluster.OwnerRefSnapshot{
		{Kind: replicaSetKind, Name: otherRSName, UID: otherRSUID, Controller: true},
	}

	resolver, err := workload.NewOwnerResolver(reader, workload.NewPodOwnerCache(clock.System{}, time.Minute, 64))
	if err != nil {
		t.Fatalf("NewOwnerResolver: %v", err)
	}
	if err := resolver.Refresh(context.Background(), testNamespace); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	ref, err := resolver.Resolve(context.Background(), trapPod)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if ref.Name != otherDeployName {
		t.Errorf("resolved %q; Pod 名字前缀绝不能被用来猜 Workload（应解析为 %s）", ref.Name, otherDeployName)
	}
}

// TestOwnerResolutionRejectsMissingOwnerReference 覆盖测试要求第 4 项之一。
func TestOwnerResolutionRejectsMissingOwnerReference(t *testing.T) {
	resolver, err := workload.NewOwnerResolver(newFakeReader(), workload.NewPodOwnerCache(clock.System{}, time.Minute, 64))
	if err != nil {
		t.Fatalf("NewOwnerResolver: %v", err)
	}
	if err := resolver.Refresh(context.Background(), testNamespace); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	orphan := paymentPod()
	orphan.UID = "pod-uid-orphan"
	orphan.OwnerRefs = nil

	if _, err := resolver.Resolve(context.Background(), orphan); !errors.Is(err, workload.ErrOwnerChainBroken) {
		t.Fatalf("error = %v, want ErrOwnerChainBroken", err)
	}
}

// TestOwnerResolutionRejectsWrongOwnerReference 覆盖测试要求第 4 项之二。
//
// owner 指向一个不存在于集群的 ReplicaSet UID：必须拒绝，不能回退到名字匹配。
func TestOwnerResolutionRejectsWrongOwnerReference(t *testing.T) {
	resolver, err := workload.NewOwnerResolver(newFakeReader(), workload.NewPodOwnerCache(clock.System{}, time.Minute, 64))
	if err != nil {
		t.Fatalf("NewOwnerResolver: %v", err)
	}
	if err := resolver.Refresh(context.Background(), testNamespace); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	wrong := paymentPod()
	wrong.UID = "pod-uid-wrong"
	wrong.OwnerRefs = []cluster.OwnerRefSnapshot{
		// 名字正确但 UID 是伪造的：UID 优先，必须解析失败。
		{Kind: replicaSetKind, Name: replicaSetName, UID: "rs-uid-does-not-exist", Controller: true},
	}

	if _, err := resolver.Resolve(context.Background(), wrong); !errors.Is(err, workload.ErrOwnerChainBroken) {
		t.Fatalf("error = %v, want ErrOwnerChainBroken", err)
	}
}

// TestOwnerResolutionRejectsUnsupportedOwnerKind 覆盖测试要求第 4 项之三。
//
// Pod 直接由 StatefulSet / Job 等本阶段不支持的控制器拥有时必须失败，
// 而不是被硬套成 Deployment。
func TestOwnerResolutionRejectsUnsupportedOwnerKind(t *testing.T) {
	resolver, err := workload.NewOwnerResolver(newFakeReader(), workload.NewPodOwnerCache(clock.System{}, time.Minute, 64))
	if err != nil {
		t.Fatalf("NewOwnerResolver: %v", err)
	}
	if err := resolver.Refresh(context.Background(), testNamespace); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	for _, kind := range []string{"StatefulSet", "DaemonSet", "Job", "Node"} {
		t.Run(kind, func(t *testing.T) {
			pod := paymentPod()
			pod.UID = "pod-uid-" + kind
			pod.OwnerRefs = []cluster.OwnerRefSnapshot{
				{Kind: kind, Name: "something", UID: "uid-" + kind, Controller: true},
			}

			if _, err := resolver.Resolve(context.Background(), pod); !errors.Is(err, workload.ErrOwnerChainBroken) {
				t.Fatalf("error = %v, want ErrOwnerChainBroken", err)
			}
		})
	}
}

// TestPodOwnerCacheFallbackAfterPodDeletion 覆盖测试要求第 4 项之四。
//
// 场景：Pod 先被解析并写入缓存，随后 Pod 从集群消失（运行时事件晚到）。
// 此时仍然必须能够根据 Pod UID 得到原来的 WorkloadRef。
func TestPodOwnerCacheFallbackAfterPodDeletion(t *testing.T) {
	reader := newFakeReader()
	cache := workload.NewPodOwnerCache(clock.System{}, time.Minute, 64)

	resolver, err := workload.NewOwnerResolver(reader, cache)
	if err != nil {
		t.Fatalf("NewOwnerResolver: %v", err)
	}
	if err := resolver.Refresh(context.Background(), testNamespace); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	// 第一次解析：Pod 还在。
	if _, err := resolver.Resolve(context.Background(), paymentPod()); err != nil {
		t.Fatalf("Resolve before deletion: %v", err)
	}

	// Pod 被删除：集群中不再有它，ReplicaSet 也可能被回收。
	reader.pods = nil
	reader.replicaSets = nil

	// 使用缓存解析：只有 Pod UID 可用。
	ref, ok := resolver.ResolveCached(podUID)
	if !ok {
		t.Fatal("cache fallback failed: pod already deleted but ownership must remain known short-term")
	}
	if ref.LogicalKey() != "demo-cluster/payment/Deployment/payment-api" {
		t.Errorf("cached ref = %q", ref.LogicalKey())
	}
}

// TestPodOwnerCacheMissReturnsNotFound 验证缓存未命中时如实返回 false。
func TestPodOwnerCacheMissReturnsNotFound(t *testing.T) {
	cache := workload.NewPodOwnerCache(clock.System{}, time.Minute, 64)

	if _, ok := cache.Lookup("pod-uid-unknown"); ok {
		t.Error("cache reported a hit for an unknown pod UID")
	}
	if _, ok := cache.Lookup(""); ok {
		t.Error("cache reported a hit for an empty pod UID")
	}
}

// TestPodOwnerCacheExpiresEntries 验证 TTL 过期后不再使用陈旧归属。
//
// 过期归属会直接把运行时事件关联到错误的 Workload，因此必须失效。
func TestPodOwnerCacheExpiresEntries(t *testing.T) {
	clk := &mutableClock{t: time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC)}
	cache := workload.NewPodOwnerCache(clk, time.Minute, 64)

	cache.Put(podUID, paymentDeployment().Ref, podName, testNamespace)
	if _, ok := cache.Lookup(podUID); !ok {
		t.Fatal("entry should be present immediately after Put")
	}

	// 时间推进到 TTL 之内：仍然命中。
	clk.advance(30 * time.Second)
	if _, ok := cache.Lookup(podUID); !ok {
		t.Fatal("entry should still be fresh within the TTL")
	}

	// 时间推进到 TTL 之后：必须失效。
	clk.advance(2 * time.Minute)
	if _, ok := cache.Lookup(podUID); ok {
		t.Error("expired entry must not be returned; 陈旧归属会污染运行时关联")
	}
}

// mutableClock 是一个可以在测试中推进的时钟。
type mutableClock struct {
	t time.Time
}

func (c *mutableClock) Now() time.Time { return c.t }

func (c *mutableClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// TestPodOwnerCacheEvictsBeyondCapacity 验证缓存有界。
//
// 无界 map 在长时间运行或事件洪峰下会持续增长，这在单机原型上不可接受。
func TestPodOwnerCacheEvictsBeyondCapacity(t *testing.T) {
	const capacity = 8
	cache := workload.NewPodOwnerCache(clock.System{}, time.Hour, capacity)

	for i := 0; i < capacity*4; i++ {
		cache.Put(
			podUID+"-"+string(rune('a'+i)),
			paymentDeployment().Ref,
			podName,
			testNamespace,
		)
	}

	if got := cache.Len(); got > capacity {
		t.Errorf("cache holds %d entries, want at most %d", got, capacity)
	}
}

// TestPodOwnerCacheIgnoresEmptyIdentity 验证空 UID / 空 ref 不会被写入缓存。
func TestPodOwnerCacheIgnoresEmptyIdentity(t *testing.T) {
	cache := workload.NewPodOwnerCache(clock.System{}, time.Minute, 64)

	cache.Put("", paymentDeployment().Ref, podName, testNamespace)
	cache.Put(podUID, domain.WorkloadRef{}, podName, testNamespace)

	if cache.Len() != 0 {
		t.Errorf("cache length = %d, want 0 (无法作为缓存键的输入必须被忽略)", cache.Len())
	}
}

// TestOwnerResolverPrefersControllerOwner 验证存在多个 ownerReferences 时
// 只认 controller=true 的那一个。
func TestOwnerResolverPrefersControllerOwner(t *testing.T) {
	reader := newFakeReader()
	pod := paymentPod()
	pod.OwnerRefs = []cluster.OwnerRefSnapshot{
		// 干扰项：非 controller owner，指向一个不受支持的 kind。
		{Kind: "ConfigMap", Name: "payment-config", UID: "cm-uid-1", Controller: false},
		{Kind: replicaSetKind, Name: replicaSetName, UID: replicaSetUID, Controller: true},
	}

	resolver, err := workload.NewOwnerResolver(reader, workload.NewPodOwnerCache(clock.System{}, time.Minute, 64))
	if err != nil {
		t.Fatalf("NewOwnerResolver: %v", err)
	}
	if err := resolver.Refresh(context.Background(), testNamespace); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	ref, err := resolver.Resolve(context.Background(), pod)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if ref.Name != deploymentName {
		t.Errorf("resolved %q, want %q", ref.Name, deploymentName)
	}
}

// TestNewConstructorsValidateInput 验证构造函数的参数校验。
func TestNewConstructorsValidateInput(t *testing.T) {
	if _, err := workload.NewDiscoveryService(nil); err == nil {
		t.Error("NewDiscoveryService accepted a nil reader")
	}
	if _, err := workload.NewOwnerResolver(nil, nil); err == nil {
		t.Error("NewOwnerResolver accepted a nil reader")
	}
}

// TestDiscoverySortsResults 验证输出顺序稳定（namespace + name）。
func TestDiscoverySortsResults(t *testing.T) {
	reader := newFakeReader()
	reader.workloads = []cluster.WorkloadSnapshot{
		{Ref: domain.WorkloadRef{Cluster: testCluster, Namespace: "z-ns", Kind: deploymentKind, Name: "a", UID: "u1"}},
		{Ref: domain.WorkloadRef{Cluster: testCluster, Namespace: "a-ns", Kind: deploymentKind, Name: "z", UID: "u2"}},
		{Ref: domain.WorkloadRef{Cluster: testCluster, Namespace: "a-ns", Kind: deploymentKind, Name: "a", UID: "u3"}},
	}

	service, err := workload.NewDiscoveryService(reader)
	if err != nil {
		t.Fatalf("NewDiscoveryService: %v", err)
	}

	items, err := service.List(context.Background(), "")
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	var keys []string
	for i := range items {
		keys = append(keys, items[i].Ref.LogicalKey())
	}
	joined := strings.Join(keys, ",")
	want := "demo-cluster/a-ns/Deployment/a,demo-cluster/a-ns/Deployment/z,demo-cluster/z-ns/Deployment/a"
	if joined != want {
		t.Errorf("order = %s, want %s", joined, want)
	}
}

func TestDiscoveryFollowsWorkloadContinuationPages(t *testing.T) {
	first := cluster.WorkloadSnapshot{Ref: domain.WorkloadRef{Cluster: testCluster, Namespace: "payment", Kind: "Deployment", Name: "api-a", UID: "uid-a"}}
	second := cluster.WorkloadSnapshot{Ref: domain.WorkloadRef{Cluster: testCluster, Namespace: "payment", Kind: "Deployment", Name: "api-b", UID: "uid-b"}}
	third := cluster.WorkloadSnapshot{Ref: domain.WorkloadRef{Cluster: testCluster, Namespace: "payment", Kind: "Deployment", Name: "api-c", UID: "uid-c"}}
	reader := &pagedWorkloadReader{pages: map[string]cluster.ListResult[cluster.WorkloadSnapshot]{
		"":       {Items: []cluster.WorkloadSnapshot{second}, Continue: "page-2"},
		"page-2": {Items: []cluster.WorkloadSnapshot{first, third}},
	}}
	service, err := workload.NewDiscoveryService(reader)
	if err != nil {
		t.Fatalf("NewDiscoveryService: %v", err)
	}

	items, err := service.List(context.Background(), "payment")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(items) != 3 || items[0].Ref.Name != "api-a" || items[2].Ref.Name != "api-c" {
		t.Fatalf("paginated discovery = %+v, want all three sorted items", items)
	}
	if len(reader.requests) != 2 || reader.requests[0].Limit != 500 || reader.requests[1].Continue != "page-2" {
		t.Fatalf("pagination requests = %+v", reader.requests)
	}
}
