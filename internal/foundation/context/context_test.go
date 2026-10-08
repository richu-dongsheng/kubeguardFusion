package context_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

// fakeReader 是一个只读假集群，用于在没有真实 K3s 的情况下验证上下文采集。
type fakeReader struct {
	workloads   []cluster.WorkloadSnapshot
	replicaSets []cluster.ReplicaSetSnapshot
	pods        []cluster.PodSnapshot
}

func (f *fakeReader) Cluster() string { return "demo-cluster" }

func (f *fakeReader) ListWorkloads(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.WorkloadSnapshot], error) {
	return cluster.ListResult[cluster.WorkloadSnapshot]{Items: f.workloads}, nil
}

func (f *fakeReader) ListReplicaSets(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.ReplicaSetSnapshot], error) {
	return cluster.ListResult[cluster.ReplicaSetSnapshot]{Items: f.replicaSets}, nil
}

func (f *fakeReader) ListPods(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.PodSnapshot], error) {
	return cluster.ListResult[cluster.PodSnapshot]{Items: f.pods}, nil
}

const (
	deploymentUID = "dep-uid-0001"
	replicaSetUID = "rs-uid-0001"
	digestA       = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	digestB       = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

func testRef() domain.WorkloadRef {
	return domain.WorkloadRef{
		Cluster: "demo-cluster", Namespace: "payment", Kind: "Deployment",
		Name: "payment-api", UID: deploymentUID,
	}
}

// newFixture 构造一个包含 Deployment / ReplicaSet / Pod 的假集群。
func newFixture(pods ...cluster.PodSnapshot) *fakeReader {
	builder := &fakeReader{
		workloads: []cluster.WorkloadSnapshot{
			{
				Ref: testRef(),
				// Generation / ResourceVersion 会进入 AnalysisBasis。
				Generation:         3,
				ResourceVersion:    "918273",
				ReplicasDesired:    2,
				ReplicasReady:      2,
				ServiceAccountName: "payment-sa",
				SelectorLabels:     map[string]string{"app": "payment-api"},
				TemplateImages: []domain.ImageRef{
					{Registry: "ghcr.io", Repository: "demo/payment-api", Tag: "v1.2.3"},
				},
			},
		},
		replicaSets: []cluster.ReplicaSetSnapshot{
			{
				Namespace: "payment", Name: "payment-api-7d9f8b6c5", UID: replicaSetUID,
				OwnerRefs: []cluster.OwnerRefSnapshot{
					{Kind: "Deployment", Name: "payment-api", UID: deploymentUID, Controller: true},
				},
			},
		},
		pods: pods,
	}
	return builder
}

// paymentPod 构造一个归属于 payment-api 的 Pod。
func paymentPod(name, uid, imageID string) cluster.PodSnapshot {
	return cluster.PodSnapshot{
		Cluster: "demo-cluster", Namespace: "payment", Name: name, UID: uid,
		Labels: map[string]string{"app": "payment-api"},
		OwnerRefs: []cluster.OwnerRefSnapshot{
			{Kind: "ReplicaSet", Name: "payment-api-7d9f8b6c5", UID: replicaSetUID, Controller: true},
		},
		NodeName: "lab-node-1",
		Phase:    "Running",
		Statuses: []cluster.ContainerStatusSnapshot{
			{
				Name:    "api",
				Image:   "ghcr.io/demo/payment-api:v1.2.3",
				ImageID: imageID,
				Ready:   true,
			},
		},
	}
}

// newCollector 构造 Collector。
func newCollector(t *testing.T, reader *fakeReader) *workloadcontext.Collector {
	t.Helper()

	resolver, err := workload.NewOwnerResolver(reader, workload.NewPodOwnerCache(clock.System{}, time.Minute, 64))
	if err != nil {
		t.Fatalf("NewOwnerResolver: %v", err)
	}

	collector, err := workloadcontext.NewCollector(workloadcontext.Options{
		Reader:   reader,
		Resolver: resolver,
		Clock:    clock.NewFixed("2026-10-04T10:00:00Z"),
	})
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}
	return collector
}

// TestCollectBuildsWorkloadContext 覆盖测试要求第 5 项。
func TestCollectBuildsWorkloadContext(t *testing.T) {
	reader := newFixture(paymentPod("payment-api-abc-1", "pod-1", "ghcr.io/demo/payment-api@"+digestA))
	collector := newCollector(t, reader)

	got, err := collector.Collect(context.Background(), testRef())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if got.Ref.LogicalKey() != testRef().LogicalKey() {
		t.Errorf("ref = %q", got.Ref.LogicalKey())
	}
	if got.Generation != 3 || got.ResourceVersion != "918273" {
		t.Errorf("generation/resourceVersion = %d/%q", got.Generation, got.ResourceVersion)
	}
	if got.ServiceAccountName != "payment-sa" {
		t.Errorf("service account = %q", got.ServiceAccountName)
	}
	if got.PodCount() != 1 {
		t.Fatalf("pod count = %d, want 1", got.PodCount())
	}
	if got.CollectedAt.IsZero() {
		t.Error("collected_at must be set")
	}
	if got.CollectedAt.Location() != time.UTC {
		t.Errorf("collected_at location = %v, want UTC", got.CollectedAt.Location())
	}
	if !got.ResolvedDigests.IsFullyResolved() {
		t.Errorf("digest set should be fully resolved: %+v", got.ResolvedDigests)
	}
	if len(got.ResolvedDigests.Digests) != 1 || got.ResolvedDigests.Digests[0] != digestA {
		t.Errorf("digests = %v, want [%s]", got.ResolvedDigests.Digests, digestA)
	}
	if len(got.Nodes) != 1 || got.Nodes[0].Name != "lab-node-1" || got.Nodes[0].PodCount != 1 {
		t.Errorf("nodes = %+v", got.Nodes)
	}

	// requested image 与 resolved identity 必须分开保留。
	container := got.Pods[0].Containers[0]
	if container.RequestedImageRef.Tag != "v1.2.3" {
		t.Errorf("requested tag = %q, want v1.2.3", container.RequestedImageRef.Tag)
	}
	if container.ResolvedImageRef.Digest != digestA {
		t.Errorf("resolved digest = %q, want %q", container.ResolvedImageRef.Digest, digestA)
	}
}

// TestCollectAggregatesMultipleActiveDigests 覆盖测试要求第 6 项的关键场景。
//
// Rollout 期间一个 Workload 可能同时运行新旧两个 digest，
// 必须全部进入 ActiveImageDigestSet（03 §29），不能只看模板里的新镜像。
func TestCollectAggregatesMultipleActiveDigests(t *testing.T) {
	reader := newFixture(
		paymentPod("payment-api-abc-old", "pod-old", "ghcr.io/demo/payment-api@"+digestA),
		paymentPod("payment-api-abc-new", "pod-new", "docker-pullable://ghcr.io/demo/payment-api@"+digestB),
	)
	collector := newCollector(t, reader)

	got, err := collector.Collect(context.Background(), testRef())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if got.PodCount() != 2 {
		t.Fatalf("pod count = %d, want 2", got.PodCount())
	}
	if len(got.ResolvedDigests.Digests) != 2 {
		t.Fatalf("digests = %v, want both active digests", got.ResolvedDigests.Digests)
	}
	// 排序保证输出稳定。
	if got.ResolvedDigests.Digests[0] != digestA || got.ResolvedDigests.Digests[1] != digestB {
		t.Errorf("digests = %v, want [%s %s]", got.ResolvedDigests.Digests, digestA, digestB)
	}
	if got.UnresolvedPodCount != 0 {
		t.Errorf("unresolved pods = %d, want 0", got.UnresolvedPodCount)
	}
}

// TestCollectKeepsUnknownWhenNoDigest 覆盖测试要求第 7 项。
//
// 拿不到 digest 时必须保持 unknown：既不能伪造 digest，
// 也不能退化成“用 tag 当身份”。
func TestCollectKeepsUnknownWhenNoDigest(t *testing.T) {
	// runtime 只报告了一个容器 ID，没有 sha256 digest。
	reader := newFixture(paymentPod("payment-api-abc-1", "pod-1", "containerd://no-digest-here"))
	collector := newCollector(t, reader)

	got, err := collector.Collect(context.Background(), testRef())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if len(got.ResolvedDigests.Digests) != 0 {
		t.Errorf("digests = %v, want none (禁止伪造 digest)", got.ResolvedDigests.Digests)
	}
	if got.ResolvedDigests.UnresolvedCount != 1 {
		t.Errorf("unresolved container count = %d, want 1", got.ResolvedDigests.UnresolvedCount)
	}
	if got.ResolvedDigests.IsFullyResolved() {
		t.Error("digest set must not report fully resolved when a container has no digest")
	}

	container := got.Pods[0].Containers[0]
	if container.ImageIdentityResolved {
		t.Error("container image identity must not be reported as resolved without a digest")
	}
	if container.ResolvedImageRef.Digest != "" {
		t.Errorf("resolved digest = %q, want empty", container.ResolvedImageRef.Digest)
	}
	// requested 引用必须仍然被保留：这是事实，只是身份不稳定。
	if container.RequestedImageRef.Tag != "v1.2.3" {
		t.Errorf("requested tag = %q, want v1.2.3", container.RequestedImageRef.Tag)
	}
}

// TestCollectCountsUnresolvedPodsWithoutFailing 覆盖测试要求第 5 项的边界。
//
// 无法通过 OwnerReference 归属的 Pod 不得让整体失败，也不得被静默丢弃：
// 必须计数，让上层知道“这里有多少没解析成功”（03 §15）。
func TestCollectCountsUnresolvedPodsWithoutFailing(t *testing.T) {
	orphan := paymentPod("payment-api-orphan", "pod-orphan", "ghcr.io/demo/payment-api@"+digestA)
	orphan.OwnerRefs = nil

	reader := newFixture(orphan)
	collector := newCollector(t, reader)

	got, err := collector.Collect(context.Background(), testRef())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if got.PodCount() != 0 {
		t.Errorf("pod count = %d, want 0 (无法归属的 Pod 不能算作该 Workload 的实例)", got.PodCount())
	}
	if got.UnresolvedPodCount != 1 {
		t.Errorf("unresolved pod count = %d, want 1", got.UnresolvedPodCount)
	}
}

// TestCollectIgnoresPodsOfOtherWorkloads 验证 selector 命中但 owner 属于别的
// Workload 的 Pod 不会被错误计入。
func TestCollectIgnoresPodsOfOtherWorkloads(t *testing.T) {
	reader := newFixture(paymentPod("payment-api-abc-1", "pod-1", "ghcr.io/demo/payment-api@"+digestA))
	reader.replicaSets = append(reader.replicaSets, cluster.ReplicaSetSnapshot{
		Namespace: "payment", Name: "other-rs", UID: "rs-other",
		OwnerRefs: []cluster.OwnerRefSnapshot{
			{Kind: "Deployment", Name: "other-api", UID: "dep-other", Controller: true},
		},
	})
	reader.workloads = append(reader.workloads, cluster.WorkloadSnapshot{
		Ref: domain.WorkloadRef{
			Cluster: "demo-cluster", Namespace: "payment", Kind: "Deployment",
			Name: "other-api", UID: "dep-other",
		},
		SelectorLabels: map[string]string{"app": "payment-api"},
	})

	otherPod := paymentPod("other-api-xyz", "pod-other", "ghcr.io/demo/other@"+digestB)
	otherPod.OwnerRefs = []cluster.OwnerRefSnapshot{
		{Kind: "ReplicaSet", Name: "other-rs", UID: "rs-other", Controller: true},
	}
	reader.pods = append(reader.pods, otherPod)

	collector := newCollector(t, reader)

	got, err := collector.Collect(context.Background(), testRef())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if got.PodCount() != 1 {
		t.Fatalf("pod count = %d, want 1", got.PodCount())
	}
	if got.Pods[0].UID != "pod-1" {
		t.Errorf("collected pod %q, want pod-1 (必须按 OwnerReference 归属)", got.Pods[0].UID)
	}
	if got.UnresolvedPodCount != 0 {
		t.Errorf("unresolved = %d, want 0 (别的 Workload 的 Pod 不算未解析)", got.UnresolvedPodCount)
	}
}

// TestCollectMissingWorkloadReturnsNotFound 验证 Workload 消失时返回明确错误。
func TestCollectMissingWorkloadReturnsNotFound(t *testing.T) {
	reader := newFixture()
	reader.workloads = nil
	collector := newCollector(t, reader)

	if _, err := collector.Collect(context.Background(), testRef()); !errors.Is(err, cluster.ErrNotFound) {
		t.Fatalf("error = %v, want cluster.ErrNotFound", err)
	}
}

// TestCollectValidatesRef 验证缺 namespace / name 时报参数错误。
func TestCollectValidatesRef(t *testing.T) {
	collector := newCollector(t, newFixture())

	if _, err := collector.Collect(context.Background(), domain.WorkloadRef{Cluster: "c"}); err == nil {
		t.Error("Collect accepted an incomplete workload ref")
	}
}

// TestNewCollectorValidatesOptions 验证构造参数校验。
func TestNewCollectorValidatesOptions(t *testing.T) {
	resolver, err := workload.NewOwnerResolver(newFixture(), workload.NewPodOwnerCache(clock.System{}, time.Minute, 8))
	if err != nil {
		t.Fatalf("NewOwnerResolver: %v", err)
	}

	if _, err := workloadcontext.NewCollector(workloadcontext.Options{Resolver: resolver}); err == nil {
		t.Error("NewCollector accepted a nil reader")
	}
	if _, err := workloadcontext.NewCollector(workloadcontext.Options{Reader: newFixture()}); err == nil {
		t.Error("NewCollector accepted a nil resolver")
	}
}

// TestParseResolvedImageID 覆盖测试要求第 6 项：imageID → resolved digest 解析。
//
// 不同 container runtime 的 imageID 格式并不一致，解析必须宽容且明确失败。
func TestParseResolvedImageID(t *testing.T) {
	cases := []struct {
		name       string
		imageID    string
		wantDigest string
		wantOK     bool
		wantRepo   string
		wantReg    string
	}{
		{
			name:       "containerd digest only",
			imageID:    "sha256:" + repeatHex("a", 64),
			wantDigest: "sha256:" + repeatHex("a", 64),
			wantOK:     true,
		},
		{
			// Docker Hub 隐式引用：registry 省略 → 规范化为 docker.io，
			// 单段 repository → 补 library/（与 Docker reference 语义一致）。
			name:       "docker-pullable with implicit Docker Hub repository",
			imageID:    "docker-pullable://nginx@" + digestA,
			wantDigest: digestA,
			wantOK:     true,
			wantRepo:   "library/nginx",
			wantReg:    "docker.io",
		},
		{
			name:       "containerd scheme with repository and registry",
			imageID:    "containerd://docker.io/library/nginx@" + digestB,
			wantDigest: digestB,
			wantOK:     true,
			wantRepo:   "library/nginx",
			wantReg:    "docker.io",
		},
		{
			name:       "cri-o scheme",
			imageID:    "cri-o://ghcr.io/demo/payment-api@" + digestA,
			wantDigest: digestA,
			wantOK:     true,
			wantRepo:   "demo/payment-api",
			wantReg:    "ghcr.io",
		},
		{
			// "demo/api" 第一段 "demo" 不含 "." 或 ":"，因此它是 namespace 而不是 registry。
			name:       "bare repository at digest",
			imageID:    "demo/api@" + digestA,
			wantDigest: digestA,
			wantOK:     true,
			wantRepo:   "demo/api",
			wantReg:    "docker.io",
		},
		{
			name:       "digest with tag",
			imageID:    "ghcr.io/demo/api:v1@" + digestB,
			wantDigest: digestB,
			wantOK:     true,
			wantRepo:   "demo/api",
			wantReg:    "ghcr.io",
		},
		{
			name:    "no digest",
			imageID: "containerd://just-a-container-id",
			wantOK:  false,
		},
		{
			name:    "empty",
			imageID: "",
			wantOK:  false,
		},
		{
			name:    "tag only is not an identity",
			imageID: "nginx:1.27",
			wantOK:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref, ok := workloadcontext.ParseResolvedImageID(tc.imageID)

			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (digest=%q)", ok, tc.wantOK, ref.Digest)
			}
			if ref.Digest != tc.wantDigest {
				t.Errorf("digest = %q, want %q", ref.Digest, tc.wantDigest)
			}
			if tc.wantRepo != "" && ref.Repository != tc.wantRepo {
				t.Errorf("repository = %q, want %q", ref.Repository, tc.wantRepo)
			}
			if tc.wantReg != "" && ref.Registry != tc.wantReg {
				t.Errorf("registry = %q, want %q", ref.Registry, tc.wantReg)
			}
		})
	}
}

// TestParseResolvedImageIDNeverInventsDigest 验证解析失败时绝不编造 digest。
func TestParseResolvedImageIDNeverInventsDigest(t *testing.T) {
	inputs := []string{
		"",
		"   ",
		"nginx:1.27",
		"nginx:latest",
		"docker.io/library/nginx",
		"containerd://abcd1234",
		"sha256:tooshort",
		"md5:d41d8cd98f00b204e9800998ecf8427e",
	}

	for _, input := range inputs {
		ref, ok := workloadcontext.ParseResolvedImageID(input)
		if ok {
			t.Errorf("ParseResolvedImageID(%q) reported success; a non-digest must not be treated as identity", input)
		}
		if ref.Digest != "" {
			t.Errorf("ParseResolvedImageID(%q) returned digest %q; 不允许伪造 digest", input, ref.Digest)
		}
	}
}

// repeatHex 生成指定长度的重复十六进制字符。
func repeatHex(ch string, n int) string {
	out := make([]byte, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, ch...)
	}
	return string(out)
}
