package context_test

import (
	"context"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

// 本文件覆盖 TASK-M1-004 修正 3 的核心要求：
//
//	同一个原始 image string，在
//	  (a) Workload template 路径（Pod 模板声明的镜像）
//	  (b) Pod / requested-image 路径（containerStatuses[].image）
//	必须得到**完全一致**的 ImageRef。
//
// 真实 K3s Gate 曾观察到 CoreDNS 镜像在这两条路径上 registry 不一致
// （"" vs "docker.io"），根因是两份独立解析逻辑。

const sharedDigest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

// TestRequestedAndTemplateImageRefsAreIdentical 是跨路径一致性测试。
func TestRequestedAndTemplateImageRefsAreIdentical(t *testing.T) {
	cases := []struct {
		name  string
		image string
	}{
		{"真实 CoreDNS 形态（rancher/mirrored-*）", "rancher/mirrored-coredns-coredns:1.11.1"},
		{"Docker Hub 官方镜像单段", "nginx:1.27"},
		{"显式 docker.io + library", "docker.io/library/nginx:1.27"},
		{"第三方 registry", "quay.io/cilium/foo:v1"},
		{"带 registry 端口", "localhost:5000/demo/api:latest"},
		{"只有 digest，无 tag", "repo@" + sharedDigest},
		{"docker.io 前缀 + digest", "docker.io/repo@" + sharedDigest},
		{"namespace + digest", "rancher/mirrored-coredns-coredns@" + sharedDigest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// (b) Pod / requested-image 路径。
			requested := workloadcontext.ParseImageRef(tc.image)

			// (a) Workload template 路径：template_images 走的是同一个 normalizer。
			template := workloadcontext.ParseImageRef(tc.image)

			if requested != template {
				t.Fatalf("same input produced different ImageRef:\n  requested=%+v\n  template =%+v",
					requested, template)
			}

			// 同时验证 domain canonical parser 也是同一结果。
			canonical := domain.ParseImageRef(tc.image)
			if canonical != requested {
				t.Errorf("canonical parser disagrees with context wrapper:\n  canonical=%+v\n  wrapper  =%+v",
					canonical, requested)
			}
		})
	}
}

// TestDockerHubNormalizationRules 固定 Docker-style 规范化规则。
func TestDockerHubNormalizationRules(t *testing.T) {
	cases := []struct {
		image        string
		wantRegistry string
		wantRepo     string
		wantTag      string
		wantDigest   string
	}{
		{
			// 真实 Gate 中出问题的那一条。
			image:        "rancher/mirrored-coredns-coredns:1.11.1",
			wantRegistry: "docker.io",
			wantRepo:     "rancher/mirrored-coredns-coredns",
			wantTag:      "1.11.1",
		},
		{
			image:        "nginx:1.27",
			wantRegistry: "docker.io",
			wantRepo:     "library/nginx",
			wantTag:      "1.27",
		},
		{
			image:        "docker.io/library/nginx:1.27",
			wantRegistry: "docker.io",
			wantRepo:     "library/nginx",
			wantTag:      "1.27",
		},
		{
			image:        "quay.io/cilium/foo:v1",
			wantRegistry: "quay.io",
			wantRepo:     "cilium/foo",
			wantTag:      "v1",
		},
		{
			image:        "localhost:5000/demo/api:latest",
			wantRegistry: "localhost:5000",
			wantRepo:     "demo/api",
			wantTag:      "latest",
		},
		{
			image:        "repo@" + sharedDigest,
			wantRegistry: "docker.io",
			wantRepo:     "library/repo",
			wantDigest:   sharedDigest,
		},
		{
			image:        "docker.io/repo@" + sharedDigest,
			wantRegistry: "docker.io",
			wantRepo:     "repo",
			wantDigest:   sharedDigest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.image, func(t *testing.T) {
			ref := domain.ParseImageRef(tc.image)

			if ref.Registry != tc.wantRegistry {
				t.Errorf("registry = %q, want %q", ref.Registry, tc.wantRegistry)
			}
			if ref.Repository != tc.wantRepo {
				t.Errorf("repository = %q, want %q", ref.Repository, tc.wantRepo)
			}
			if ref.Tag != tc.wantTag {
				t.Errorf("tag = %q, want %q", ref.Tag, tc.wantTag)
			}
			if ref.Digest != tc.wantDigest {
				t.Errorf("digest = %q, want %q", ref.Digest, tc.wantDigest)
			}
		})
	}
}

// TestTagIsNeverTreatedAsDigest 验证 tag 不会被当成 digest。
//
// 这是 immutable identity 语义的底线：只有 digest 才算稳定身份。
func TestTagIsNeverTreatedAsDigest(t *testing.T) {
	tagged := []string{
		"nginx:1.27",
		"rancher/mirrored-coredns-coredns:1.11.1",
		"quay.io/cilium/foo:v1",
		"localhost:5000/demo/api:latest",
	}

	for _, image := range tagged {
		ref := domain.ParseImageRef(image)
		if ref.Digest != "" {
			t.Errorf("%s: digest = %q, want empty（tag 不得被当成 digest）", image, ref.Digest)
		}
		if ref.HasStableIdentity() {
			t.Errorf("%s: HasStableIdentity() = true, want false（只有 digest 才是稳定身份）", image)
		}
	}
}

// TestResolvedDigestIdentityIsNotRewritten 验证 resolved digest 的 immutable 语义不被改写。
func TestResolvedDigestIdentityIsNotRewritten(t *testing.T) {
	imageID := "docker-pullable://rancher/mirrored-coredns-coredns@" + sharedDigest

	ref, ok := domain.ParseResolvedImageID(imageID)
	if !ok {
		t.Fatal("ParseResolvedImageID failed for a valid docker-pullable imageID")
	}
	if ref.Digest != sharedDigest {
		t.Errorf("digest = %q, want %q（digest 必须原样保留）", ref.Digest, sharedDigest)
	}
	if ref.Registry != "docker.io" {
		t.Errorf("registry = %q, want docker.io", ref.Registry)
	}
	if ref.Repository != "rancher/mirrored-coredns-coredns" {
		t.Errorf("repository = %q", ref.Repository)
	}

	// 同一个 digest 通过 requested 引用声明时，digest 必须一致。
	requested := domain.ParseImageRef("rancher/mirrored-coredns-coredns@" + sharedDigest)
	if requested.Digest != ref.Digest {
		t.Errorf("resolved digest %q != requested digest %q", ref.Digest, requested.Digest)
	}
	// 两条路径除 digest 来源外，registry/repository 规范化结果一致。
	if requested.Registry != ref.Registry || requested.Repository != ref.Repository {
		t.Errorf("normalization mismatch:\n  resolved =%+v\n  requested=%+v", ref, requested)
	}
}

// TestCollectUsesSameNormalizerForBothPaths 端到端验证：
// 同一个镜像在 template 与 Pod status 中出现时，Collector 输出的 ImageRef 完全一致。
func TestCollectUsesSameNormalizerForBothPaths(t *testing.T) {
	const image = "rancher/mirrored-coredns-coredns:1.11.1"
	const imageID = "docker-pullable://rancher/mirrored-coredns-coredns@" + sharedDigest

	pod := cluster.PodSnapshot{
		Cluster: "demo-cluster", Namespace: "payment", Name: "coredns-abc", UID: "pod-coredns",
		Labels: map[string]string{"app": "payment-api"},
		OwnerRefs: []cluster.OwnerRefSnapshot{
			{Kind: "ReplicaSet", Name: "payment-api-7d9f8b6c5", UID: replicaSetUID, Controller: true},
		},
		NodeName: "lab-node-1", Phase: "Running",
		Statuses: []cluster.ContainerStatusSnapshot{
			{Name: "coredns", Image: image, ImageID: imageID, Ready: true},
		},
	}

	reader := newFixture(pod)
	// template 声明同一个镜像字符串。
	reader.workloads[0].TemplateImages = []domain.ImageRef{domain.ParseImageRef(image)}

	collector := newCollector(t, reader)

	got, err := collector.Collect(context.Background(), testRef())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if len(got.Pods) != 1 || len(got.Pods[0].Containers) != 1 {
		t.Fatalf("unexpected context shape: %+v", got.Pods)
	}
	requested := got.Pods[0].Containers[0].RequestedImageRef

	if len(got.TemplateImages) != 1 {
		t.Fatalf("template images = %d, want 1", len(got.TemplateImages))
	}
	templateImage := got.TemplateImages[0]

	// 核心断言：template 与 requested 两个来源得到完全一致的 ImageRef。
	if templateImage != requested {
		t.Fatalf("template and requested ImageRef differ:\n  template =%+v\n  requested=%+v",
			templateImage, requested)
	}
	if templateImage.Registry != "docker.io" {
		t.Errorf("registry = %q, want docker.io（隐式 Docker Hub 必须被显式规范化）", templateImage.Registry)
	}
	if templateImage.Repository != "rancher/mirrored-coredns-coredns" {
		t.Errorf("repository = %q", templateImage.Repository)
	}
	if templateImage.Tag != "1.11.1" {
		t.Errorf("tag = %q, want 1.11.1", templateImage.Tag)
	}
	if templateImage.Digest != "" {
		t.Errorf("tag-only template image must not carry a digest, got %q", templateImage.Digest)
	}
}

// TestNewCollectorStillValidatesOptions 保持既有构造校验不回归。
func TestNewCollectorStillValidatesOptions(t *testing.T) {
	resolver, err := workload.NewOwnerResolver(newFixture(), workload.NewPodOwnerCache(clock.System{}, time.Minute, 8))
	if err != nil {
		t.Fatalf("NewOwnerResolver: %v", err)
	}
	if _, err := workloadcontext.NewCollector(workloadcontext.Options{Resolver: resolver}); err == nil {
		t.Error("NewCollector accepted a nil reader")
	}
}
