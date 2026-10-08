package domain

import (
	"strings"
)

// 本文件是**唯一**的 image reference parser / normalizer。
//
// 为什么必须只有一个实现（TASK-M1-004 修正 3）：
//
//	真实 K3s Gate 发现同一个 CoreDNS 镜像在两条路径上产生不同的 ImageRef：
//
//	  Workload template 路径：registry = ""
//	  Pod requested-image 路径：registry = "docker.io"
//
//	这两条路径本来各自维护了一份解析逻辑。同一个原始 image string
//	必须得到完全一致的 ImageRef，否则 Q1 供应链证据会关联到错误的镜像身份。
//
// 语义规则（01 §3.4）：
//
//   - digest 是唯一的 immutable 内容身份；tag 只是可读标签，绝不能当 digest；
//   - 没有显式 registry 的 Docker-style 引用统一规范化到 docker.io，
//     并且在**registry 被省略**、repository 只有一个路径段时补上 library/
//     （与 Docker 官方 reference 语义一致：nginx == docker.io/library/nginx，
//     但显式写出的 docker.io/repo 不等于 docker.io/library/repo）；
//   - 解析失败时保持空值（unknown），绝不伪造 digest 或 registry。
func defaultDockerRegistry() string { return "docker.io" }

// defaultDockerNamespace 是 Docker Hub 官方镜像的隐式 namespace。
func defaultDockerNamespace() string { return "library" }

// ParseImageRef 把原始 image string 解析并规范化为 canonical ImageRef。
//
// 支持的形态（含真实 Lab 中观察到的形态）：
//
//	nginx:1.27                                  → docker.io/library/nginx:1.27
//	rancher/foo:1.0                             → docker.io/rancher/foo:1.0
//	rancher/mirrored-coredns-coredns:1.11.1     → docker.io/rancher/mirrored-coredns-coredns:1.11.1
//	docker.io/library/nginx:1.27                → docker.io/library/nginx:1.27
//	docker.io/repo@sha256:...                   → docker.io/repo@sha256:...（显式 registry，不加 library）
//	quay.io/cilium/foo:v1                       → quay.io/cilium/foo:v1
//	repo@sha256:...                             → docker.io/library/repo@sha256:...
//	localhost:5000/demo/api:latest              → localhost:5000/demo/api:latest
//
// registry 判定规则：第一段包含 "." 或 ":"，或者正好等于 "localhost"，
// 才被视为 registry host；否则第一段是 Docker Hub 上的 namespace。
func ParseImageRef(image string) ImageRef {
	trimmed := strings.TrimSpace(image)
	if trimmed == "" {
		return ImageRef{}
	}

	remainder := trimmed

	// 先摘掉 digest：它是内容身份，也是唯一不能被规范化改写重命名的部分。
	var digest string
	if idx := strings.Index(remainder, "@"); idx >= 0 {
		digest = remainder[idx+1:]
		remainder = remainder[:idx]
	}

	ref := splitImageReference(remainder)
	ref.Digest = digest
	return ref
}

// splitImageReference 拆分 `<registry?>/<repository>:<tag?>` 三段。
//
// 它不处理 digest，并且会按 Docker 规则做规范化。
// ParseImageRef 与 ParseResolvedImageID 共用它，从而保证两条路径
// 的规范化规则完全一致（这正是 TASK-M1-004 修正 3 的要求）。
func splitImageReference(reference string) ImageRef {
	ref := ImageRef{}
	remainder := reference

	// registryImplicit 记录"原始引用是否省略了 registry"，
	// 它决定是否需要补 library/ 这个隐式 namespace。
	registryImplicit := true
	if idx := strings.Index(remainder, "/"); idx >= 0 {
		first := remainder[:idx]
		if isRegistryHost(first) {
			ref.Registry = first
			remainder = remainder[idx+1:]
			registryImplicit = false
		}
	}

	// 最后一个冒号是 tag 分隔符（registry 端口已经在上面被剥离）。
	if idx := strings.LastIndex(remainder, ":"); idx >= 0 {
		ref.Tag = remainder[idx+1:]
		remainder = remainder[:idx]
	}

	ref.Repository = remainder
	normalizeDockerHub(&ref, registryImplicit)
	return ref
}

// ParseResolvedImageID 解析 container runtime 报告的 imageID。
//
// 返回值：
//
//	ImageRef —— 规范化后的引用；Digest 为空表示内容身份未解析成功
//	bool     —— 是否成功确定了内容身份（即是否有 digest）
//
// 不同 runtime 的 imageID 格式并不统一，因此这里"宽容读取 + 明确失败"：
//
//	docker-pullable://nginx@sha256:...        → repository 规范化为 docker.io/library/nginx
//	containerd://sha256:...                   → 只有 digest，没有 repository
//	docker.io/library/nginx@sha256:...        → 规范化保留
//	sha256:...                                → 只有 digest
//	nginx@sha256:...                          → repository 规范化为 docker.io/library/nginx
//
// 不支持的形式返回零值 + false，调用方必须按 UNKNOWN 处理。
func ParseResolvedImageID(imageID string) (ImageRef, bool) {
	trimmed := strings.TrimSpace(imageID)
	if trimmed == "" {
		return ImageRef{}, false
	}

	remainder := trimmed

	// 去掉 runtime scheme 前缀，例如 docker-pullable:// / containerd:// / cri-o://。
	if idx := strings.Index(remainder, "://"); idx >= 0 {
		remainder = remainder[idx+3:]
	}

	digest := extractImageDigest(remainder)
	if digest == "" {
		return ImageRef{}, false
	}

	// digest 之前的部分是 repository（可能为空，例如 containerd://sha256:...）。
	repository := strings.TrimSuffix(remainder, "@"+digest)
	repository = strings.TrimSuffix(repository, digest)
	repository = strings.TrimPrefix(repository, "@")
	repository = strings.TrimSpace(repository)

	ref := ImageRef{Digest: digest}
	if repository == "" {
		// 只有 digest 时 registry / repository 保持为空：
		// 这是"身份明确但仓库未知"，不是解析失败。
		return ref, true
	}

	// repository 部分复用与 ParseImageRef 完全相同的拆分与规范化规则。
	parsed := splitImageReference(repository)
	parsed.Digest = digest
	return parsed, true
}

// ExtractImageDigest 返回字符串中出现的 sha256 digest，找不到时返回空字符串。
//
// 只识别 sha256：这是当前 Kubernetes 生态实际使用的镜像 digest 算法。
// 其他算法不会被误解析成 digest。
func ExtractImageDigest(value string) string {
	return extractImageDigest(value)
}

func extractImageDigest(value string) string {
	const prefix = "sha256:"
	idx := strings.Index(value, prefix)
	if idx < 0 {
		return ""
	}
	start := idx + len(prefix)
	end := start
	for end < len(value) && isHexDigit(value[end]) {
		end++
	}
	// 16 位是最低可接受长度，用于排除 "sha256:tooshort" 之类的伪 digest。
	if end-start < 16 {
		return ""
	}
	return value[idx:end]
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// isRegistryHost 判断引用第一段是否为 registry host。
func isRegistryHost(first string) bool {
	if first == "localhost" {
		return true
	}
	return strings.ContainsAny(first, ".:")
}

// normalizeDockerHub 把隐式 Docker Hub 引用规范化到显式表达。
//
// 规则（与 Docker 官方 reference 语义保持一致）：
//
//	registry 被省略                          → registry = "docker.io"
//	registry 被省略 且 repository 只有一段    → repository = "library/" + repository
//	registry 被显式写出（含 docker.io/repo）  → 只补 registry，不改 repository 结构
//
// 这样 "nginx:1.27" 与 "docker.io/library/nginx:1.27" 得到同一个 ImageRef，
// 而显式写出的 "docker.io/repo" 不会被错误改写成 "docker.io/library/repo"。
func normalizeDockerHub(ref *ImageRef, registryImplicit bool) {
	if ref.Repository == "" {
		return
	}

	if ref.Registry == "" {
		ref.Registry = defaultDockerRegistry()
	}

	if !registryImplicit {
		return
	}
	if ref.Registry != defaultDockerRegistry() {
		return
	}
	if strings.Contains(ref.Repository, "/") {
		return
	}
	ref.Repository = defaultDockerNamespace() + "/" + ref.Repository
}
