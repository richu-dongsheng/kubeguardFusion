package context

import (
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

// 本文件的解析逻辑已经**收敛到 internal/domain**。
//
// 为什么不再各自实现（TASK-M1-004 修正 3）：
//
//	真实 K3s Gate 发现同一个 CoreDNS 镜像在 Workload template 路径与
//	Pod requested-image 路径上得到不同的 ImageRef（registry "" vs "docker.io"），
//	因为两条路径曾各自维护一份解析逻辑。
//
// 现在 domain.ParseImageRef / domain.ParseResolvedImageID 是唯一实现，
// 本文件只保留薄封装，避免调用方散落多处 import。
//
// 核心语义（01 §3.4, 03 §7.1, 03 §29）：
//
//	Requested Image Reference（声明镜像） 例如 nginx:1.27
//	  ≠
//	Resolved Image Identity（运行时身份） 例如 docker.io/library/nginx@sha256:...
//
// tag 不能当 digest 用。拿不到 digest 时必须保持 unknown / 空值，
// 绝对不允许伪造 digest，也不允许把 tag 当作内容身份。

// ParseResolvedImageID 解析 runtime 报告的 imageID。
//
// 它直接委托给 domain.ParseResolvedImageID，保证与 template 路径
// 使用完全相同的规范化规则。返回值语义见 domain 包的文档。
func ParseResolvedImageID(imageID string) (domain.ImageRef, bool) {
	return domain.ParseResolvedImageID(imageID)
}

// ParseImageRef 解析声明镜像引用。
//
// 同样委托给 canonical parser，确保 same input → same ImageRef。
func ParseImageRef(image string) domain.ImageRef {
	return domain.ParseImageRef(image)
}

// requestedImageRefFromString 是 requested image 的解析入口。
//
// 保留这个内部名是为了让 context 包内的调用点语义清晰：
// requested image 与 resolved image 走的是同一个 normalizer。
func requestedImageRefFromString(image string) domain.ImageRef {
	return domain.ParseImageRef(image)
}
