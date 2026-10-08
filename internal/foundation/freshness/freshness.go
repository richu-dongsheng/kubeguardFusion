// Package freshness 实现最小可用的 Freshness 判定。
//
// 定位（03 §2, §22）：
//
//	AssertionLevel 回答“我们凭什么相信这件事”
//	FreshnessState 回答“这份分析现在还代表当前系统状态吗”
//
// 两者正交，不能混合。本任务只实现比赛版需要的最小能力：
// 把 AnalysisBasis 记录的 Workload 版本与当前 live 版本比较。
//
// 明确不做（03 §41）：
//   - 不实现复杂 TTL 系统；
//   - 不引入事件数据库 / 时序数据库；
//   - 不做 resourceVersion 的数值或时间解析。
//
// resourceVersion 是 Kubernetes 的不透明变更令牌，只能比较是否相等。
package freshness

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	// 别名避免与标准库 context 冲突：本包同时需要 context.Context 与
	// WorkloadContext 类型。
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

// LiveReader 是 Freshness 判定需要的只读能力。
type LiveReader interface {
	Cluster() string
	ListWorkloads(ctx context.Context, opts cluster.ListOptions) (cluster.ListResult[cluster.WorkloadSnapshot], error)
}

// BasisChecker 比较 AnalysisBasis 与当前 live 状态。
type BasisChecker struct {
	reader LiveReader
	clk    clock.Clock
}

// NewBasisChecker 构造 BasisChecker。
func NewBasisChecker(reader LiveReader, clk clock.Clock) (*BasisChecker, error) {
	if reader == nil {
		return nil, errors.New("freshness: reader must not be nil")
	}
	if clk == nil {
		clk = clock.System{}
	}
	return &BasisChecker{reader: reader, clk: clk}, nil
}

// Check 判断一次分析所依据的 basis 是否仍然代表当前 Workload 状态。
//
// 判定规则（比赛版）：
//
//	UID 变化        → STALE(RESOURCE_CHANGED)：对象被删除重建，旧分析全部失效（03 §30）
//	generation 变化 → STALE(RESOURCE_CHANGED)：desired spec 变化（03 §9）
//	resourceVersion 变化 → STALE(RESOURCE_CHANGED)：相关对象发生变化
//	basis 信息缺失  → UNKNOWN：无法判断，不得当成 FRESH（03 §2.3）
//	当前读取失败    → UNKNOWN：看不到就不等于安全（03 §40）
//
// 只有三项都一致时才返回 FRESH。
//
// 注意：这里只比较 Workload 本身的版本。RBAC / NetworkPolicy / EndpointSlice
// 等依赖资源的版本比较属于后续 Stage 的刷新逻辑。
func (c *BasisChecker) Check(ctx context.Context, ref domain.WorkloadRef, basis *domain.AnalysisBasis) domain.FreshnessAssessment {
	now := c.clk.Now().UTC()
	assessment := domain.FreshnessAssessment{State: domain.FreshnessUnknown, EvaluatedAt: now}

	if c == nil || c.reader == nil {
		assessment.Detail = "freshness checker is not initialized"
		return assessment
	}
	if basis == nil {
		assessment.Detail = "analysis basis is missing"
		return assessment
	}
	if basis.WorkloadUID == "" && basis.WorkloadGeneration == 0 && basis.WorkloadResourceVersion == "" {
		assessment.Detail = "analysis basis records no workload version"
		return assessment
	}

	current, err := c.currentWorkload(ctx, ref)
	if err != nil {
		// 读取失败必须报 UNKNOWN：读不到集群状态时，
		// 不能声称旧分析仍然有效。
		assessment.Detail = "current workload state is unavailable"
		return assessment
	}

	var reasons []domain.FreshnessReason

	// UID 变化表示对象被删除重建：即使名字相同，旧分析也已经失效。
	if basis.WorkloadUID != "" && current.Ref.UID != "" && basis.WorkloadUID != current.Ref.UID {
		reasons = append(reasons, domain.FreshnessReasonResourceChanged)
		assessment.Detail = "workload was recreated (uid changed)"
		return stale(assessment, reasons)
	}

	if basis.WorkloadGeneration != 0 && basis.WorkloadGeneration != current.Generation {
		reasons = append(reasons, domain.FreshnessReasonResourceChanged)
		assessment.Detail = "workload generation changed"
		return stale(assessment, reasons)
	}

	if basis.WorkloadResourceVersion != "" && current.ResourceVersion != "" &&
		basis.WorkloadResourceVersion != current.ResourceVersion {
		reasons = append(reasons, domain.FreshnessReasonResourceChanged)
		assessment.Detail = "workload resourceVersion changed"
		return stale(assessment, reasons)
	}

	assessment.State = domain.FreshnessFresh
	return assessment
}

// currentWorkload 读取当前 live Workload 快照。
func (c *BasisChecker) currentWorkload(ctx context.Context, ref domain.WorkloadRef) (cluster.WorkloadSnapshot, error) {
	if strings.TrimSpace(ref.Namespace) == "" {
		return cluster.WorkloadSnapshot{}, errors.New("freshness: workload ref namespace must not be empty")
	}

	result, err := c.reader.ListWorkloads(ctx, cluster.ListOptions{Namespace: ref.Namespace})
	if err != nil {
		return cluster.WorkloadSnapshot{}, fmt.Errorf("freshness: list workloads: %w", err)
	}

	for i := range result.Items {
		if result.Items[i].Ref.LogicalKey() == ref.LogicalKey() {
			return result.Items[i], nil
		}
	}
	// Workload 已经不存在：这同样意味着旧分析不再代表当前状态。
	return cluster.WorkloadSnapshot{}, fmt.Errorf("%w: workload %s", cluster.ErrNotFound, ref.LogicalKey())
}

// stale 把 assessment 标记为 STALE 并记录原因。
func stale(assessment domain.FreshnessAssessment, reasons []domain.FreshnessReason) domain.FreshnessAssessment {
	assessment.State = domain.FreshnessStale
	assessment.Reasons = reasons
	return assessment
}

// Builder 负责从 WorkloadContext 构造 AnalysisBasis。
//
// AnalysisBasis 的意义（03 §5）：
//
//	“这次安全分析到底分析的是哪个版本的 Workload。”
//
// 后续 RiskDecision 必须能够追溯到这份 basis。
type Builder struct {
	clk clock.Clock
}

// NewBuilder 构造 AnalysisBasis builder。
func NewBuilder(clk clock.Clock) *Builder {
	if clk == nil {
		clk = clock.System{}
	}
	return &Builder{clk: clk}
}

// Build 从 WorkloadContext 生成 AnalysisBasis。
//
// 记录内容：
//   - WorkloadRef 的稳定身份（通过 Snapshot 的 workload_ref 关联）
//   - Workload UID / generation / resourceVersion
//   - ActiveImageDigestSet
//   - collected_at
//
// ServiceAccount 的 resourceVersion 属于 Q3 Identity 范围，本任务不伪造：
// 只记录 ServiceAccount 名称对应的引用位置在后续模块补充，
// 因此这里不写 ServiceAccount 版本，避免把“没读到”写成“已确认”。
func (b *Builder) Build(workloadContext workloadcontext.WorkloadContext) *domain.AnalysisBasis {
	basis := &domain.AnalysisBasis{
		WorkloadUID:             workloadContext.Ref.UID,
		WorkloadGeneration:      workloadContext.Generation,
		WorkloadResourceVersion: workloadContext.ResourceVersion,
		ImageDigests:            append([]string(nil), workloadContext.ResolvedDigests.Digests...),
		CollectedAt:             workloadContext.CollectedAt,
	}
	if basis.CollectedAt.IsZero() {
		basis.CollectedAt = b.clk.Now().UTC()
	}
	return basis
}
