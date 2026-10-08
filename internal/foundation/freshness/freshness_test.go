package freshness_test

import (
	"context"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/freshness"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

// fakeReader 是只读假集群。
type fakeReader struct {
	items   []cluster.WorkloadSnapshot
	listErr error
}

func (f *fakeReader) Cluster() string { return "demo-cluster" }

func (f *fakeReader) ListWorkloads(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.WorkloadSnapshot], error) {
	if f.listErr != nil {
		return cluster.ListResult[cluster.WorkloadSnapshot]{}, f.listErr
	}
	return cluster.ListResult[cluster.WorkloadSnapshot]{Items: f.items}, nil
}

// liveWorkload 构造当前 live 状态。
func liveWorkload(uid string, generation int64, resVersion string) cluster.WorkloadSnapshot {
	return cluster.WorkloadSnapshot{
		Ref: domain.WorkloadRef{
			Cluster: "demo-cluster", Namespace: "payment", Kind: "Deployment",
			Name: "payment-api", UID: uid,
		},
		Generation:      generation,
		ResourceVersion: resVersion,
	}
}

func testRef() domain.WorkloadRef {
	return domain.WorkloadRef{
		Cluster: "demo-cluster", Namespace: "payment", Kind: "Deployment", Name: "payment-api",
	}
}

// TestCheckFreshWhenVersionUnchanged 验证版本完全一致时为 FRESH。
func TestCheckFreshWhenVersionUnchanged(t *testing.T) {
	reader := &fakeReader{items: []cluster.WorkloadSnapshot{liveWorkload("uid-1", 3, "100")}}

	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	assessment := checker.Check(context.Background(), testRef(), &domain.AnalysisBasis{
		WorkloadUID: "uid-1", WorkloadGeneration: 3, WorkloadResourceVersion: "100",
	})

	if assessment.State != domain.FreshnessFresh {
		t.Fatalf("state = %s, want FRESH (detail=%q)", assessment.State, assessment.Detail)
	}
	if !assessment.EvaluatedAt.Equal(assessment.EvaluatedAt.UTC()) {
		t.Error("evaluated_at must be UTC")
	}
}

// TestCheckStaleOnUIDChange 验证对象被删除重建时失效（03 §30）。
func TestCheckStaleOnUIDChange(t *testing.T) {
	reader := &fakeReader{items: []cluster.WorkloadSnapshot{liveWorkload("uid-NEW", 1, "200")}}

	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	assessment := checker.Check(context.Background(), testRef(), &domain.AnalysisBasis{
		WorkloadUID: "uid-OLD", WorkloadGeneration: 1, WorkloadResourceVersion: "100",
	})

	if assessment.State != domain.FreshnessStale {
		t.Fatalf("state = %s, want STALE", assessment.State)
	}
	if len(assessment.Reasons) != 1 || assessment.Reasons[0] != domain.FreshnessReasonResourceChanged {
		t.Errorf("reasons = %v, want [RESOURCE_CHANGED]", assessment.Reasons)
	}
	if assessment.Detail == "" {
		t.Error("stale assessment must explain why")
	}
}

// TestCheckStaleOnGenerationChange 验证 desired spec 变化时失效（03 §9）。
func TestCheckStaleOnGenerationChange(t *testing.T) {
	reader := &fakeReader{items: []cluster.WorkloadSnapshot{liveWorkload("uid-1", 4, "100")}}

	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	assessment := checker.Check(context.Background(), testRef(), &domain.AnalysisBasis{
		WorkloadUID: "uid-1", WorkloadGeneration: 3, WorkloadResourceVersion: "100",
	})

	if assessment.State != domain.FreshnessStale {
		t.Fatalf("state = %s, want STALE", assessment.State)
	}
}

// TestCheckStaleOnResourceVersionChange 验证 resourceVersion 变化时失效。
//
// resourceVersion 是不透明令牌：只比较是否相等，绝不解析成数值或时间。
func TestCheckStaleOnResourceVersionChange(t *testing.T) {
	reader := &fakeReader{items: []cluster.WorkloadSnapshot{liveWorkload("uid-1", 3, "999999")}}

	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	assessment := checker.Check(context.Background(), testRef(), &domain.AnalysisBasis{
		WorkloadUID: "uid-1", WorkloadGeneration: 3, WorkloadResourceVersion: "100",
	})

	if assessment.State != domain.FreshnessStale {
		t.Fatalf("state = %s, want STALE", assessment.State)
	}
}

// TestCheckUnknownOnMissingBasis 验证缺失信息时是 UNKNOWN，绝不是 FRESH。
func TestCheckUnknownOnMissingBasis(t *testing.T) {
	reader := &fakeReader{items: []cluster.WorkloadSnapshot{liveWorkload("uid-1", 3, "100")}}

	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	cases := map[string]*domain.AnalysisBasis{
		"nil":          nil,
		"empty":        {},
		"only formula": {WorkloadGeneration: 0, WorkloadUID: "", WorkloadResourceVersion: ""},
	}

	for name, basis := range cases {
		t.Run(name, func(t *testing.T) {
			assessment := checker.Check(context.Background(), testRef(), basis)
			if assessment.State != domain.FreshnessUnknown {
				t.Errorf("state = %s, want UNKNOWN", assessment.State)
			}
			if assessment.Detail == "" {
				t.Error("unknown assessment must explain why")
			}
		})
	}
}

// TestCheckUnknownWhenClusterUnreadable 验证读取失败时是 UNKNOWN。
//
// 看不到集群 != 干净：读不到当前状态时不能声称旧分析仍然有效（03 §40）。
func TestCheckUnknownWhenClusterUnreadable(t *testing.T) {
	reader := &fakeReader{listErr: cluster.ErrUnreachable}

	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	assessment := checker.Check(context.Background(), testRef(), &domain.AnalysisBasis{
		WorkloadUID: "uid-1", WorkloadGeneration: 3, WorkloadResourceVersion: "100",
	})

	if assessment.State != domain.FreshnessUnknown {
		t.Fatalf("state = %s, want UNKNOWN", assessment.State)
	}
}

// TestCheckUnknownWhenWorkloadGone 验证 Workload 已不存在时不返回 FRESH。
func TestCheckUnknownWhenWorkloadGone(t *testing.T) {
	reader := &fakeReader{items: nil}

	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	assessment := checker.Check(context.Background(), testRef(), &domain.AnalysisBasis{
		WorkloadUID: "uid-1", WorkloadGeneration: 3, WorkloadResourceVersion: "100",
	})

	if assessment.State == domain.FreshnessFresh {
		t.Fatal("a vanished workload must not be reported as FRESH")
	}
}

// TestNewBasisCheckerValidatesReader 验证构造参数校验。
func TestNewBasisCheckerValidatesReader(t *testing.T) {
	if _, err := freshness.NewBasisChecker(nil, nil); err == nil {
		t.Error("NewBasisChecker accepted a nil reader")
	}
}

// TestBuilderBuildsAnalysisBasis 覆盖测试要求第 8 项。
//
// AnalysisBasis 回答“这次分析到底分析的是哪个版本”，
// 是 RiskDecision 可追溯性的基础。
func TestBuilderBuildsAnalysisBasis(t *testing.T) {
	collected := time.Date(2026, 10, 4, 10, 0, 0, 123456789, time.UTC)

	workloadContext := workloadcontext.WorkloadContext{
		Ref: domain.WorkloadRef{
			Cluster: "demo-cluster", Namespace: "payment", Kind: "Deployment",
			Name: "payment-api", UID: "uid-1",
		},
		Generation:         3,
		ResourceVersion:    "918273",
		ServiceAccountName: "payment-sa",
		ResolvedDigests: workloadcontext.ImageDigestSet{
			Digests: []string{"sha256:aaa", "sha256:bbb"},
		},
		CollectedAt: collected,
	}

	basis := freshness.NewBuilder(clock.System{}).Build(workloadContext)

	if basis.WorkloadUID != "uid-1" {
		t.Errorf("workload uid = %q", basis.WorkloadUID)
	}
	if basis.WorkloadGeneration != 3 {
		t.Errorf("generation = %d, want 3", basis.WorkloadGeneration)
	}
	if basis.WorkloadResourceVersion != "918273" {
		t.Errorf("resource version = %q", basis.WorkloadResourceVersion)
	}
	if len(basis.ImageDigests) != 2 {
		t.Fatalf("image digests = %v, want both active digests", basis.ImageDigests)
	}
	if !basis.CollectedAt.Equal(collected) {
		t.Errorf("collected_at = %v, want %v", basis.CollectedAt, collected)
	}

	// ServiceAccount 版本属于 Q3 Identity 范围，本任务不得伪造。
	if basis.ServiceAccount != nil {
		t.Error("M1 must not fabricate ServiceAccount versions it did not read")
	}
	if len(basis.RBACResources) != 0 || len(basis.NetworkPolicies) != 0 {
		t.Error("M1 must not fabricate RBAC or NetworkPolicy versions")
	}
}

// TestBuilderDoesNotAliasDigestSlice 验证 basis 不与上下文共享底层数组。
//
// 共享切片会让后续修改上下文悄悄改变已记录的分析基础。
func TestBuilderDoesNotAliasDigestSlice(t *testing.T) {
	digests := []string{"sha256:aaa"}
	workloadContext := workloadcontext.WorkloadContext{
		Ref:             domain.WorkloadRef{Cluster: "c", Namespace: "n", Kind: "Deployment", Name: "w"},
		ResolvedDigests: workloadcontext.ImageDigestSet{Digests: digests},
		CollectedAt:     time.Now().UTC(),
	}

	basis := freshness.NewBuilder(clock.System{}).Build(workloadContext)
	digests[0] = "sha256:mutated"

	if basis.ImageDigests[0] != "sha256:aaa" {
		t.Error("analysis basis must not alias the context digest slice")
	}
}

// TestBuilderFillsCollectedAtWhenMissing 验证缺失采集时间时补齐，而不是留下零值。
func TestBuilderFillsCollectedAtWhenMissing(t *testing.T) {
	workloadContext := workloadcontext.WorkloadContext{
		Ref: domain.WorkloadRef{Cluster: "c", Namespace: "n", Kind: "Deployment", Name: "w"},
	}

	basis := freshness.NewBuilder(clock.NewFixed("2026-10-04T10:00:00Z")).Build(workloadContext)

	if basis.CollectedAt.IsZero() {
		t.Fatal("collected_at must not be the zero time")
	}
	if !basis.CollectedAt.Equal(time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("collected_at = %v, want the clock value", basis.CollectedAt)
	}
}
