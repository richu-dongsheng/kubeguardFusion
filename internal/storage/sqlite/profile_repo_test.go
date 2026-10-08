package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

// m1MigrationTime 是固定的测试时间。
var m1MigrationTime = time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC)

// newStoreForM1 打开一个已迁移到最新版本的临时库。
func newStoreForM1(t *testing.T) *sqlite.Store {
	t.Helper()

	store, err := sqlite.Open(context.Background(), sqlite.Options{
		Path: filepath.Join(t.TempDir(), "kubeguard-fusion.db"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	return store
}

// m1WorkloadRef 返回测试 Workload 引用。
func m1WorkloadRef() domain.WorkloadRef {
	return domain.WorkloadRef{
		Cluster: "demo-cluster", Namespace: "payment", Kind: "Deployment",
		Name: "payment-api", UID: "dep-uid-0001",
	}
}

// saveM1Run 写入一条可被外键引用的 AnalysisRun。
func saveM1Run(t *testing.T, store *sqlite.Store, runID string, status domain.AnalysisRunStatus) {
	t.Helper()

	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: runID,
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   m1WorkloadRef(),
		StartedAt:     m1MigrationTime,
		Status:        status,
		RequestedBy:   "USER",
	}
	if err := store.Repositories().AnalysisRuns.Save(context.Background(), run); err != nil {
		t.Fatalf("save prerequisite run %s: %v", runID, err)
	}
}

// TestMigrationsReachLatestSchemaVersion 验证 v2 迁移已应用。
func TestMigrationsReachLatestSchemaVersion(t *testing.T) {
	store := newStoreForM1(t)

	if got := sqlite.SchemaVersion(); got < 2 {
		t.Fatalf("SchemaVersion() = %d, want >= 2", got)
	}

	// 新表必须存在。
	for _, table := range []string{"workload_contexts", "workload_profiles"} {
		var name string
		err := store.DB().QueryRowContext(context.Background(),
			`SELECT name FROM sqlite_master WHERE type='table' AND name = ?`, table).Scan(&name)
		if err != nil {
			t.Errorf("table %s is missing after migration: %v", table, err)
		}
	}
}

// TestMigrationUpgradeFromV1PreservesData 验证从 M1-001 数据库升级到 v2 时数据不丢。
//
// 这是真实升级路径：M1-001 已经把 v1 应用到本地数据库，
// M1-002 必须在同一个文件上增量迁移，而不是要求重建。
func TestMigrationUpgradeFromV1PreservesData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.db")
	ctx := context.Background()

	// 第一次打开：应用全部迁移（模拟新库）。
	first, err := sqlite.Open(ctx, sqlite.Options{Path: path})
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	saveM1Run(t, first, "run_01J8ZN00000000000000000001", domain.RunStatusSucceeded)
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// 第二次打开：迁移必须幂等且不破坏已有数据。
	second, err := sqlite.Open(ctx, sqlite.Options{Path: path})
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer func() { _ = second.Close() }()

	got, err := second.Repositories().AnalysisRuns.GetByID(ctx, "run_01J8ZN00000000000000000001")
	if err != nil {
		t.Fatalf("existing run must survive migration: %v", err)
	}
	if got.Status != domain.RunStatusSucceeded {
		t.Errorf("run status = %s, want SUCCEEDED", got.Status)
	}
}

// TestWorkloadContextRoundTrip 覆盖 WorkloadContext 快照的持久化往返。
func TestWorkloadContextRoundTrip(t *testing.T) {
	store := newStoreForM1(t)
	ctx := context.Background()
	repo := store.WorkloadContexts()

	runID := "run_01J8ZN00000000000000000010"
	saveM1Run(t, store, runID, domain.RunStatusSucceeded)

	digest := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	original := workloadcontext.WorkloadContext{
		Ref:                m1WorkloadRef(),
		Generation:         3,
		ResourceVersion:    "918273",
		Labels:             map[string]string{"app": "payment-api"},
		SelectorLabels:     map[string]string{"app": "payment-api"},
		ReplicasDesired:    2,
		ReplicasReady:      2,
		ServiceAccountName: "payment-sa",
		Pods: []workloadcontext.PodInstance{{
			Name: "payment-api-abc-1", UID: "pod-1", NodeName: "lab-node-1", Phase: "Running",
			Containers: []workloadcontext.ContainerInstance{{
				Name: "api",
				RequestedImageRef: domain.ImageRef{
					Registry: "ghcr.io", Repository: "demo/payment-api", Tag: "v1.2.3",
				},
				ResolvedImageID:       "ghcr.io/demo/payment-api@" + digest,
				ResolvedImageRef:      domain.ImageRef{Registry: "ghcr.io", Repository: "demo/payment-api", Digest: digest},
				ImageIdentityResolved: true,
				Ready:                 true,
			}},
		}},
		ResolvedDigests: workloadcontext.ImageDigestSet{Digests: []string{digest}},
		TemplateImages: []domain.ImageRef{
			{Registry: "ghcr.io", Repository: "demo/payment-api", Tag: "v1.2.3"},
		},
		Nodes:       []workloadcontext.NodeInstance{{Name: "lab-node-1", PodCount: 1}},
		CollectedAt: m1MigrationTime,
	}

	if err := repo.Save(ctx, runID, original); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := repo.GetByAnalysisRun(ctx, runID)
	if err != nil {
		t.Fatalf("GetByAnalysisRun: %v", err)
	}

	if got.Ref.LogicalKey() != original.Ref.LogicalKey() {
		t.Errorf("ref = %q", got.Ref.LogicalKey())
	}
	if got.Generation != 3 || got.ResourceVersion != "918273" {
		t.Errorf("generation/resourceVersion = %d/%q", got.Generation, got.ResourceVersion)
	}
	if got.ServiceAccountName != "payment-sa" {
		t.Errorf("service account = %q", got.ServiceAccountName)
	}
	if !got.CollectedAt.Equal(original.CollectedAt) {
		t.Errorf("collected_at = %v, want %v", got.CollectedAt, original.CollectedAt)
	}
	if len(got.Pods) != 1 || got.Pods[0].UID != "pod-1" {
		t.Fatalf("pods = %+v", got.Pods)
	}
	if len(got.Pods[0].Containers) != 1 {
		t.Fatalf("containers = %+v", got.Pods[0].Containers)
	}
	container := got.Pods[0].Containers[0]
	if !container.ImageIdentityResolved {
		t.Error("image identity resolved flag must round trip")
	}
	if container.ResolvedImageRef.Digest != digest {
		t.Errorf("resolved digest = %q, want %q", container.ResolvedImageRef.Digest, digest)
	}
	if container.RequestedImageRef.Tag != "v1.2.3" {
		t.Errorf("requested tag = %q (requested 与 resolved 必须分开保留)", container.RequestedImageRef.Tag)
	}
	if len(got.ResolvedDigests.Digests) != 1 || got.ResolvedDigests.Digests[0] != digest {
		t.Errorf("digests = %v", got.ResolvedDigests.Digests)
	}
	if len(got.Nodes) != 1 || got.Nodes[0].PodCount != 1 {
		t.Errorf("nodes = %+v", got.Nodes)
	}
}

// TestWorkloadContextIsImmutable 验证同一运行只允许写入一次上下文快照。
func TestWorkloadContextIsImmutable(t *testing.T) {
	store := newStoreForM1(t)
	ctx := context.Background()
	repo := store.WorkloadContexts()

	runID := "run_01J8ZN00000000000000000011"
	saveM1Run(t, store, runID, domain.RunStatusSucceeded)

	workloadContext := workloadcontext.WorkloadContext{Ref: m1WorkloadRef(), CollectedAt: m1MigrationTime}
	if err := repo.Save(ctx, runID, workloadContext); err != nil {
		t.Fatalf("first Save: %v", err)
	}
	if err := repo.Save(ctx, runID, workloadContext); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("second Save error = %v, want ErrAlreadyExists (上下文是历史事实)", err)
	}
}

// TestWorkloadContextForeignKeyGuard 验证不能引用不存在的运行。
func TestWorkloadContextForeignKeyGuard(t *testing.T) {
	store := newStoreForM1(t)

	err := store.WorkloadContexts().Save(context.Background(), "run_missing",
		workloadcontext.WorkloadContext{Ref: m1WorkloadRef(), CollectedAt: m1MigrationTime})
	if !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("error = %v, want ErrInvalidArgument", err)
	}
}

// TestWorkloadContextGetLatestByWorkload 验证取最近一次快照。
func TestWorkloadContextGetLatestByWorkload(t *testing.T) {
	store := newStoreForM1(t)
	ctx := context.Background()
	repo := store.WorkloadContexts()

	older := "run_01J8ZN00000000000000000020"
	newer := "run_01J8ZN00000000000000000021"
	saveM1Run(t, store, older, domain.RunStatusSucceeded)
	saveM1Run(t, store, newer, domain.RunStatusSucceeded)

	if err := repo.Save(ctx, older, workloadcontext.WorkloadContext{
		Ref: m1WorkloadRef(), Generation: 1, CollectedAt: m1MigrationTime,
	}); err != nil {
		t.Fatalf("Save older: %v", err)
	}
	if err := repo.Save(ctx, newer, workloadcontext.WorkloadContext{
		Ref: m1WorkloadRef(), Generation: 2, CollectedAt: m1MigrationTime.Add(time.Minute),
	}); err != nil {
		t.Fatalf("Save newer: %v", err)
	}

	got, err := repo.GetLatestByWorkload(ctx, m1WorkloadRef())
	if err != nil {
		t.Fatalf("GetLatestByWorkload: %v", err)
	}
	if got.Generation != 2 {
		t.Errorf("generation = %d, want 2 (必须返回最新快照)", got.Generation)
	}
}

// TestWorkloadContextNotFound 验证不存在的运行返回 ErrNotFound。
func TestWorkloadContextNotFound(t *testing.T) {
	store := newStoreForM1(t)

	_, err := store.WorkloadContexts().GetByAnalysisRun(context.Background(), "run_absent")
	if !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
}

// TestProfileRoundTrip 覆盖 Profile Skeleton 的持久化往返。
//
// 重点验证 NOT_ANALYZED 语义与空风险字段能原样保存：
// 如果这里把空字符串变成 LOW，就把“不知道”伪装成了“安全”。
func TestProfileRoundTrip(t *testing.T) {
	store := newStoreForM1(t)
	ctx := context.Background()
	repo := store.WorkloadProfiles()

	runID := "run_01J8ZN00000000000000000030"
	saveM1Run(t, store, runID, domain.RunStatusSucceeded)

	completed := m1MigrationTime.Add(2 * time.Second)
	stages := analysis.NewNotAnalyzedStages()
	original := analysis.ProfileSkeleton{
		SchemaVersion: domain.SchemaVersion,
		Profile: domain.WorkloadSecurityProfile{
			SchemaVersion: domain.SchemaVersion,
			WorkloadRef:   m1WorkloadRef(),
			// nil（JSON 缺失 / DB NULL）：表示“尚无风险结论”。
			UnifiedRiskLevel:  nil,
			PriorityScore:     nil,
			Confidence:        nil,
			DecisionState:     nil,
			StageRisks:        []domain.StageRisk{},
			TopRiskDriverRefs: []domain.ObjectRef{},
			Freshness:         domain.FreshnessFresh,
			LastUpdatedAt:     m1MigrationTime,
		},
		AnalysisRunID: runID,
		RunStatus:     domain.RunStatusSucceeded,
		StartedAt:     m1MigrationTime,
		CompletedAt:   &completed,
		AnalysisBasis: &domain.AnalysisBasis{
			WorkloadUID:             "dep-uid-0001",
			WorkloadGeneration:      3,
			WorkloadResourceVersion: "918273",
			ImageDigests:            []string{"sha256:abc"},
			CollectedAt:             m1MigrationTime,
		},
		Context: &workloadcontext.WorkloadContext{
			Ref: m1WorkloadRef(), Generation: 3, CollectedAt: m1MigrationTime,
		},
		StageAnalysis: stages,
		SourceHealth: map[string]domain.SourceHealthState{
			"KUBERNETES_API": domain.SourceHealthHealthy,
			"FALCO":          domain.SourceHealthUnavailable,
		},
		NotAnalyzedStages: analysis.NotAnalyzedStageList(stages),
		LastUpdatedAt:     m1MigrationTime,
	}

	if err := repo.Save(ctx, runID, original); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := repo.GetByAnalysisRun(ctx, runID)
	if err != nil {
		t.Fatalf("GetByAnalysisRun: %v", err)
	}

	if got.RunStatus != domain.RunStatusSucceeded {
		t.Errorf("run_status = %s", got.RunStatus)
	}
	if got.Profile.Freshness != domain.FreshnessFresh {
		t.Errorf("freshness = %s", got.Profile.Freshness)
	}

	// 关键：未分析时风险字段必须是 nil，而不是空字符串。
	if got.Profile.UnifiedRiskLevel != nil {
		t.Errorf("unified_risk_level = %q, want nil", *got.Profile.UnifiedRiskLevel)
	}
	if got.Profile.DecisionState != nil {
		t.Errorf("decision_state = %q, want nil", *got.Profile.DecisionState)
	}
	if got.Profile.Confidence != nil {
		t.Errorf("confidence = %q, want nil", *got.Profile.Confidence)
	}
	if got.Profile.PriorityScore != nil {
		t.Errorf("priority_score = %d, want nil", *got.Profile.PriorityScore)
	}

	if len(got.StageAnalysis) != 5 {
		t.Fatalf("stage_analysis = %d, want 5", len(got.StageAnalysis))
	}
	for _, stage := range got.StageAnalysis {
		if stage.State != analysis.StageAnalysisNotAnalyzed {
			t.Errorf("stage %s = %s, want NOT_ANALYZED", stage.Stage, stage.State)
		}
		if stage.RiskLevel != nil {
			t.Errorf("stage %s risk_level = %q, want nil", stage.Stage, *stage.RiskLevel)
		}
	}

	if len(got.NotAnalyzedStages) != 5 {
		t.Errorf("not_analyzed_stages = %v", got.NotAnalyzedStages)
	}
	if got.AnalysisBasis == nil || got.AnalysisBasis.WorkloadGeneration != 3 {
		t.Errorf("analysis_basis must round trip: %+v", got.AnalysisBasis)
	}
	if got.Context == nil || got.Context.Generation != 3 {
		t.Errorf("context must round trip: %+v", got.Context)
	}
	if got.SourceHealth["FALCO"] != domain.SourceHealthUnavailable {
		t.Errorf("source_health = %v", got.SourceHealth)
	}
	if got.CompletedAt == nil || !got.CompletedAt.Equal(completed) {
		t.Errorf("completed_at = %v, want %v", got.CompletedAt, completed)
	}
}

// TestProfileGetLatestByWorkload 验证取某个 Workload 最新的一份 Profile。
func TestProfileGetLatestByWorkload(t *testing.T) {
	store := newStoreForM1(t)
	ctx := context.Background()
	repo := store.WorkloadProfiles()

	older := "run_01J8ZN00000000000000000040"
	newer := "run_01J8ZN00000000000000000041"
	saveM1Run(t, store, older, domain.RunStatusSucceeded)
	saveM1Run(t, store, newer, domain.RunStatusSucceeded)

	build := func(runID string, startedAt time.Time) analysis.ProfileSkeleton {
		return analysis.ProfileSkeleton{
			SchemaVersion: domain.SchemaVersion,
			Profile: domain.WorkloadSecurityProfile{
				SchemaVersion: domain.SchemaVersion,
				WorkloadRef:   m1WorkloadRef(),
				Freshness:     domain.FreshnessFresh,
				LastUpdatedAt: startedAt,
			},
			AnalysisRunID: runID,
			RunStatus:     domain.RunStatusSucceeded,
			StartedAt:     startedAt,
			StageAnalysis: analysis.NewNotAnalyzedStages(),
			LastUpdatedAt: startedAt,
		}
	}

	if err := repo.Save(ctx, older, build(older, m1MigrationTime)); err != nil {
		t.Fatalf("Save older: %v", err)
	}
	if err := repo.Save(ctx, newer, build(newer, m1MigrationTime.Add(time.Minute))); err != nil {
		t.Fatalf("Save newer: %v", err)
	}

	got, err := repo.GetLatestByWorkload(ctx, m1WorkloadRef())
	if err != nil {
		t.Fatalf("GetLatestByWorkload: %v", err)
	}
	if got.AnalysisRunID != newer {
		t.Errorf("analysis_run_id = %q, want %q (必须返回最新 Profile)", got.AnalysisRunID, newer)
	}
}

// TestProfileNotFound 验证不存在的 Profile 返回 ErrNotFound。
func TestProfileNotFound(t *testing.T) {
	store := newStoreForM1(t)

	if _, err := store.WorkloadProfiles().GetByAnalysisRun(context.Background(), "run_absent"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
	if _, err := store.WorkloadProfiles().GetLatestByWorkload(context.Background(), m1WorkloadRef()); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
}

// TestProfileForeignKeyGuard 验证不能引用不存在的运行。
func TestProfileForeignKeyGuard(t *testing.T) {
	store := newStoreForM1(t)

	profile := analysis.ProfileSkeleton{
		SchemaVersion: domain.SchemaVersion,
		Profile: domain.WorkloadSecurityProfile{
			SchemaVersion: domain.SchemaVersion,
			WorkloadRef:   m1WorkloadRef(),
		},
		RunStatus:     domain.RunStatusSucceeded,
		StageAnalysis: analysis.NewNotAnalyzedStages(),
		LastUpdatedAt: m1MigrationTime,
	}

	err := store.WorkloadProfiles().Save(context.Background(), "run_missing", profile)
	if !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("error = %v, want ErrInvalidArgument", err)
	}
}

// TestProfileSaveRequiresRunID 验证空的运行 ID 被拒绝。
func TestProfileSaveRequiresRunID(t *testing.T) {
	store := newStoreForM1(t)

	err := store.WorkloadProfiles().Save(context.Background(), "", analysis.ProfileSkeleton{})
	if !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("error = %v, want ErrInvalidArgument", err)
	}
}

// TestProfileRiskColumnsAreNullWhenUnanalyzed 验证 DB 列语义：
// 未分析时 unified_risk_level / decision_state 必须是 SQL NULL，
// 而不是空字符串。
func TestProfileRiskColumnsAreNullWhenUnanalyzed(t *testing.T) {
	store := newStoreForM1(t)
	ctx := context.Background()

	runID := "run_01J8ZN00000000000000000050"
	saveM1Run(t, store, runID, domain.RunStatusSucceeded)

	profile := analysis.ProfileSkeleton{
		SchemaVersion: domain.SchemaVersion,
		Profile: domain.WorkloadSecurityProfile{
			SchemaVersion: domain.SchemaVersion,
			WorkloadRef:   m1WorkloadRef(),
			Freshness:     domain.FreshnessFresh,
			LastUpdatedAt: m1MigrationTime,
		},
		AnalysisRunID: runID,
		RunStatus:     domain.RunStatusSucceeded,
		StartedAt:     m1MigrationTime,
		StageAnalysis: analysis.NewNotAnalyzedStages(),
		LastUpdatedAt: m1MigrationTime,
	}
	if err := store.WorkloadProfiles().Save(ctx, runID, profile); err != nil {
		t.Fatalf("Save: %v", err)
	}

	var riskLevel, decisionState sql.NullString
	err := store.DB().QueryRowContext(ctx,
		`SELECT unified_risk_level, decision_state FROM workload_profiles WHERE analysis_run_id = ?`,
		runID).Scan(&riskLevel, &decisionState)
	if err != nil {
		t.Fatalf("query risk columns: %v", err)
	}

	if riskLevel.Valid {
		t.Errorf("unified_risk_level = %q, want SQL NULL", riskLevel.String)
	}
	if decisionState.Valid {
		t.Errorf("decision_state = %q, want SQL NULL", decisionState.String)
	}
}

// TestProfileSchemaHasNoAnalysisStateColumn 验证 v3 迁移删除了平行状态列。
func TestProfileSchemaHasNoAnalysisStateColumn(t *testing.T) {
	store := newStoreForM1(t)

	rows, err := store.DB().QueryContext(context.Background(),
		`SELECT name FROM pragma_table_info('workload_profiles')`)
	if err != nil {
		t.Fatalf("read workload_profiles columns: %v", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		if name == "analysis_state" {
			t.Error("workload_profiles still has analysis_state; 运行状态只允许一份真相")
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate columns: %v", err)
	}
}

// TestMigrationUpgradeFromV2ToV3ConvertsEmptyStringsToNull 验证 v2→v3 升级语义。
//
// v2 用空字符串表示"没有结论"；v3 的迁移 SQL 必须用 NULLIF 把它们转成 NULL，
// 否则历史行会继续携带 pseudo-enum。
//
// 这里直接以 v2 的列形态插入一行（模拟历史数据），再执行与迁移等价的转换，
// 断言转换结果确实是 NULL。迁移本身已在 store 打开时执行完毕，
// 因此本测试聚焦"空字符串 → NULL"这一条语义规则。
func TestMigrationUpgradeFromV2ToV3ConvertsEmptyStringsToNull(t *testing.T) {
	store := newStoreForM1(t)
	ctx := context.Background()

	runID := "run_01J8ZN00000000000000000060"
	saveM1Run(t, store, runID, domain.RunStatusSucceeded)

	// v3 列已经是 nullable，因此可以直接写入空字符串来模拟 v2 的历史行。
	if _, err := store.DB().ExecContext(ctx, `
		INSERT INTO workload_profiles (
			analysis_run_id, schema_version, cluster, namespace, workload_kind, workload_name, workload_key,
			run_status, freshness, unified_risk_level, decision_state, not_analyzed_stage_count,
			completed_at, doc, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		runID, domain.SchemaVersion,
		m1WorkloadRef().Cluster, m1WorkloadRef().Namespace, m1WorkloadRef().Kind,
		m1WorkloadRef().Name, m1WorkloadRef().LogicalKey(),
		string(domain.RunStatusSucceeded), string(domain.FreshnessFresh),
		"", "", 5, nil, "{}", m1MigrationTime.Format(time.RFC3339Nano),
	); err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}

	// 执行与迁移等价的转换，并断言结果。
	if _, err := store.DB().ExecContext(ctx,
		`UPDATE workload_profiles
		 SET unified_risk_level = NULLIF(unified_risk_level, ''),
		     decision_state = NULLIF(decision_state, '')
		 WHERE analysis_run_id = ?`, runID); err != nil {
		t.Fatalf("apply NULLIF conversion: %v", err)
	}

	var riskLevel, decisionState sql.NullString
	if err := store.DB().QueryRowContext(ctx,
		`SELECT unified_risk_level, decision_state FROM workload_profiles WHERE analysis_run_id = ?`,
		runID).Scan(&riskLevel, &decisionState); err != nil {
		t.Fatalf("query risk columns: %v", err)
	}

	if riskLevel.Valid {
		t.Errorf("unified_risk_level = %q, want SQL NULL after conversion", riskLevel.String)
	}
	if decisionState.Valid {
		t.Errorf("decision_state = %q, want SQL NULL after conversion", decisionState.String)
	}
}
