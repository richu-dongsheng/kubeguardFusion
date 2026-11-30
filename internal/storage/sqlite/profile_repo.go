package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	// 别名避免与标准库 context 冲突。
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// WorkloadContextRepo 持久化每次分析的 WorkloadContext 快照。
//
// 语义提醒：这里存的是“这次分析看到了什么”的历史证据，
// 不是新的安全真值来源，也不是第二套数据库真相（03 §6）。
type WorkloadContextRepo struct {
	db *sql.DB
}

// Save 写入一次分析的上下文快照。
//
// 同一个 analysis_run_id 只允许写入一次：上下文是历史事实，
// 重复写入会掩盖“这次分析到底看到了什么”。
func (r *WorkloadContextRepo) Save(ctx context.Context, analysisRunID string, workloadContext workloadcontext.WorkloadContext) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if r == nil || r.db == nil {
		return errors.New("sqlite: workload context repository is not open")
	}
	if err := requireNonEmpty("analysis_run_id", analysisRunID); err != nil {
		return err
	}

	doc, err := json.Marshal(workloadContext)
	if err != nil {
		return fmt.Errorf("sqlite: encode workload context: %w", err)
	}

	_, err = r.db.ExecContext(ctx, `
		INSERT INTO workload_contexts (
			analysis_run_id, cluster, namespace, workload_kind, workload_name, workload_key,
			workload_uid, generation, resource_version,
			pod_count, digest_count, unresolved_pod_count, unresolved_container_count,
			collected_at, doc, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		analysisRunID,
		workloadContext.Ref.Cluster,
		workloadContext.Ref.Namespace,
		workloadContext.Ref.Kind,
		workloadContext.Ref.Name,
		workloadContext.Ref.LogicalKey(),
		workloadContext.Ref.UID,
		workloadContext.Generation,
		workloadContext.ResourceVersion,
		len(workloadContext.Pods),
		len(workloadContext.ResolvedDigests.Digests),
		workloadContext.UnresolvedPodCount,
		workloadContext.ResolvedDigests.UnresolvedCount,
		formatTime(workloadContext.CollectedAt),
		string(doc),
		formatTime(nowUTC()),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: workload context for run %s", storage.ErrAlreadyExists, analysisRunID)
		}
		if isForeignKeyViolation(err) {
			return fmt.Errorf("%w: workload context references analysis run %s which does not exist",
				storage.ErrInvalidArgument, analysisRunID)
		}
		return fmt.Errorf("sqlite: insert workload context: %w", err)
	}
	return nil
}

// GetByAnalysisRun 返回某次分析的上下文快照。
func (r *WorkloadContextRepo) GetByAnalysisRun(ctx context.Context, analysisRunID string) (workloadcontext.WorkloadContext, error) {
	if err := requireContext(ctx); err != nil {
		return workloadcontext.WorkloadContext{}, err
	}
	if r == nil || r.db == nil {
		return workloadcontext.WorkloadContext{}, errors.New("sqlite: workload context repository is not open")
	}
	if err := requireNonEmpty("analysis_run_id", analysisRunID); err != nil {
		return workloadcontext.WorkloadContext{}, err
	}

	var doc string
	err := r.db.QueryRowContext(ctx,
		`SELECT doc FROM workload_contexts WHERE analysis_run_id = ?`, analysisRunID).Scan(&doc)
	if err != nil {
		return workloadcontext.WorkloadContext{}, wrapNotFound(err, "workload context for run "+analysisRunID)
	}
	return decodeWorkloadContext(doc)
}

// GetLatestByWorkload 返回某个 Workload 最近一次上下文快照。
func (r *WorkloadContextRepo) GetLatestByWorkload(ctx context.Context, ref domain.WorkloadRef) (workloadcontext.WorkloadContext, error) {
	if err := requireContext(ctx); err != nil {
		return workloadcontext.WorkloadContext{}, err
	}
	if r == nil || r.db == nil {
		return workloadcontext.WorkloadContext{}, errors.New("sqlite: workload context repository is not open")
	}
	if ref.IsZero() {
		return workloadcontext.WorkloadContext{}, fmt.Errorf("%w: workload ref must not be empty", storage.ErrInvalidArgument)
	}

	var doc string
	err := r.db.QueryRowContext(ctx, `
		SELECT wc.doc FROM workload_contexts wc
		WHERE wc.workload_key = ? AND (? = '' OR wc.workload_uid = ?)
		ORDER BY wc.collected_at DESC, wc.analysis_run_id DESC
		LIMIT 1`, ref.LogicalKey(), ref.UID, ref.UID).Scan(&doc)
	if err != nil {
		return workloadcontext.WorkloadContext{}, wrapNotFound(err, "workload context for "+ref.LogicalKey())
	}
	return decodeWorkloadContext(doc)
}

// decodeWorkloadContext 解析存储的 JSON 文档。
func decodeWorkloadContext(doc string) (workloadcontext.WorkloadContext, error) {
	var workloadContext workloadcontext.WorkloadContext
	if err := json.Unmarshal([]byte(doc), &workloadContext); err != nil {
		return workloadcontext.WorkloadContext{}, fmt.Errorf("sqlite: decode workload context: %w", err)
	}
	return workloadContext, nil
}

// WorkloadProfileRepo 持久化 WorkloadSecurityProfile Skeleton。
type WorkloadProfileRepo struct {
	db *sql.DB
}

// Save 写入一份 Profile 版本。
func (r *WorkloadProfileRepo) Save(ctx context.Context, analysisRunID string, profile analysis.ProfileSkeleton) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if r == nil || r.db == nil {
		return errors.New("sqlite: workload profile repository is not open")
	}
	if err := requireNonEmpty("analysis_run_id", analysisRunID); err != nil {
		return err
	}

	doc, err := json.Marshal(profile)
	if err != nil {
		return fmt.Errorf("sqlite: encode workload profile: %w", err)
	}

	ref := profile.Profile.WorkloadRef
	notAnalyzed := countNotAnalyzed(profile.StageAnalysis)

	_, err = r.db.ExecContext(ctx, `
		INSERT INTO workload_profiles (
			analysis_run_id, schema_version, cluster, namespace, workload_kind, workload_name, workload_key,
			run_status, freshness,
			unified_risk_level, decision_state, not_analyzed_stage_count,
			completed_at, doc, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		analysisRunID,
		profile.SchemaVersion,
		ref.Cluster,
		ref.Namespace,
		ref.Kind,
		ref.Name,
		ref.LogicalKey(),
		string(profile.RunStatus),
		string(profile.Profile.Freshness),
		// 可空风险字段：nil → SQL NULL，表示“尚无风险结论”。
		// 绝不能写成空字符串冒充枚举值，也不能写成 LOW。
		nullRiskLevel(profile.Profile.UnifiedRiskLevel),
		nullDecisionState(profile.Profile.DecisionState),
		notAnalyzed,
		formatTimePtr(profile.CompletedAt),
		string(doc),
		formatTime(nowUTC()),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: workload profile for run %s", storage.ErrAlreadyExists, analysisRunID)
		}
		if isForeignKeyViolation(err) {
			return fmt.Errorf("%w: workload profile references analysis run %s which does not exist",
				storage.ErrInvalidArgument, analysisRunID)
		}
		return fmt.Errorf("sqlite: insert workload profile: %w", err)
	}
	return nil
}

// GetByAnalysisRun 返回某次分析的 Profile。
func (r *WorkloadProfileRepo) GetByAnalysisRun(ctx context.Context, analysisRunID string) (analysis.ProfileSkeleton, error) {
	if err := requireContext(ctx); err != nil {
		return analysis.ProfileSkeleton{}, err
	}
	if r == nil || r.db == nil {
		return analysis.ProfileSkeleton{}, errors.New("sqlite: workload profile repository is not open")
	}
	if err := requireNonEmpty("analysis_run_id", analysisRunID); err != nil {
		return analysis.ProfileSkeleton{}, err
	}

	var doc string
	err := r.db.QueryRowContext(ctx,
		`SELECT doc FROM workload_profiles WHERE analysis_run_id = ?`, analysisRunID).Scan(&doc)
	if err != nil {
		return analysis.ProfileSkeleton{}, wrapNotFound(err, "workload profile for run "+analysisRunID)
	}
	return decodeProfile(doc)
}

// GetLatestByWorkload 返回某个 Workload 最新的一份 Profile。
func (r *WorkloadProfileRepo) GetLatestByWorkload(ctx context.Context, ref domain.WorkloadRef) (analysis.ProfileSkeleton, error) {
	if err := requireContext(ctx); err != nil {
		return analysis.ProfileSkeleton{}, err
	}
	if r == nil || r.db == nil {
		return analysis.ProfileSkeleton{}, errors.New("sqlite: workload profile repository is not open")
	}
	if ref.IsZero() {
		return analysis.ProfileSkeleton{}, fmt.Errorf("%w: workload ref must not be empty", storage.ErrInvalidArgument)
	}

	var doc string
	err := r.db.QueryRowContext(ctx, `
	SELECT p.doc FROM workload_profiles p
	JOIN analysis_runs r ON r.analysis_run_id = p.analysis_run_id
	LEFT JOIN analysis_bases b ON b.analysis_run_id = r.analysis_run_id
	WHERE p.workload_key = ? AND r.cluster = ? AND r.namespace = ? AND r.workload_kind = ? AND r.workload_name = ?
	AND (? = '' OR ((r.workload_uid = ? AND (b.analysis_run_id IS NULL OR b.workload_uid = '' OR b.workload_uid = ?))
		OR (r.workload_uid = '' AND b.workload_uid = ?)))
	ORDER BY p.created_at DESC, p.analysis_run_id DESC
	LIMIT 1`, ref.LogicalKey(), ref.Cluster, ref.Namespace, ref.Kind, ref.Name, ref.UID, ref.UID, ref.UID, ref.UID).Scan(&doc)
	if err != nil {
		return analysis.ProfileSkeleton{}, wrapNotFound(err, "workload profile for "+ref.LogicalKey())
	}
	return decodeProfile(doc)
}

// decodeProfile 解析存储的 JSON 文档。
func decodeProfile(doc string) (analysis.ProfileSkeleton, error) {
	var profile analysis.ProfileSkeleton
	if err := json.Unmarshal([]byte(doc), &profile); err != nil {
		return analysis.ProfileSkeleton{}, fmt.Errorf("sqlite: decode workload profile: %w", err)
	}
	return profile, nil
}

// countNotAnalyzed 统计尚未分析的阶段数量，用于索引与快速筛选。
func countNotAnalyzed(stages []analysis.StageAnalysis) int {
	count := 0
	for i := range stages {
		if stages[i].State == analysis.StageAnalysisNotAnalyzed {
			count++
		}
	}
	return count
}

// nullRiskLevel 把可空风险等级映射为 SQL 值。
//
// nil → NULL，表示"尚无风险结论"。绝不退化成空字符串或 LOW。
func nullRiskLevel(level *domain.RiskLevel) any {
	if level == nil {
		return nil
	}
	return string(*level)
}

// nullDecisionState 把可空决策状态映射为 SQL 值。
func nullDecisionState(state *domain.DecisionState) any {
	if state == nil {
		return nil
	}
	return string(*state)
}
