package sqlite

import (
	"context"
	"fmt"
)

// migration is one ordered, immutable schema step.
type migration struct {
	// Version is the schema version this step brings the database to.
	Version int
	// Name is a short human label recorded in schema_migrations.
	Name string
	// Statements are executed in order inside a single transaction.
	Statements []string
}

// migrations is the ordered schema history.
//
// Rules:
//
//   - never edit an applied migration; append a new one;
//   - a migration must be safe to run on an empty database;
//   - table and column names mirror the canonical JSON field names so that the
//     database stays readable during a competition demo.
var migrations = []migration{
	{
		Version: 1,
		Name:    "canonical_metadata_baseline",
		Statements: []string{
			// ---------------------------------------------------------------
			// AnalysisRun (03 §4) + AnalysisBasis (03 §5)
			// ---------------------------------------------------------------
			`CREATE TABLE IF NOT EXISTS analysis_runs (
				analysis_run_id          TEXT    NOT NULL PRIMARY KEY,
				schema_version           TEXT    NOT NULL,
				run_type                 TEXT    NOT NULL,
				cluster                  TEXT    NOT NULL,
				namespace                TEXT    NOT NULL,
				workload_kind            TEXT    NOT NULL,
				workload_name            TEXT    NOT NULL,
				workload_key             TEXT    NOT NULL,
				workload_uid             TEXT    NOT NULL DEFAULT '',
				status                   TEXT    NOT NULL,
				requested_by             TEXT    NOT NULL DEFAULT '',
				started_at               TEXT    NOT NULL,
				completed_at             TEXT,
				error_summary            TEXT    NOT NULL DEFAULT '',
				doc                      TEXT    NOT NULL,
				created_at               TEXT    NOT NULL
			)`,

			`CREATE INDEX IF NOT EXISTS idx_analysis_runs_workload
				ON analysis_runs (workload_key, started_at DESC)`,

			`CREATE INDEX IF NOT EXISTS idx_analysis_runs_status
				ON analysis_runs (status, started_at ASC)`,

			// AnalysisBasis is one-to-one with AnalysisRun, so the run ID doubles
			// as the primary key and the FK enforces the relationship.
			`CREATE TABLE IF NOT EXISTS analysis_bases (
				analysis_run_id          TEXT    NOT NULL PRIMARY KEY,
				workload_uid             TEXT    NOT NULL DEFAULT '',
				workload_generation      INTEGER NOT NULL DEFAULT 0,
				workload_resource_version TEXT   NOT NULL DEFAULT '',
				image_digest_count       INTEGER NOT NULL DEFAULT 0,
				collected_at             TEXT    NOT NULL,
				doc                      TEXT    NOT NULL,
				FOREIGN KEY (analysis_run_id) REFERENCES analysis_runs (analysis_run_id) ON DELETE CASCADE
			)`,

			// ---------------------------------------------------------------
			// Evidence metadata (01 §4). Raw bytes live in the evidence store.
			// ---------------------------------------------------------------
			`CREATE TABLE IF NOT EXISTS evidence (
				evidence_id              TEXT    NOT NULL PRIMARY KEY,
				schema_version           TEXT    NOT NULL,
				source                   TEXT    NOT NULL,
				evidence_type            TEXT    NOT NULL,
				subject_kind             TEXT    NOT NULL,
				cluster                  TEXT    NOT NULL DEFAULT '',
				namespace                TEXT    NOT NULL DEFAULT '',
				workload_kind            TEXT    NOT NULL DEFAULT '',
				workload_name            TEXT    NOT NULL DEFAULT '',
				workload_key             TEXT    NOT NULL DEFAULT '',
				image_digest             TEXT    NOT NULL DEFAULT '',
				assertion_level          TEXT    NOT NULL,
				sensitive                INTEGER NOT NULL DEFAULT 0,
				redacted                 INTEGER NOT NULL DEFAULT 0,
				raw_ref                  TEXT    NOT NULL DEFAULT '',
				observed_at              TEXT,
				collected_at             TEXT    NOT NULL,
				producer                 TEXT    NOT NULL DEFAULT '',
				producer_version         TEXT    NOT NULL DEFAULT '',
				analysis_run_id          TEXT,
				doc                      TEXT    NOT NULL,
				FOREIGN KEY (analysis_run_id) REFERENCES analysis_runs (analysis_run_id) ON DELETE CASCADE
			)`,

			`CREATE INDEX IF NOT EXISTS idx_evidence_workload
				ON evidence (workload_key, collected_at DESC)`,

			`CREATE INDEX IF NOT EXISTS idx_evidence_analysis_run
				ON evidence (analysis_run_id)`,

			`CREATE INDEX IF NOT EXISTS idx_evidence_image_digest
				ON evidence (image_digest)`,

			// ---------------------------------------------------------------
			// Finding (01 §5)
			// ---------------------------------------------------------------
			`CREATE TABLE IF NOT EXISTS findings (
				finding_id               TEXT    NOT NULL PRIMARY KEY,
				schema_version           TEXT    NOT NULL,
				stage                    TEXT    NOT NULL,
				scope                    TEXT    NOT NULL,
				subject_kind             TEXT    NOT NULL,
				cluster                  TEXT    NOT NULL DEFAULT '',
				namespace                TEXT    NOT NULL DEFAULT '',
				workload_kind            TEXT    NOT NULL DEFAULT '',
				workload_name            TEXT    NOT NULL DEFAULT '',
				workload_key             TEXT    NOT NULL DEFAULT '',
				image_digest             TEXT    NOT NULL DEFAULT '',
				rule_id                  TEXT    NOT NULL,
				source_rule_id           TEXT    NOT NULL DEFAULT '',
				canonical_key            TEXT    NOT NULL,
				category                 TEXT    NOT NULL DEFAULT '',
				severity                 TEXT    NOT NULL,
				effect_state             TEXT    NOT NULL,
				assertion_level          TEXT    NOT NULL,
				confidence               TEXT    NOT NULL,
				fixable                  INTEGER NOT NULL DEFAULT 0,
				first_seen_at            TEXT,
				last_seen_at             TEXT,
				producer                 TEXT    NOT NULL DEFAULT '',
				producer_version         TEXT    NOT NULL DEFAULT '',
				analysis_run_id          TEXT,
				doc                      TEXT    NOT NULL,
				created_at               TEXT    NOT NULL,
				FOREIGN KEY (analysis_run_id) REFERENCES analysis_runs (analysis_run_id) ON DELETE CASCADE
			)`,

			`CREATE INDEX IF NOT EXISTS idx_findings_workload
				ON findings (workload_key, created_at DESC)`,

			`CREATE INDEX IF NOT EXISTS idx_findings_analysis_run
				ON findings (analysis_run_id)`,

			// The semantic de-duplication lookup (01 §5.3, 02 §14).
			`CREATE INDEX IF NOT EXISTS idx_findings_canonical_key
				ON findings (canonical_key)`,

			`CREATE INDEX IF NOT EXISTS idx_findings_stage
				ON findings (stage, severity)`,
		},
	},
	{
		Version: 2,
		Name:    "workload_context_and_profile_skeleton",
		Statements: []string{
			// ---------------------------------------------------------------
			// WorkloadContext 快照（03 §6, 05 §11）
			//
			// 每条记录都是一次 AnalysisRun 观察到的上下文快照。
			// 它不是第二套真值来源：只是“这次分析看到了什么”的证据，
			// 供 Profile 重建与答辩时回溯。
			// ---------------------------------------------------------------
			`CREATE TABLE IF NOT EXISTS workload_contexts (
				analysis_run_id          TEXT    NOT NULL PRIMARY KEY,
				cluster                  TEXT    NOT NULL,
				namespace                TEXT    NOT NULL,
				workload_kind            TEXT    NOT NULL,
				workload_name            TEXT    NOT NULL,
				workload_key             TEXT    NOT NULL,
				workload_uid             TEXT    NOT NULL DEFAULT '',
				generation               INTEGER NOT NULL DEFAULT 0,
				resource_version         TEXT    NOT NULL DEFAULT '',
				pod_count                INTEGER NOT NULL DEFAULT 0,
				digest_count             INTEGER NOT NULL DEFAULT 0,
				unresolved_pod_count     INTEGER NOT NULL DEFAULT 0,
				unresolved_container_count INTEGER NOT NULL DEFAULT 0,
				collected_at             TEXT    NOT NULL,
				doc                      TEXT    NOT NULL,
				created_at               TEXT    NOT NULL,
				FOREIGN KEY (analysis_run_id) REFERENCES analysis_runs (analysis_run_id) ON DELETE CASCADE
			)`,

			`CREATE INDEX IF NOT EXISTS idx_workload_contexts_workload
				ON workload_contexts (workload_key, collected_at DESC)`,

			// ---------------------------------------------------------------
			// WorkloadSecurityProfile Skeleton（01 §12）
			//
			// Profile 是派生读模型，不是新的真值存储。这里按 analysis_run_id
			// 保存每个运行版本，从而保留 Before/After 对比所需的版本序列；
			// “当前 Profile”由最新一条成功记录决定，而不是覆盖写。
			// ---------------------------------------------------------------
			`CREATE TABLE IF NOT EXISTS workload_profiles (
				analysis_run_id          TEXT    NOT NULL PRIMARY KEY,
				schema_version           TEXT    NOT NULL,
				cluster                  TEXT    NOT NULL,
				namespace                TEXT    NOT NULL,
				workload_kind            TEXT    NOT NULL,
				workload_name            TEXT    NOT NULL,
				workload_key             TEXT    NOT NULL,
				analysis_state           TEXT    NOT NULL,
				run_status               TEXT    NOT NULL,
				freshness                TEXT    NOT NULL,
				unified_risk_level       TEXT    NOT NULL DEFAULT '',
				decision_state           TEXT    NOT NULL DEFAULT '',
				not_analyzed_stage_count INTEGER NOT NULL DEFAULT 0,
				completed_at             TEXT,
				doc                      TEXT    NOT NULL,
				created_at               TEXT    NOT NULL,
				FOREIGN KEY (analysis_run_id) REFERENCES analysis_runs (analysis_run_id) ON DELETE CASCADE
			)`,

			`CREATE INDEX IF NOT EXISTS idx_workload_profiles_workload
				ON workload_profiles (workload_key, created_at DESC)`,
		},
	},
	{
		Version: 3,
		Name:    "nullable_risk_fields_and_single_run_status",
		Statements: []string{
			// ---------------------------------------------------------------
			// 架构修正（TASK-M1-003）：
			//
			// 1. 运行状态只保留一份真相：canonical run_status。
			//    删除平行的 analysis_state 列与 JSON 字段。
			// 2. 未分析的风险字段改用 NULL 表达"尚无结论"，
			//    不再使用空字符串冒充枚举值。
			//
			// SQLite 不支持直接 DROP COLUMN 到旧版本兼容的程度，
			// 因此按官方推荐的"建新表 → 搬数据 → 换名"流程执行。
			// ---------------------------------------------------------------
			`CREATE TABLE workload_profiles_v3 (
				analysis_run_id          TEXT    NOT NULL PRIMARY KEY,
				schema_version           TEXT    NOT NULL,
				cluster                  TEXT    NOT NULL,
				namespace                TEXT    NOT NULL,
				workload_kind            TEXT    NOT NULL,
				workload_name            TEXT    NOT NULL,
				workload_key             TEXT    NOT NULL,
				run_status               TEXT    NOT NULL,
				freshness                TEXT    NOT NULL,
				unified_risk_level       TEXT,
				decision_state           TEXT,
				not_analyzed_stage_count INTEGER NOT NULL DEFAULT 0,
				completed_at             TEXT,
				doc                      TEXT    NOT NULL,
				created_at               TEXT    NOT NULL,
				FOREIGN KEY (analysis_run_id) REFERENCES analysis_runs (analysis_run_id) ON DELETE CASCADE
			)`,

			// 搬数据：
			//   analysis_state 直接丢弃（它只是 run_status 的派生展示值）；
			//   空字符串统一转成 NULL，避免"空字符串 pseudo-enum"进入新表。
			`INSERT INTO workload_profiles_v3 (
				analysis_run_id, schema_version, cluster, namespace, workload_kind, workload_name, workload_key,
				run_status, freshness,
				unified_risk_level, decision_state, not_analyzed_stage_count,
				completed_at, doc, created_at
			)
			SELECT
				analysis_run_id, schema_version, cluster, namespace, workload_kind, workload_name, workload_key,
				run_status, freshness,
				NULLIF(unified_risk_level, ''), NULLIF(decision_state, ''),
				not_analyzed_stage_count,
				completed_at, doc, created_at
			FROM workload_profiles`,

			`DROP TABLE workload_profiles`,

			`ALTER TABLE workload_profiles_v3 RENAME TO workload_profiles`,

			`CREATE INDEX IF NOT EXISTS idx_workload_profiles_workload
				ON workload_profiles (workload_key, created_at DESC)`,
		},
	},
	{
		Version: 4,
		Name:    "q2_kubeguard_scan_result_once_per_analysis_run",
		Statements: []string{
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_q2_kubeguard_scan_run
				ON evidence (analysis_run_id)
				WHERE source = 'KUBEGUARD' AND evidence_type = 'SCAN_RESULT' AND analysis_run_id IS NOT NULL`,
		},
	},
	{
		Version: 5,
		Name:    "q1_trivy_scan_result_once_per_analysis_run",
		Statements: []string{
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_q1_trivy_scan_run
				ON evidence (analysis_run_id)
				WHERE source = 'TRIVY' AND evidence_type = 'SCAN_RESULT' AND analysis_run_id IS NOT NULL`,
		},
	},
	{
		Version: 6,
		Name:    "q3_rbac_analysis_once_per_analysis_run",
		Statements: []string{
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_q3_rbac_analysis_run
				ON evidence (analysis_run_id)
				WHERE source = 'RBAC_ANALYZER' AND analysis_run_id IS NOT NULL`,
		},
	},
	{
		Version: 7,
		Name:    "q3_network_analysis_once_per_analysis_run",
		Statements: []string{
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_q3_network_analysis_run
				ON evidence (analysis_run_id)
				WHERE source = 'NETWORK_ANALYZER' AND analysis_run_id IS NOT NULL`,
		},
	},
}

// SchemaVersion is the schema version this build expects after migration.
func SchemaVersion() int {
	if len(migrations) == 0 {
		return 0
	}
	return migrations[len(migrations)-1].Version
}

// Migrate applies every pending migration.
//
// It is idempotent and safe to call on every startup. Each migration runs in its
// own transaction, and the applied version is recorded in schema_migrations, so
// a crash mid-migration leaves the database at the last fully applied version.
func (s *Store) Migrate(ctx context.Context) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if s == nil || s.db == nil {
		return fmt.Errorf("sqlite: store is not open")
	}

	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER NOT NULL PRIMARY KEY,
		name       TEXT    NOT NULL,
		applied_at TEXT    NOT NULL
	)`); err != nil {
		return fmt.Errorf("sqlite: create schema_migrations: %w", err)
	}

	applied, err := s.appliedVersions(ctx)
	if err != nil {
		return err
	}

	for _, m := range migrations {
		if applied[m.Version] {
			continue
		}
		if err := s.applyMigration(ctx, m); err != nil {
			return err
		}
	}
	return nil
}

// appliedVersions returns the set of already-applied migration versions.
func (s *Store) appliedVersions(ctx context.Context) (map[int]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: read schema_migrations: %w", err)
	}
	defer func() { _ = rows.Close() }()

	applied := make(map[int]bool)
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			return nil, fmt.Errorf("sqlite: scan schema_migrations: %w", err)
		}
		applied[version] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: iterate schema_migrations: %w", err)
	}
	return applied, nil
}

// applyMigration runs one migration inside a transaction.
func (s *Store) applyMigration(ctx context.Context, m migration) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin migration %d: %w", m.Version, err)
	}
	defer func() { _ = tx.Rollback() }()

	for i, stmt := range m.Statements {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("sqlite: migration %d (%s) statement %d: %w", m.Version, m.Name, i+1, err)
		}
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
		m.Version, m.Name, formatTime(nowUTC()),
	); err != nil {
		return fmt.Errorf("sqlite: record migration %d: %w", m.Version, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit migration %d: %w", m.Version, err)
	}
	return nil
}
