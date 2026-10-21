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
	{
		Version: 8,
		Name:    "q4_runtime_event_imports",
		Statements: []string{
			`CREATE TABLE IF NOT EXISTS q4_runtime_imports (
				import_key           TEXT NOT NULL PRIMARY KEY,
				source               TEXT NOT NULL,
				source_file_sha256   TEXT NOT NULL,
				imported_at          TEXT NOT NULL,
				observed_event_count INTEGER NOT NULL,
				new_event_count      INTEGER NOT NULL DEFAULT 0,
				raw_ref              TEXT NOT NULL,
				doc                  TEXT NOT NULL,
				UNIQUE (source, source_file_sha256)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_q4_runtime_imports_time
				ON q4_runtime_imports (imported_at DESC, source)`,
			`CREATE TABLE IF NOT EXISTS q4_runtime_events (
				source          TEXT NOT NULL,
				event_key       TEXT NOT NULL,
				observed_at     TEXT NOT NULL,
				ingested_at     TEXT NOT NULL,
				cluster         TEXT NOT NULL DEFAULT '',
				namespace       TEXT NOT NULL DEFAULT '',
				workload_key    TEXT NOT NULL DEFAULT '',
				pod_uid         TEXT NOT NULL DEFAULT '',
				assignment      TEXT NOT NULL,
				evidence_id     TEXT,
				doc             TEXT NOT NULL,
				PRIMARY KEY (source, event_key),
				FOREIGN KEY (evidence_id) REFERENCES evidence (evidence_id)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_q4_runtime_events_workload_time
				ON q4_runtime_events (workload_key, observed_at DESC, ingested_at DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_q4_runtime_events_unresolved_time
				ON q4_runtime_events (assignment, observed_at DESC, ingested_at DESC)`,
			`CREATE TABLE IF NOT EXISTS q4_runtime_import_events (
				import_key  TEXT NOT NULL,
				source      TEXT NOT NULL,
				event_key   TEXT NOT NULL,
				PRIMARY KEY (import_key, source, event_key),
				FOREIGN KEY (import_key) REFERENCES q4_runtime_imports (import_key) ON DELETE CASCADE,
				FOREIGN KEY (source, event_key) REFERENCES q4_runtime_events (source, event_key) ON DELETE CASCADE
			)`,
		},
	},
	{
		Version: 9,
		Name:    "q4_runtime_incident_correlation",
		Statements: []string{
			`CREATE TABLE IF NOT EXISTS q4_incident_analyses (
				analysis_run_id TEXT NOT NULL PRIMARY KEY,
				workload_key TEXT NOT NULL,
				workload_uid TEXT NOT NULL,
				analysis_window_start TEXT NOT NULL,
				analysis_window_end TEXT NOT NULL,
				input_hash TEXT NOT NULL,
				created_at TEXT NOT NULL,
				doc TEXT NOT NULL,
				FOREIGN KEY (analysis_run_id) REFERENCES analysis_runs (analysis_run_id) ON DELETE CASCADE
			)`,
			`CREATE INDEX IF NOT EXISTS idx_q4_incident_analyses_workload
				ON q4_incident_analyses (workload_key, analysis_window_end DESC)`,
			`CREATE TABLE IF NOT EXISTS q4_runtime_incidents (
				incident_id TEXT NOT NULL PRIMARY KEY,
				incident_key TEXT NOT NULL UNIQUE,
				first_analysis_run_id TEXT NOT NULL,
				workload_key TEXT NOT NULL,
				workload_uid TEXT NOT NULL,
				pod_uid TEXT NOT NULL,
				start_at TEXT NOT NULL,
				end_at TEXT NOT NULL,
				doc TEXT NOT NULL,
				FOREIGN KEY (first_analysis_run_id) REFERENCES analysis_runs (analysis_run_id) ON DELETE RESTRICT
			)`,
			`CREATE INDEX IF NOT EXISTS idx_q4_runtime_incidents_workload_time
				ON q4_runtime_incidents (workload_key, start_at DESC)`,
			`CREATE TABLE IF NOT EXISTS q4_incident_analysis_links (
				analysis_run_id TEXT NOT NULL,
				incident_id TEXT NOT NULL,
				doc TEXT NOT NULL,
				PRIMARY KEY (analysis_run_id, incident_id),
				FOREIGN KEY (analysis_run_id) REFERENCES q4_incident_analyses (analysis_run_id) ON DELETE CASCADE,
				FOREIGN KEY (incident_id) REFERENCES q4_runtime_incidents (incident_id) ON DELETE CASCADE
			)`,
			`CREATE TABLE IF NOT EXISTS q4_incident_events (
				source TEXT NOT NULL,
				event_key TEXT NOT NULL,
				incident_id TEXT NOT NULL,
				evidence_id TEXT NOT NULL,
				PRIMARY KEY (source, event_key),
				FOREIGN KEY (incident_id) REFERENCES q4_runtime_incidents (incident_id) ON DELETE CASCADE,
				FOREIGN KEY (source, event_key) REFERENCES q4_runtime_events (source, event_key) ON DELETE CASCADE,
				FOREIGN KEY (evidence_id) REFERENCES evidence (evidence_id)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_q4_incident_events_evidence
				ON q4_incident_events (evidence_id)`,
		},
	},
	{
		Version: 10,
		Name:    "q4_runtime_attribution_audit",
		Statements: []string{
			`CREATE TABLE IF NOT EXISTS q4_runtime_attribution_attempts (
				attempt_id          INTEGER PRIMARY KEY AUTOINCREMENT,
				source              TEXT NOT NULL,
				event_key           TEXT NOT NULL,
				attempted_at         TEXT NOT NULL,
				cluster             TEXT NOT NULL DEFAULT '',
				namespace           TEXT NOT NULL DEFAULT '',
				pod_uid             TEXT NOT NULL DEFAULT '',
				previous_assignment TEXT NOT NULL,
				assignment          TEXT NOT NULL,
				resolution          TEXT NOT NULL DEFAULT '',
				diagnostic_codes    TEXT NOT NULL DEFAULT '[]',
				workload_key        TEXT NOT NULL DEFAULT '',
				workload_uid        TEXT NOT NULL DEFAULT '',
				FOREIGN KEY (source, event_key) REFERENCES q4_runtime_events (source, event_key) ON DELETE CASCADE
			)`,
			`CREATE INDEX IF NOT EXISTS idx_q4_runtime_attribution_event_time
				ON q4_runtime_attribution_attempts (source, event_key, attempted_at, attempt_id)`,
		},
	},
	{
		Version: 11,
		Name:    "q5_risk_decision_per_analysis_run",
		Statements: []string{
			`CREATE TABLE IF NOT EXISTS risk_decisions (
				risk_decision_id TEXT NOT NULL PRIMARY KEY,
				analysis_run_id  TEXT NOT NULL UNIQUE,
				workload_key     TEXT NOT NULL,
				workload_uid     TEXT NOT NULL,
				engine_version   TEXT NOT NULL,
				policy_version   TEXT NOT NULL,
				calibration_version TEXT NOT NULL,
				created_at       TEXT NOT NULL,
				doc              TEXT NOT NULL,
				FOREIGN KEY (analysis_run_id) REFERENCES analysis_runs (analysis_run_id) ON DELETE RESTRICT
			)`,
			`CREATE INDEX IF NOT EXISTS idx_risk_decisions_workload
				ON risk_decisions (workload_key, created_at DESC)`,
		},
	},
	{
		Version: 12,
		Name:    "readonly_agent_audit",
		Statements: []string{
			`CREATE TABLE IF NOT EXISTS agent_runs (
				request_id          TEXT NOT NULL PRIMARY KEY,
				analysis_run_id     TEXT NOT NULL,
				workload_key        TEXT NOT NULL,
				workload_uid        TEXT NOT NULL,
				task                TEXT NOT NULL,
				input_fingerprint   TEXT NOT NULL,
				provider            TEXT NOT NULL,
				model               TEXT NOT NULL,
				policy_version      TEXT NOT NULL,
				status              TEXT NOT NULL,
				created_at          TEXT NOT NULL,
				doc                 TEXT NOT NULL,
				FOREIGN KEY (analysis_run_id) REFERENCES analysis_runs (analysis_run_id) ON DELETE RESTRICT
			)`,
			`CREATE INDEX IF NOT EXISTS idx_agent_runs_analysis_time
				ON agent_runs (analysis_run_id, created_at DESC)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_runs_success_idempotency
				ON agent_runs (analysis_run_id, input_fingerprint, provider, model, policy_version)
				WHERE status = 'SUCCEEDED'`,
		},
	},
	{
		Version: 13,
		Name:    "response_actions_policy_gateway",
		Statements: []string{
			`CREATE TABLE IF NOT EXISTS response_actions (
				action_id TEXT NOT NULL PRIMARY KEY, action_type TEXT NOT NULL, risk_class TEXT NOT NULL,
				action_state TEXT NOT NULL, target_key TEXT NOT NULL, policy_version TEXT NOT NULL,
				doc TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS response_action_audit (
				audit_id INTEGER PRIMARY KEY AUTOINCREMENT, action_id TEXT NOT NULL, event TEXT NOT NULL,
				operator_id TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '', at TEXT NOT NULL,
				doc TEXT NOT NULL, FOREIGN KEY(action_id) REFERENCES response_actions(action_id) ON DELETE CASCADE
			)`,
			`CREATE INDEX IF NOT EXISTS idx_response_action_audit_action ON response_action_audit(action_id, audit_id)`,
		},
	},
	{
		Version: 14,
		Name:    "q3_hubble_flow_evidence_once_per_analysis_run",
		Statements: []string{
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_q3_hubble_analysis_run
				ON evidence (analysis_run_id)
				WHERE source = 'HUBBLE' AND analysis_run_id IS NOT NULL`,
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
