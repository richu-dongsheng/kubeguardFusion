package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// FindingRepo is the SQLite implementation of storage.FindingRepository.
type FindingRepo struct {
	db *sql.DB
}

// Save inserts a new Finding.
func (r *FindingRepo) Save(ctx context.Context, f domain.Finding) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if r == nil || r.db == nil {
		return errors.New("sqlite: finding repository is not open")
	}
	return insertFinding(ctx, r.db, f)
}

// insertFinding is shared with the Q2 batch transaction to keep validation,
// canonical JSON and indexed columns consistent with the single-row port.
func insertFinding(ctx context.Context, execer contextSQLExecer, f domain.Finding) error {
	if err := requireNonEmpty("finding_id", f.FindingID); err != nil {
		return err
	}
	if err := validateFindingEnums(f); err != nil {
		return err
	}

	doc, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("sqlite: encode finding: %w", err)
	}

	loc := locationOf(f.SubjectRef)

	_, err = execer.ExecContext(ctx, `
		INSERT INTO findings (
			finding_id, schema_version, stage, scope,
			subject_kind, cluster, namespace, workload_kind, workload_name, workload_key, image_digest,
			rule_id, source_rule_id, canonical_key, category,
			severity, effect_state, assertion_level, confidence, fixable,
			first_seen_at, last_seen_at, producer, producer_version, analysis_run_id, doc, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.FindingID,
		f.SchemaVersion,
		string(f.Stage),
		string(f.Scope),
		string(f.SubjectRef.Kind),
		loc.cluster,
		loc.namespace,
		loc.kind,
		loc.name,
		loc.workloadKey,
		loc.imageDigest,
		f.RuleID,
		f.SourceRuleID,
		f.CanonicalKey,
		f.Category,
		string(f.Severity),
		string(f.EffectState),
		string(f.AssertionLevel),
		string(f.Confidence),
		boolToInt(f.Fixable),
		formatTimePtr(f.FirstSeenAt),
		formatTimePtr(f.LastSeenAt),
		f.Producer,
		f.ProducerVersion,
		nullText(f.AnalysisRunID),
		string(doc),
		formatTime(findingTimelineAnchor(f, nowUTC())),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: finding %s", storage.ErrAlreadyExists, f.FindingID)
		}
		if isForeignKeyViolation(err) {
			return fmt.Errorf("%w: finding %s references analysis run %s which does not exist",
				storage.ErrInvalidArgument, f.FindingID, f.AnalysisRunID)
		}
		return fmt.Errorf("sqlite: insert finding: %w", err)
	}
	return nil
}

// Update replaces an existing Finding.
//
// It exists for legitimate state transitions such as ACTIVE -> REMEDIATED after
// remediation verification, and for refreshing last_seen_at. It does not allow
// changing the finding's identity or its canonical_key, because that would
// silently re-point the semantic de-duplication key.
func (r *FindingRepo) Update(ctx context.Context, f domain.Finding) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if r == nil || r.db == nil {
		return errors.New("sqlite: finding repository is not open")
	}
	if err := requireNonEmpty("finding_id", f.FindingID); err != nil {
		return err
	}
	if err := validateFindingEnums(f); err != nil {
		return err
	}

	existing, err := r.GetByID(ctx, f.FindingID)
	if err != nil {
		return err
	}
	if existing.CanonicalKey != f.CanonicalKey {
		return fmt.Errorf("%w: finding %s canonical_key is immutable",
			storage.ErrConflict, f.FindingID)
	}

	doc, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("sqlite: encode finding: %w", err)
	}

	loc := locationOf(f.SubjectRef)

	res, err := r.db.ExecContext(ctx, `
		UPDATE findings SET
			schema_version = ?, stage = ?, scope = ?,
			subject_kind = ?, cluster = ?, namespace = ?, workload_kind = ?, workload_name = ?, workload_key = ?, image_digest = ?,
			rule_id = ?, source_rule_id = ?, canonical_key = ?, category = ?,
			severity = ?, effect_state = ?, assertion_level = ?, confidence = ?, fixable = ?,
			first_seen_at = ?, last_seen_at = ?, producer = ?, producer_version = ?, analysis_run_id = ?, doc = ?
		WHERE finding_id = ?`,
		f.SchemaVersion,
		string(f.Stage),
		string(f.Scope),
		string(f.SubjectRef.Kind),
		loc.cluster,
		loc.namespace,
		loc.kind,
		loc.name,
		loc.workloadKey,
		loc.imageDigest,
		f.RuleID,
		f.SourceRuleID,
		f.CanonicalKey,
		f.Category,
		string(f.Severity),
		string(f.EffectState),
		string(f.AssertionLevel),
		string(f.Confidence),
		boolToInt(f.Fixable),
		formatTimePtr(f.FirstSeenAt),
		formatTimePtr(f.LastSeenAt),
		f.Producer,
		f.ProducerVersion,
		nullText(f.AnalysisRunID),
		string(doc),
		f.FindingID,
	)
	if err != nil {
		return fmt.Errorf("sqlite: update finding: %w", err)
	}
	if affected, err := res.RowsAffected(); err == nil && affected == 0 {
		return fmt.Errorf("%w: finding %s", storage.ErrNotFound, f.FindingID)
	}
	return nil
}

// GetByID returns one Finding by ID.
func (r *FindingRepo) GetByID(ctx context.Context, findingID string) (domain.Finding, error) {
	if err := requireContext(ctx); err != nil {
		return domain.Finding{}, err
	}
	if r == nil || r.db == nil {
		return domain.Finding{}, errors.New("sqlite: finding repository is not open")
	}
	if err := requireNonEmpty("finding_id", findingID); err != nil {
		return domain.Finding{}, err
	}

	var doc string
	err := r.db.QueryRowContext(ctx,
		`SELECT doc FROM findings WHERE finding_id = ?`, findingID).Scan(&doc)
	if err != nil {
		return domain.Finding{}, wrapNotFound(err, "finding "+findingID)
	}

	var f domain.Finding
	if err := json.Unmarshal([]byte(doc), &f); err != nil {
		return domain.Finding{}, fmt.Errorf("sqlite: decode finding: %w", err)
	}
	return f, nil
}

// ListByWorkload returns findings for a workload, newest first.
func (r *FindingRepo) ListByWorkload(ctx context.Context, ref domain.WorkloadRef, limit int) ([]domain.Finding, error) {
	if err := requireContext(ctx); err != nil {
		return nil, err
	}
	if r == nil || r.db == nil {
		return nil, errors.New("sqlite: finding repository is not open")
	}
	if ref.IsZero() {
		return nil, fmt.Errorf("%w: workload ref must not be empty", storage.ErrInvalidArgument)
	}
	return r.query(ctx,
		`SELECT doc FROM findings WHERE workload_key = ? ORDER BY created_at DESC, finding_id DESC LIMIT ?`,
		workloadKey(ref), normalizeLimit(limit))
}

// ListByAnalysisRun returns findings produced by an analysis run.
func (r *FindingRepo) ListByAnalysisRun(ctx context.Context, analysisRunID string) ([]domain.Finding, error) {
	if err := requireContext(ctx); err != nil {
		return nil, err
	}
	if r == nil || r.db == nil {
		return nil, errors.New("sqlite: finding repository is not open")
	}
	if err := requireNonEmpty("analysis_run_id", analysisRunID); err != nil {
		return nil, err
	}
	return r.query(ctx,
		`SELECT doc FROM findings WHERE analysis_run_id = ? ORDER BY created_at ASC, finding_id ASC`,
		analysisRunID)
}

// ListByCanonicalKey returns findings sharing a semantic de-duplication key.
func (r *FindingRepo) ListByCanonicalKey(ctx context.Context, canonicalKey string, limit int) ([]domain.Finding, error) {
	if err := requireContext(ctx); err != nil {
		return nil, err
	}
	if r == nil || r.db == nil {
		return nil, errors.New("sqlite: finding repository is not open")
	}
	if err := requireNonEmpty("canonical_key", canonicalKey); err != nil {
		return nil, err
	}
	return r.query(ctx,
		`SELECT doc FROM findings WHERE canonical_key = ? ORDER BY created_at DESC, finding_id DESC LIMIT ?`,
		canonicalKey, normalizeLimit(limit))
}

// query runs a doc-selecting query and decodes the results.
func (r *FindingRepo) query(ctx context.Context, stmt string, args ...any) ([]domain.Finding, error) {
	rows, err := r.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: query findings: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []domain.Finding
	for rows.Next() {
		var doc string
		if err := rows.Scan(&doc); err != nil {
			return nil, fmt.Errorf("sqlite: scan finding: %w", err)
		}
		var f domain.Finding
		if err := json.Unmarshal([]byte(doc), &f); err != nil {
			return nil, fmt.Errorf("sqlite: decode finding: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: iterate findings: %w", err)
	}
	return out, nil
}

// validateFindingEnums rejects invalid enum values at the persistence boundary.
//
// This is a storage-level guard, not the platform's schema validation
// framework (TASK-M1-001 forbids building one). It exists so a buggy analyzer
// cannot persist a state the frozen contracts do not define.
func validateFindingEnums(f domain.Finding) error {
	switch {
	case !f.Stage.IsValid():
		return fmt.Errorf("%w: finding %s stage %q", storage.ErrInvalidArgument, f.FindingID, f.Stage)
	case !f.Scope.IsValid():
		return fmt.Errorf("%w: finding %s scope %q", storage.ErrInvalidArgument, f.FindingID, f.Scope)
	case !f.Severity.IsValid():
		return fmt.Errorf("%w: finding %s severity %q", storage.ErrInvalidArgument, f.FindingID, f.Severity)
	case !f.EffectState.IsValid():
		return fmt.Errorf("%w: finding %s effect_state %q", storage.ErrInvalidArgument, f.FindingID, f.EffectState)
	case !f.AssertionLevel.IsValid():
		return fmt.Errorf("%w: finding %s assertion_level %q", storage.ErrInvalidArgument, f.FindingID, f.AssertionLevel)
	case !f.Confidence.IsValid():
		return fmt.Errorf("%w: finding %s confidence %q", storage.ErrInvalidArgument, f.FindingID, f.Confidence)
	}
	return nil
}

// findingTimelineAnchor picks the timestamp used for the indexed created_at
// column.
//
// Finding has no created_at field in the frozen schema (01 §5.2): it carries
// first_seen_at / last_seen_at instead. The column therefore anchors on
// last_seen_at, then first_seen_at, and finally the insertion time, so ordering
// by "created_at" means "most recently observed first".
func findingTimelineAnchor(f domain.Finding, fallback time.Time) time.Time {
	if f.LastSeenAt != nil && !f.LastSeenAt.IsZero() {
		return f.LastSeenAt.UTC()
	}
	if f.FirstSeenAt != nil && !f.FirstSeenAt.IsZero() {
		return f.FirstSeenAt.UTC()
	}
	return fallback
}
