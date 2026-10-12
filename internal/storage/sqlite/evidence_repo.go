package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// EvidenceRepo is the SQLite implementation of storage.EvidenceRepository.
//
// It stores canonical Evidence metadata only. Raw artifact bytes belong in the
// filesystem evidence store and are referenced by Evidence.RawRef; storing them
// here would fight the SQLite/filesystem split the architecture freezes
// (05 §28.1-28.2).
type EvidenceRepo struct {
	db *sql.DB
}

// Save inserts new Evidence metadata.
//
// Evidence is immutable: a repeated Save with the same ID is a conflict, not an
// update. If a fact needs revision, a new Evidence record is produced.
func (r *EvidenceRepo) Save(ctx context.Context, e domain.Evidence) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if r == nil || r.db == nil {
		return errors.New("sqlite: evidence repository is not open")
	}
	return insertEvidence(ctx, r.db, e)
}

type contextSQLExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// insertEvidence is shared by the single-row repository and the Q2 batch
// transaction so both paths apply identical validation and column mapping.
func insertEvidence(ctx context.Context, execer contextSQLExecer, e domain.Evidence) error {
	if err := requireNonEmpty("evidence_id", e.EvidenceID); err != nil {
		return err
	}
	if err := validateEvidenceEnums(e); err != nil {
		return err
	}

	doc, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("sqlite: encode evidence: %w", err)
	}

	loc := locationOf(e.SubjectRef)

	_, err = execer.ExecContext(ctx, `
		INSERT INTO evidence (
			evidence_id, schema_version, source, evidence_type,
			subject_kind, cluster, namespace, workload_kind, workload_name, workload_key, image_digest,
			assertion_level, sensitive, redacted, raw_ref,
			observed_at, collected_at, producer, producer_version, analysis_run_id, doc
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.EvidenceID,
		e.SchemaVersion,
		e.Source,
		e.EvidenceType,
		string(e.SubjectRef.Kind),
		loc.cluster,
		loc.namespace,
		loc.kind,
		loc.name,
		loc.workloadKey,
		loc.imageDigest,
		string(e.AssertionLevel),
		boolToInt(e.Sensitive),
		boolToInt(e.Redacted),
		e.RawRef,
		formatTimePtr(e.ObservedAt),
		formatTime(e.CollectedAt),
		e.Producer,
		e.ProducerVersion,
		nullText(e.AnalysisRunID),
		string(doc),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: evidence %s", storage.ErrAlreadyExists, e.EvidenceID)
		}
		if isForeignKeyViolation(err) {
			return fmt.Errorf("%w: evidence %s references analysis run %s which does not exist",
				storage.ErrInvalidArgument, e.EvidenceID, e.AnalysisRunID)
		}
		return fmt.Errorf("sqlite: insert evidence: %w", err)
	}
	return nil
}

// GetByID returns one Evidence record by ID.
func (r *EvidenceRepo) GetByID(ctx context.Context, evidenceID string) (domain.Evidence, error) {
	if err := requireContext(ctx); err != nil {
		return domain.Evidence{}, err
	}
	if r == nil || r.db == nil {
		return domain.Evidence{}, errors.New("sqlite: evidence repository is not open")
	}
	if err := requireNonEmpty("evidence_id", evidenceID); err != nil {
		return domain.Evidence{}, err
	}

	var doc string
	err := r.db.QueryRowContext(ctx,
		`SELECT doc FROM evidence WHERE evidence_id = ?`, evidenceID).Scan(&doc)
	if err != nil {
		return domain.Evidence{}, wrapNotFound(err, "evidence "+evidenceID)
	}

	var e domain.Evidence
	if err := json.Unmarshal([]byte(doc), &e); err != nil {
		return domain.Evidence{}, fmt.Errorf("sqlite: decode evidence: %w", err)
	}
	return e, nil
}

// ListByAnalysisRun returns evidence produced by an analysis run.
func (r *EvidenceRepo) ListByAnalysisRun(ctx context.Context, analysisRunID string) ([]domain.Evidence, error) {
	if err := requireContext(ctx); err != nil {
		return nil, err
	}
	if r == nil || r.db == nil {
		return nil, errors.New("sqlite: evidence repository is not open")
	}
	if err := requireNonEmpty("analysis_run_id", analysisRunID); err != nil {
		return nil, err
	}
	return r.query(ctx,
		`SELECT doc FROM evidence WHERE analysis_run_id = ? ORDER BY collected_at ASC, evidence_id ASC`,
		analysisRunID)
}

// ListByWorkload returns evidence whose subject is the workload, newest first.
func (r *EvidenceRepo) ListByWorkload(ctx context.Context, ref domain.WorkloadRef, limit int) ([]domain.Evidence, error) {
	if err := requireContext(ctx); err != nil {
		return nil, err
	}
	if r == nil || r.db == nil {
		return nil, errors.New("sqlite: evidence repository is not open")
	}
	if ref.IsZero() {
		return nil, fmt.Errorf("%w: workload ref must not be empty", storage.ErrInvalidArgument)
	}
	return r.query(ctx,
		`SELECT doc FROM evidence WHERE workload_key = ? ORDER BY collected_at DESC, evidence_id DESC LIMIT ?`,
		workloadKey(ref), normalizeLimit(limit))
}

// ListByIDs returns the requested evidence records, omitting missing IDs.
func (r *EvidenceRepo) ListByIDs(ctx context.Context, evidenceIDs []string) ([]domain.Evidence, error) {
	if err := requireContext(ctx); err != nil {
		return nil, err
	}
	if r == nil || r.db == nil {
		return nil, errors.New("sqlite: evidence repository is not open")
	}
	if len(evidenceIDs) == 0 {
		return nil, nil
	}
	if len(evidenceIDs) > 500 {
		return nil, fmt.Errorf("%w: at most 500 evidence IDs per lookup", storage.ErrInvalidArgument)
	}

	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(evidenceIDs)), ",")
	args := make([]any, 0, len(evidenceIDs))
	for _, id := range evidenceIDs {
		args = append(args, id)
	}

	return r.query(ctx,
		`SELECT doc FROM evidence WHERE evidence_id IN (`+placeholders+`) ORDER BY collected_at ASC, evidence_id ASC`,
		args...)
}

// query runs a doc-selecting query and decodes the results.
func (r *EvidenceRepo) query(ctx context.Context, stmt string, args ...any) ([]domain.Evidence, error) {
	rows, err := r.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: query evidence: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []domain.Evidence
	for rows.Next() {
		var doc string
		if err := rows.Scan(&doc); err != nil {
			return nil, fmt.Errorf("sqlite: scan evidence: %w", err)
		}
		var e domain.Evidence
		if err := json.Unmarshal([]byte(doc), &e); err != nil {
			return nil, fmt.Errorf("sqlite: decode evidence: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: iterate evidence: %w", err)
	}
	return out, nil
}

// validateEvidenceEnums rejects invalid enum values at the persistence boundary
// so a bad adapter cannot silently store a state the architecture forbids.
func validateEvidenceEnums(e domain.Evidence) error {
	if !e.AssertionLevel.IsValid() {
		return fmt.Errorf("%w: evidence %s assertion_level %q", storage.ErrInvalidArgument, e.EvidenceID, e.AssertionLevel)
	}
	switch e.SubjectRef.Kind {
	case domain.SubjectKindWorkload:
		if e.SubjectRef.Workload == nil {
			return fmt.Errorf("%w: evidence %s has WORKLOAD subject kind without workload ref",
				storage.ErrInvalidArgument, e.EvidenceID)
		}
	case domain.SubjectKindImage:
		if e.SubjectRef.Image == nil {
			return fmt.Errorf("%w: evidence %s has IMAGE subject kind without image ref",
				storage.ErrInvalidArgument, e.EvidenceID)
		}
	case domain.SubjectKindK8sResource:
		if e.SubjectRef.Resource == nil {
			return fmt.Errorf("%w: evidence %s has K8S_RESOURCE subject kind without resource ref",
				storage.ErrInvalidArgument, e.EvidenceID)
		}
	default:
		return fmt.Errorf("%w: evidence %s has unsupported subject kind %q",
			storage.ErrInvalidArgument, e.EvidenceID, e.SubjectRef.Kind)
	}
	return nil
}

// subjectLocation flattens the polymorphic subject into queryable columns.
type subjectLocation struct {
	cluster     string
	namespace   string
	kind        string
	name        string
	workloadKey string
	imageDigest string
}

// locationOf derives the indexed columns for a subject.
func locationOf(s domain.Subject) subjectLocation {
	var loc subjectLocation
	switch {
	case s.Workload != nil:
		loc.cluster = s.Workload.Cluster
		loc.namespace = s.Workload.Namespace
		loc.kind = s.Workload.Kind
		loc.name = s.Workload.Name
		loc.workloadKey = s.Workload.LogicalKey()
	case s.Image != nil:
		loc.imageDigest = s.Image.Digest
	case s.Resource != nil:
		loc.cluster = s.Resource.Cluster
		loc.namespace = s.Resource.Namespace
		loc.kind = s.Resource.Kind
		loc.name = s.Resource.Name
	}
	return loc
}

// boolToInt converts a bool to the 0/1 INTEGER SQLite stores.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
