package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// AnalysisRunRepo is the SQLite implementation of storage.AnalysisRunRepository.
type AnalysisRunRepo struct {
	db *sql.DB
}

// Save inserts a new AnalysisRun and its AnalysisBasis.
//
// The run row and its basis are written in one transaction so a run can never
// exist without the basis it claims to have been computed from (03 §5).
func (r *AnalysisRunRepo) Save(ctx context.Context, run domain.AnalysisRun) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if r == nil || r.db == nil {
		return errors.New("sqlite: analysis run repository is not open")
	}
	if err := requireNonEmpty("analysis_run_id", run.AnalysisRunID); err != nil {
		return err
	}

	doc, err := json.Marshal(run)
	if err != nil {
		return fmt.Errorf("sqlite: encode analysis run: %w", err)
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin analysis run insert: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO analysis_runs (
			analysis_run_id, schema_version, run_type,
			cluster, namespace, workload_kind, workload_name, workload_key, workload_uid,
			status, requested_by, started_at, completed_at, error_summary, doc, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.AnalysisRunID,
		run.SchemaVersion,
		string(run.RunType),
		run.WorkloadRef.Cluster,
		run.WorkloadRef.Namespace,
		run.WorkloadRef.Kind,
		run.WorkloadRef.Name,
		workloadKey(run.WorkloadRef),
		run.WorkloadRef.UID,
		string(run.Status),
		run.RequestedBy,
		formatTime(run.StartedAt),
		formatTimePtr(run.CompletedAt),
		run.Error,
		string(doc),
		formatTime(run.StartedAt),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: analysis run %s", storage.ErrAlreadyExists, run.AnalysisRunID)
		}
		return fmt.Errorf("sqlite: insert analysis run: %w", err)
	}

	if run.InputBasis != nil {
		basisDoc, err := json.Marshal(run.InputBasis)
		if err != nil {
			return fmt.Errorf("sqlite: encode analysis basis: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO analysis_bases (
				analysis_run_id, workload_uid, workload_generation, workload_resource_version,
				image_digest_count, collected_at, doc
			) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			run.AnalysisRunID,
			run.InputBasis.WorkloadUID,
			run.InputBasis.WorkloadGeneration,
			run.InputBasis.WorkloadResourceVersion,
			len(run.InputBasis.ImageDigests),
			formatTime(run.InputBasis.CollectedAt),
			string(basisDoc),
		); err != nil {
			return fmt.Errorf("sqlite: insert analysis basis: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit analysis run: %w", err)
	}
	return nil
}

// ClaimPending atomically marks a queued run as RUNNING. Only the worker that
// changes the persisted PENDING row can execute it; duplicate deliveries are
// acknowledged without rescanning or rewriting Q2 evidence.
func (r *AnalysisRunRepo) ClaimPending(ctx context.Context, analysisRunID string) (domain.AnalysisRun, bool, error) {
	if err := requireContext(ctx); err != nil {
		return domain.AnalysisRun{}, false, err
	}
	if r == nil || r.db == nil {
		return domain.AnalysisRun{}, false, errors.New("sqlite: analysis run repository is not open")
	}
	if err := requireNonEmpty("analysis_run_id", analysisRunID); err != nil {
		return domain.AnalysisRun{}, false, err
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.AnalysisRun{}, false, fmt.Errorf("sqlite: begin analysis run claim: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Acquire the SQLite write reservation with a compare-and-set before reading
	// the JSON document. Competing claims then observe zero affected rows instead
	// of both reading a stale PENDING snapshot.
	res, err := tx.ExecContext(ctx, `
		UPDATE analysis_runs SET status = ?
		WHERE analysis_run_id = ? AND status = ?`,
		string(domain.RunStatusRunning), analysisRunID, string(domain.RunStatusPending))
	if err != nil {
		return domain.AnalysisRun{}, false, fmt.Errorf("sqlite: claim analysis run: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return domain.AnalysisRun{}, false, fmt.Errorf("sqlite: inspect analysis run claim: %w", err)
	}
	if affected != 1 {
		return domain.AnalysisRun{}, false, nil
	}

	var doc string
	if err := tx.QueryRowContext(ctx,
		`SELECT doc FROM analysis_runs WHERE analysis_run_id = ?`, analysisRunID).Scan(&doc); err != nil {
		return domain.AnalysisRun{}, false, fmt.Errorf("sqlite: read claimed analysis run: %w", err)
	}

	var run domain.AnalysisRun
	if err := json.Unmarshal([]byte(doc), &run); err != nil {
		return domain.AnalysisRun{}, false, fmt.Errorf("sqlite: decode pending analysis run: %w", err)
	}
	run.Status = domain.RunStatusRunning
	for i := range run.StageStatuses {
		if run.StageStatuses[i].Status == domain.StageStatusPending {
			run.StageStatuses[i].Status = domain.StageStatusRunning
		}
	}
	docBytes, err := json.Marshal(run)
	if err != nil {
		return domain.AnalysisRun{}, false, fmt.Errorf("sqlite: encode claimed analysis run: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE analysis_runs SET doc = ?
		WHERE analysis_run_id = ? AND status = ?`,
		string(docBytes), analysisRunID, string(domain.RunStatusRunning)); err != nil {
		return domain.AnalysisRun{}, false, fmt.Errorf("sqlite: update claimed analysis run document: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return domain.AnalysisRun{}, false, fmt.Errorf("sqlite: commit analysis run claim: %w", err)
	}
	return run, true, nil
}

// Update replaces an existing AnalysisRun and its basis.
//
// It is used for status transitions. A run that has already reached a terminal
// status (SUCCEEDED / PARTIAL / FAILED / INVALIDATED) may not return to RUNNING:
// that would let a completed run mint a second authoritative RiskDecision.
func (r *AnalysisRunRepo) Update(ctx context.Context, run domain.AnalysisRun) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if r == nil || r.db == nil {
		return errors.New("sqlite: analysis run repository is not open")
	}
	if err := requireNonEmpty("analysis_run_id", run.AnalysisRunID); err != nil {
		return err
	}

	existing, err := r.GetByID(ctx, run.AnalysisRunID)
	if err != nil {
		return err
	}
	if isTerminalRunStatus(existing.Status) && run.Status == domain.RunStatusRunning {
		return fmt.Errorf("%w: analysis run %s cannot return from %s to RUNNING",
			storage.ErrConflict, run.AnalysisRunID, existing.Status)
	}

	doc, err := json.Marshal(run)
	if err != nil {
		return fmt.Errorf("sqlite: encode analysis run: %w", err)
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin analysis run update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE analysis_runs SET
			schema_version = ?, run_type = ?,
			cluster = ?, namespace = ?, workload_kind = ?, workload_name = ?, workload_key = ?, workload_uid = ?,
			status = ?, requested_by = ?, started_at = ?, completed_at = ?, error_summary = ?, doc = ?
		WHERE analysis_run_id = ?`,
		run.SchemaVersion,
		string(run.RunType),
		run.WorkloadRef.Cluster,
		run.WorkloadRef.Namespace,
		run.WorkloadRef.Kind,
		run.WorkloadRef.Name,
		workloadKey(run.WorkloadRef),
		run.WorkloadRef.UID,
		string(run.Status),
		run.RequestedBy,
		formatTime(run.StartedAt),
		formatTimePtr(run.CompletedAt),
		run.Error,
		string(doc),
		run.AnalysisRunID,
	)
	if err != nil {
		return fmt.Errorf("sqlite: update analysis run: %w", err)
	}
	if affected, err := res.RowsAffected(); err == nil && affected == 0 {
		return fmt.Errorf("%w: analysis run %s", storage.ErrNotFound, run.AnalysisRunID)
	}

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM analysis_bases WHERE analysis_run_id = ?`, run.AnalysisRunID); err != nil {
		return fmt.Errorf("sqlite: clear analysis basis: %w", err)
	}
	if run.InputBasis != nil {
		basisDoc, err := json.Marshal(run.InputBasis)
		if err != nil {
			return fmt.Errorf("sqlite: encode analysis basis: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO analysis_bases (
				analysis_run_id, workload_uid, workload_generation, workload_resource_version,
				image_digest_count, collected_at, doc
			) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			run.AnalysisRunID,
			run.InputBasis.WorkloadUID,
			run.InputBasis.WorkloadGeneration,
			run.InputBasis.WorkloadResourceVersion,
			len(run.InputBasis.ImageDigests),
			formatTime(run.InputBasis.CollectedAt),
			string(basisDoc),
		); err != nil {
			return fmt.Errorf("sqlite: update analysis basis: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit analysis run update: %w", err)
	}
	return nil
}

// GetByID returns one AnalysisRun including its basis.
func (r *AnalysisRunRepo) GetByID(ctx context.Context, analysisRunID string) (domain.AnalysisRun, error) {
	if err := requireContext(ctx); err != nil {
		return domain.AnalysisRun{}, err
	}
	if r == nil || r.db == nil {
		return domain.AnalysisRun{}, errors.New("sqlite: analysis run repository is not open")
	}
	if err := requireNonEmpty("analysis_run_id", analysisRunID); err != nil {
		return domain.AnalysisRun{}, err
	}

	var doc string
	err := r.db.QueryRowContext(ctx,
		`SELECT doc FROM analysis_runs WHERE analysis_run_id = ?`, analysisRunID).Scan(&doc)
	if err != nil {
		return domain.AnalysisRun{}, wrapNotFound(err, "analysis run "+analysisRunID)
	}

	var run domain.AnalysisRun
	if err := json.Unmarshal([]byte(doc), &run); err != nil {
		return domain.AnalysisRun{}, fmt.Errorf("sqlite: decode analysis run: %w", err)
	}

	basis, err := r.loadBasis(ctx, analysisRunID)
	if err != nil {
		return domain.AnalysisRun{}, err
	}
	run.InputBasis = basis
	return run, nil
}

// ListByWorkload returns runs for a workload, newest first.
func (r *AnalysisRunRepo) ListByWorkload(ctx context.Context, ref domain.WorkloadRef, limit int) ([]domain.AnalysisRun, error) {
	if err := requireContext(ctx); err != nil {
		return nil, err
	}
	if r == nil || r.db == nil {
		return nil, errors.New("sqlite: analysis run repository is not open")
	}
	if ref.IsZero() {
		return nil, fmt.Errorf("%w: workload ref must not be empty", storage.ErrInvalidArgument)
	}
	return r.query(ctx,
		`SELECT doc FROM analysis_runs WHERE workload_key = ? ORDER BY started_at DESC, analysis_run_id DESC LIMIT ?`,
		workloadKey(ref), normalizeLimit(limit))
}

// ListByStatus returns runs in a given status, oldest first.
func (r *AnalysisRunRepo) ListByStatus(ctx context.Context, status domain.AnalysisRunStatus, limit int) ([]domain.AnalysisRun, error) {
	if err := requireContext(ctx); err != nil {
		return nil, err
	}
	if r == nil || r.db == nil {
		return nil, errors.New("sqlite: analysis run repository is not open")
	}
	if !status.IsValid() {
		return nil, fmt.Errorf("%w: status %q", storage.ErrInvalidArgument, status)
	}
	return r.query(ctx,
		`SELECT doc FROM analysis_runs WHERE status = ? ORDER BY started_at ASC, analysis_run_id ASC LIMIT ?`,
		string(status), normalizeLimit(limit))
}

// query runs a doc-selecting query and decodes the results.
func (r *AnalysisRunRepo) query(ctx context.Context, stmt string, args ...any) ([]domain.AnalysisRun, error) {
	rows, err := r.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: query analysis runs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []domain.AnalysisRun
	for rows.Next() {
		var doc string
		if err := rows.Scan(&doc); err != nil {
			return nil, fmt.Errorf("sqlite: scan analysis run: %w", err)
		}
		var run domain.AnalysisRun
		if err := json.Unmarshal([]byte(doc), &run); err != nil {
			return nil, fmt.Errorf("sqlite: decode analysis run: %w", err)
		}
		out = append(out, run)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: iterate analysis runs: %w", err)
	}

	// Attach bases. The list is small for the competition workload count, so a
	// per-row lookup is clearer than a join-and-group.
	for i := range out {
		basis, err := r.loadBasis(ctx, out[i].AnalysisRunID)
		if err != nil {
			return nil, err
		}
		out[i].InputBasis = basis
	}
	return out, nil
}

// loadBasis loads the AnalysisBasis for a run, if present.
func (r *AnalysisRunRepo) loadBasis(ctx context.Context, analysisRunID string) (*domain.AnalysisBasis, error) {
	var doc string
	err := r.db.QueryRowContext(ctx,
		`SELECT doc FROM analysis_bases WHERE analysis_run_id = ?`, analysisRunID).Scan(&doc)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// A run may legitimately have no basis yet while it is starting up.
			return nil, nil
		}
		return nil, fmt.Errorf("sqlite: load analysis basis: %w", err)
	}

	var basis domain.AnalysisBasis
	if err := json.Unmarshal([]byte(doc), &basis); err != nil {
		return nil, fmt.Errorf("sqlite: decode analysis basis: %w", err)
	}
	return &basis, nil
}

// isTerminalRunStatus reports whether a run status is terminal.
func isTerminalRunStatus(s domain.AnalysisRunStatus) bool {
	switch s {
	case domain.RunStatusSucceeded, domain.RunStatusPartial,
		domain.RunStatusFailed, domain.RunStatusInvalidated:
		return true
	default:
		return false
	}
}
