package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

var _ storage.Q2ResultWriter = (*Store)(nil)

// SaveQ2Result atomically inserts one KubeGuard scan Evidence record and all
// Findings derived from it. The unique partial index installed by migration 4
// rejects a second KubeGuard SCAN_RESULT for the same AnalysisRun.
// SQLite 中的 Evidence / Finding 元数据同事务提交；EvidenceFS 文件由调用层预先写入。
func (s *Store) SaveQ2Result(ctx context.Context, evidence domain.Evidence, findings []domain.Finding) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if s == nil || s.db == nil {
		return errors.New("sqlite: store is not open")
	}
	if err := validateQ2ResultBatch(evidence, findings); err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin Q2 result transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := validateQ2AnalysisRunBinding(ctx, tx, evidence); err != nil {
		return err
	}

	if err := insertEvidence(ctx, tx, evidence); err != nil {
		return err
	}
	for _, finding := range findings {
		if err := insertFinding(ctx, tx, finding); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: Q2 result for AnalysisRun %s", storage.ErrAlreadyExists, evidence.AnalysisRunID)
		}
		return fmt.Errorf("sqlite: commit Q2 result transaction: %w", err)
	}
	return nil
}

func validateQ2AnalysisRunBinding(ctx context.Context, tx *sql.Tx, evidence domain.Evidence) error {
	ref := evidence.SubjectRef.Workload
	var cluster, namespace, kind, name, runUID string
	var basisUID, basisResourceVersion string
	var basisGeneration int64
	err := tx.QueryRowContext(ctx, `
		SELECT r.cluster, r.namespace, r.workload_kind, r.workload_name, r.workload_uid,
			b.workload_uid, b.workload_generation, b.workload_resource_version
		FROM analysis_runs AS r
		JOIN analysis_bases AS b ON b.analysis_run_id = r.analysis_run_id
		WHERE r.analysis_run_id = ?`, evidence.AnalysisRunID,
	).Scan(&cluster, &namespace, &kind, &name, &runUID, &basisUID, &basisGeneration, &basisResourceVersion)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: AnalysisRun or its basis is missing", storage.ErrInvalidArgument)
		}
		return errors.New("sqlite: validate Q2 AnalysisRun binding")
	}
	if ref.Cluster != cluster || ref.Namespace != namespace || ref.Kind != kind || ref.Name != name ||
		(ref.UID != basisUID) || (runUID != "" && runUID != basisUID) {
		return fmt.Errorf("%w: Q2 Evidence does not match persisted AnalysisRun identity", storage.ErrConflict)
	}
	basis, ok := evidence.Attributes["analysis_basis"].(map[string]any)
	if !ok || basis["workload_uid"] != basisUID || basis["workload_resource_version"] != basisResourceVersion ||
		!sameInteger(basis["workload_generation"], basisGeneration) {
		return fmt.Errorf("%w: Q2 Evidence basis does not match persisted AnalysisBasis", storage.ErrConflict)
	}
	return nil
}

func sameInteger(value any, want int64) bool {
	switch got := value.(type) {
	case int64:
		return got == want
	case int:
		return int64(got) == want
	case float64:
		return got == float64(want)
	default:
		return false
	}
}

func validateQ2ResultBatch(evidence domain.Evidence, findings []domain.Finding) error {
	if evidence.Source != "KUBEGUARD" || evidence.EvidenceType != "SCAN_RESULT" || evidence.AnalysisRunID == "" || evidence.RawRef == "" {
		return fmt.Errorf("%w: invalid Q2 scan Evidence", storage.ErrInvalidArgument)
	}
	if evidence.SubjectRef.Kind != domain.SubjectKindWorkload || evidence.SubjectRef.Workload == nil {
		return fmt.Errorf("%w: Q2 scan Evidence must identify a Workload", storage.ErrInvalidArgument)
	}
	seenIDs := make(map[string]struct{}, len(findings))
	for _, finding := range findings {
		if finding.Stage != domain.StageQ2 || finding.Scope != domain.ScopeWorkload ||
			finding.AnalysisRunID != evidence.AnalysisRunID ||
			!sameWorkloadSnapshot(finding.SubjectRef, evidence.SubjectRef) {
			return fmt.Errorf("%w: Q2 Finding identity does not match Evidence", storage.ErrInvalidArgument)
		}
		if _, duplicate := seenIDs[finding.FindingID]; duplicate {
			return fmt.Errorf("%w: duplicate Q2 Finding identity", storage.ErrInvalidArgument)
		}
		seenIDs[finding.FindingID] = struct{}{}
		linked := false
		for _, ref := range finding.EvidenceRefs {
			if ref.EvidenceID == evidence.EvidenceID {
				linked = true
				break
			}
		}
		if !linked {
			return fmt.Errorf("%w: Q2 Finding is missing its Evidence reference", storage.ErrInvalidArgument)
		}
	}
	return nil
}

func sameWorkloadSnapshot(left, right domain.Subject) bool {
	if left.Kind != domain.SubjectKindWorkload || right.Kind != domain.SubjectKindWorkload ||
		left.Workload == nil || right.Workload == nil {
		return false
	}
	a, b := left.Workload, right.Workload
	return a.Cluster == b.Cluster && a.Namespace == b.Namespace && a.Kind == b.Kind && a.Name == b.Name &&
		a.UID == b.UID && a.APIVersion == b.APIVersion
}
