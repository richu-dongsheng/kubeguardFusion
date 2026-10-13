package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

var _ storage.Q1ResultWriter = (*Store)(nil)

func (s *Store) SaveQ1Result(ctx context.Context, evidence domain.Evidence, findings []domain.Finding) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if s == nil || s.db == nil {
		return errors.New("sqlite: store is not open")
	}
	if err := validateQ1ResultBatch(evidence, findings); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin Q1 result transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := validateQ1AnalysisRunBinding(ctx, tx, evidence); err != nil {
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
			return fmt.Errorf("%w: Q1 result for AnalysisRun", storage.ErrAlreadyExists)
		}
		return fmt.Errorf("sqlite: commit Q1 result transaction")
	}
	return nil
}

func validateQ1AnalysisRunBinding(ctx context.Context, tx *sql.Tx, evidence domain.Evidence) error {
	ref := evidence.SubjectRef.Workload
	var cluster, namespace, kind, name, runUID, basisUID, basisResourceVersion string
	var basisGeneration int64
	err := tx.QueryRowContext(ctx, `SELECT r.cluster,r.namespace,r.workload_kind,r.workload_name,r.workload_uid,
		b.workload_uid,b.workload_generation,b.workload_resource_version FROM analysis_runs r
		JOIN analysis_bases b ON b.analysis_run_id=r.analysis_run_id WHERE r.analysis_run_id=?`, evidence.AnalysisRunID).
		Scan(&cluster, &namespace, &kind, &name, &runUID, &basisUID, &basisGeneration, &basisResourceVersion)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: AnalysisRun basis missing", storage.ErrInvalidArgument)
		}
		return errors.New("sqlite: validate Q1 AnalysisRun binding")
	}
	if ref.Cluster != cluster || ref.Namespace != namespace || ref.Kind != kind || ref.Name != name || ref.UID != basisUID || (runUID != "" && runUID != basisUID) {
		return fmt.Errorf("%w: Q1 Evidence identity mismatch", storage.ErrConflict)
	}
	basis, ok := evidence.Attributes["analysis_basis"].(map[string]any)
	if !ok || basis["workload_uid"] != basisUID || basis["workload_resource_version"] != basisResourceVersion || !sameInteger(basis["workload_generation"], basisGeneration) {
		return fmt.Errorf("%w: Q1 Evidence basis mismatch", storage.ErrConflict)
	}
	return nil
}

func validateQ1ResultBatch(evidence domain.Evidence, findings []domain.Finding) error {
	if evidence.Source != "TRIVY" || evidence.EvidenceType != "SCAN_RESULT" || evidence.AnalysisRunID == "" || evidence.RawRef == "" ||
		evidence.SubjectRef.Kind != domain.SubjectKindWorkload || evidence.SubjectRef.Workload == nil {
		return fmt.Errorf("%w: invalid Q1 scan Evidence", storage.ErrInvalidArgument)
	}
	allowed := map[string]bool{}
	if digests, ok := evidence.Attributes["image_digests"].([]string); ok {
		for _, d := range digests {
			allowed[d] = true
		}
	}
	if digests, ok := evidence.Attributes["image_digests"].([]any); ok {
		for _, v := range digests {
			if d, ok := v.(string); ok {
				allowed[d] = true
			}
		}
	}
	seen := map[string]bool{}
	for _, finding := range findings {
		if finding.Stage != domain.StageQ1 || finding.Scope != domain.ScopeArtifact || finding.AnalysisRunID != evidence.AnalysisRunID ||
			finding.SubjectRef.Kind != domain.SubjectKindImage || finding.SubjectRef.Image == nil || !allowed[finding.SubjectRef.Image.Digest] ||
			finding.Severity.IsValid() == false || seen[finding.FindingID] {
			return fmt.Errorf("%w: invalid Q1 Finding identity or severity", storage.ErrInvalidArgument)
		}
		seen[finding.FindingID] = true
		linked := false
		for _, ref := range finding.EvidenceRefs {
			if ref.EvidenceID == evidence.EvidenceID {
				linked = true
				break
			}
		}
		if !linked {
			return fmt.Errorf("%w: Q1 Finding is missing Evidence reference", storage.ErrInvalidArgument)
		}
	}
	return nil
}
