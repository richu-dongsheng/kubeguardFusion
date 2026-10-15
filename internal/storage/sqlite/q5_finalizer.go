package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// Q5FinalizerRepo commits the authoritative decision (if any), terminal run,
// and Profile projection in one transaction on the existing SQLite database.
type Q5FinalizerRepo struct{ db *sql.DB }

func (s *Store) Q5Finalizer() *Q5FinalizerRepo {
	if s == nil {
		return nil
	}
	return &Q5FinalizerRepo{db: s.db}
}

func (r *Q5FinalizerRepo) FinalizeQ5(ctx context.Context, run domain.AnalysisRun, profile analysis.ProfileSkeleton, decision *domain.RiskDecision) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if r == nil || r.db == nil {
		return errors.New("sqlite: Q5 finalizer is not open")
	}
	if run.AnalysisRunID == "" || !run.Status.IsTerminal() || run.CompletedAt == nil ||
		profile.AnalysisRunID != run.AnalysisRunID || profile.RunStatus != run.Status ||
		profile.Profile.WorkloadRef.UID != run.WorkloadRef.UID || profile.Profile.WorkloadRef.LogicalKey() != run.WorkloadRef.LogicalKey() ||
		profile.Q5Risk == nil {
		return fmt.Errorf("%w: invalid Q5 terminal run/profile identity", storage.ErrInvalidArgument)
	}
	if decision == nil {
		if profile.Q5Risk.Authoritative || profile.Q5Risk.Decision != nil || profile.Profile.UnifiedRiskLevel != nil ||
			profile.Profile.PriorityScore != nil || profile.Profile.Confidence != nil || profile.Profile.DecisionState != nil {
			return fmt.Errorf("%w: non-authoritative Q5 result contains risk conclusion", storage.ErrInvalidArgument)
		}
	} else if !validateDecisionBinding(run, profile, *decision) {
		return fmt.Errorf("%w: RiskDecision identity or Profile reference mismatch", storage.ErrInvalidArgument)
	}

	runDoc, err := json.Marshal(run)
	if err != nil {
		return fmt.Errorf("sqlite: encode final AnalysisRun: %w", err)
	}
	profileDoc, err := json.Marshal(profile)
	if err != nil {
		return fmt.Errorf("sqlite: encode final Q5 Profile: %w", err)
	}
	var decisionDoc []byte
	if decision != nil {
		decisionDoc, err = json.Marshal(decision)
		if err != nil {
			return fmt.Errorf("sqlite: encode RiskDecision: %w", err)
		}
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin Q5 finalization: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var currentStatus string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM analysis_runs WHERE analysis_run_id=?`, run.AnalysisRunID).Scan(&currentStatus); err != nil {
		return wrapNotFound(err, "analysis run "+run.AnalysisRunID)
	}
	if currentStatus != string(domain.RunStatusRunning) {
		return fmt.Errorf("%w: Q5 may finalize only a RUNNING AnalysisRun", storage.ErrConflict)
	}
	if decision != nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO risk_decisions (
			risk_decision_id, analysis_run_id, workload_key, workload_uid,
			engine_version, policy_version, calibration_version, created_at, doc
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			decision.RiskDecisionID, decision.AnalysisRunID, workloadKey(decision.WorkloadRef), decision.WorkloadRef.UID,
			decision.EngineVersion, decision.PolicyVersion, decision.CalibrationVersion, formatTime(decision.CreatedAt), string(decisionDoc))
		if err != nil {
			if isUniqueViolation(err) {
				return fmt.Errorf("%w: RiskDecision already exists for AnalysisRun", storage.ErrConflict)
			}
			return fmt.Errorf("sqlite: insert RiskDecision: %w", err)
		}
	}

	updatedRun, err := tx.ExecContext(ctx, `UPDATE analysis_runs SET
		schema_version=?, run_type=?, cluster=?, namespace=?, workload_kind=?, workload_name=?, workload_key=?, workload_uid=?,
		status=?, requested_by=?, started_at=?, completed_at=?, error_summary=?, doc=?
		WHERE analysis_run_id=? AND status=?`,
		run.SchemaVersion, string(run.RunType), run.WorkloadRef.Cluster, run.WorkloadRef.Namespace, run.WorkloadRef.Kind,
		run.WorkloadRef.Name, workloadKey(run.WorkloadRef), run.WorkloadRef.UID, string(run.Status), run.RequestedBy,
		formatTime(run.StartedAt), formatTimePtr(run.CompletedAt), run.Error, string(runDoc), run.AnalysisRunID, string(domain.RunStatusRunning))
	if err != nil {
		return fmt.Errorf("sqlite: update terminal AnalysisRun: %w", err)
	}
	if affected, err := updatedRun.RowsAffected(); err != nil {
		return fmt.Errorf("sqlite: inspect terminal AnalysisRun update: %w", err)
	} else if affected != 1 {
		return fmt.Errorf("%w: AnalysisRun changed during Q5 finalization", storage.ErrConflict)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM analysis_bases WHERE analysis_run_id=?`, run.AnalysisRunID); err != nil {
		return fmt.Errorf("sqlite: replace terminal AnalysisBasis: %w", err)
	}
	if run.InputBasis != nil {
		basisDoc, err := json.Marshal(run.InputBasis)
		if err != nil {
			return fmt.Errorf("sqlite: encode terminal AnalysisBasis: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO analysis_bases (
			analysis_run_id, workload_uid, workload_generation, workload_resource_version, image_digest_count, collected_at, doc
		) VALUES (?, ?, ?, ?, ?, ?, ?)`, run.AnalysisRunID, run.InputBasis.WorkloadUID, run.InputBasis.WorkloadGeneration,
			run.InputBasis.WorkloadResourceVersion, len(run.InputBasis.ImageDigests), formatTime(run.InputBasis.CollectedAt), string(basisDoc)); err != nil {
			return fmt.Errorf("sqlite: persist terminal AnalysisBasis: %w", err)
		}
	}

	if err := insertProfileTx(ctx, tx, run.AnalysisRunID, profile, string(profileDoc)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit Q5 finalization: %w", err)
	}
	return nil
}

func (r *Q5FinalizerRepo) GetRiskDecisionByAnalysisRun(ctx context.Context, analysisRunID string) (domain.RiskDecision, bool, error) {
	if err := requireContext(ctx); err != nil {
		return domain.RiskDecision{}, false, err
	}
	if r == nil || r.db == nil {
		return domain.RiskDecision{}, false, errors.New("sqlite: Q5 finalizer is not open")
	}
	if err := requireNonEmpty("analysis_run_id", analysisRunID); err != nil {
		return domain.RiskDecision{}, false, err
	}
	var doc string
	err := r.db.QueryRowContext(ctx, `SELECT doc FROM risk_decisions WHERE analysis_run_id=?`, analysisRunID).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.RiskDecision{}, false, nil
	}
	if err != nil {
		return domain.RiskDecision{}, false, fmt.Errorf("sqlite: read RiskDecision: %w", err)
	}
	var decision domain.RiskDecision
	if err := json.Unmarshal([]byte(doc), &decision); err != nil {
		return domain.RiskDecision{}, false, fmt.Errorf("sqlite: decode RiskDecision: %w", err)
	}
	return decision, true, nil
}

func validateDecisionBinding(run domain.AnalysisRun, profile analysis.ProfileSkeleton, decision domain.RiskDecision) bool {
	if run.Status != domain.RunStatusSucceeded || decision.RiskDecisionID == "" || decision.AnalysisRunID != run.AnalysisRunID ||
		decision.WorkloadRef.LogicalKey() != run.WorkloadRef.LogicalKey() || decision.WorkloadRef.UID != run.WorkloadRef.UID ||
		decision.CreatedAt.IsZero() || decision.EngineVersion == "" || decision.PolicyVersion == "" || decision.CalibrationVersion == "" ||
		profile.Q5Risk == nil || !profile.Q5Risk.Authoritative || profile.Q5Risk.RiskDecisionID != decision.RiskDecisionID ||
		profile.Q5Risk.Decision == nil || profile.Q5Risk.Decision.RiskDecisionID != decision.RiskDecisionID ||
		profile.Profile.UnifiedRiskLevel == nil || *profile.Profile.UnifiedRiskLevel != decision.UnifiedRiskLevel ||
		profile.Profile.PriorityScore == nil || *profile.Profile.PriorityScore != decision.PriorityScore ||
		profile.Profile.Confidence == nil || *profile.Profile.Confidence != decision.Confidence ||
		profile.Profile.DecisionState == nil || *profile.Profile.DecisionState != decision.DecisionState ||
		!containsRunObjectRef(run.OutputRefs, domain.RefTypeRiskDecision, decision.RiskDecisionID) {
		return false
	}
	return true
}

func insertProfileTx(ctx context.Context, tx *sql.Tx, analysisRunID string, profile analysis.ProfileSkeleton, doc string) error {
	ref := profile.Profile.WorkloadRef
	_, err := tx.ExecContext(ctx, `INSERT INTO workload_profiles (
		analysis_run_id, schema_version, cluster, namespace, workload_kind, workload_name, workload_key,
		run_status, freshness, unified_risk_level, decision_state, not_analyzed_stage_count, completed_at, doc, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		analysisRunID, profile.SchemaVersion, ref.Cluster, ref.Namespace, ref.Kind, ref.Name, ref.LogicalKey(),
		string(profile.RunStatus), string(profile.Profile.Freshness), nullRiskLevel(profile.Profile.UnifiedRiskLevel),
		nullDecisionState(profile.Profile.DecisionState), countNotAnalyzed(profile.StageAnalysis), formatTimePtr(profile.CompletedAt), doc, formatTime(nowUTC()))
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: Profile already exists for AnalysisRun", storage.ErrConflict)
		}
		if isForeignKeyViolation(err) {
			return fmt.Errorf("%w: Profile references missing AnalysisRun", storage.ErrInvalidArgument)
		}
		return fmt.Errorf("sqlite: insert Q5 Profile: %w", err)
	}
	return nil
}

func containsRunObjectRef(refs []domain.ObjectRef, typ domain.ObjectRefType, id string) bool {
	for _, ref := range refs {
		if ref.Type == typ && ref.ID == id {
			return true
		}
	}
	return false
}
