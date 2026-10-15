package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q5/risk"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

func TestQ5FinalizerCommitsDecisionRunAndProfileAtomicallyAndReloads(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "q5-finalize.db")
	store, err := sqlite.Open(ctx, sqlite.Options{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	run, decision, profile := finalizerFixture(domain.RunStatusSucceeded)
	if err := store.Repositories().AnalysisRuns.Save(ctx, runningRun(run)); err != nil {
		t.Fatal(err)
	}
	if err := store.Q5Finalizer().FinalizeQ5(ctx, run, profile, &decision); err != nil {
		t.Fatalf("finalize Q5: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = sqlite.Open(ctx, sqlite.Options{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	loadedRun, err := store.Repositories().AnalysisRuns.GetByID(ctx, run.AnalysisRunID)
	if err != nil || loadedRun.Status != domain.RunStatusSucceeded {
		t.Fatalf("reloaded run=%+v err=%v", loadedRun, err)
	}
	loadedDecision, found, err := store.Q5Finalizer().GetRiskDecisionByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil || !found || loadedDecision.RiskDecisionID != decision.RiskDecisionID || loadedDecision.AnalysisRunID != run.AnalysisRunID {
		t.Fatalf("reloaded decision=%+v found=%v err=%v", loadedDecision, found, err)
	}
	loadedProfile, err := store.WorkloadProfiles().GetByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil || loadedProfile.Q5Risk == nil || !loadedProfile.Q5Risk.Authoritative || loadedProfile.Q5Risk.RiskDecisionID != decision.RiskDecisionID {
		t.Fatalf("reloaded profile Q5=%+v err=%v", loadedProfile.Q5Risk, err)
	}
	if err := store.Q5Finalizer().FinalizeQ5(ctx, run, profile, &decision); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("duplicate finalization err=%v, want controlled conflict", err)
	}
	var count int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM risk_decisions WHERE analysis_run_id=?`, run.AnalysisRunID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("risk decision count=%d err=%v, want exactly one", count, err)
	}
}

func TestQ5FinalizerRollbackLeavesNoDecisionOrTerminalRunOnProfileConflict(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	run, decision, profile := finalizerFixture(domain.RunStatusSucceeded)
	if err := store.Repositories().AnalysisRuns.Save(ctx, runningRun(run)); err != nil {
		t.Fatal(err)
	}
	// Force a failure at the last transactional write, after the decision and
	// terminal AnalysisRun updates have executed. All earlier writes must roll back.
	if err := store.WorkloadProfiles().Save(ctx, run.AnalysisRunID, profile); err != nil {
		t.Fatal(err)
	}
	if err := store.Q5Finalizer().FinalizeQ5(ctx, run, profile, &decision); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("profile uniqueness failure err=%v, want conflict", err)
	}
	loaded, err := store.Repositories().AnalysisRuns.GetByID(ctx, run.AnalysisRunID)
	if err != nil || loaded.Status != domain.RunStatusRunning {
		t.Fatalf("run was partially finalized: status=%s err=%v", loaded.Status, err)
	}
	if _, found, err := store.Q5Finalizer().GetRiskDecisionByAnalysisRun(ctx, run.AnalysisRunID); err != nil || found {
		t.Fatalf("partial RiskDecision survived rollback: found=%v err=%v", found, err)
	}
}

func TestQ5FinalizerPersistsNonAuthoritativePartialWithoutRiskConclusion(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	run, _, profile := finalizerFixture(domain.RunStatusPartial)
	profile.Q5Risk = &analysis.Q5RiskProfile{Evaluated: true, Authoritative: false, Blockers: []risk.GateBlocker{{Code: "ANALYSIS_RUN_NOT_SUCCEEDED", Detail: "Q5 golden gate fixture"}}}
	profile.Profile.UnifiedRiskLevel = nil
	profile.Profile.PriorityScore = nil
	profile.Profile.Confidence = nil
	profile.Profile.DecisionState = nil
	if err := store.Repositories().AnalysisRuns.Save(ctx, runningRun(run)); err != nil {
		t.Fatal(err)
	}
	if err := store.Q5Finalizer().FinalizeQ5(ctx, run, profile, nil); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.WorkloadProfiles().GetByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil || loaded.Q5Risk == nil || loaded.Q5Risk.Authoritative || loaded.Profile.UnifiedRiskLevel != nil || loaded.Profile.PriorityScore != nil {
		t.Fatalf("partial profile manufactured risk: %+v err=%v", loaded.Q5Risk, err)
	}
	if _, found, err := store.Q5Finalizer().GetRiskDecisionByAnalysisRun(ctx, run.AnalysisRunID); err != nil || found {
		t.Fatalf("partial run has authoritative RiskDecision: found=%v err=%v", found, err)
	}
}

func finalizerFixture(status domain.AnalysisRunStatus) (domain.AnalysisRun, domain.RiskDecision, analysis.ProfileSkeleton) {
	started := testTime
	completed := started.Add(time.Minute)
	ref := paymentWorkload()
	basis := &domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 7, WorkloadResourceVersion: "deployment-rv", ImageDigests: []string{"sha256:abc"}, CollectedAt: started}
	outputRefs := []domain.ObjectRef{}
	if status == domain.RunStatusSucceeded {
		outputRefs = append(outputRefs, domain.ObjectRef{Type: domain.RefTypeRiskDecision, ID: "risk_q5_finalizer"})
	}
	run := domain.AnalysisRun{SchemaVersion: domain.SchemaVersion, AnalysisRunID: "run_q5_finalizer", RunType: domain.RunTypeFullAnalysis,
		WorkloadRef: ref, StartedAt: started, CompletedAt: &completed, Status: status, RequestedBy: "TEST", InputBasis: basis,
		StageStatuses: []domain.StageRunStatus{}, OutputRefs: outputRefs}
	decision := domain.RiskDecision{SchemaVersion: domain.SchemaVersion, RiskDecisionID: "risk_q5_finalizer", WorkloadRef: ref,
		StageRisks: []domain.StageRisk{}, PostureRisk: domain.RiskLevelLow, RuntimeThreat: domain.RiskLevelLow,
		UnifiedRiskLevel: domain.RiskLevelLow, PriorityScore: 0, Confidence: domain.ConfidenceMedium,
		KeyDriverRefs: []domain.ObjectRef{}, DecisionState: domain.DecisionStateNormal,
		EngineVersion: "0.1.0", PolicyVersion: "risk-policy-v1", CalibrationVersion: "heuristic-v1.0.0",
		CreatedAt: completed, AnalysisRunID: run.AnalysisRunID}
	profile := analysis.ProfileSkeleton{SchemaVersion: domain.SchemaVersion,
		Profile: domain.WorkloadSecurityProfile{SchemaVersion: domain.SchemaVersion, WorkloadRef: ref, UnifiedRiskLevel: domain.RiskPtr(domain.RiskLevelLow),
			PriorityScore: domain.IntPtr(0), Confidence: domain.ConfidencePtr(domain.ConfidenceMedium), DecisionState: domain.DecisionStatePtr(domain.DecisionStateNormal),
			Freshness: domain.FreshnessFresh, LastUpdatedAt: completed},
		RunStatus: status, AnalysisRunID: run.AnalysisRunID, StartedAt: started, CompletedAt: &completed, AnalysisBasis: basis,
		StageAnalysis: analysis.NewNotAnalyzedStages(), Q5Risk: &analysis.Q5RiskProfile{Evaluated: true, Authoritative: true,
			RiskDecisionID: decision.RiskDecisionID, Decision: &decision}}
	return run, decision, profile
}

func runningRun(run domain.AnalysisRun) domain.AnalysisRun {
	run.Status = domain.RunStatusRunning
	run.CompletedAt = nil
	return run
}
