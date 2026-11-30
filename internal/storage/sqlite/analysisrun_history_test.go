package sqlite_test

import (
	"context"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

func TestAnalysisRunHistoryIsPaginatedAndUIDScoped(t *testing.T) {
	store := newStoreForM1(t)
	ctx := context.Background()
	runs := store.Repositories().AnalysisRuns
	ref := m1WorkloadRef()
	started := m1MigrationTime

	save := func(id, uid string, startedAt time.Time, withProfile bool) {
		t.Helper()
		workloadRef := ref
		workloadRef.UID = uid
		run := domain.AnalysisRun{
			SchemaVersion: domain.SchemaVersion,
			AnalysisRunID: id,
			RunType:       domain.RunTypeFullAnalysis,
			WorkloadRef:   workloadRef,
			StartedAt:     startedAt,
			Status:        domain.RunStatusPartial,
			RequestedBy:   "USER",
			StageStatuses: []domain.StageRunStatus{{Stage: domain.StageQ3, Status: domain.StageStatusSucceeded}},
			InputBasis:    &domain.AnalysisBasis{WorkloadUID: uid, WorkloadGeneration: 2, WorkloadResourceVersion: "rv-2", CollectedAt: startedAt},
		}
		if err := runs.Save(ctx, run); err != nil {
			t.Fatalf("Save(%s): %v", id, err)
		}
		if !withProfile {
			return
		}
		profile := analysis.ProfileSkeleton{
			SchemaVersion: domain.SchemaVersion,
			Profile: domain.WorkloadSecurityProfile{
				SchemaVersion: domain.SchemaVersion,
				WorkloadRef:   workloadRef,
				Freshness:     domain.FreshnessFresh,
				LastUpdatedAt: startedAt,
			},
			RunStatus:         domain.RunStatusPartial,
			AnalysisRunID:     id,
			StartedAt:         startedAt,
			AnalysisBasis:     run.InputBasis,
			StageAnalysis:     []analysis.StageAnalysis{},
			NotAnalyzedStages: []string{},
			LastUpdatedAt:     startedAt,
		}
		if err := store.WorkloadProfiles().Save(ctx, id, profile); err != nil {
			t.Fatalf("Save Profile(%s): %v", id, err)
		}
	}

	save("run-aaa", ref.UID, started, false)
	save("run-bbb", ref.UID, started, true)
	save("run-ccc", ref.UID, started, false)
	save("run-new-object", "uid-recreated", started.Add(time.Hour), true)

	historyRepo := runs.(storage.AnalysisRunHistoryRepository)
	page1, err := historyRepo.ListHistory(ctx, ref, "", 0, 2)
	if err != nil {
		t.Fatalf("ListHistory page 1: %v", err)
	}
	if page1.TotalCount != 3 || len(page1.Items) != 2 {
		t.Fatalf("page 1 totals = %d/%d, want 3/2", page1.TotalCount, len(page1.Items))
	}
	if page1.Items[0].Run.AnalysisRunID != "run-ccc" || page1.Items[1].Run.AnalysisRunID != "run-bbb" {
		t.Fatalf("page 1 order = %q, %q; want stable descending run IDs", page1.Items[0].Run.AnalysisRunID, page1.Items[1].Run.AnalysisRunID)
	}
	if !page1.Items[1].SnapshotAvailable || page1.Items[0].SnapshotAvailable {
		t.Fatalf("snapshot availability = %v, %v; want true, false", page1.Items[1].SnapshotAvailable, page1.Items[0].SnapshotAvailable)
	}

	page2, err := historyRepo.ListHistory(ctx, ref, "", 2, 2)
	if err != nil {
		t.Fatalf("ListHistory page 2: %v", err)
	}
	if page2.TotalCount != 3 || len(page2.Items) != 1 || page2.Items[0].Run.AnalysisRunID != "run-aaa" {
		t.Fatalf("boundary page = %+v", page2)
	}
	prefixPage, err := historyRepo.ListHistory(ctx, ref, "run-a", 0, 2)
	if err != nil {
		t.Fatalf("ListHistory prefix: %v", err)
	}
	if prefixPage.TotalCount != 1 || len(prefixPage.Items) != 1 || prefixPage.Items[0].Run.AnalysisRunID != "run-aaa" {
		t.Fatalf("prefix-filtered page = %+v", prefixPage)
	}

	if _, err := store.DB().ExecContext(ctx, `UPDATE workload_profiles SET created_at = ? WHERE analysis_run_id = ?`, "9999-12-31T23:59:59Z", "run-new-object"); err != nil {
		t.Fatalf("set recreated Workload Profile as logical latest: %v", err)
	}
	latest, err := store.WorkloadProfiles().GetLatestByWorkload(ctx, ref)
	if err != nil {
		t.Fatalf("GetLatestByWorkload: %v", err)
	}
	if latest.AnalysisRunID != "run-bbb" {
		t.Fatalf("latest Profile = %q, want current UID run-bbb", latest.AnalysisRunID)
	}
}

func TestHistoricalProfilesKeepQ1ToQ5AndQ3PathsBoundToEachRun(t *testing.T) {
	store := newStoreForM1(t)
	ctx := context.Background()
	ref := m1WorkloadRef()
	started := m1MigrationTime

	tests := []struct {
		name     string
		status   domain.AnalysisRunStatus
		stages   []analysis.StageAnalysis
		path     *analysis.Q3PotentialPath
		wantPath string
	}{
		{
			name:   "run-with-potential-path",
			status: domain.RunStatusPartial,
			stages: []analysis.StageAnalysis{
				{Stage: "Q1", State: analysis.StageAnalysisSucceeded},
				{Stage: "Q2", State: analysis.StageAnalysisSucceeded},
				{Stage: "Q3", State: analysis.StageAnalysisSucceeded},
				{Stage: "Q4", State: analysis.StageAnalysisFailed},
				{Stage: "Q5", State: analysis.StageAnalysisSucceeded},
			},
			path: &analysis.Q3PotentialPath{
				PathID:         "path-positive",
				AssertionLevel: "POTENTIAL",
				Reachability:   "POTENTIAL",
				EvidenceIDs:    []string{"evidence-q3-positive"},
			},
			wantPath: "path-positive",
		},
		{
			name:   "run-without-potential-path",
			status: domain.RunStatusPartial,
			stages: []analysis.StageAnalysis{
				{Stage: "Q1", State: analysis.StageAnalysisSucceeded},
				{Stage: "Q2", State: analysis.StageAnalysisFailed},
				{Stage: "Q3", State: analysis.StageAnalysisSucceeded},
				{Stage: "Q4", State: analysis.StageAnalysisNotAnalyzed},
				{Stage: "Q5", State: analysis.StageAnalysisSucceeded},
			},
		},
	}

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runID := tc.name
			refForRun := ref
			refForRun.UID = "uid-history"
			basis := &domain.AnalysisBasis{WorkloadUID: refForRun.UID, CollectedAt: started.Add(time.Duration(i) * time.Minute)}
			run := domain.AnalysisRun{
				SchemaVersion: domain.SchemaVersion,
				AnalysisRunID: runID,
				RunType:       domain.RunTypeFullAnalysis,
				WorkloadRef:   refForRun,
				StartedAt:     basis.CollectedAt,
				Status:        tc.status,
				RequestedBy:   "USER",
				StageStatuses: []domain.StageRunStatus{{Stage: domain.StageQ3, Status: domain.StageStatusSucceeded}},
				InputBasis:    basis,
			}
			if err := store.Repositories().AnalysisRuns.Save(ctx, run); err != nil {
				t.Fatalf("Save AnalysisRun: %v", err)
			}

			paths := []analysis.Q3PotentialPath{}
			if tc.path != nil {
				paths = append(paths, *tc.path)
			}
			profile := analysis.ProfileSkeleton{
				SchemaVersion: domain.SchemaVersion,
				Profile: domain.WorkloadSecurityProfile{
					SchemaVersion: domain.SchemaVersion,
					WorkloadRef:   refForRun,
					Freshness:     domain.FreshnessFresh,
					LastUpdatedAt: started,
				},
				RunStatus:         tc.status,
				AnalysisRunID:     runID,
				StartedAt:         run.StartedAt,
				AnalysisBasis:     basis,
				StageAnalysis:     tc.stages,
				NotAnalyzedStages: []string{},
				Q3Scan: &analysis.Q3ScanProfile{
					AnalysisRunID: runID,
					Network:       &analysis.Q3NetworkProfile{PotentialPaths: paths},
				},
				Q5Risk:        &analysis.Q5RiskProfile{Evaluated: true, Authoritative: false},
				LastUpdatedAt: started,
			}
			if err := store.WorkloadProfiles().Save(ctx, runID, profile); err != nil {
				t.Fatalf("Save Profile: %v", err)
			}
		})
	}

	for _, tc := range tests {
		t.Run("restore/"+tc.name, func(t *testing.T) {
			profile, err := store.WorkloadProfiles().GetByAnalysisRun(ctx, tc.name)
			if err != nil {
				t.Fatalf("GetByAnalysisRun: %v", err)
			}
			if profile.AnalysisRunID != tc.name || profile.RunStatus != tc.status || len(profile.StageAnalysis) != len(tc.stages) {
				t.Fatalf("restored run metadata/stages = %+v, want run %q status %q and %d stages", profile, tc.name, tc.status, len(tc.stages))
			}
			for i, want := range tc.stages {
				if got := profile.StageAnalysis[i]; got.Stage != want.Stage || got.State != want.State {
					t.Errorf("stage %s = %+v, want %+v", want.Stage, got, want)
				}
			}
			if profile.Q3Scan == nil || profile.Q3Scan.AnalysisRunID != tc.name || profile.Q3Scan.Network == nil {
				t.Fatalf("Q3 snapshot is missing or bound to another Run: %+v", profile.Q3Scan)
			}
			paths := profile.Q3Scan.Network.PotentialPaths
			if tc.wantPath == "" {
				if len(paths) != 0 {
					t.Fatalf("restored Q3 paths = %+v, want none", paths)
				}
			} else if len(paths) != 1 || paths[0].PathID != tc.wantPath || paths[0].AssertionLevel != "POTENTIAL" || paths[0].Reachability != "POTENTIAL" || len(paths[0].EvidenceIDs) != 1 || paths[0].EvidenceIDs[0] != "evidence-q3-positive" {
				t.Fatalf("restored Q3 path = %+v, want run-specific Potential Path and Evidence", paths)
			}
			if profile.Q5Risk == nil || !profile.Q5Risk.Evaluated || profile.Q5Risk.Authoritative {
				t.Fatalf("restored Q5 state = %+v, want evaluated but non-authoritative snapshot", profile.Q5Risk)
			}
		})
	}
}
