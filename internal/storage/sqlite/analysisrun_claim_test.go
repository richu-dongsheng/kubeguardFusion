package sqlite_test

import (
	"context"
	"sync"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

func TestAnalysisRunClaimPendingIsIdempotent(t *testing.T) {
	store := newStore(t)
	repo := store.Repositories().AnalysisRuns
	ctx := context.Background()
	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN00000000000000000091",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   paymentWorkload(),
		Status:        domain.RunStatusPending,
		StageStatuses: []domain.StageRunStatus{{
			Stage: domain.StageQ2, Status: domain.StageStatusPending, Freshness: domain.FreshnessUnknown,
		}},
	}
	if err := repo.Save(ctx, run); err != nil {
		t.Fatalf("Save(): %v", err)
	}

	claimed, ok, err := repo.ClaimPending(ctx, run.AnalysisRunID)
	if err != nil || !ok {
		t.Fatalf("first ClaimPending() = (%v, %v), want claimed", claimed.Status, err)
	}
	if claimed.Status != domain.RunStatusRunning || claimed.StageStatuses[0].Status != domain.StageStatusRunning {
		t.Fatalf("claimed run statuses = %s/%s, want RUNNING/RUNNING", claimed.Status, claimed.StageStatuses[0].Status)
	}
	if _, ok, err := repo.ClaimPending(ctx, run.AnalysisRunID); err != nil || ok {
		t.Fatalf("duplicate ClaimPending() = claimed %v, err %v; want not claimed", ok, err)
	}
	got, err := repo.GetByID(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatalf("GetByID(): %v", err)
	}
	if got.Status != domain.RunStatusRunning || got.StageStatuses[0].Status != domain.StageStatusRunning {
		t.Fatalf("stored run statuses = %s/%s, want RUNNING/RUNNING", got.Status, got.StageStatuses[0].Status)
	}
	if _, ok, err := repo.ClaimPending(ctx, "missing"); err != nil || ok {
		t.Fatalf("ClaimPending(missing) = claimed %v, err %v; want not claimed", ok, err)
	}
}

func TestAnalysisRunConcurrentClaimsHaveSingleWinner(t *testing.T) {
	store := newStore(t)
	repo := store.Repositories().AnalysisRuns
	ctx := context.Background()
	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN00000000000000000093",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   paymentWorkload(),
		Status:        domain.RunStatusPending,
	}
	if err := repo.Save(ctx, run); err != nil {
		t.Fatalf("Save(): %v", err)
	}

	const attempts = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	winners := 0
	errorsSeen := make([]error, 0)
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, claimed, err := repo.ClaimPending(ctx, run.AnalysisRunID)
			mu.Lock()
			defer mu.Unlock()
			if claimed {
				winners++
			}
			if err != nil {
				errorsSeen = append(errorsSeen, err)
			}
		}()
	}
	wg.Wait()
	if len(errorsSeen) != 0 {
		t.Fatalf("concurrent claim errors: %v", errorsSeen)
	}
	if winners != 1 {
		t.Fatalf("successful claims = %d, want exactly one", winners)
	}
}
