package storage_test

import (
	"context"
	"errors"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// fakeAnalysisRuns is a minimal in-memory implementation of the port, used to
// prove the interfaces are implementable without SQL or a database.
type fakeAnalysisRuns struct {
	byID map[string]domain.AnalysisRun
}

func (f *fakeAnalysisRuns) Save(_ context.Context, run domain.AnalysisRun) error {
	if _, exists := f.byID[run.AnalysisRunID]; exists {
		return storage.ErrAlreadyExists
	}
	f.byID[run.AnalysisRunID] = run
	return nil
}

func (f *fakeAnalysisRuns) ClaimPending(_ context.Context, id string) (domain.AnalysisRun, bool, error) {
	run, exists := f.byID[id]
	if !exists || run.Status != domain.RunStatusPending {
		return domain.AnalysisRun{}, false, nil
	}
	run.Status = domain.RunStatusRunning
	for i := range run.StageStatuses {
		if run.StageStatuses[i].Status == domain.StageStatusPending {
			run.StageStatuses[i].Status = domain.StageStatusRunning
		}
	}
	f.byID[id] = run
	return run, true, nil
}

func (f *fakeAnalysisRuns) Update(_ context.Context, run domain.AnalysisRun) error {
	if _, exists := f.byID[run.AnalysisRunID]; !exists {
		return storage.ErrNotFound
	}
	f.byID[run.AnalysisRunID] = run
	return nil
}

func (f *fakeAnalysisRuns) GetByID(_ context.Context, id string) (domain.AnalysisRun, error) {
	run, exists := f.byID[id]
	if !exists {
		return domain.AnalysisRun{}, storage.ErrNotFound
	}
	return run, nil
}

func (f *fakeAnalysisRuns) ListByWorkload(_ context.Context, ref domain.WorkloadRef, _ int) ([]domain.AnalysisRun, error) {
	var out []domain.AnalysisRun
	for _, run := range f.byID {
		if run.WorkloadRef.LogicalKey() == ref.LogicalKey() {
			out = append(out, run)
		}
	}
	return out, nil
}

func (f *fakeAnalysisRuns) ListByStatus(_ context.Context, status domain.AnalysisRunStatus, _ int) ([]domain.AnalysisRun, error) {
	var out []domain.AnalysisRun
	for _, run := range f.byID {
		if run.Status == status {
			out = append(out, run)
		}
	}
	return out, nil
}

// fakeHealth is a minimal readiness implementation.
type fakeHealth struct {
	err error
}

func (f fakeHealth) Ping(context.Context) error { return f.err }

// TestPortsAreImplementableWithoutInfrastructure proves the dependency-inversion
// rule from 05 §29: business code can be written against these interfaces with no
// SQL and no database present.
func TestPortsAreImplementableWithoutInfrastructure(t *testing.T) {
	repo := &fakeAnalysisRuns{byID: map[string]domain.AnalysisRun{}}

	var port storage.AnalysisRunRepository = repo

	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN00000000000000000001",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   domain.WorkloadRef{Cluster: "c", Namespace: "payment", Kind: "Deployment", Name: "payment-api"},
		Status:        domain.RunStatusRunning,
	}
	ctx := context.Background()

	if err := port.Save(ctx, run); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := port.Save(ctx, run); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Errorf("duplicate Save error = %v, want ErrAlreadyExists", err)
	}

	got, err := port.GetByID(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.AnalysisRunID != run.AnalysisRunID {
		t.Errorf("AnalysisRunID = %q", got.AnalysisRunID)
	}

	if _, err := port.GetByID(ctx, "run_absent"); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("GetByID(missing) error = %v, want ErrNotFound", err)
	}

	byWorkload, err := port.ListByWorkload(ctx, run.WorkloadRef, 10)
	if err != nil {
		t.Fatalf("ListByWorkload: %v", err)
	}
	if len(byWorkload) != 1 {
		t.Errorf("ListByWorkload returned %d runs, want 1", len(byWorkload))
	}

	byStatus, err := port.ListByStatus(ctx, domain.RunStatusRunning, 10)
	if err != nil {
		t.Fatalf("ListByStatus: %v", err)
	}
	if len(byStatus) != 1 {
		t.Errorf("ListByStatus returned %d runs, want 1", len(byStatus))
	}
}

// TestHealthPortIsImplementable verifies the readiness port.
func TestHealthPortIsImplementable(t *testing.T) {
	var health storage.Health = fakeHealth{}

	if err := health.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	var failing storage.Health = fakeHealth{err: errors.New("database is locked")}
	if err := failing.Ping(context.Background()); err == nil {
		t.Error("Ping should propagate the store failure")
	}
}

// TestSentinelErrorsAreDistinct guards against accidental error aliasing, which
// would make callers unable to distinguish "missing" from "conflict".
func TestSentinelErrorsAreDistinct(t *testing.T) {
	sentinels := map[string]error{
		"ErrNotFound":        storage.ErrNotFound,
		"ErrAlreadyExists":   storage.ErrAlreadyExists,
		"ErrConflict":        storage.ErrConflict,
		"ErrInvalidArgument": storage.ErrInvalidArgument,
	}

	seen := map[string]string{}
	for name, err := range sentinels {
		if err == nil {
			t.Fatalf("%s is nil", name)
		}
		if other, dup := seen[err.Error()]; dup {
			t.Errorf("%s and %s share the same message %q", name, other, err.Error())
		}
		seen[err.Error()] = name
	}
}
