package bootstrap

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

// ReplayArchive reuses Run and Profile readers with no live analysis workers.
// The separate reproduction database retains its own Run and Evidence keys.
type ReplayArchive struct {
	history      *analysis.Service
	reproduction *analysis.Service
	stores       []*sqlite.Store
}

func newReplay(ctx context.Context, opts Options) (*App, error) {
	cfg := opts.Config
	stat, err := os.Stat(cfg.Storage.EvidenceDir)
	if err != nil || !stat.IsDir() {
		return nil, errors.New("replay EvidenceFS directory is missing")
	}
	raw, err := evidence.New(evidence.Options{Root: cfg.Storage.EvidenceDir, MaxBytes: cfg.EvidenceStore.MaxBytes})
	if err != nil {
		return nil, err
	}
	archive := &ReplayArchive{}
	open := func(path string) (*analysis.Service, error) {
		store, err := sqlite.OpenArchive(ctx, path)
		if err != nil {
			return nil, err
		}
		archive.stores = append(archive.stores, store)
		repos := store.Repositories()
		return analysis.NewHistoricalReader(analysis.Options{
			Runs: repos.AnalysisRuns, Profiles: store.WorkloadProfiles(),
			Q1ProfileReader: q1ProfileReaderAdapter{evidence: repos.Evidence, findings: repos.Findings},
			Q2ProfileReader: q2ProfileReaderAdapter{evidence: repos.Evidence, findings: repos.Findings},
			Q3ProfileReader: q3ProfileReaderAdapter{evidence: repos.Evidence, findings: repos.Findings, raw: raw},
			Q4Incidents:     replayIncidents{store.RuntimeIncidents()},
		}), nil
	}
	archive.history, err = open(cfg.Storage.SQLitePath)
	if err != nil {
		return nil, err
	}
	reproductionPath := filepath.Join(filepath.Dir(cfg.Storage.SQLitePath), "reproduction.db")
	if _, err = os.Stat(reproductionPath); !errors.Is(err, os.ErrNotExist) {
		archive.reproduction, err = open(reproductionPath)
		if err != nil {
			_ = archive.stores[0].Close()
			return nil, err
		}
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &App{Config: cfg, Logger: logger, SQLite: archive.stores[0], Evidence: raw, Replay: archive}, nil
}

type replayIncidents struct{ *sqlite.RuntimeIncidentRepo }

func (replayIncidents) AnalyzeAndPersist(context.Context, q4incident.Request) (q4incident.Analysis, error) {
	return q4incident.Analysis{}, analysis.ErrReadPlaneUnavailable
}

func (r *ReplayArchive) Create(context.Context, analysis.CreateRequest) (analysis.CreateResult, error) {
	return analysis.CreateResult{}, analysis.ErrReadPlaneUnavailable
}

func (r *ReplayArchive) Get(ctx context.Context, id string) (domain.AnalysisRun, error) {
	run, err := r.history.Get(ctx, id)
	if r.reproduction != nil && errors.Is(err, analysis.ErrRunNotFound) {
		return r.reproduction.Get(ctx, id)
	}
	return run, err
}

func (r *ReplayArchive) ProfileByRun(ctx context.Context, id string) (analysis.ProfileSkeleton, error) {
	profile, err := r.history.ProfileByRun(ctx, id)
	if r.reproduction != nil && errors.Is(err, analysis.ErrProfileNotReady) {
		return r.reproduction.ProfileByRun(ctx, id)
	}
	return profile, err
}

func (r *ReplayArchive) Profile(ctx context.Context, ref domain.WorkloadRef) (analysis.ProfileSkeleton, error) {
	return r.history.Profile(ctx, ref)
}

func (r *ReplayArchive) ProfileForWorkloadRun(ctx context.Context, ref domain.WorkloadRef, id string) (analysis.ProfileSkeleton, error) {
	profile, err := r.history.ProfileForWorkloadRun(ctx, ref, id)
	if r.reproduction != nil && errors.Is(err, analysis.ErrRunNotFound) {
		return r.reproduction.ProfileForWorkloadRun(ctx, ref, id)
	}
	return profile, err
}

func (r *ReplayArchive) ListHistory(ctx context.Context, ref domain.WorkloadRef, prefix string, page, size int) (analysis.HistoryPage, error) {
	return r.history.ListHistory(ctx, ref, prefix, page, size)
}

func (r *ReplayArchive) ListWorkloads(ctx context.Context, namespace string) ([]workload.Discovery, error) {
	rows, err := r.stores[0].DB().QueryContext(ctx, `
		SELECT DISTINCT r.cluster, r.namespace, r.workload_kind, r.workload_name, r.workload_uid
		FROM analysis_runs r JOIN workload_profiles p USING(analysis_run_id)
		WHERE r.workload_uid <> '' AND (? = '' OR r.namespace = ?)
		ORDER BY r.cluster, r.namespace, r.workload_name, r.workload_uid`, namespace, namespace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []workload.Discovery
	for rows.Next() {
		var ref domain.WorkloadRef
		if err := rows.Scan(&ref.Cluster, &ref.Namespace, &ref.Kind, &ref.Name, &ref.UID); err != nil {
			return nil, err
		}
		ref.APIVersion = "apps/v1"
		items = append(items, workload.Discovery{Ref: ref})
	}
	return items, rows.Err()
}
