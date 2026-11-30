// Command replay-q4 reproduces q4-007 using archived raw logs and identities.
// Only the new reproduction database and EvidenceFS receive writes.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	rt "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

const historicalRunID = "run_01M5MH37CRMSW2E5QJ2YSNA6V4"

func main() {
	input := flag.String("input", "", "directory containing unchanged q4-007 falco.jsonl and tetragon.jsonl")
	output := flag.String("archive", "", "reviewed replay directory containing history.db")
	flag.Parse()
	if *input == "" || *output == "" {
		flag.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := reproduce(ctx, *input, *output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type archivedAttribution struct {
	workload domain.WorkloadRef
	podUID   string
	podName  string
}

func (a archivedAttribution) Attribute(_ context.Context, event *rt.RuntimeEvent) (*domain.WorkloadRef, string, string) {
	if event.Cluster != a.workload.Cluster || event.Namespace != a.workload.Namespace || event.PodUID != a.podUID || event.PodName != a.podName {
		return nil, "", "ARCHIVED_POD_IDENTITY_MISMATCH"
	}
	return &a.workload, "ARCHIVED_POD_UID_OWNER_CHAIN", ""
}

type sourceFile struct {
	source, name, hash string
	count              int
}

var sources = []sourceFile{
	{rt.SourceFalco, "falco.jsonl", "6d412d7c35baa38427bbbaaf99aa2fe6e66fa72e4e194f126ad2ec8f1d328f1a", 1},
	{rt.SourceTetragon, "tetragon.jsonl", "5cd0d6b301174fcb2c357435022c5f76a755b2b32462d07fdd09d73413a4a6e8", 4},
}

func reproduce(ctx context.Context, input, output string) error {
	history, err := sqlite.OpenArchive(ctx, filepath.Join(output, "history.db"))
	if err != nil {
		return err
	}
	defer history.Close()
	old, found, err := history.RuntimeIncidents().GetAnalysis(ctx, historicalRunID)
	if err != nil || !found || len(old.Incidents) != 1 || len(old.Incidents[0].Timeline) != 1 {
		return errors.New("q4 replay: expected archived Falco-only analysis")
	}
	anchor := old.Incidents[0].Timeline[0]
	archivedEvent, err := history.RuntimeEvents().GetEvent(ctx, rt.SourceFalco, anchor.EventKey)
	if err != nil || archivedEvent.PodUID == "" || archivedEvent.PodName == "" || archivedEvent.WorkloadRef == nil ||
		archivedEvent.WorkloadRef.LogicalKey() != old.WorkloadRef.LogicalKey() ||
		archivedEvent.WorkloadRef.UID != old.WorkloadRef.UID || archivedEvent.WorkloadRef.APIVersion != old.WorkloadRef.APIVersion ||
		archivedEvent.Provenance.SourceFileSHA256 != sources[0].hash {
		return errors.New("q4 replay: archived Falco attribution does not match q4-007")
	}
	files, err := rt.NewJSONLFileSource(input, 1<<20)
	if err != nil {
		return err
	}
	for _, file := range sources {
		data, err := files.ReadFile(ctx, file.name)
		if err != nil || data.SHA256 != file.hash {
			return fmt.Errorf("q4 replay: archived %s source digest mismatch", file.source)
		}
	}

	dbPath := filepath.Join(output, "reproduction.db")
	evidencePath := filepath.Join(output, "reproduction-evidence")
	manifestPath := filepath.Join(output, "reproduction.json")
	for _, path := range []string{dbPath, evidencePath, manifestPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errors.New("q4 replay: choose an archive without existing reproduction files")
		}
	}
	store, err := sqlite.Open(ctx, sqlite.Options{Path: dbPath})
	if err != nil {
		return err
	}
	defer store.Close()
	raw, err := evidence.New(evidence.Options{Root: evidencePath, MaxBytes: 1 << 20})
	if err != nil {
		return err
	}
	ids := idgen.New(nil)
	started := time.Now().UTC()
	ref := old.WorkloadRef
	importer, err := rt.NewImporter(rt.ImporterOptions{
		Source: files, Attributor: archivedAttribution{ref, archivedEvent.PodUID, archivedEvent.PodName},
		Repository: store.RuntimeEvents(), Raw: raw, IDs: ids,
	})
	if err != nil {
		return err
	}
	for _, file := range sources {
		request := rt.ImportRequest{Source: file.source, RelativePath: file.name, DeclaredCluster: ref.Cluster, ProvenanceKind: rt.ProvenanceManual}
		record, err := importer.Import(ctx, request)
		if err != nil || record.SourceFileSHA256 != file.hash || record.NewEventCount != file.count ||
			record.ResolvedCount != file.count || record.Provenance.AuthenticityVerified {
			return fmt.Errorf("q4 replay: unexpected %s result", file.source)
		}
	}
	runID, err := ids.NewID(domain.PrefixAnalysisRun)
	if err != nil {
		return err
	}
	basis := old.AnalysisBasis
	run := domain.AnalysisRun{SchemaVersion: domain.SchemaVersion, AnalysisRunID: runID,
		WorkloadRef: ref, RunType: domain.RunTypeTargetedRefresh, InputBasis: &basis,
		StartedAt: started, Status: domain.RunStatusRunning, RequestedBy: "OFFLINE_REPRODUCTION"}
	if err := store.Repositories().AnalysisRuns.Save(ctx, run); err != nil {
		return err
	}
	service, err := incident.NewService(store.RuntimeEvents(), store.RuntimeIncidents(), incident.DefaultLookback, ids)
	if err != nil {
		return err
	}
	// Q4 uses AnalysisAt as the event-window anchor. Pin the historic anchor
	// here, while the new Run and manifest describe actual execution time.
	result, err := service.AnalyzeAndPersist(ctx, incident.Request{
		AnalysisRunID: runID, WorkloadRef: ref, AnalysisBasis: basis, AnalysisAt: old.AnalysisAt,
	})
	if err != nil || len(result.Incidents) != 1 || result.CompleteCoverage {
		return errors.New("q4 replay: expected one unverified analysis result")
	}
	linked := result.Incidents[0]
	if len(linked.Timeline) != 3 || linked.Incident.IncidentState != domain.IncidentStateOpen ||
		linked.AssertionLevel != domain.AssertionPotential || linked.Incident.Confidence != domain.ConfidenceLow ||
		slices.Contains(linked.Diagnostics, "TETRAGON_SUPPORTING_EVIDENCE_NOT_MATCHED") {
		return errors.New("q4 replay: expected the archived shell to correlate without elevating its assertion")
	}
	for _, event := range linked.Timeline {
		if event.Process.Binary != "sh" || event.EvidenceID == "" {
			return errors.New("q4 replay: unexpected process or missing Evidence link")
		}
	}
	completed := time.Now().UTC()
	run.Status, run.CompletedAt = domain.RunStatusPartial, &completed
	run.StageStatuses = []domain.StageRunStatus{{Stage: "Q4", Status: domain.StageStatusSucceeded}}
	run.OutputRefs = []domain.ObjectRef{{Type: domain.RefTypeRuntimeIncident, ID: linked.Incident.IncidentID}}
	if err := store.Repositories().AnalysisRuns.Update(ctx, run); err != nil {
		return err
	}
	profile := analysis.ProfileSkeleton{SchemaVersion: domain.SchemaVersion, AnalysisRunID: runID, RunStatus: run.Status,
		StartedAt: started, CompletedAt: &completed, AnalysisBasis: &basis, LastUpdatedAt: completed,
		StageAnalysis:     []analysis.StageAnalysis{{Stage: "Q4", Label: analysis.StageLabels["Q4"], State: analysis.StageAnalysisSucceeded}},
		NotAnalyzedStages: []string{"Q1", "Q2", "Q3", "Q5"},
		Profile:           domain.WorkloadSecurityProfile{SchemaVersion: domain.SchemaVersion, WorkloadRef: ref, Freshness: domain.FreshnessUnknown},
	}
	if err := store.WorkloadProfiles().Save(ctx, runID, profile); err != nil {
		return err
	}
	if _, err := store.DB().ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return err
	}
	if _, err := store.DB().ExecContext(ctx, "PRAGMA journal_mode=DELETE"); err != nil {
		return err
	}
	manifest := map[string]any{
		"analysis_run_id": runID, "historical_run_id": historicalRunID, "historical_analysis_at": old.AnalysisAt,
		"reproduced_at": completed, "first_event_at": linked.Timeline[0].ObservedAt, "last_event_at": linked.Timeline[2].ObservedAt,
		"evidence_ids": linked.Incident.EvidenceRefs, "incident_id": linked.Incident.IncidentID,
		"source_hashes": map[string]string{"falco.jsonl": sources[0].hash, "tetragon.jsonl": sources[1].hash},
	}
	contents, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(manifestPath, contents, 0600); err != nil {
		return err
	}
	fmt.Printf("q4-007 reproduced as %s, source analysis %s, status OPEN/POTENTIAL/LOW\n", runID, historicalRunID)
	return nil
}
