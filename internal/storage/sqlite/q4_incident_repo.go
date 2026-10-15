package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// RuntimeIncidentRepo persists correlated Q4 results in the existing SQLite
// database. Runtime event Evidence remains canonical and immutable; this
// repository stores the Incident projection and its run/event relationships.
type RuntimeIncidentRepo struct{ db *sql.DB }

func (r *RuntimeIncidentRepo) SaveAnalysis(ctx context.Context, analysis q4incident.Analysis) (q4incident.Analysis, error) {
	if err := requireContext(ctx); err != nil {
		return q4incident.Analysis{}, err
	}
	if r == nil || r.db == nil {
		return q4incident.Analysis{}, errors.New("sqlite: store is not open")
	}
	if err := validateQ4IncidentAnalysis(analysis); err != nil {
		return q4incident.Analysis{}, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return q4incident.Analysis{}, errors.New("sqlite: begin Q4 incident transaction failed")
	}
	defer func() { _ = tx.Rollback() }()
	var runDoc string
	if err := tx.QueryRowContext(ctx, `SELECT doc FROM analysis_runs WHERE analysis_run_id=?`, analysis.AnalysisRunID).Scan(&runDoc); err != nil {
		return q4incident.Analysis{}, errors.New("sqlite: Q4 AnalysisRun is unavailable")
	}
	var run domain.AnalysisRun
	if json.Unmarshal([]byte(runDoc), &run) != nil || !sameQ4Workload(run.WorkloadRef, analysis.WorkloadRef) || run.InputBasis == nil ||
		run.InputBasis.WorkloadUID != analysis.AnalysisBasis.WorkloadUID || run.InputBasis.WorkloadGeneration != analysis.AnalysisBasis.WorkloadGeneration || run.InputBasis.WorkloadResourceVersion != analysis.AnalysisBasis.WorkloadResourceVersion {
		return q4incident.Analysis{}, errors.New("sqlite: Q4 AnalysisRun basis does not match result identity")
	}

	var existingHash, existingDoc string
	err = tx.QueryRowContext(ctx, `SELECT input_hash, doc FROM q4_incident_analyses WHERE analysis_run_id=?`, analysis.AnalysisRunID).Scan(&existingHash, &existingDoc)
	if err == nil {
		if existingHash != analysis.InputHash {
			return q4incident.Analysis{}, q4incident.ErrStoreConflict
		}
		var existing q4incident.Analysis
		if json.Unmarshal([]byte(existingDoc), &existing) != nil {
			return q4incident.Analysis{}, errors.New("sqlite: decode existing Q4 incident analysis failed")
		}
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return q4incident.Analysis{}, errors.New("sqlite: inspect existing Q4 incident analysis failed")
	}
	for i := range analysis.Incidents {
		record := &analysis.Incidents[i]
		var incidentID, workloadUID, podUID string
		err := tx.QueryRowContext(ctx, `SELECT incident_id,workload_uid,pod_uid FROM q4_runtime_incidents WHERE incident_key=?`, record.IncidentKey).Scan(&incidentID, &workloadUID, &podUID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return q4incident.Analysis{}, errors.New("sqlite: inspect correlated Q4 RuntimeIncident failed")
		}
		if workloadUID != analysis.WorkloadRef.UID || podUID != record.PodUID {
			return q4incident.Analysis{}, q4incident.ErrStoreConflict
		}
		record.Incident.IncidentID = incidentID
	}
	if err := validateQ4IncidentAnalysis(analysis); err != nil {
		return q4incident.Analysis{}, err
	}

	analysisDoc, err := json.Marshal(analysis)
	if err != nil {
		return q4incident.Analysis{}, storage.ErrInvalidArgument
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO q4_incident_analyses
		(analysis_run_id,workload_key,workload_uid,analysis_window_start,analysis_window_end,input_hash,created_at,doc)
		VALUES (?,?,?,?,?,?,?,?)`, analysis.AnalysisRunID, analysis.WorkloadRef.LogicalKey(), analysis.WorkloadRef.UID,
		formatTime(analysis.AnalysisWindow.Start), formatTime(analysis.AnalysisWindow.End), analysis.InputHash,
		formatTime(analysis.CreatedAt), string(analysisDoc))
	if err != nil {
		if isUniqueViolation(err) {
			return q4incident.Analysis{}, q4incident.ErrStoreConflict
		}
		return q4incident.Analysis{}, errors.New("sqlite: insert Q4 incident analysis failed")
	}
	for _, record := range analysis.Incidents {
		incident := record.Incident
		incidentDoc, marshalErr := json.Marshal(record)
		if marshalErr != nil {
			return q4incident.Analysis{}, storage.ErrInvalidArgument
		}
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO q4_runtime_incidents
			(incident_id,incident_key,first_analysis_run_id,workload_key,workload_uid,pod_uid,start_at,end_at,doc)
			VALUES (?,?,?,?,?,?,?,?,?)`, incident.IncidentID, record.IncidentKey, analysis.AnalysisRunID,
			analysis.WorkloadRef.LogicalKey(), analysis.WorkloadRef.UID, record.PodUID,
			formatTime(incident.StartAt), formatTime(*incident.EndAt), string(incidentDoc))
		if err != nil {
			return q4incident.Analysis{}, errors.New("sqlite: insert Q4 RuntimeIncident failed")
		}
		var storedID, storedWorkloadUID, storedPodUID string
		err = tx.QueryRowContext(ctx, `SELECT incident_id,workload_uid,pod_uid FROM q4_runtime_incidents WHERE incident_key=?`, record.IncidentKey).Scan(&storedID, &storedWorkloadUID, &storedPodUID)
		if err != nil || storedID != incident.IncidentID || storedWorkloadUID != analysis.WorkloadRef.UID || storedPodUID != record.PodUID {
			return q4incident.Analysis{}, q4incident.ErrStoreConflict
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO q4_incident_analysis_links (analysis_run_id,incident_id,doc) VALUES (?,?,?)`, analysis.AnalysisRunID, incident.IncidentID, string(incidentDoc)); err != nil {
			if isUniqueViolation(err) {
				return q4incident.Analysis{}, q4incident.ErrStoreConflict
			}
			return q4incident.Analysis{}, errors.New("sqlite: link Q4 incident to AnalysisRun failed")
		}
		for _, item := range record.Timeline {
			var evidenceID, eventDoc string
			err := tx.QueryRowContext(ctx, `SELECT evidence_id,doc FROM q4_runtime_events WHERE source=? AND event_key=?`, item.Source, item.EventKey).Scan(&evidenceID, &eventDoc)
			var sourceEvent q4runtime.RuntimeEvent
			if err == nil {
				err = json.Unmarshal([]byte(eventDoc), &sourceEvent)
			}
			if err != nil || evidenceID == "" || evidenceID != item.EvidenceID || sourceEvent.Assignment != q4runtime.AssignmentResolved || sourceEvent.WorkloadRef == nil ||
				!sameQ4Workload(*sourceEvent.WorkloadRef, analysis.WorkloadRef) || sourceEvent.PodUID != record.PodUID || sourceEvent.Cluster != analysis.WorkloadRef.Cluster || sourceEvent.Namespace != analysis.WorkloadRef.Namespace ||
				sourceEvent.Source != item.Source || sourceEvent.EventKey != item.EventKey || !sourceEvent.ObservedAt.Equal(item.ObservedAt) || !sourceEvent.IngestedAt.Equal(item.IngestedAt) || sourceEvent.EventType != item.EventType {
				return q4incident.Analysis{}, errors.New("sqlite: Q4 incident references missing runtime event Evidence")
			}
			var linkedIncidentID, linkedEvidenceID string
			err = tx.QueryRowContext(ctx, `SELECT incident_id,evidence_id FROM q4_incident_events WHERE source=? AND event_key=?`, item.Source, item.EventKey).Scan(&linkedIncidentID, &linkedEvidenceID)
			if err == nil {
				if linkedIncidentID != incident.IncidentID || linkedEvidenceID != item.EvidenceID {
					return q4incident.Analysis{}, q4incident.ErrStoreConflict
				}
				continue
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return q4incident.Analysis{}, errors.New("sqlite: inspect Q4 incident event association failed")
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO q4_incident_events (source,event_key,incident_id,evidence_id) VALUES (?,?,?,?)`, item.Source, item.EventKey, incident.IncidentID, item.EvidenceID); err != nil {
				if isUniqueViolation(err) {
					return q4incident.Analysis{}, q4incident.ErrStoreConflict
				}
				return q4incident.Analysis{}, errors.New("sqlite: link Q4 incident source event failed")
			}
		}
	}
	if err := tx.Commit(); err != nil {
		if isUniqueViolation(err) {
			return q4incident.Analysis{}, q4incident.ErrStoreConflict
		}
		return q4incident.Analysis{}, errors.New("sqlite: commit Q4 incident transaction failed")
	}
	return analysis, nil
}

func (r *RuntimeIncidentRepo) GetAnalysis(ctx context.Context, analysisRunID string) (q4incident.Analysis, bool, error) {
	if err := requireContext(ctx); err != nil {
		return q4incident.Analysis{}, false, err
	}
	if r == nil || r.db == nil {
		return q4incident.Analysis{}, false, errors.New("sqlite: store is not open")
	}
	if strings.TrimSpace(analysisRunID) == "" {
		return q4incident.Analysis{}, false, storage.ErrInvalidArgument
	}
	var doc string
	err := r.db.QueryRowContext(ctx, `SELECT doc FROM q4_incident_analyses WHERE analysis_run_id=?`, analysisRunID).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return q4incident.Analysis{}, false, nil
	}
	if err != nil {
		return q4incident.Analysis{}, false, errors.New("sqlite: query Q4 incident analysis failed")
	}
	var result q4incident.Analysis
	if err := json.Unmarshal([]byte(doc), &result); err != nil {
		return q4incident.Analysis{}, false, errors.New("sqlite: decode Q4 incident analysis failed")
	}
	if result.AnalysisRunID != analysisRunID {
		return q4incident.Analysis{}, false, errors.New("sqlite: Q4 incident analysis identity is inconsistent")
	}
	rows, err := r.db.QueryContext(ctx, `SELECT incident_id FROM q4_incident_analysis_links WHERE analysis_run_id=? ORDER BY incident_id`, analysisRunID)
	if err != nil {
		return q4incident.Analysis{}, false, errors.New("sqlite: query Q4 incident links failed")
	}
	defer rows.Close()
	linked := make([]string, 0, len(result.Incidents))
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return q4incident.Analysis{}, false, errors.New("sqlite: read Q4 incident link failed")
		}
		linked = append(linked, id)
	}
	if err := rows.Err(); err != nil {
		return q4incident.Analysis{}, false, errors.New("sqlite: iterate Q4 incident links failed")
	}
	want := make([]string, 0, len(result.Incidents))
	for _, record := range result.Incidents {
		want = append(want, record.Incident.IncidentID)
	}
	sort.Strings(want)
	if len(linked) != len(want) {
		return q4incident.Analysis{}, false, errors.New("sqlite: Q4 incident links are incomplete")
	}
	for i := range linked {
		if linked[i] != want[i] {
			return q4incident.Analysis{}, false, errors.New("sqlite: Q4 incident link identity is inconsistent")
		}
	}
	return result, true, nil
}

func validateQ4IncidentAnalysis(analysis q4incident.Analysis) error {
	ref := analysis.WorkloadRef
	if analysis.SchemaVersion != q4incident.SchemaVersion || analysis.AnalysisRunID == "" || ref.Cluster == "" || ref.Namespace == "" || ref.Kind != "Deployment" || ref.Name == "" || ref.UID == "" || ref.APIVersion != "apps/v1" ||
		analysis.AnalysisBasis.WorkloadUID != ref.UID || analysis.AnalysisBasis.WorkloadGeneration <= 0 || analysis.AnalysisBasis.WorkloadResourceVersion == "" ||
		analysis.AnalysisAt.IsZero() || analysis.AnalysisWindow.Start.IsZero() || analysis.AnalysisWindow.End.IsZero() || !analysis.AnalysisWindow.Start.Before(analysis.AnalysisWindow.End) ||
		!analysis.AnalysisWindow.End.Equal(analysis.AnalysisAt) || analysis.CreatedAt.IsZero() || !validSHA256(analysis.InputHash) || analysis.CompleteCoverage && len(analysis.Diagnostics) > 0 {
		return fmt.Errorf("%w: invalid analysis envelope", storage.ErrInvalidArgument)
	}
	if len(analysis.SourceCoverage) != 2 {
		return fmt.Errorf("%w: Q4 must retain both source coverage states", storage.ErrInvalidArgument)
	}
	seenSources := map[string]bool{}
	allSourcesComplete := true
	for _, source := range analysis.SourceCoverage {
		if (source.Source != q4runtime.SourceFalco && source.Source != q4runtime.SourceTetragon) || seenSources[source.Source] || source.ImportCount < 0 || source.EventCount < 0 || source.UnresolvedEventCount < 0 ||
			source.Complete && (!source.WindowCovered || !source.AuthenticityVerified || source.ImportCount == 0 || source.UnresolvedEventCount != 0 || len(source.Diagnostics) != 0) {
			return fmt.Errorf("%w: invalid Q4 source coverage", storage.ErrInvalidArgument)
		}
		seenSources[source.Source] = true
		allSourcesComplete = allSourcesComplete && source.Complete
	}
	if !seenSources[q4runtime.SourceFalco] || !seenSources[q4runtime.SourceTetragon] || analysis.CompleteCoverage != (allSourcesComplete && len(analysis.Diagnostics) == 0) {
		return fmt.Errorf("%w: Q4 coverage summary is inconsistent", storage.ErrInvalidArgument)
	}
	seen := map[string]bool{}
	for _, record := range analysis.Incidents {
		if err := validateQ4IncidentRecord(record, analysis); err != nil {
			return err
		}
		if seen[record.Incident.IncidentID] {
			return fmt.Errorf("%w: duplicate RuntimeIncident", storage.ErrInvalidArgument)
		}
		seen[record.Incident.IncidentID] = true
	}
	return nil
}

func validateQ4IncidentRecord(record q4incident.IncidentRecord, analysis q4incident.Analysis) error {
	incident := record.Incident
	if len(record.IncidentKey) != 64 || !validSHA256(record.IncidentKey) || !idgen.IsValidID(incident.IncidentID) || !strings.HasPrefix(incident.IncidentID, domain.PrefixIncident) ||
		incident.SchemaVersion != domain.SchemaVersion || incident.AnalysisRunID != analysis.AnalysisRunID || !sameQ4Workload(incident.WorkloadRef, analysis.WorkloadRef) ||
		incident.IncidentType != "FALCO_RULE_ALERT" || incident.IncidentState != domain.IncidentStateOpen || !incident.RuntimeThreatSeverity.IsValid() ||
		!incident.Confidence.IsValid() || incident.StartAt.IsZero() || incident.EndAt == nil || incident.EndAt.Before(incident.StartAt) ||
		incident.Producer != "KUBEGUARD_FUSION_Q4_INCIDENT" || incident.ProducerVersion != q4incident.ProducerVersion || record.PodUID == "" || (record.AssertionLevel != domain.AssertionPotential && record.AssertionLevel != domain.AssertionCorroborated) || record.WorkloadVersionRelation != "UNKNOWN" || len(record.Timeline) == 0 || len(record.Timeline) > 256 || len(record.SourceCoverage) != 2 {
		return fmt.Errorf("%w: invalid RuntimeIncident", storage.ErrInvalidArgument)
	}
	seenEvents, seenEvidence := map[string]bool{}, map[string]bool{}
	for _, item := range record.Timeline {
		key := item.Source + ":" + item.EventKey
		if (item.Source != q4runtime.SourceFalco && item.Source != q4runtime.SourceTetragon) || !validSHA256(item.EventKey) || item.EvidenceID == "" || item.ObservedAt.IsZero() || item.IngestedAt.IsZero() || !inQ4Window(item.ObservedAt, analysis.AnalysisWindow) || seenEvents[key] {
			return fmt.Errorf("%w: invalid Incident Timeline event", storage.ErrInvalidArgument)
		}
		seenEvents[key] = true
		seenEvidence[item.EvidenceID] = true
	}
	if len(seenEvidence) != len(incident.EvidenceRefs) {
		return fmt.Errorf("%w: Incident Evidence references do not match Timeline", storage.ErrInvalidArgument)
	}
	for _, ref := range incident.EvidenceRefs {
		if !seenEvidence[ref.EvidenceID] {
			return fmt.Errorf("%w: Incident Evidence reference is missing from Timeline", storage.ErrInvalidArgument)
		}
	}
	if record.AssertionLevel == domain.AssertionCorroborated {
		sources := map[string]bool{}
		for _, item := range record.Timeline {
			sources[item.Source] = true
		}
		allAuthentic := len(record.Provenance) > 0
		for _, provenance := range record.Provenance {
			allAuthentic = allAuthentic && provenance.Authentic
		}
		if !sources[q4runtime.SourceFalco] || !sources[q4runtime.SourceTetragon] || !allAuthentic || incident.Confidence != domain.ConfidenceMedium {
			return fmt.Errorf("%w: corroboration lacks trusted multi-source evidence", storage.ErrInvalidArgument)
		}
	} else if incident.Confidence != domain.ConfidenceLow {
		return fmt.Errorf("%w: potential-only Incident confidence is inconsistent", storage.ErrInvalidArgument)
	}
	return nil
}

func inQ4Window(value time.Time, window q4incident.Window) bool {
	return !value.Before(window.Start) && value.Before(window.End)
}

var _ q4incident.Repository = (*RuntimeIncidentRepo)(nil)
