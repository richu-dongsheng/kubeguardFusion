package sqlite

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// RuntimeEventRepo persists Q4 import provenance, normalized events and any
// truthful canonical Evidence using the platform's existing SQLite connection.
type RuntimeEventRepo struct{ db *sql.DB }

func (r *RuntimeEventRepo) FindImport(ctx context.Context, source, fileHash string) (q4runtime.ImportRecord, bool, error) {
	if err := requireContext(ctx); err != nil {
		return q4runtime.ImportRecord{}, false, err
	}
	if r == nil || r.db == nil {
		return q4runtime.ImportRecord{}, false, errors.New("sqlite: store is not open")
	}
	if !validQ4Source(source) || !validSHA256(fileHash) {
		return q4runtime.ImportRecord{}, false, storage.ErrInvalidArgument
	}
	var doc string
	err := r.db.QueryRowContext(ctx, `SELECT doc FROM q4_runtime_imports WHERE source=? AND source_file_sha256=?`, source, fileHash).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return q4runtime.ImportRecord{}, false, nil
	}
	if err != nil {
		return q4runtime.ImportRecord{}, false, errors.New("sqlite: query Q4 import failed")
	}
	var record q4runtime.ImportRecord
	if err := json.Unmarshal([]byte(doc), &record); err != nil {
		return q4runtime.ImportRecord{}, false, errors.New("sqlite: decode Q4 import failed")
	}
	return record, true, nil
}

func (r *RuntimeEventRepo) SaveImport(ctx context.Context, record q4runtime.ImportRecord, events []q4runtime.RuntimeEvent) (q4runtime.ImportRecord, error) {
	if err := requireContext(ctx); err != nil {
		return q4runtime.ImportRecord{}, err
	}
	if r == nil || r.db == nil {
		return q4runtime.ImportRecord{}, errors.New("sqlite: store is not open")
	}
	if err := validateQ4Import(record, events); err != nil {
		return q4runtime.ImportRecord{}, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return q4runtime.ImportRecord{}, errors.New("sqlite: begin Q4 import transaction failed")
	}
	defer func() { _ = tx.Rollback() }()
	doc, err := json.Marshal(record)
	if err != nil {
		return q4runtime.ImportRecord{}, storage.ErrInvalidArgument
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO q4_runtime_imports (import_key,source,source_file_sha256,imported_at,observed_event_count,new_event_count,raw_ref,doc) VALUES (?,?,?,?,?,?,?,?)`,
		record.ImportKey, record.Source, record.SourceFileSHA256, formatTime(record.ImportedAt), record.EventCount, 0, record.RawRef, string(doc))
	if err != nil {
		if isUniqueViolation(err) {
			return q4runtime.ImportRecord{}, q4runtime.ErrImportExists
		}
		return q4runtime.ImportRecord{}, errors.New("sqlite: insert Q4 import failed")
	}
	newCount := 0
	for _, event := range events {
		if err := ctx.Err(); err != nil {
			return q4runtime.ImportRecord{}, err
		}
		eventDoc, err := json.Marshal(event)
		if err != nil {
			return q4runtime.ImportRecord{}, storage.ErrInvalidArgument
		}
		var workloadKey string
		if event.WorkloadRef != nil {
			workloadKey = event.WorkloadRef.LogicalKey()
		}
		result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO q4_runtime_events (source,event_key,observed_at,ingested_at,cluster,namespace,workload_key,pod_uid,assignment,evidence_id,doc) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			event.Source, event.EventKey, formatTime(event.ObservedAt), formatTime(event.IngestedAt), event.Cluster, event.Namespace, workloadKey, event.PodUID, event.Assignment, nil, string(eventDoc))
		if err != nil {
			return q4runtime.ImportRecord{}, errors.New("sqlite: insert Q4 runtime event failed")
		}
		inserted, err := result.RowsAffected()
		if err != nil {
			return q4runtime.ImportRecord{}, errors.New("sqlite: inspect Q4 runtime event insert failed")
		}
		if inserted == 1 {
			newCount++
			if event.Evidence != nil {
				if err := insertEvidence(ctx, tx, *event.Evidence); err != nil {
					return q4runtime.ImportRecord{}, err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE q4_runtime_events SET evidence_id=? WHERE source=? AND event_key=?`, event.Evidence.EvidenceID, event.Source, event.EventKey); err != nil {
					return q4runtime.ImportRecord{}, errors.New("sqlite: link Q4 runtime evidence failed")
				}
			}
			if !event.AttributionSampledAt.IsZero() {
				attempt := q4runtime.AttributionAttempt{
					Source: event.Source, EventKey: event.EventKey, AttemptedAt: event.AttributionSampledAt,
					Cluster: event.Cluster, Namespace: event.Namespace, PodUID: event.PodUID,
					PreviousAssignment: q4runtime.AssignmentUnresolved, Assignment: event.Assignment,
					Resolution: event.Resolution, DiagnosticCodes: append([]string(nil), event.AttributionDiagnosticCodes...),
					WorkloadRef: event.WorkloadRef,
				}
				if err := insertQ4AttributionAttempt(ctx, tx, attempt); err != nil {
					return q4runtime.ImportRecord{}, err
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO q4_runtime_import_events (import_key,source,event_key) VALUES (?,?,?)`, record.ImportKey, event.Source, event.EventKey); err != nil {
			return q4runtime.ImportRecord{}, errors.New("sqlite: link Q4 import event failed")
		}
	}
	record.NewEventCount = newCount
	doc, err = json.Marshal(record)
	if err != nil {
		return q4runtime.ImportRecord{}, storage.ErrInvalidArgument
	}
	if _, err := tx.ExecContext(ctx, `UPDATE q4_runtime_imports SET new_event_count=?,doc=? WHERE import_key=?`, newCount, string(doc), record.ImportKey); err != nil {
		return q4runtime.ImportRecord{}, errors.New("sqlite: update Q4 import summary failed")
	}
	if err := tx.Commit(); err != nil {
		if isUniqueViolation(err) {
			return q4runtime.ImportRecord{}, q4runtime.ErrImportExists
		}
		return q4runtime.ImportRecord{}, errors.New("sqlite: commit Q4 import transaction failed")
	}
	return record, nil
}

func (r *RuntimeEventRepo) GetEvent(ctx context.Context, source, eventKey string) (q4runtime.RuntimeEvent, error) {
	if err := requireContext(ctx); err != nil {
		return q4runtime.RuntimeEvent{}, err
	}
	if r == nil || r.db == nil {
		return q4runtime.RuntimeEvent{}, errors.New("sqlite: store is not open")
	}
	if !validQ4Source(source) || !validSHA256(eventKey) {
		return q4runtime.RuntimeEvent{}, storage.ErrInvalidArgument
	}
	var doc string
	err := r.db.QueryRowContext(ctx, `SELECT doc FROM q4_runtime_events WHERE source=? AND event_key=?`, source, strings.ToLower(eventKey)).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return q4runtime.RuntimeEvent{}, q4runtime.ErrEventNotFound
	}
	if err != nil {
		return q4runtime.RuntimeEvent{}, errors.New("sqlite: query Q4 runtime event failed")
	}
	var event q4runtime.RuntimeEvent
	if err := json.Unmarshal([]byte(doc), &event); err != nil || event.Source != source || event.EventKey != strings.ToLower(eventKey) {
		return q4runtime.RuntimeEvent{}, errors.New("sqlite: decode Q4 runtime event failed")
	}
	return event, nil
}

// RecordAttribution appends the attempt and changes only the current assignment
// projection in one transaction. The immutable event Evidence and raw artifact
// are deliberately left as they were first persisted.
func (r *RuntimeEventRepo) RecordAttribution(ctx context.Context, attempt q4runtime.AttributionAttempt) (q4runtime.RuntimeEvent, error) {
	if err := requireContext(ctx); err != nil {
		return q4runtime.RuntimeEvent{}, err
	}
	if r == nil || r.db == nil {
		return q4runtime.RuntimeEvent{}, errors.New("sqlite: store is not open")
	}
	if err := validateQ4AttributionAttempt(attempt); err != nil {
		return q4runtime.RuntimeEvent{}, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return q4runtime.RuntimeEvent{}, errors.New("sqlite: begin Q4 attribution transaction failed")
	}
	defer func() { _ = tx.Rollback() }()

	var doc string
	err = tx.QueryRowContext(ctx, `SELECT doc FROM q4_runtime_events WHERE source=? AND event_key=?`, attempt.Source, attempt.EventKey).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return q4runtime.RuntimeEvent{}, q4runtime.ErrEventNotFound
	}
	if err != nil {
		return q4runtime.RuntimeEvent{}, errors.New("sqlite: query Q4 event for attribution failed")
	}
	var event q4runtime.RuntimeEvent
	if json.Unmarshal([]byte(doc), &event) != nil || event.Source != attempt.Source || event.EventKey != attempt.EventKey {
		return q4runtime.RuntimeEvent{}, errors.New("sqlite: decode Q4 event for attribution failed")
	}
	if event.Cluster != attempt.Cluster || event.Namespace != attempt.Namespace || event.PodUID != attempt.PodUID {
		return q4runtime.RuntimeEvent{}, q4runtime.ErrAttributionConflict
	}
	if event.Assignment == q4runtime.AssignmentResolved {
		if attempt.Assignment == q4runtime.AssignmentResolved && event.WorkloadRef != nil && attempt.WorkloadRef != nil && sameQ4Workload(*event.WorkloadRef, *attempt.WorkloadRef) {
			return event, nil
		}
		return q4runtime.RuntimeEvent{}, q4runtime.ErrAttributionConflict
	}
	if event.Assignment != q4runtime.AssignmentUnresolved || attempt.PreviousAssignment != event.Assignment {
		return q4runtime.RuntimeEvent{}, q4runtime.ErrAttributionConflict
	}

	workloadKey := ""
	if attempt.Assignment == q4runtime.AssignmentResolved {
		if attempt.WorkloadRef == nil || !validQ4ResolvedWorkload(*attempt.WorkloadRef, event) || attempt.Resolution == "" {
			return q4runtime.RuntimeEvent{}, storage.ErrInvalidArgument
		}
		ref := *attempt.WorkloadRef
		event.WorkloadRef = &ref
		workloadKey = ref.LogicalKey()
	} else {
		event.WorkloadRef = nil
	}
	if len(attempt.DiagnosticCodes) > 0 {
		for _, code := range attempt.DiagnosticCodes {
			event.DiagnosticCodes = appendQ4Diagnostic(event.DiagnosticCodes, code)
			event.AttributionDiagnosticCodes = appendQ4Diagnostic(event.AttributionDiagnosticCodes, code)
		}
	}
	event.Assignment = attempt.Assignment
	event.Resolution = attempt.Resolution
	event.AttributionSampledAt = attempt.AttemptedAt.UTC()
	updated, err := json.Marshal(event)
	if err != nil {
		return q4runtime.RuntimeEvent{}, storage.ErrInvalidArgument
	}
	result, err := tx.ExecContext(ctx, `UPDATE q4_runtime_events SET workload_key=?,assignment=?,doc=? WHERE source=? AND event_key=? AND assignment=?`,
		workloadKey, attempt.Assignment, string(updated), attempt.Source, attempt.EventKey, q4runtime.AssignmentUnresolved)
	if err != nil {
		return q4runtime.RuntimeEvent{}, errors.New("sqlite: update Q4 attribution projection failed")
	}
	rows, err := result.RowsAffected()
	if err != nil || rows != 1 {
		return q4runtime.RuntimeEvent{}, q4runtime.ErrAttributionConflict
	}
	attempt.WorkloadRef = event.WorkloadRef
	if err := insertQ4AttributionAttempt(ctx, tx, attempt); err != nil {
		return q4runtime.RuntimeEvent{}, err
	}
	if err := tx.Commit(); err != nil {
		return q4runtime.RuntimeEvent{}, errors.New("sqlite: commit Q4 attribution transaction failed")
	}
	return event, nil
}

func (r *RuntimeEventRepo) ListAttributionAttempts(ctx context.Context, source, eventKey string) ([]q4runtime.AttributionAttempt, error) {
	if err := requireContext(ctx); err != nil {
		return nil, err
	}
	if r == nil || r.db == nil {
		return nil, errors.New("sqlite: store is not open")
	}
	if !validQ4Source(source) || !validSHA256(eventKey) {
		return nil, storage.ErrInvalidArgument
	}
	rows, err := r.db.QueryContext(ctx, `SELECT attempt_id,attempted_at,cluster,namespace,pod_uid,previous_assignment,assignment,resolution,diagnostic_codes,workload_key,workload_uid FROM q4_runtime_attribution_attempts WHERE source=? AND event_key=? ORDER BY attempt_id`, source, strings.ToLower(eventKey))
	if err != nil {
		return nil, errors.New("sqlite: query Q4 attribution audit failed")
	}
	defer rows.Close()
	var out []q4runtime.AttributionAttempt
	for rows.Next() {
		var attempt q4runtime.AttributionAttempt
		var attemptedAt, diagnosticJSON, workloadKey, workloadUID string
		if err := rows.Scan(&attempt.ID, &attemptedAt, &attempt.Cluster, &attempt.Namespace, &attempt.PodUID,
			&attempt.PreviousAssignment, &attempt.Assignment, &attempt.Resolution, &diagnosticJSON, &workloadKey, &workloadUID); err != nil {
			return nil, errors.New("sqlite: read Q4 attribution audit failed")
		}
		attempt.Source, attempt.EventKey = source, strings.ToLower(eventKey)
		parsedAt, err := parseTime(attemptedAt)
		if err != nil || json.Unmarshal([]byte(diagnosticJSON), &attempt.DiagnosticCodes) != nil {
			return nil, errors.New("sqlite: decode Q4 attribution audit failed")
		}
		attempt.AttemptedAt = parsedAt
		if workloadKey != "" || workloadUID != "" {
			// The exact WorkloadRef is in the associated immutable event audit
			// projection. This tuple preserves the UID-qualified association here.
			name := strings.TrimPrefix(workloadKey, attempt.Cluster+"/"+attempt.Namespace+"/Deployment/")
			if name == workloadKey || name == "" {
				return nil, errors.New("sqlite: Q4 attribution audit workload identity is inconsistent")
			}
			attempt.WorkloadRef = &domain.WorkloadRef{Cluster: attempt.Cluster, Namespace: attempt.Namespace, Kind: "Deployment", Name: name, UID: workloadUID, APIVersion: "apps/v1"}
		}
		out = append(out, attempt)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.New("sqlite: iterate Q4 attribution audit failed")
	}
	return out, nil
}

func insertQ4AttributionAttempt(ctx context.Context, execer contextSQLExecer, attempt q4runtime.AttributionAttempt) error {
	if err := validateQ4AttributionAttempt(attempt); err != nil {
		return err
	}
	diagnostics, err := json.Marshal(attempt.DiagnosticCodes)
	if err != nil {
		return storage.ErrInvalidArgument
	}
	workloadKey, workloadUID := "", ""
	if attempt.WorkloadRef != nil {
		workloadKey, workloadUID = attempt.WorkloadRef.LogicalKey(), attempt.WorkloadRef.UID
	}
	if _, err := execer.ExecContext(ctx, `INSERT INTO q4_runtime_attribution_attempts
		(source,event_key,attempted_at,cluster,namespace,pod_uid,previous_assignment,assignment,resolution,diagnostic_codes,workload_key,workload_uid)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, attempt.Source, attempt.EventKey, formatTime(attempt.AttemptedAt), attempt.Cluster,
		attempt.Namespace, attempt.PodUID, attempt.PreviousAssignment, attempt.Assignment, attempt.Resolution,
		string(diagnostics), workloadKey, workloadUID); err != nil {
		return errors.New("sqlite: insert Q4 attribution audit failed")
	}
	return nil
}

func validateQ4AttributionAttempt(attempt q4runtime.AttributionAttempt) error {
	if !validQ4Source(attempt.Source) || !validSHA256(attempt.EventKey) || attempt.AttemptedAt.IsZero() ||
		attempt.PreviousAssignment != q4runtime.AssignmentUnresolved ||
		(attempt.Assignment != q4runtime.AssignmentResolved && attempt.Assignment != q4runtime.AssignmentUnresolved) ||
		len(attempt.DiagnosticCodes) > 32 || !validQ4DiagnosticCodes(attempt.DiagnosticCodes) {
		return fmt.Errorf("%w: invalid Q4 attribution attempt", storage.ErrInvalidArgument)
	}
	if attempt.Assignment == q4runtime.AssignmentResolved {
		if attempt.WorkloadRef == nil || attempt.Resolution == "" || attempt.WorkloadRef.Cluster != attempt.Cluster ||
			attempt.WorkloadRef.Namespace != attempt.Namespace || attempt.WorkloadRef.Kind != "Deployment" ||
			attempt.WorkloadRef.APIVersion != "apps/v1" || attempt.WorkloadRef.Name == "" || attempt.WorkloadRef.UID == "" {
			return fmt.Errorf("%w: resolved Q4 attribution lacks matching Workload identity", storage.ErrInvalidArgument)
		}
	} else if attempt.WorkloadRef != nil || attempt.Resolution != "" || len(attempt.DiagnosticCodes) == 0 {
		return fmt.Errorf("%w: unresolved Q4 attribution must retain a diagnostic", storage.ErrInvalidArgument)
	}
	return nil
}

func validQ4DiagnosticCodes(codes []string) bool {
	for _, code := range codes {
		if len(code) == 0 || len(code) > 80 {
			return false
		}
		for _, char := range code {
			if !((char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '_') {
				return false
			}
		}
	}
	return true
}

func validQ4ResolvedWorkload(ref domain.WorkloadRef, event q4runtime.RuntimeEvent) bool {
	return ref.Cluster == event.Cluster && ref.Namespace == event.Namespace && ref.Kind == "Deployment" &&
		ref.APIVersion == "apps/v1" && ref.Name != "" && ref.UID != ""
}

func appendQ4Diagnostic(codes []string, code string) []string {
	for _, existing := range codes {
		if existing == code {
			return codes
		}
	}
	return append(codes, code)
}

func (r *RuntimeEventRepo) ListImports(ctx context.Context, source string, limit int) ([]q4runtime.ImportRecord, error) {
	if err := requireContext(ctx); err != nil {
		return nil, err
	}
	if r == nil || r.db == nil {
		return nil, errors.New("sqlite: store is not open")
	}
	if source != "" && !validQ4Source(source) {
		return nil, storage.ErrInvalidArgument
	}
	limit = normalizeQ4Limit(limit)
	query := `SELECT doc FROM q4_runtime_imports ORDER BY imported_at DESC, import_key DESC LIMIT ?`
	args := []any{limit}
	if source != "" {
		query = `SELECT doc FROM q4_runtime_imports WHERE source=? ORDER BY imported_at DESC, import_key DESC LIMIT ?`
		args = []any{source, limit}
	}
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, errors.New("sqlite: query Q4 imports failed")
	}
	defer rows.Close()
	var out []q4runtime.ImportRecord
	for rows.Next() {
		var doc string
		var record q4runtime.ImportRecord
		if err := rows.Scan(&doc); err != nil {
			return nil, errors.New("sqlite: read Q4 import failed")
		}
		if err := json.Unmarshal([]byte(doc), &record); err != nil {
			return nil, errors.New("sqlite: decode Q4 import failed")
		}
		out = append(out, record)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.New("sqlite: iterate Q4 imports failed")
	}
	return out, nil
}

func (r *RuntimeEventRepo) ListEvents(ctx context.Context, filter q4runtime.ImportFilter) ([]q4runtime.RuntimeEvent, error) {
	if err := requireContext(ctx); err != nil {
		return nil, err
	}
	if r == nil || r.db == nil {
		return nil, errors.New("sqlite: store is not open")
	}
	if filter.Source != "" && !validQ4Source(filter.Source) {
		return nil, storage.ErrInvalidArgument
	}
	limit := normalizeQ4Limit(filter.Limit)
	where := make([]string, 0, 4)
	args := make([]any, 0, 5)
	if filter.Source != "" {
		where = append(where, "source=?")
		args = append(args, filter.Source)
	}
	if filter.ImportKey != "" {
		where = append(where, "EXISTS (SELECT 1 FROM q4_runtime_import_events ie WHERE ie.import_key=? AND ie.source=q4_runtime_events.source AND ie.event_key=q4_runtime_events.event_key)")
		args = append(args, filter.ImportKey)
	}
	if filter.WorkloadKey != "" {
		where = append(where, "workload_key=?")
		args = append(args, filter.WorkloadKey)
	}
	if filter.Unresolved {
		where = append(where, "assignment=?")
		args = append(args, q4runtime.AssignmentUnresolved)
	}
	if !filter.Before.IsZero() {
		where = append(where, "observed_at<?")
		args = append(args, formatTime(filter.Before))
	}
	query := `SELECT doc FROM q4_runtime_events`
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	query += ` ORDER BY observed_at DESC, ingested_at DESC, source, event_key LIMIT ?`
	args = append(args, limit)
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, errors.New("sqlite: query Q4 events failed")
	}
	defer rows.Close()
	var out []q4runtime.RuntimeEvent
	for rows.Next() {
		var doc string
		var event q4runtime.RuntimeEvent
		if err := rows.Scan(&doc); err != nil {
			return nil, errors.New("sqlite: read Q4 event failed")
		}
		if err := json.Unmarshal([]byte(doc), &event); err != nil {
			return nil, errors.New("sqlite: decode Q4 event failed")
		}
		out = append(out, event)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.New("sqlite: iterate Q4 events failed")
	}
	return out, nil
}

func validateQ4Import(record q4runtime.ImportRecord, events []q4runtime.RuntimeEvent) error {
	if !validQ4Source(record.Source) || !validSHA256(record.SourceFileSHA256) || !validSHA256(record.ArtifactSHA256) ||
		record.ImportKey != strings.ToLower(record.Source)+":"+record.SourceFileSHA256 || record.RawRef != "q4/"+strings.ToLower(record.Source)+"/"+record.SourceFileSHA256+".json" ||
		record.ImportedAt.IsZero() || record.CollectedAt != nil && record.CollectedAt.IsZero() || record.FileSize <= 0 || record.EventCount != len(events) || record.EventCount <= 0 ||
		record.ResolvedCount < 0 || record.UnresolvedCount < 0 || record.ResolvedCount+record.UnresolvedCount != record.EventCount ||
		!validQ4Window(record.AnalysisWindow) ||
		record.Provenance.SourceFileSHA256 != record.SourceFileSHA256 || record.Provenance.FormatVersion != q4runtime.SchemaVersion || record.Provenance.AuthenticityVerified ||
		(record.Provenance.Kind != q4runtime.ProvenanceManual && record.Provenance.Kind != q4runtime.ProvenanceFixture) {
		return fmt.Errorf("%w: invalid Q4 import metadata", storage.ErrInvalidArgument)
	}
	for _, event := range events {
		if event.SchemaVersion != q4runtime.SchemaVersion || event.Source != record.Source || !validSHA256(event.EventKey) || event.EventType == "" || event.ObservedAt.IsZero() || event.IngestedAt.IsZero() ||
			(event.Assignment != q4runtime.AssignmentResolved && event.Assignment != q4runtime.AssignmentUnresolved) || event.Provenance.SourceFileSHA256 != record.SourceFileSHA256 ||
			!event.AttributionSampledAt.IsZero() && (event.AttributionSampledAt.Before(event.IngestedAt.Add(-time.Minute)) || event.AttributionSampledAt.After(event.IngestedAt.Add(5*time.Minute)) || !validQ4DiagnosticCodes(event.AttributionDiagnosticCodes)) ||
			event.Evidence != nil && !validQ4Evidence(*event.Evidence, event, record) {
			return fmt.Errorf("%w: invalid Q4 runtime event", storage.ErrInvalidArgument)
		}
		if event.Assignment == q4runtime.AssignmentResolved {
			if event.WorkloadRef == nil || event.WorkloadRef.UID == "" || event.Cluster != event.WorkloadRef.Cluster || event.Namespace != event.WorkloadRef.Namespace || event.Evidence == nil || event.Evidence.SubjectRef.Workload == nil {
				return fmt.Errorf("%w: resolved Q4 event lacks a matching workload", storage.ErrInvalidArgument)
			}
		}
	}
	return nil
}

func validQ4Evidence(e domain.Evidence, event q4runtime.RuntimeEvent, record q4runtime.ImportRecord) bool {
	if e.SchemaVersion != domain.SchemaVersion || e.EvidenceID == "" || e.Source != event.Source || e.EvidenceType != "RUNTIME_EVENT" || e.AnalysisRunID != "" ||
		e.RawRef != record.RawRef || e.Sensitive || !e.Redacted || e.AssertionLevel != domain.AssertionPotential || e.CollectedAt != event.IngestedAt ||
		e.Producer != "KUBEGUARD_FUSION_Q4_RUNTIME" || e.ProducerVersion != q4runtime.ProducerVersion || e.Summary == "" || e.SubjectRef.LogicalKey() == "" ||
		!e.AssertionLevel.IsValid() {
		return false
	}
	artifactDigest, ok := e.Attributes["artifact_sha256"].(string)
	if !ok || artifactDigest != record.ArtifactSHA256 {
		return false
	}
	switch e.SubjectRef.Kind {
	case domain.SubjectKindWorkload:
		return e.SubjectRef.Workload != nil && event.WorkloadRef != nil && sameQ4Workload(*e.SubjectRef.Workload, *event.WorkloadRef)
	case domain.SubjectKindK8sResource:
		return e.SubjectRef.Resource != nil && e.SubjectRef.Resource.Kind == "Pod" && e.SubjectRef.Resource.Name != "" && e.SubjectRef.Resource.APIVersion == "v1" && e.SubjectRef.Resource.Cluster == event.Cluster && e.SubjectRef.Resource.Namespace == event.Namespace && e.SubjectRef.Resource.UID == event.PodUID
	default:
		return false
	}
}

func sameQ4Workload(a, b domain.WorkloadRef) bool {
	return a.Cluster == b.Cluster && a.Namespace == b.Namespace && a.Kind == b.Kind && a.Name == b.Name && a.UID == b.UID && a.APIVersion == b.APIVersion
}
func validQ4Source(source string) bool {
	return source == q4runtime.SourceFalco || source == q4runtime.SourceTetragon
}

func validQ4Window(window *q4runtime.CollectionWindow) bool {
	return window == nil || (!window.Start.IsZero() && !window.End.IsZero() && !window.Start.After(window.End))
}

func validSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
func normalizeQ4Limit(limit int) int {
	if limit <= 0 {
		return 100
	}
	if limit > 1000 {
		return 1000
	}
	return limit
}
