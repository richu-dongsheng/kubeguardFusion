// Package incident correlates persisted runtime events into bounded, explainable
// RuntimeIncident records. It does not produce a unified RiskDecision.
package incident

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
)

const (
	SchemaVersion       = "1.0"
	ProducerVersion     = "1"
	DefaultLookback     = 24 * time.Hour
	CorrelationWindow   = 5 * time.Minute
	maxQueriedEvents    = 1000
	maxQueriedImports   = 1000
	maxIncidentTimeline = 256
)

var (
	ErrInvalidRequest = errors.New("q4 incident: invalid analysis request")
	ErrStoreConflict  = errors.New("q4 incident: analysis result conflicts with persisted result")
)

type Window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// SourceCoverage records what the imported data can support. A declared
// collection window is not sensor health or authenticity proof.
type SourceCoverage struct {
	Source                  string   `json:"source"`
	ImportCount             int      `json:"import_count"`
	EventCount              int      `json:"event_count"`
	UnresolvedEventCount    int      `json:"unresolved_event_count"`
	SourceFileSHA256        []string `json:"source_file_sha256,omitempty"`
	DeclaredCollectors      []string `json:"declared_collectors,omitempty"`
	CollectionWindows       []Window `json:"collection_windows,omitempty"`
	DeclaredAnalysisWindows []Window `json:"declared_analysis_windows,omitempty"`
	WindowCovered           bool     `json:"window_covered"`
	AuthenticityVerified    bool     `json:"authenticity_verified"`
	Complete                bool     `json:"complete"`
	ProvenanceKinds         []string `json:"provenance_kinds"`
	Diagnostics             []string `json:"diagnostics"`
}

type ImportProvenance struct {
	Source            string                      `json:"source"`
	SourceFileSHA256  string                      `json:"source_file_sha256"`
	Kind              string                      `json:"kind"`
	DeclaredCollector string                      `json:"declared_collector,omitempty"`
	DeclaredCluster   string                      `json:"declared_cluster,omitempty"`
	FormatVersion     string                      `json:"format_version"`
	Authentic         bool                        `json:"authenticity_verified"`
	CollectionWindow  *q4runtime.CollectionWindow `json:"collection_window,omitempty"`
	AnalysisWindow    *q4runtime.CollectionWindow `json:"analysis_window,omitempty"`
}

type TimelineEntry struct {
	Source                 string                   `json:"source"`
	EventKey               string                   `json:"event_key"`
	EventType              string                   `json:"event_type"`
	ObservedAt             time.Time                `json:"observed_at"`
	IngestedAt             time.Time                `json:"ingested_at"`
	AttributionSampledAt   time.Time                `json:"attribution_sampled_at,omitempty"`
	AttributionResolution  string                   `json:"attribution_resolution,omitempty"`
	AttributionDiagnostics []string                 `json:"attribution_diagnostics,omitempty"`
	RuleName               string                   `json:"rule_name,omitempty"`
	Priority               string                   `json:"priority,omitempty"`
	ContainerID            string                   `json:"container_id,omitempty"`
	Process                q4runtime.ProcessSummary `json:"process"`
	EvidenceID             string                   `json:"evidence_id"`
}

type IncidentRecord struct {
	IncidentKey             string                 `json:"incident_key"`
	Incident                domain.RuntimeIncident `json:"incident"`
	PodUID                  string                 `json:"pod_uid"`
	AssertionLevel          domain.AssertionLevel  `json:"assertion_level"`
	SourceCoverage          []SourceCoverage       `json:"source_coverage,omitempty"`
	Timeline                []TimelineEntry        `json:"timeline"`
	Provenance              []ImportProvenance     `json:"provenance"`
	WorkloadVersionRelation string                 `json:"workload_version_relation"`
	Diagnostics             []string               `json:"diagnostics"`
}

type Analysis struct {
	SchemaVersion    string               `json:"schema_version"`
	AnalysisRunID    string               `json:"analysis_run_id"`
	WorkloadRef      domain.WorkloadRef   `json:"workload_ref"`
	AnalysisBasis    domain.AnalysisBasis `json:"analysis_basis"`
	AnalysisAt       time.Time            `json:"analysis_at"`
	AnalysisWindow   Window               `json:"analysis_window"`
	CompleteCoverage bool                 `json:"complete_coverage"`
	SourceCoverage   []SourceCoverage     `json:"source_coverage"`
	Diagnostics      []string             `json:"diagnostics"`
	Incidents        []IncidentRecord     `json:"incidents"`
	InputHash        string               `json:"input_hash"`
	CreatedAt        time.Time            `json:"created_at"`
}

type Request struct {
	AnalysisRunID string
	WorkloadRef   domain.WorkloadRef
	AnalysisBasis domain.AnalysisBasis
	AnalysisAt    time.Time
}

type EventReader interface {
	ListEvents(context.Context, q4runtime.ImportFilter) ([]q4runtime.RuntimeEvent, error)
	ListImports(context.Context, string, int) ([]q4runtime.ImportRecord, error)
}

type Repository interface {
	SaveAnalysis(context.Context, Analysis) (Analysis, error)
	GetAnalysis(context.Context, string) (Analysis, bool, error)
}

type IDGenerator interface {
	NewID(prefix string) (string, error)
}

type Service struct {
	events     EventReader
	repository Repository
	lookback   time.Duration
	ids        IDGenerator
}

func NewService(events EventReader, repository Repository, lookback time.Duration, ids IDGenerator) (*Service, error) {
	if events == nil || repository == nil || ids == nil {
		return nil, errors.New("q4 incident: event reader, repository and ID generator are required")
	}
	if lookback <= 0 || lookback > 30*24*time.Hour {
		return nil, errors.New("q4 incident: lookback must be between 1ns and 30 days")
	}
	return &Service{events: events, repository: repository, lookback: lookback, ids: ids}, nil
}

func (s *Service) AnalyzeAndPersist(ctx context.Context, request Request) (Analysis, error) {
	if err := validateRequest(request); err != nil {
		return Analysis{}, err
	}
	if err := ctx.Err(); err != nil {
		return Analysis{}, err
	}
	// A worker may retry after the incident transaction committed but before
	// the AnalysisRun terminal update did. Reuse that immutable result for the
	// same Run and captured Basis instead of constructing a new time window and
	// conflicting with the already committed snapshot.
	existing, found, err := s.repository.GetAnalysis(ctx, request.AnalysisRunID)
	if err != nil {
		if ctx.Err() != nil {
			return Analysis{}, ctx.Err()
		}
		return Analysis{}, errors.New("q4 incident: inspect prior analysis failed")
	}
	if found {
		if existing.AnalysisRunID != request.AnalysisRunID || !sameWorkload(existing.WorkloadRef, request.WorkloadRef) ||
			existing.AnalysisBasis.WorkloadUID != request.AnalysisBasis.WorkloadUID ||
			existing.AnalysisBasis.WorkloadGeneration != request.AnalysisBasis.WorkloadGeneration ||
			existing.AnalysisBasis.WorkloadResourceVersion != request.AnalysisBasis.WorkloadResourceVersion {
			return Analysis{}, ErrStoreConflict
		}
		if err := ctx.Err(); err != nil {
			return Analysis{}, err
		}
		return existing, nil
	}
	end := request.AnalysisAt.UTC()
	window := Window{Start: end.Add(-s.lookback), End: end}
	all, err := s.events.ListEvents(ctx, q4runtime.ImportFilter{WorkloadKey: request.WorkloadRef.LogicalKey(), Limit: maxQueriedEvents})
	if err != nil {
		return Analysis{}, errors.New("q4 incident: runtime event query failed")
	}
	unresolved, err := s.events.ListEvents(ctx, q4runtime.ImportFilter{Unresolved: true, Limit: maxQueriedEvents})
	if err != nil {
		return Analysis{}, errors.New("q4 incident: unresolved event query failed")
	}
	imports, err := s.events.ListImports(ctx, "", maxQueriedImports)
	if err != nil {
		return Analysis{}, errors.New("q4 incident: import coverage query failed")
	}
	selected, uidMismatch, inexact := selectEvents(all, request.WorkloadRef, window)
	relevantUnresolved := filterUnresolved(unresolved, request.WorkloadRef, window)
	windowUnresolved := len(relevantUnresolved)
	coverage, diagnostics := computeCoverage(imports, selected, relevantUnresolved, request.WorkloadRef.Cluster, window, len(all) >= maxQueriedEvents || len(unresolved) >= maxQueriedEvents, len(imports) >= maxQueriedImports)
	if uidMismatch > 0 {
		diagnostics = append(diagnostics, "WORKLOAD_UID_MISMATCH")
	}
	if inexact > 0 {
		diagnostics = append(diagnostics, "EVENT_TIME_INEXACT")
	}
	if windowUnresolved > 0 {
		diagnostics = append(diagnostics, "UNRESOLVED_EVENTS_PRESENT")
	}
	diagnostics = append(diagnostics, eventTimingDiagnostics(all, request.WorkloadRef, window)...)
	basis := domain.AnalysisBasis{
		WorkloadUID:             request.AnalysisBasis.WorkloadUID,
		WorkloadGeneration:      request.AnalysisBasis.WorkloadGeneration,
		WorkloadResourceVersion: request.AnalysisBasis.WorkloadResourceVersion,
		CollectedAt:             request.AnalysisBasis.CollectedAt,
	}
	incidents, err := correlate(request, window, selected, imports)
	if err != nil {
		return Analysis{}, err
	}
	for i := range incidents {
		incidentID, err := s.ids.NewID(domain.PrefixIncident)
		if err != nil {
			return Analysis{}, errors.New("q4 incident: generate RuntimeIncident ID failed")
		}
		incidents[i].Incident.IncidentID = incidentID
		incidents[i].SourceCoverage = incidentCoverage(coverage)
	}
	complete := len(diagnostics) == 0
	for _, source := range coverage {
		if !source.Complete {
			complete = false
		}
	}
	analysis := Analysis{
		SchemaVersion: SchemaVersion, AnalysisRunID: request.AnalysisRunID,
		WorkloadRef: request.WorkloadRef, AnalysisBasis: basis,
		AnalysisAt: end, AnalysisWindow: window, CompleteCoverage: complete,
		SourceCoverage: coverage, Diagnostics: uniqueSorted(diagnostics), Incidents: incidents,
		CreatedAt: end,
	}
	analysis.InputHash = inputHash(analysis, all, relevantUnresolved)
	if err := ctx.Err(); err != nil {
		return Analysis{}, err
	}
	return s.repository.SaveAnalysis(ctx, analysis)
}

func (s *Service) GetAnalysis(ctx context.Context, analysisRunID string) (Analysis, bool, error) {
	return s.repository.GetAnalysis(ctx, analysisRunID)
}

func validateRequest(request Request) error {
	ref := request.WorkloadRef
	if request.AnalysisRunID == "" || request.AnalysisAt.IsZero() || ref.Cluster == "" || ref.Namespace == "" || ref.Kind != "Deployment" || ref.Name == "" || ref.UID == "" || ref.APIVersion != "apps/v1" ||
		request.AnalysisBasis.WorkloadUID == "" || request.AnalysisBasis.WorkloadUID != ref.UID ||
		request.AnalysisBasis.WorkloadGeneration <= 0 || request.AnalysisBasis.WorkloadResourceVersion == "" {
		return ErrInvalidRequest
	}
	return nil
}

func selectEvents(events []q4runtime.RuntimeEvent, ref domain.WorkloadRef, window Window) ([]q4runtime.RuntimeEvent, int, int) {
	selected := make([]q4runtime.RuntimeEvent, 0)
	uidMismatch, inexact := 0, 0
	for _, event := range events {
		if event.ObservedAt.Before(window.Start) || !event.ObservedAt.Before(window.End) {
			continue
		}
		if event.WorkloadRef == nil || event.Assignment != q4runtime.AssignmentResolved || event.PodUID == "" || event.Cluster != ref.Cluster || event.Namespace != ref.Namespace || !sameLogicalWorkload(*event.WorkloadRef, ref) {
			continue
		}
		if event.WorkloadRef.UID != ref.UID {
			uidMismatch++
			continue
		}
		if !event.EventTimeExact {
			inexact++
			continue
		}
		if event.Evidence == nil || event.Evidence.EvidenceID == "" || !evidenceMatchesResolvedEvent(*event.Evidence, event, ref) {
			continue
		}
		selected = append(selected, event)
	}
	sort.Slice(selected, func(i, j int) bool { return eventLess(selected[i], selected[j]) })
	return selected, uidMismatch, inexact
}

// evidenceMatchesResolvedEvent accepts either subject form Q4 can truthfully
// persist: a Workload subject resolved during import, or the immutable Pod
// subject created before a later audited reattribution. In the latter case,
// the WorkloadRef is the mutable, UID-validated attribution projection while
// Evidence must remain bound to the original Pod UID.
func evidenceMatchesResolvedEvent(evidence domain.Evidence, event q4runtime.RuntimeEvent, workload domain.WorkloadRef) bool {
	subject := evidence.SubjectRef
	switch subject.Kind {
	case domain.SubjectKindWorkload:
		return subject.Workload != nil && subject.Resource == nil && subject.Image == nil && sameWorkload(*subject.Workload, workload)
	case domain.SubjectKindK8sResource:
		pod := subject.Resource
		return pod != nil && subject.Workload == nil && subject.Image == nil &&
			pod.APIVersion == "v1" && pod.Kind == "Pod" && pod.Name != "" && pod.Name == event.PodName &&
			pod.Cluster == event.Cluster && pod.Namespace == event.Namespace && pod.UID != "" && pod.UID == event.PodUID
	default:
		return false
	}
}

func correlate(request Request, window Window, events []q4runtime.RuntimeEvent, imports []q4runtime.ImportRecord) ([]IncidentRecord, error) {
	type group struct {
		events []q4runtime.RuntimeEvent
		key    string
	}
	groups := make([]group, 0)
	for _, event := range events {
		if event.Source != q4runtime.SourceFalco || event.EventType != "FALCO_ALERT" || event.RuleName == "" {
			continue
		}
		matched := -1
		for i := len(groups) - 1; i >= 0; i-- {
			last := groups[i].events[len(groups[i].events)-1]
			first := groups[i].events[0]
			if last.Cluster == event.Cluster && last.PodUID == event.PodUID && last.RuleName == event.RuleName &&
				event.ObservedAt.Sub(last.ObservedAt) >= 0 && event.ObservedAt.Sub(first.ObservedAt) <= CorrelationWindow {
				matched = i
				break
			}
		}
		if matched < 0 {
			groups = append(groups, group{events: []q4runtime.RuntimeEvent{event}})
		} else {
			groups[matched].events = append(groups[matched].events, event)
		}
	}

	usedTetragon := map[string]bool{}
	for i := range groups {
		groups[i].key = incidentKey(request.WorkloadRef, groups[i].events[0])
	}
	for _, event := range events {
		if event.Source != q4runtime.SourceTetragon || (event.EventType != "TETRAGON_PROCESS_EXEC" && event.EventType != "TETRAGON_PROCESS_EXIT") {
			continue
		}
		best, bestDelta := -1, time.Duration(1<<63-1)
		for i := range groups {
			falco := groups[i].events[0]
			if !compatibleIdentity(falco, event) {
				continue
			}
			delta := event.ObservedAt.Sub(falco.ObservedAt)
			if delta < 0 {
				delta = -delta
			}
			if delta > CorrelationWindow {
				continue
			}
			if delta < bestDelta || (delta == bestDelta && groups[i].key < groups[best].key) {
				best, bestDelta = i, delta
			}
		}
		if best >= 0 {
			groups[best].events = append(groups[best].events, event)
			usedTetragon[event.Source+":"+event.EventKey] = true
		}
	}

	// A time window can contain more rows than one Incident timeline is allowed
	// to expose. Keep correlation bounded and make the omitted coverage explicit.
	for i := range groups {
		sort.Slice(groups[i].events, func(a, b int) bool { return eventLess(groups[i].events[a], groups[i].events[b]) })
	}
	_ = usedTetragon
	result := make([]IncidentRecord, 0, len(groups))
	for _, g := range groups {
		if len(g.events) > maxIncidentTimeline {
			return nil, errors.New("q4 incident: correlated timeline exceeds event bound")
		}
		record, err := makeIncident(request, window, g.events, imports, g.key)
		if err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Incident.StartAt.Equal(result[j].Incident.StartAt) {
			return result[i].IncidentKey < result[j].IncidentKey
		}
		return result[i].Incident.StartAt.Before(result[j].Incident.StartAt)
	})
	return result, nil
}

func makeIncident(request Request, window Window, events []q4runtime.RuntimeEvent, imports []q4runtime.ImportRecord, key string) (IncidentRecord, error) {
	first := events[0]
	last := events[len(events)-1]
	alert := first
	for _, event := range events {
		if event.Source == q4runtime.SourceFalco {
			alert = event
			break
		}
	}
	severity, priorityDiagnostic := runtimeSeverity(alert.Priority)
	categories := behaviorCategories(alert)
	evidenceIDs := make([]string, 0, len(events))
	seenEvidence, provenanceKeys := map[string]bool{}, map[string]bool{}
	importsByHash := make(map[string]q4runtime.ImportRecord, len(imports))
	for _, imported := range imports {
		importsByHash[imported.Source+":"+imported.SourceFileSHA256] = imported
	}
	timeline := make([]TimelineEntry, 0, len(events))
	provenance := make([]ImportProvenance, 0)
	allAuthentic := true
	for _, event := range events {
		if event.Evidence == nil || event.Evidence.EvidenceID == "" {
			return IncidentRecord{}, errors.New("q4 incident: source evidence is missing")
		}
		if !seenEvidence[event.Evidence.EvidenceID] {
			evidenceIDs = append(evidenceIDs, event.Evidence.EvidenceID)
			seenEvidence[event.Evidence.EvidenceID] = true
		}
		if !event.Provenance.AuthenticityVerified {
			allAuthentic = false
		}
		provenanceKey := event.Provenance.SourceFileSHA256
		importKey := event.Source + ":" + provenanceKey
		if !provenanceKeys[importKey] {
			item := ImportProvenance{Source: event.Source, SourceFileSHA256: provenanceKey, Kind: event.Provenance.Kind, DeclaredCollector: event.Provenance.DeclaredCollector, DeclaredCluster: event.Provenance.DeclaredCluster, FormatVersion: event.Provenance.FormatVersion, Authentic: event.Provenance.AuthenticityVerified, CollectionWindow: event.Provenance.CollectionWindow}
			if imported, ok := importsByHash[importKey]; ok {
				item.AnalysisWindow = imported.AnalysisWindow
			}
			provenance = append(provenance, item)
			provenanceKeys[importKey] = true
		}
		timeline = append(timeline, TimelineEntry{Source: event.Source, EventKey: event.EventKey, EventType: event.EventType, ObservedAt: event.ObservedAt, IngestedAt: event.IngestedAt, AttributionSampledAt: event.AttributionSampledAt, AttributionResolution: safeText(event.Resolution, 64), AttributionDiagnostics: uniqueSorted(event.DiagnosticCodes), RuleName: safeText(event.RuleName, 160), Priority: safeText(event.Priority, 32), ContainerID: safeText(event.ContainerID, 128), Process: event.Process, EvidenceID: event.Evidence.EvidenceID})
	}
	sort.Strings(evidenceIDs)
	sort.Slice(provenance, func(i, j int) bool {
		if provenance[i].Source != provenance[j].Source {
			return provenance[i].Source < provenance[j].Source
		}
		return provenance[i].SourceFileSHA256 < provenance[j].SourceFileSHA256
	})
	end := last.ObservedAt.UTC()
	rationale := []domain.CorrelationReason{
		{Type: domain.CorrelationSameWorkload, Detail: "the persisted event attribution has the exact Workload UID"},
		{Type: domain.CorrelationSamePodUID, Detail: "all correlated events share Pod UID " + first.PodUID},
		{Type: domain.CorrelationTimeProximity, Detail: CorrelationWindow.String() + " event-time bound"},
	}
	if allAuthentic && hasBothSources(events) {
		rationale = append(rationale, domain.CorrelationReason{Type: domain.CorrelationMultiSourceCorroborate, Detail: "Falco and Tetragon provenance is verified"})
	}
	rule := safeText(alert.RuleName, 160)
	diagnostics := []string{"SOURCE_AUTHENTICITY_UNVERIFIED", "WORKLOAD_VERSION_AT_EVENT_UNKNOWN"}
	assertion := domain.AssertionPotential
	confidence := domain.ConfidenceLow
	if !hasBothSources(events) {
		diagnostics = append(diagnostics, "TETRAGON_SUPPORTING_EVIDENCE_NOT_MATCHED")
	} else if allAuthentic {
		assertion = domain.AssertionCorroborated
		confidence = domain.ConfidenceMedium
	}
	if priorityDiagnostic != "" {
		diagnostics = append(diagnostics, priorityDiagnostic)
	}
	incident := domain.RuntimeIncident{
		SchemaVersion:         domain.SchemaVersion,
		IncidentID:            "",
		WorkloadRef:           request.WorkloadRef,
		IncidentType:          "FALCO_RULE_ALERT",
		Title:                 "Runtime rule alert: " + rule,
		RuntimeThreatSeverity: severity,
		IncidentState:         domain.IncidentStateOpen,
		Confidence:            confidence,
		StartAt:               first.ObservedAt.UTC(), EndAt: &end,
		BehaviorCategories: categories,
		CorrelationReasons: rationale,
		CreatedAt:          request.AnalysisAt.UTC(), UpdatedAt: request.AnalysisAt.UTC(),
		EvidenceRefs: makeEvidenceRefs(evidenceIDs),
		Producer:     "KUBEGUARD_FUSION_Q4_INCIDENT", ProducerVersion: ProducerVersion,
		AnalysisRunID: request.AnalysisRunID,
	}
	return IncidentRecord{IncidentKey: key, Incident: incident, PodUID: first.PodUID, AssertionLevel: assertion,
		Timeline: timeline, Provenance: provenance, WorkloadVersionRelation: "UNKNOWN",
		Diagnostics: uniqueSorted(diagnostics)}, nil
}

func computeCoverage(imports []q4runtime.ImportRecord, selected, unresolved []q4runtime.RuntimeEvent, cluster string, window Window, eventsTruncated, importsTruncated bool) ([]SourceCoverage, []string) {
	result := make([]SourceCoverage, 0, 2)
	diagnostics := []string{}
	for _, source := range []string{q4runtime.SourceFalco, q4runtime.SourceTetragon} {
		coverage := SourceCoverage{Source: source, ProvenanceKinds: []string{}, Diagnostics: []string{}}
		var intervals []Window
		kindSet := map[string]bool{}
		fileSet := map[string]bool{}
		collectorSet := map[string]bool{}
		collectionWindowSet := map[string]Window{}
		analysisWindowSet := map[string]Window{}
		allAuthentic := true
		for _, record := range imports {
			if record.Source != source || !importOverlaps(record, window) {
				continue
			}
			if record.Provenance.DeclaredCluster == "" {
				coverage.Diagnostics = append(coverage.Diagnostics, "IMPORT_CLUSTER_UNDECLARED_OR_MISMATCHED")
				continue
			}
			if record.Provenance.DeclaredCluster != cluster {
				continue
			}
			coverage.ImportCount++
			fileSet[record.SourceFileSHA256] = true
			if record.Provenance.Kind != "" {
				kindSet[record.Provenance.Kind] = true
			}
			if record.Provenance.DeclaredCollector != "" {
				collectorSet[record.Provenance.DeclaredCollector] = true
			}
			if !record.Provenance.AuthenticityVerified {
				allAuthentic = false
			}
			if record.Provenance.CollectionWindow != nil {
				declared := Window{Start: record.Provenance.CollectionWindow.Start, End: record.Provenance.CollectionWindow.End}
				intervals = append(intervals, declared)
				collectionWindowSet[declared.Start.UTC().Format(time.RFC3339Nano)+"/"+declared.End.UTC().Format(time.RFC3339Nano)] = declared
			}
			if record.AnalysisWindow != nil {
				declared := Window{Start: record.AnalysisWindow.Start, End: record.AnalysisWindow.End}
				analysisWindowSet[declared.Start.UTC().Format(time.RFC3339Nano)+"/"+declared.End.UTC().Format(time.RFC3339Nano)] = declared
			}
		}
		for _, event := range selected {
			if event.Source == source {
				coverage.EventCount++
			}
		}
		for _, event := range unresolved {
			if event.Source == source && inWindow(event.ObservedAt, window) {
				coverage.UnresolvedEventCount++
			}
		}
		for kind := range kindSet {
			coverage.ProvenanceKinds = append(coverage.ProvenanceKinds, kind)
		}
		for fileHash := range fileSet {
			coverage.SourceFileSHA256 = append(coverage.SourceFileSHA256, fileHash)
		}
		for collector := range collectorSet {
			coverage.DeclaredCollectors = append(coverage.DeclaredCollectors, collector)
		}
		for _, declared := range collectionWindowSet {
			coverage.CollectionWindows = append(coverage.CollectionWindows, declared)
		}
		for _, declared := range analysisWindowSet {
			coverage.DeclaredAnalysisWindows = append(coverage.DeclaredAnalysisWindows, declared)
		}
		sort.Strings(coverage.ProvenanceKinds)
		sort.Strings(coverage.SourceFileSHA256)
		sort.Strings(coverage.DeclaredCollectors)
		sort.Slice(coverage.CollectionWindows, func(i, j int) bool {
			if coverage.CollectionWindows[i].Start.Equal(coverage.CollectionWindows[j].Start) {
				return coverage.CollectionWindows[i].End.Before(coverage.CollectionWindows[j].End)
			}
			return coverage.CollectionWindows[i].Start.Before(coverage.CollectionWindows[j].Start)
		})
		sort.Slice(coverage.DeclaredAnalysisWindows, func(i, j int) bool {
			if coverage.DeclaredAnalysisWindows[i].Start.Equal(coverage.DeclaredAnalysisWindows[j].Start) {
				return coverage.DeclaredAnalysisWindows[i].End.Before(coverage.DeclaredAnalysisWindows[j].End)
			}
			return coverage.DeclaredAnalysisWindows[i].Start.Before(coverage.DeclaredAnalysisWindows[j].Start)
		})
		coverage.AuthenticityVerified = coverage.ImportCount > 0 && allAuthentic
		coverage.WindowCovered = intervalsCover(intervals, window)
		if coverage.ImportCount == 0 {
			coverage.Diagnostics = append(coverage.Diagnostics, "SOURCE_NOT_CONNECTED")
		}
		if !coverage.WindowCovered {
			coverage.Diagnostics = append(coverage.Diagnostics, "COLLECTION_WINDOW_INCOMPLETE")
		}
		if !coverage.AuthenticityVerified {
			coverage.Diagnostics = append(coverage.Diagnostics, "SOURCE_AUTHENTICITY_UNVERIFIED")
		}
		if eventsTruncated {
			coverage.Diagnostics = append(coverage.Diagnostics, "EVENT_QUERY_LIMIT_REACHED")
		}
		if importsTruncated {
			coverage.Diagnostics = append(coverage.Diagnostics, "IMPORT_QUERY_LIMIT_REACHED")
		}
		coverage.Diagnostics = uniqueSorted(coverage.Diagnostics)
		coverage.Complete = coverage.WindowCovered && coverage.AuthenticityVerified && coverage.ImportCount > 0 && coverage.UnresolvedEventCount == 0 && len(coverage.Diagnostics) == 0
		if !coverage.Complete {
			diagnostics = append(diagnostics, source+"_COVERAGE_INCOMPLETE")
		}
		result = append(result, coverage)
	}
	if eventsTruncated {
		diagnostics = append(diagnostics, "EVENT_QUERY_LIMIT_REACHED")
	}
	if importsTruncated {
		diagnostics = append(diagnostics, "IMPORT_QUERY_LIMIT_REACHED")
	}
	return result, diagnostics
}

// incidentCoverage keeps each Incident self-describing without copying the
// potentially large analysis-wide list of import hashes and windows into every
// record. Per-import provenance remains attached to the Timeline events.
func incidentCoverage(coverage []SourceCoverage) []SourceCoverage {
	result := make([]SourceCoverage, 0, len(coverage))
	for _, source := range coverage {
		result = append(result, SourceCoverage{
			Source:               source.Source,
			ImportCount:          source.ImportCount,
			EventCount:           source.EventCount,
			UnresolvedEventCount: source.UnresolvedEventCount,
			WindowCovered:        source.WindowCovered,
			AuthenticityVerified: source.AuthenticityVerified,
			Complete:             source.Complete,
			ProvenanceKinds:      append([]string(nil), source.ProvenanceKinds...),
			Diagnostics:          append([]string(nil), source.Diagnostics...),
		})
	}
	return result
}

func inputHash(analysis Analysis, events, unresolved []q4runtime.RuntimeEvent) string {
	type eventKey struct {
		Source, EventKey, Assignment, PodUID, WorkloadUID string
		ObservedAt                                        time.Time
	}
	items := make([]eventKey, 0, len(events)+len(unresolved))
	for _, event := range append(append([]q4runtime.RuntimeEvent(nil), events...), unresolved...) {
		if !inWindow(event.ObservedAt, analysis.AnalysisWindow) {
			continue
		}
		uid := ""
		if event.WorkloadRef != nil {
			uid = event.WorkloadRef.UID
		}
		items = append(items, eventKey{Source: event.Source, EventKey: event.EventKey, Assignment: event.Assignment, PodUID: event.PodUID, WorkloadUID: uid, ObservedAt: event.ObservedAt.UTC()})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Source != items[j].Source {
			return items[i].Source < items[j].Source
		}
		return items[i].EventKey < items[j].EventKey
	})
	material := struct {
		RunID, WorkloadUID, ResourceVersion string
		Generation                          int64
		Window                              Window
		Coverage                            []SourceCoverage
		Diagnostics                         []string
		Events                              []eventKey
	}{
		RunID: analysis.AnalysisRunID, WorkloadUID: analysis.WorkloadRef.UID, ResourceVersion: analysis.AnalysisBasis.WorkloadResourceVersion,
		Generation: analysis.AnalysisBasis.WorkloadGeneration, Window: analysis.AnalysisWindow, Coverage: analysis.SourceCoverage, Diagnostics: analysis.Diagnostics, Events: items,
	}
	data, _ := json.Marshal(material)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func incidentKey(ref domain.WorkloadRef, first q4runtime.RuntimeEvent) string {
	material := strings.Join([]string{ref.Cluster, ref.Namespace, ref.Kind, ref.Name, ref.UID, first.PodUID, first.RuleName, first.EventKey}, "\x00")
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])
}

func compatibleIdentity(falco, tetragon q4runtime.RuntimeEvent) bool {
	if slices.Contains(falco.DiagnosticCodes, q4runtime.DiagnosticContainerIDConflict) {
		return false
	}
	if falco.Cluster != tetragon.Cluster || falco.PodUID == "" || falco.PodUID != tetragon.PodUID ||
		falco.WorkloadRef == nil || tetragon.WorkloadRef == nil || !sameWorkload(*falco.WorkloadRef, *tetragon.WorkloadRef) {
		return false
	}
	// 仅 Pod UID 与时间接近不足以证明是同一行为；至少需要共同的容器
	// 或进程执行标识，缺失时保留 Falco-only 并明确未匹配辅助证据。
	if !(falco.ContainerID != "" && tetragon.ContainerID != "" || falco.Process.ExecID != "" && tetragon.Process.ExecID != "" || falco.Process.PID > 0 && tetragon.Process.PID > 0 && falco.Process.Binary != "" && tetragon.Process.Binary != "") {
		return false
	}
	if falco.ContainerID != "" && tetragon.ContainerID != "" && normalizeContainerID(falco.ContainerID) != normalizeContainerID(tetragon.ContainerID) {
		return false
	}
	if falco.Process.PID > 0 && tetragon.Process.PID > 0 && falco.Process.PID != tetragon.Process.PID {
		return false
	}
	if falco.Process.ExecID != "" && tetragon.Process.ExecID != "" && falco.Process.ExecID != tetragon.Process.ExecID {
		return false
	}
	if falco.Process.Binary != "" && tetragon.Process.Binary != "" && !strings.EqualFold(falco.Process.Binary, tetragon.Process.Binary) {
		return false
	}
	return true
}

func runtimeSeverity(priority string) (domain.RiskLevel, string) {
	switch strings.ToUpper(strings.TrimSpace(priority)) {
	case "EMERGENCY", "ALERT", "CRITICAL":
		return domain.RiskLevelHigh, ""
	case "ERROR":
		return domain.RiskLevelMedium, ""
	case "WARNING":
		return domain.RiskLevelLow, ""
	case "NOTICE", "INFORMATIONAL", "INFO", "DEBUG":
		return domain.RiskLevelLow, ""
	default:
		return domain.RiskLevelMedium, "UNKNOWN_FALCO_PRIORITY"
	}
}

func behaviorCategories(event q4runtime.RuntimeEvent) []domain.BehaviorCategory {
	text := strings.ToLower(strings.Join([]string{event.RuleName, strings.Join(event.Tags, " "), event.Process.Binary}, " "))
	var out []domain.BehaviorCategory
	add := func(category domain.BehaviorCategory) {
		for _, old := range out {
			if old == category {
				return
			}
		}
		out = append(out, category)
	}
	if strings.Contains(text, "shell") || strings.Contains(text, "exec") {
		add(domain.BehaviorShellExecution)
	}
	if strings.Contains(text, "credential") || strings.Contains(text, "secret") || strings.Contains(text, "token") {
		add(domain.BehaviorCredentialAccess)
	}
	if strings.Contains(text, "file") || strings.Contains(text, "filesystem") {
		add(domain.BehaviorSensitiveFileAccess)
	}
	if strings.Contains(text, "privilege") || strings.Contains(text, "setuid") || strings.Contains(text, "sudo") {
		add(domain.BehaviorPrivilegeActivity)
	}
	if strings.Contains(text, "network") || strings.Contains(text, "connect") || strings.Contains(text, "socket") {
		add(domain.BehaviorNetworkConnection)
	}
	if strings.Contains(text, "tool") || strings.Contains(text, "kubectl") || strings.Contains(text, "curl") || strings.Contains(text, "wget") {
		add(domain.BehaviorToolExecution)
	}
	if len(out) == 0 {
		add(domain.BehaviorProcessExecution)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func intervalsCover(intervals []Window, desired Window) bool {
	if len(intervals) == 0 {
		return false
	}
	sort.Slice(intervals, func(i, j int) bool { return intervals[i].Start.Before(intervals[j].Start) })
	cursor := desired.Start
	for _, interval := range intervals {
		if interval.End.Before(cursor) {
			continue
		}
		if interval.Start.After(cursor) {
			return false
		}
		if interval.End.After(cursor) {
			cursor = interval.End
		}
		if !cursor.Before(desired.End) {
			return true
		}
	}
	return false
}

func importOverlaps(record q4runtime.ImportRecord, window Window) bool {
	if record.AnalysisWindow != nil && !windowsOverlap(Window{Start: record.AnalysisWindow.Start, End: record.AnalysisWindow.End}, window) {
		return false
	}
	if record.Provenance.CollectionWindow == nil {
		return record.AnalysisWindow == nil || windowsOverlap(Window{Start: record.AnalysisWindow.Start, End: record.AnalysisWindow.End}, window)
	}
	return windowsOverlap(Window{Start: record.Provenance.CollectionWindow.Start, End: record.Provenance.CollectionWindow.End}, window)
}
func windowsOverlap(a, b Window) bool { return a.Start.Before(b.End) && b.Start.Before(a.End) }
func inWindow(value time.Time, window Window) bool {
	return !value.Before(window.Start) && value.Before(window.End)
}
func filterUnresolved(events []q4runtime.RuntimeEvent, ref domain.WorkloadRef, window Window) []q4runtime.RuntimeEvent {
	out := make([]q4runtime.RuntimeEvent, 0)
	for _, event := range events {
		if inWindow(event.ObservedAt, window) && event.Cluster == ref.Cluster && event.Namespace == ref.Namespace {
			out = append(out, event)
		}
	}
	return out
}

func eventTimingDiagnostics(events []q4runtime.RuntimeEvent, ref domain.WorkloadRef, window Window) []string {
	var diagnostics []string
	for _, event := range events {
		if event.WorkloadRef == nil || !sameLogicalWorkload(*event.WorkloadRef, ref) || event.Cluster != ref.Cluster || event.Namespace != ref.Namespace || event.WorkloadRef.UID != ref.UID {
			continue
		}
		if !event.ObservedAt.Before(window.End) {
			diagnostics = append(diagnostics, "EVENT_TIME_AFTER_ANALYSIS_WINDOW")
		}
		delta := event.IngestedAt.Sub(event.ObservedAt)
		if delta < 0 {
			delta = -delta
		}
		if delta > CorrelationWindow {
			diagnostics = append(diagnostics, "EVENT_TIME_INGEST_DELAY_EXCEEDS_WINDOW")
		}
	}
	return uniqueSorted(diagnostics)
}
func sameLogicalWorkload(a, b domain.WorkloadRef) bool {
	return a.Cluster == b.Cluster && a.Namespace == b.Namespace && a.Kind == b.Kind && a.Name == b.Name && a.APIVersion == b.APIVersion
}
func sameWorkload(a, b domain.WorkloadRef) bool { return sameLogicalWorkload(a, b) && a.UID == b.UID }
func normalizeContainerID(value string) string {
	return strings.TrimPrefix(strings.TrimSpace(value), "containerd://")
}
func eventLess(a, b q4runtime.RuntimeEvent) bool {
	if !a.ObservedAt.Equal(b.ObservedAt) {
		return a.ObservedAt.Before(b.ObservedAt)
	}
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	return a.EventKey < b.EventKey
}
func hasBothSources(events []q4runtime.RuntimeEvent) bool {
	falco, tetragon := false, false
	for _, e := range events {
		falco = falco || e.Source == q4runtime.SourceFalco
		tetragon = tetragon || e.Source == q4runtime.SourceTetragon
	}
	return falco && tetragon
}
func makeEvidenceRefs(ids []string) []domain.EvidenceRef {
	out := make([]domain.EvidenceRef, 0, len(ids))
	for _, id := range ids {
		out = append(out, domain.EvidenceRef{EvidenceID: id})
	}
	return out
}
func safeText(value string, limit int) string {
	var b strings.Builder
	for _, r := range value {
		if unicode.IsControl(r) {
			continue
		}
		if b.Len() >= limit {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
func uniqueSorted(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}
