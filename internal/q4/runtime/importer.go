package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	rawEvidence "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
)

var (
	ErrInvalidRequest = errors.New("q4: invalid import request")
	ErrArtifactOrphan = errors.New("q4: evidence artifact exists without committed metadata")
)

var safeCollectorName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:/-]{0,127}$`)

type ImportRequest struct {
	Source            string
	RelativePath      string
	ProvenanceKind    string
	DeclaredCollector string
	DeclaredCluster   string
	CollectedAt       *time.Time
	CollectionWindow  *CollectionWindow
	AnalysisWindow    *CollectionWindow
}

type ImporterOptions struct {
	Source       RuntimeEventSource
	Attributor   EventAttributor
	Repository   Repository
	Raw          RawWriter
	IDs          *idgen.Generator
	Clock        clock.Clock
	MaxLineBytes int
	MaxEvents    int
	ParseTimeout time.Duration
}

type Importer struct{ opts ImporterOptions }

func NewImporter(opts ImporterOptions) (*Importer, error) {
	if opts.Source == nil || opts.Repository == nil || opts.Raw == nil || opts.IDs == nil {
		return nil, errors.New("q4: importer dependencies are incomplete")
	}
	if opts.Clock == nil {
		opts.Clock = clock.System{}
	}
	if opts.ParseTimeout <= 0 {
		opts.ParseTimeout = 30 * time.Second
	}
	if _, _, err := validateParserLimits(opts.MaxLineBytes, opts.MaxEvents); err != nil {
		return nil, err
	}
	return &Importer{opts: opts}, nil
}

func (i *Importer) Import(ctx context.Context, req ImportRequest) (ImportRecord, error) {
	if i == nil || ctx == nil || !validSource(req.Source) ||
		(req.ProvenanceKind != ProvenanceManual && req.ProvenanceKind != ProvenanceFixture) ||
		req.CollectedAt != nil && (req.CollectedAt.IsZero() || req.CollectedAt.After(i.opts.Clock.Now().Add(5*time.Minute))) ||
		!validDeclared(req.DeclaredCollector) || !validDeclared(req.DeclaredCluster) || !validWindow(req.CollectionWindow) || !validWindow(req.AnalysisWindow) {
		return ImportRecord{}, ErrInvalidRequest
	}
	readCtx, cancel := context.WithTimeout(ctx, i.opts.ParseTimeout)
	defer cancel()
	file, err := i.opts.Source.ReadFile(readCtx, req.RelativePath)
	if err != nil {
		return ImportRecord{}, err
	}
	if existing, ok, err := i.opts.Repository.FindImport(ctx, req.Source, file.SHA256); err != nil {
		return ImportRecord{}, ErrPersistence
	} else if ok {
		return existing, nil
	}

	ingestedAt := i.opts.Clock.Now().UTC()
	var collectedAt *time.Time
	if req.CollectedAt != nil {
		value := req.CollectedAt.UTC()
		collectedAt = &value
	}
	var parser eventParser
	switch req.Source {
	case SourceFalco:
		parser = FalcoParser{}
	case SourceTetragon:
		parser = TetragonParser{}
	}
	parsed, err := parseJSONL(readCtx, file.Content, i.opts.MaxLineBytes, i.opts.MaxEvents, ingestedAt, parser)
	if err != nil {
		return ImportRecord{}, err
	}

	provenance := Provenance{
		Kind:                 req.ProvenanceKind,
		DeclaredCollector:    req.DeclaredCollector,
		DeclaredCluster:      req.DeclaredCluster,
		AuthenticityVerified: false,
		SourceFileSHA256:     file.SHA256,
		FormatVersion:        SchemaVersion,
		CollectionWindow:     cloneWindow(req.CollectionWindow),
	}
	events := make([]RuntimeEvent, 0, len(parsed))
	resolvedCount := 0
	type attributionResult struct {
		ref        *domain.WorkloadRef
		method     string
		diagnostic string
		sampledAt  time.Time
	}
	attributeCache := make(map[string]attributionResult)
	for _, p := range parsed {
		if err := readCtx.Err(); err != nil {
			return ImportRecord{}, err
		}
		cluster := p.Cluster
		if cluster == "" {
			cluster = req.DeclaredCluster
		}
		clusterDeclarationMismatch := p.Cluster != "" && req.DeclaredCluster != "" && p.Cluster != req.DeclaredCluster
		if clusterDeclarationMismatch {
			p.Diagnostics = appendDiagnostic(p.Diagnostics, "EVENT_CLUSTER_DECLARATION_MISMATCH")
		}
		event := RuntimeEvent{
			SchemaVersion: SchemaVersion, Source: req.Source,
			SourceEventID: p.SourceEventID, EventType: p.EventType,
			ObservedAt: p.ObservedAt.UTC(), IngestedAt: ingestedAt,
			EventTimeExact: p.EventTimeExact, Cluster: cluster,
			Namespace: p.Namespace, PodName: p.PodName, PodUID: p.PodUID,
			ContainerID: p.ContainerID, Node: p.Node, Hostname: p.Hostname,
			RuleName: p.RuleName, Priority: p.Priority, Tags: append([]string(nil), p.Tags...),
			Process: p.Process, Assignment: AssignmentUnresolved,
			DiagnosticCodes: append([]string(nil), p.Diagnostics...), Provenance: provenance,
		}
		event.EventKey, err = i.eventKeyForImport(readCtx, event)
		if err != nil {
			return ImportRecord{}, err
		}
		if i.opts.Attributor == nil {
			event.DiagnosticCodes = appendDiagnostic(event.DiagnosticCodes, "READ_PLANE_UNAVAILABLE")
		} else if clusterDeclarationMismatch {
			event.DiagnosticCodes = appendDiagnostic(event.DiagnosticCodes, "CLUSTER_MISMATCH")
		} else {
			cacheKey := ""
			if event.PodUID != "" && event.Namespace != "" {
				cacheKey = event.Cluster + "/" + event.Namespace + "/" + event.PodUID + "/" + event.PodName
			}
			result, cached := attributeCache[cacheKey]
			if cacheKey == "" || !cached {
				result.ref, result.method, result.diagnostic = i.opts.Attributor.Attribute(readCtx, &event)
				// Record that an API-backed attribution attempt occurred even when it
				// failed. This distinguishes a failed read from an unattempted import.
				result.sampledAt = i.opts.Clock.Now().UTC()
				if cacheKey != "" {
					attributeCache[cacheKey] = result
				}
			}
			event.AttributionSampledAt = result.sampledAt
			if result.diagnostic != "" {
				event.AttributionDiagnosticCodes = appendDiagnostic(event.AttributionDiagnosticCodes, result.diagnostic)
				event.DiagnosticCodes = appendDiagnostic(event.DiagnosticCodes, result.diagnostic)
			}
			if result.ref != nil && validResolvedWorkload(*result.ref, &event) {
				ref := *result.ref
				event.WorkloadRef = &ref
				event.Assignment = AssignmentResolved
				event.Resolution = result.method
			} else if result.ref != nil {
				event.AttributionDiagnosticCodes = appendDiagnostic(event.AttributionDiagnosticCodes, "WORKLOAD_IDENTITY_MISMATCH")
				event.DiagnosticCodes = appendDiagnostic(event.DiagnosticCodes, "WORKLOAD_IDENTITY_MISMATCH")
			} else if result.diagnostic == "" {
				event.AttributionDiagnosticCodes = appendDiagnostic(event.AttributionDiagnosticCodes, "OWNER_CHAIN_UNRESOLVED")
				event.DiagnosticCodes = appendDiagnostic(event.DiagnosticCodes, "OWNER_CHAIN_UNRESOLVED")
			}
		}
		if event.Assignment == AssignmentUnresolved && event.Namespace == "" && event.PodName == "" && event.PodUID == "" {
			event.DiagnosticCodes = appendDiagnostic(event.DiagnosticCodes, "KUBERNETES_CONTEXT_MISSING")
		}
		if req.CollectionWindow == nil {
			event.DiagnosticCodes = appendDiagnostic(event.DiagnosticCodes, "COLLECTION_WINDOW_UNKNOWN")
		} else if event.ObservedAt.Before(req.CollectionWindow.Start) || event.ObservedAt.After(req.CollectionWindow.End) {
			event.DiagnosticCodes = appendDiagnostic(event.DiagnosticCodes, "EVENT_OUTSIDE_DECLARED_COLLECTION_WINDOW")
		}
		if req.AnalysisWindow != nil && (event.ObservedAt.Before(req.AnalysisWindow.Start) || event.ObservedAt.After(req.AnalysisWindow.End)) {
			event.DiagnosticCodes = appendDiagnostic(event.DiagnosticCodes, "EVENT_OUTSIDE_ANALYSIS_WINDOW")
		}
		evidence, err := i.buildEvidence(event)
		if err != nil {
			return ImportRecord{}, err
		}
		event.Evidence = evidence
		if event.Assignment == AssignmentResolved {
			resolvedCount++
		}
		events = append(events, event)
	}
	if err := readCtx.Err(); err != nil {
		return ImportRecord{}, err
	}

	artifact := importArtifact{SchemaVersion: SchemaVersion, Source: req.Source, ImportedAt: ingestedAt, CollectedAt: collectedAt, AnalysisWindow: cloneWindow(req.AnalysisWindow), FileSize: file.Size, Provenance: provenance, Events: stripEvidence(events)}
	artifactBytes, err := json.Marshal(artifact)
	if err != nil {
		return ImportRecord{}, errors.New("q4: encode normalized evidence failed")
	}
	artifactDigest := sha256.Sum256(artifactBytes)
	artifactHash := hex.EncodeToString(artifactDigest[:])
	key := "q4/" + strings.ToLower(req.Source) + "/" + file.SHA256 + ".json"
	rawRef, err := i.opts.Raw.Put(key, artifactBytes)
	if err != nil {
		if errors.Is(err, rawEvidence.ErrAlreadyExists) {
			if existing, ok, lookupErr := i.opts.Repository.FindImport(ctx, req.Source, file.SHA256); lookupErr == nil && ok {
				return existing, nil
			}
			return ImportRecord{}, ErrArtifactOrphan
		}
		return ImportRecord{}, ErrPersistence
	}
	for n := range events {
		if events[n].Evidence != nil {
			events[n].Evidence.RawRef = rawRef
			events[n].Evidence.Attributes["artifact_sha256"] = artifactHash
		}
	}
	importKey := strings.ToLower(req.Source) + ":" + file.SHA256
	record := ImportRecord{
		ImportKey: importKey, Source: req.Source, SourceFileSHA256: file.SHA256,
		ArtifactSHA256: artifactHash, RawRef: rawRef, ImportedAt: ingestedAt,
		CollectedAt: collectedAt, AnalysisWindow: cloneWindow(req.AnalysisWindow), FileSize: file.Size, EventCount: len(events),
		ResolvedCount: resolvedCount, UnresolvedCount: len(events) - resolvedCount, Provenance: provenance,
	}
	saved, err := i.opts.Repository.SaveImport(ctx, record, events)
	if err != nil {
		if cleanupErr := i.opts.Raw.Delete(rawRef); cleanupErr != nil {
			return ImportRecord{}, fmt.Errorf("%w (new evidence artifact cleanup failed)", ErrPersistence)
		}
		if errors.Is(err, ErrImportExists) {
			if existing, ok, lookupErr := i.opts.Repository.FindImport(ctx, req.Source, file.SHA256); lookupErr == nil && ok {
				return existing, nil
			}
		}
		return ImportRecord{}, ErrPersistence
	}
	return saved, nil
}

func (i *Importer) buildEvidence(event RuntimeEvent) (*domain.Evidence, error) {
	var subject domain.Subject
	if event.WorkloadRef != nil {
		ref := *event.WorkloadRef
		subject = domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &ref}
	} else if event.Cluster != "" && event.Namespace != "" && event.PodName != "" {
		resource := &domain.K8sResourceRef{Cluster: event.Cluster, Namespace: event.Namespace, APIVersion: "v1", Kind: "Pod", Name: event.PodName, UID: event.PodUID}
		subject = domain.Subject{Kind: domain.SubjectKindK8sResource, Resource: resource}
	} else {
		// The Q4 event repository retains source-only unresolved events. Domain
		// Evidence requires a truthful SubjectRef, so none is invented here.
		return nil, nil
	}
	evidenceID, err := i.opts.IDs.NewID(domain.PrefixEvidence)
	if err != nil {
		return nil, errors.New("q4: evidence identifier generation failed")
	}
	attributes := map[string]any{
		"event_key":                    event.EventKey,
		"event_type":                   event.EventType,
		"event_time_exact":             event.EventTimeExact,
		"assignment":                   event.Assignment,
		"resolution":                   event.Resolution,
		"attribution_diagnostic_codes": append([]string(nil), event.AttributionDiagnosticCodes...),
		"diagnostic_codes":             append([]string(nil), event.DiagnosticCodes...),
		"provenance_kind":              event.Provenance.Kind,
		"authenticity_verified":        false,
		"source_file_sha256":           event.Provenance.SourceFileSHA256,
		"format_version":               event.Provenance.FormatVersion,
		"declared_collector":           event.Provenance.DeclaredCollector,
		"declared_cluster":             event.Provenance.DeclaredCluster,
		"source_event_id":              event.SourceEventID,
		"collection_window":            event.Provenance.CollectionWindow,
		"rule_name":                    event.RuleName,
		"priority":                     event.Priority,
		"tags":                         append([]string(nil), event.Tags...),
		"pod_uid":                      event.PodUID,
		"container_id":                 event.ContainerID,
		"node":                         event.Node,
		"process":                      event.Process,
	}
	summary := event.EventType
	if event.RuleName != "" {
		summary += ": " + event.RuleName
	}
	return &domain.Evidence{
		SchemaVersion: domain.SchemaVersion, EvidenceID: evidenceID, Source: event.Source,
		EvidenceType: "RUNTIME_EVENT", SubjectRef: subject, AssertionLevel: domain.AssertionPotential,
		Summary: summary, Sensitive: false, Redacted: true, ObservedAt: timePtr(event.ObservedAt),
		CollectedAt: event.IngestedAt, Producer: "KUBEGUARD_FUSION_Q4_RUNTIME", ProducerVersion: ProducerVersion,
		Attributes: attributes,
	}, nil
}

func (i *Importer) eventKeyForImport(ctx context.Context, event RuntimeEvent) (string, error) {
	typedSourceID := event.Source == SourceTetragon && event.SourceEventID != ""
	if typedSourceID {
		// Legacy imports kept the first event for an ExecID, regardless of type.
		// Reuse that row only for its own type to preserve its Evidence and links.
		legacyKey := deterministicEventKey(event, false)
		legacy, err := i.opts.Repository.GetEvent(ctx, event.Source, legacyKey)
		if err != nil && !errors.Is(err, ErrEventNotFound) {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", ErrPersistence
		}
		if err == nil && legacy.EventType == event.EventType {
			return legacyKey, nil
		}
	}
	return deterministicEventKey(event, typedSourceID), nil
}

func deterministicEventKey(event RuntimeEvent, typedSourceID bool) string {
	h := sha256.New()
	write := func(s string) { _, _ = h.Write([]byte(s)); _, _ = h.Write([]byte{0}) }
	write(event.Source)
	if event.SourceEventID != "" {
		write("source-id")
		write(event.Node)
		write(event.Hostname)
		write(event.SourceEventID)
		if typedSourceID {
			write(event.EventType)
		}
	} else {
		write("fingerprint")
		write(event.Cluster)
		write(event.Namespace)
		write(event.PodUID)
		write(event.ContainerID)
		write(event.EventType)
		write(event.RuleName)
		write(event.Priority)
		write(event.Process.Binary)
		write(event.Process.ParentBinary)
		write(event.Process.Name)
		if event.EventTimeExact {
			write(event.ObservedAt.UTC().Truncate(100 * time.Millisecond).Format(time.RFC3339Nano))
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyArtifact checks the immutable normalized artifact bytes against the
// digest committed in SQLite metadata after an import or restart.
func VerifyArtifact(record ImportRecord, artifact []byte) error {
	if len(record.ArtifactSHA256) != 64 {
		return ErrPersistence
	}
	sum := sha256.Sum256(artifact)
	if hex.EncodeToString(sum[:]) != record.ArtifactSHA256 {
		return ErrPersistence
	}
	return nil
}

type importArtifact struct {
	SchemaVersion  string            `json:"schema_version"`
	Source         string            `json:"source"`
	ImportedAt     time.Time         `json:"imported_at"`
	CollectedAt    *time.Time        `json:"collected_at,omitempty"`
	AnalysisWindow *CollectionWindow `json:"analysis_window,omitempty"`
	FileSize       int64             `json:"file_size"`
	Provenance     Provenance        `json:"provenance"`
	Events         []RuntimeEvent    `json:"events"`
}

func stripEvidence(events []RuntimeEvent) []RuntimeEvent {
	out := append([]RuntimeEvent(nil), events...)
	for i := range out {
		out[i].Evidence = nil
	}
	return out
}

func validSource(source string) bool  { return source == SourceFalco || source == SourceTetragon }
func validDeclared(value string) bool { return value == "" || safeCollectorName.MatchString(value) }
func validWindow(window *CollectionWindow) bool {
	return window == nil || (!window.Start.IsZero() && !window.End.IsZero() && !window.Start.After(window.End))
}
func cloneWindow(window *CollectionWindow) *CollectionWindow {
	if window == nil {
		return nil
	}
	copy := *window
	copy.Start = copy.Start.UTC()
	copy.End = copy.End.UTC()
	return &copy
}
func timePtr(value time.Time) *time.Time { copy := value.UTC(); return &copy }
