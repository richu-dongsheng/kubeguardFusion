// Package runtime implements bounded import and normalization of runtime event
// exports. It records source observations; it does not create Incidents or risk
// conclusions.
package runtime

import (
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

const (
	SchemaVersion        = "1.0"
	ProducerVersion      = "1"
	SourceFalco          = "FALCO"
	SourceTetragon       = "TETRAGON"
	ProvenanceManual     = "MANUAL_IMPORT"
	ProvenanceFixture    = "FIXTURE"
	AssignmentResolved   = "RESOLVED"
	AssignmentUnresolved = "UNRESOLVED"
)

// CollectionWindow is the interval the exporter declares it attempted to
// collect. It is not proof that the sensor was healthy or complete.
type CollectionWindow struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// ProcessSummary deliberately excludes command line arguments and environment
// variables. Binary paths are reduced to a basename before persistence.
type ProcessSummary struct {
	Name          string `json:"name,omitempty"`
	Binary        string `json:"binary,omitempty"`
	ParentBinary  string `json:"parent_binary,omitempty"`
	ArgumentCount int    `json:"argument_count,omitempty"`
	PID           int64  `json:"pid,omitempty"`
	ExecID        string `json:"exec_id,omitempty"`
	ExitCode      int64  `json:"exit_code,omitempty"`
	ExitCodeKnown bool   `json:"exit_code_known,omitempty"`
	Signal        int64  `json:"signal,omitempty"`
}

// RuntimeEvent is the bounded, allow-listed event DTO persisted for Q4. A nil
// WorkloadRef means ownership was not proven. Its Evidence pointer is populated
// only where the frozen Domain Subject can honestly identify a workload or Pod.
type RuntimeEvent struct {
	SchemaVersion string `json:"schema_version"`
	Source        string `json:"source"`
	EventKey      string `json:"event_key"`
	// SourceEventID is a stable sha256 fingerprint of the opaque source ID.
	// The raw source value is intentionally not persisted.
	SourceEventID              string              `json:"source_event_id,omitempty"`
	EventType                  string              `json:"event_type"`
	ObservedAt                 time.Time           `json:"observed_at"`
	IngestedAt                 time.Time           `json:"ingested_at"`
	AttributionSampledAt       time.Time           `json:"attribution_sampled_at,omitempty"`
	EventTimeExact             bool                `json:"event_time_exact"`
	Cluster                    string              `json:"cluster,omitempty"`
	Namespace                  string              `json:"namespace,omitempty"`
	PodName                    string              `json:"pod_name,omitempty"`
	PodUID                     string              `json:"pod_uid,omitempty"`
	ContainerID                string              `json:"container_id,omitempty"`
	Node                       string              `json:"node,omitempty"`
	Hostname                   string              `json:"hostname,omitempty"`
	RuleName                   string              `json:"rule_name,omitempty"`
	Priority                   string              `json:"priority,omitempty"`
	Tags                       []string            `json:"tags,omitempty"`
	Process                    ProcessSummary      `json:"process,omitempty"`
	Assignment                 string              `json:"assignment"`
	Resolution                 string              `json:"resolution,omitempty"`
	AttributionDiagnosticCodes []string            `json:"attribution_diagnostic_codes,omitempty"`
	DiagnosticCodes            []string            `json:"diagnostic_codes,omitempty"`
	WorkloadRef                *domain.WorkloadRef `json:"workload_ref,omitempty"`
	Evidence                   *domain.Evidence    `json:"evidence,omitempty"`
	Provenance                 Provenance          `json:"provenance"`
}

// Provenance differentiates fixtures from user-imported files. Authenticity is
// deliberately false: a local file's name and contents do not prove its origin.
type Provenance struct {
	Kind                 string            `json:"kind"`
	DeclaredCollector    string            `json:"declared_collector,omitempty"`
	DeclaredCluster      string            `json:"declared_cluster,omitempty"`
	AuthenticityVerified bool              `json:"authenticity_verified"`
	SourceFileSHA256     string            `json:"source_file_sha256"`
	FormatVersion        string            `json:"format_version"`
	CollectionWindow     *CollectionWindow `json:"collection_window,omitempty"`
}

// ImportRecord is an immutable source-file import summary.
type ImportRecord struct {
	ImportKey        string            `json:"import_key"`
	Source           string            `json:"source"`
	SourceFileSHA256 string            `json:"source_file_sha256"`
	ArtifactSHA256   string            `json:"artifact_sha256"`
	RawRef           string            `json:"raw_ref"`
	ImportedAt       time.Time         `json:"imported_at"`
	CollectedAt      *time.Time        `json:"collected_at,omitempty"`
	AnalysisWindow   *CollectionWindow `json:"analysis_window,omitempty"`
	FileSize         int64             `json:"file_size"`
	EventCount       int               `json:"event_count"`
	ResolvedCount    int               `json:"resolved_count"`
	UnresolvedCount  int               `json:"unresolved_count"`
	NewEventCount    int               `json:"new_event_count"`
	Provenance       Provenance        `json:"provenance"`
}

// ImportFilter bounds a read-only event query.
type ImportFilter struct {
	Source      string
	ImportKey   string
	WorkloadKey string
	Unresolved  bool
	Limit       int
	Before      time.Time
}

// AttributionAttempt is an append-only audit fact about resolving one event's
// Kubernetes identity. The source event and its original Evidence remain
// immutable when a later retry changes only the current attribution projection.
type AttributionAttempt struct {
	ID                 int64               `json:"attempt_id,omitempty"`
	Source             string              `json:"source"`
	EventKey           string              `json:"event_key"`
	AttemptedAt        time.Time           `json:"attempted_at"`
	Cluster            string              `json:"cluster,omitempty"`
	Namespace          string              `json:"namespace,omitempty"`
	PodUID             string              `json:"pod_uid,omitempty"`
	PreviousAssignment string              `json:"previous_assignment"`
	Assignment         string              `json:"assignment"`
	Resolution         string              `json:"resolution,omitempty"`
	DiagnosticCodes    []string            `json:"diagnostic_codes,omitempty"`
	WorkloadRef        *domain.WorkloadRef `json:"workload_ref,omitempty"`
}
