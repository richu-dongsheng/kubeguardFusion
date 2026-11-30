// Package storage declares the persistence ports the platform consumes.
//
// Business and application code depends on these small interfaces, never on
// SQL or on a concrete database (05 §29, 48). The SQLite implementation lives in
// internal/storage/sqlite and is injected at bootstrap.
//
// TASK-M1-001 implemented AnalysisRun, Evidence metadata and Finding here.
// TASK-M1-002 adds the WorkloadContext snapshot and WorkloadSecurityProfile
// skeleton ports, which live with their consumer in internal/app/analysis so the
// dependency direction stays Transport → App → Foundation/Domain.
package storage

import (
	"context"
	"errors"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

// Sentinel errors shared by every repository implementation, so callers can
// branch with errors.Is without importing a driver package.
var (
	// ErrNotFound means no record exists for the requested identity.
	ErrNotFound = errors.New("storage: record not found")
	// ErrAlreadyExists means the identity is already stored. Canonical objects
	// are immutable once written, so this is an error rather than an upsert.
	ErrAlreadyExists = errors.New("storage: record already exists")
	// ErrConflict means the stored record and the new record disagree in a way
	// that cannot be reconciled under the current status rules.
	ErrConflict = errors.New("storage: record conflict")
	// ErrInvalidArgument means the caller supplied an unusable argument.
	ErrInvalidArgument = errors.New("storage: invalid argument")
)

// AnalysisRunRepository persists AnalysisRun transactions (03 §4).
type AnalysisRunRepository interface {
	// Save inserts a new run.
	Save(ctx context.Context, run domain.AnalysisRun) error
	// ClaimPending atomically transitions one PENDING run to RUNNING. It returns
	// claimed=false when another worker already claimed or completed the run.
	// This is the worker's idempotency boundary; a duplicate queue delivery must
	// never start a second scan for the same AnalysisRun.
	ClaimPending(ctx context.Context, analysisRunID string) (run domain.AnalysisRun, claimed bool, err error)
	// Update replaces an existing run. It is used for status transitions such as
	// RUNNING -> SUCCEEDED/PARTIAL/FAILED/INVALIDATED and for attaching the
	// completed_at timestamp.
	Update(ctx context.Context, run domain.AnalysisRun) error
	// GetByID returns one run by ID.
	GetByID(ctx context.Context, analysisRunID string) (domain.AnalysisRun, error)
	// ListByWorkload returns runs for a workload, newest first.
	ListByWorkload(ctx context.Context, ref domain.WorkloadRef, limit int) ([]domain.AnalysisRun, error)
	// ListByStatus returns runs in a given status, oldest first. Startup
	// reconciliation uses it to settle runs left RUNNING by a crash (05 §5.1).
	ListByStatus(ctx context.Context, status domain.AnalysisRunStatus, limit int) ([]domain.AnalysisRun, error)
}

// AnalysisRunHistoryEntry is a paginated history row. SnapshotAvailable only
// indicates that the immutable Profile document exists; referenced artifacts
// are still verified when a caller opens the historical Profile.
type AnalysisRunHistoryEntry struct {
	Run               domain.AnalysisRun
	SnapshotAvailable bool
}

type AnalysisRunHistoryPage struct {
	Items      []AnalysisRunHistoryEntry
	TotalCount int
}

// AnalysisRunHistoryRepository queries history for one concrete Kubernetes
// object instance. A UID is required so a deleted and recreated Workload with
// the same logical name cannot inherit the earlier object's history.
type AnalysisRunHistoryRepository interface {
	ListHistory(ctx context.Context, ref domain.WorkloadRef, runIDPrefix string, offset, limit int) (AnalysisRunHistoryPage, error)
}

// EvidenceRepository persists canonical Evidence metadata only.
//
// Raw artifact bytes are NOT stored here; they live in the filesystem evidence
// store and are linked by Evidence.RawRef (01 §4.2, 05 §28).
type EvidenceRepository interface {
	// Save inserts new evidence metadata.
	Save(ctx context.Context, evidence domain.Evidence) error
	// GetByID returns one evidence record by ID.
	GetByID(ctx context.Context, evidenceID string) (domain.Evidence, error)
	// ListByAnalysisRun returns evidence produced by an analysis run.
	ListByAnalysisRun(ctx context.Context, analysisRunID string) ([]domain.Evidence, error)
	// ListByWorkload returns evidence whose subject is the workload, newest
	// collected first.
	ListByWorkload(ctx context.Context, ref domain.WorkloadRef, limit int) ([]domain.Evidence, error)
	// ListByIDs returns the requested evidence records. Missing IDs are omitted
	// rather than failing, because reference resolution should be tolerant of
	// pruned history.
	ListByIDs(ctx context.Context, evidenceIDs []string) ([]domain.Evidence, error)
}

// FindingRepository persists Findings (01 §5).
type FindingRepository interface {
	// Save inserts a new finding.
	Save(ctx context.Context, finding domain.Finding) error
	// Update replaces an existing finding, for example when its effect state or
	// last_seen_at changes after remediation verification.
	Update(ctx context.Context, finding domain.Finding) error
	// GetByID returns one finding by ID.
	GetByID(ctx context.Context, findingID string) (domain.Finding, error)
	// ListByWorkload returns findings for a workload, newest first.
	ListByWorkload(ctx context.Context, ref domain.WorkloadRef, limit int) ([]domain.Finding, error)
	// ListByAnalysisRun returns findings produced by an analysis run.
	ListByAnalysisRun(ctx context.Context, analysisRunID string) ([]domain.Finding, error)
	// ListByCanonicalKey returns findings sharing a semantic de-duplication key.
	// The Risk Engine and correlators use it to avoid counting the same risk
	// essence twice (01 §5.3, 02 §14).
	ListByCanonicalKey(ctx context.Context, canonicalKey string, limit int) ([]domain.Finding, error)
}

// Q2ResultWriter writes one Q2 scan Evidence record and all of its Findings in
// a single metadata transaction. Raw Evidence bytes remain in EvidenceFS.
// Repeated writes for the same AnalysisRun must fail as a controlled conflict.
type Q2ResultWriter interface {
	SaveQ2Result(ctx context.Context, evidence domain.Evidence, findings []domain.Finding) error
}

// Q1ResultWriter atomically stores one Trivy scan Evidence and its artifact
// Findings for an AnalysisRun. A run may have at most one Q1 scan Evidence.
type Q1ResultWriter interface {
	SaveQ1Result(ctx context.Context, evidence domain.Evidence, findings []domain.Finding) error
}

// Q3ResultWriter atomically stores RBAC analysis Evidence and Findings.
type Q3ResultWriter interface {
	SaveQ3Result(ctx context.Context, evidence domain.Evidence, findings []domain.Finding) error
}

// Q3NetworkResultWriter persists the network sub-result independently from
// RBAC while retaining the same AnalysisRun identity and SQLite transaction.
type Q3NetworkResultWriter interface {
	SaveQ3NetworkResult(ctx context.Context, networkEvidence domain.Evidence, hubbleEvidence *domain.Evidence, findings []domain.Finding) error
}

// Repositories bundles the repositories this layer owns.
//
// Contexts and Profiles are NOT bundled here: their interfaces are declared by
// their consumer (internal/app/analysis) so the dependency direction stays
// Transport → App → Foundation/Domain. Their SQLite implementations are
// constructed directly by the composition root instead.
type Repositories struct {
	AnalysisRuns AnalysisRunRepository
	Evidence     EvidenceRepository
	Findings     FindingRepository
}

// Health is implemented by stores that can report their own readiness, so the
// composition root can verify persistence without knowing the database driver.
type Health interface {
	// Ping verifies the store is reachable and usable.
	Ping(ctx context.Context) error
}
