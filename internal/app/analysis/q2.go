package analysis

import (
	"context"
	"errors"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

const (
	Q2ScannerStatusCompleted = "COMPLETED"
	Q2ScannerStatusPartial   = "PARTIAL"
	Q2ScannerStatusFailed    = "FAILED"
)

type Q2ScanRequest struct {
	Ref   domain.WorkloadRef
	Basis domain.AnalysisBasis
}

type Q2ScanFailure struct {
	Stage string
	Code  string
}

// Q2ScanOutcome is the narrow application-owned boundary used by the worker.
// ResultHandle is opaque here: only the composition-root bridge may pass it to
// the existing Q2 ResultService. The worker consumes status and diagnostics,
// never scanner-specific Finding details.
type Q2ScanOutcome struct {
	ScannerStatus string
	ResultHandle  any
	Failure       *Q2ScanFailure
}

type Q2PersistedResult struct {
	Evidence          domain.Evidence
	Findings          []domain.Finding
	ScannerStatus     string
	CompleteCoverage  bool
	MetadataPersisted bool
}

// Q2ProcessingError carries only a stable error code across the Q2 use-case
// boundary; adapter, filesystem, and database messages stay private.
type Q2ProcessingError struct {
	Code  string
	cause error
}

func NewQ2ProcessingError(code string, cause error) error {
	if code == "" {
		code = "RESULT_PROCESSING_FAILED"
	}
	return &Q2ProcessingError{Code: code, cause: cause}
}

func (e *Q2ProcessingError) Error() string {
	if e == nil || e.Code == "" {
		return "Q2 result processing failed"
	}
	return "Q2 result processing failed: " + e.Code
}

func (e *Q2ProcessingError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

var ErrQ2UnknownSeverity = errors.New("Q2 result mapper: unknown severity")

// LiveQ2Scanner exposes the existing Q2 Read Plane → Normalizer → KubeGuard
// orchestration to the AnalysisRun worker without adding another scanner path.
type LiveQ2Scanner interface {
	Scan(ctx context.Context, request Q2ScanRequest) Q2ScanOutcome
}

// Q2ResultProcessor maps and transactionally persists one scanner outcome.
type Q2ResultProcessor interface {
	Process(ctx context.Context, run domain.AnalysisRun, outcome Q2ScanOutcome) (Q2PersistedResult, error)
}
