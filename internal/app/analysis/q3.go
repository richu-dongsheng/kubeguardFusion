package analysis

import (
	"context"
	"errors"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q5/risk"
)

type Q3ScanRequest struct {
	Ref                domain.WorkloadRef
	Basis              domain.AnalysisBasis
	ServiceAccountName string
}
type Q3ScanFailure struct{ Code string }
type Q3ScanOutcome struct {
	ResultHandle        any
	ServiceAccountBasis *domain.ResourceVersion
	RBACBasis           []domain.ResourceVersion
	NetworkPolicyBasis  []domain.ResourceVersion
	ServiceBasis        []domain.ResourceVersion
	EndpointSliceBasis  []domain.ResourceVersion
	NamespaceBasis      []domain.ResourceVersion
	Failure             *Q3ScanFailure
}
type Q3PersistedResult struct {
	Evidence           domain.Evidence
	AdditionalEvidence []domain.Evidence
	// OutputOnlyEvidence is persisted and linked from AnalysisRun.OutputRefs,
	// but is intentionally excluded from the frozen Q5 Evidence input contract.
	OutputOnlyEvidence []domain.Evidence
	Findings           []domain.Finding
	RiskContext        risk.Q3Context
	MetadataPersisted  bool
	CompleteCoverage   bool
}
type LiveQ3Scanner interface {
	ScanQ3(context.Context, Q3ScanRequest) Q3ScanOutcome
}
type Q3FreshnessChecker interface {
	CheckQ3Freshness(context.Context, Q3ScanRequest, Q3ScanOutcome) domain.FreshnessAssessment
}
type Q3ResultProcessor interface {
	ProcessQ3(context.Context, domain.AnalysisRun, Q3ScanOutcome) (Q3PersistedResult, error)
}

var ErrQ3CoverageIncomplete = errors.New("q3: RBAC analysis coverage is incomplete")

type Q3ProcessingError struct {
	Code  string
	cause error
}

func NewQ3ProcessingError(code string, cause error) error {
	if code == "" {
		code = "RESULT_PROCESSING_FAILED"
	}
	return &Q3ProcessingError{Code: code, cause: cause}
}
func (e *Q3ProcessingError) Error() string {
	if e == nil || e.Code == "" {
		return "Q3 result processing failed"
	}
	return "Q3 result processing failed: " + e.Code
}
func (e *Q3ProcessingError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}
