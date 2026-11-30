package q1

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
)

// DefaultVulnerabilityFreshnessMaxAge is the approved default used by Q1 and
// Q5 for current vulnerability assessments and their Trivy database snapshot.
const DefaultVulnerabilityFreshnessMaxAge = 24 * time.Hour

// SupportedTrivyDatabaseVersion is the vulnerability DB schema consumed by
// the pinned competition Trivy release line. Update this only with a reviewed
// Trivy compatibility change.
const SupportedTrivyDatabaseVersion = "2"

const (
	ScanStatusCompleted = "COMPLETED"
	ScanStatusPartial   = "PARTIAL"
	ScanStatusFailed    = "FAILED"

	ImageScanCompleted = "COMPLETED"
	ImageScanFailed    = "FAILED"
	ImageScanSkipped   = "SKIPPED"

	SignatureVerified      = "VERIFIED"
	SignatureVerifyFailed  = "VERIFY_FAILED"
	SignatureNotConfigured = "NOT_CONFIGURED"
	SignatureToolError     = "TOOL_ERROR"
)

const (
	DiagnosticIdentityUnresolved          = "IMAGE_IDENTITY_UNRESOLVED"
	DiagnosticDeclaredDigestOnly          = "RUNTIME_IDENTITY_UNCONFIRMED"
	DiagnosticRepositoryUnknown           = "IMAGE_REPOSITORY_UNKNOWN"
	DiagnosticNoRunningImages             = "NO_RUNNING_IMAGES"
	DiagnosticScannerUnavailable          = "TRIVY_UNAVAILABLE"
	DiagnosticScanFailed                  = "TRIVY_SCAN_FAILED"
	DiagnosticDatabaseUnavailable         = "TRIVY_DB_UNAVAILABLE"
	DiagnosticRegistryUnavailable         = "REGISTRY_UNAVAILABLE"
	DiagnosticScanTimeout                 = "TRIVY_TIMEOUT"
	DiagnosticScanOutputTooLarge          = "TRIVY_OUTPUT_LIMIT"
	DiagnosticTrustNotConfigured          = "COSIGN_TRUST_NOT_CONFIGURED"
	DiagnosticTrustScopeMismatch          = "COSIGN_TRUST_SCOPE_MISMATCH"
	DiagnosticSignatureFailed             = "COSIGN_VERIFY_FAILED"
	DiagnosticCosignUnavailable           = "COSIGN_UNAVAILABLE"
	DiagnosticCosignToolError             = "COSIGN_TOOL_ERROR"
	DiagnosticInvalidSeverity             = "TRIVY_INVALID_SEVERITY"
	DiagnosticUnknownSeverity             = "UNKNOWN_SEVERITY"
	DiagnosticBasisMismatch               = "ANALYSIS_BASIS_MISMATCH"
	DiagnosticNoVulnerabilityTargets      = "TRIVY_NO_VULNERABILITY_TARGETS"
	DiagnosticDatabaseMetadataMissing     = "TRIVY_DB_METADATA_MISSING"
	DiagnosticDatabaseStale               = "TRIVY_DB_STALE"
	DiagnosticDatabaseUpdateFailed        = "TRIVY_DB_UPDATE_FAILED"
	DiagnosticDatabaseUpdateTimeout       = "TRIVY_DB_UPDATE_TIMEOUT"
	DiagnosticDatabaseUpdateInProgress    = "TRIVY_DB_UPDATE_IN_PROGRESS"
	DiagnosticDatabaseDownloadUnavailable = "TRIVY_DB_DOWNLOAD_UNAVAILABLE"
	DiagnosticDatabaseVersionUnsupported  = "TRIVY_DB_VERSION_UNSUPPORTED"
)

// ScannerMetadata is collected from the configured Trivy binary before image scans.
type ScannerMetadata struct {
	Version           string
	DatabaseVersion   string
	DatabaseUpdatedAt string
}

type Vulnerability struct {
	ID               string `json:"id"`
	Severity         string `json:"severity"`
	Package          string `json:"package"`
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version,omitempty"`
	Title            string `json:"title,omitempty"`
	PrimaryURL       string `json:"primary_url,omitempty"`
}

// IsValidSeverity validates Trivy's source severity enum. UNKNOWN is a valid
// scanner value, but it is intentionally not a Fusion RiskLevel.
func IsValidSeverity(value string) bool {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN":
		return true
	default:
		return false
	}
}

func isUnknownSeverity(value string) bool {
	return strings.EqualFold(strings.TrimSpace(value), "UNKNOWN")
}

// ImageScanReport contains a strict allow-list projection of Trivy JSON.
// Raw CLI output and diagnostics never cross this boundary.
type ImageScanReport struct {
	SchemaVersion            int
	ArtifactName             string
	ArtifactType             string
	RepoDigests              []string
	ResultCount              int
	VulnerabilityTargetCount int
	Vulnerabilities          []Vulnerability
}

type ImageScanner interface {
	Metadata(context.Context) (ScannerMetadata, error)
	ScanImage(context.Context, domain.ImageRef) (ImageScanReport, error)
}

type TrustPolicy struct {
	PublicKeyPath            string
	CertificateIdentity      string
	OIDCIssuer               string
	CosignRepository         string
	TrustedImageRepositories []string
}

func (p TrustPolicy) Configured() bool {
	return len(p.TrustedImageRepositories) > 0 &&
		(p.PublicKeyPath != "" || (p.CertificateIdentity != "" && p.OIDCIssuer != ""))
}

func (p TrustPolicy) AppliesTo(image domain.ImageRef) bool {
	if !p.Configured() {
		return false
	}
	repository := image.Registry + "/" + image.Repository
	for _, trusted := range p.TrustedImageRepositories {
		if strings.EqualFold(strings.TrimSpace(trusted), repository) {
			return true
		}
	}
	return false
}

type SignatureResult struct {
	Status     string
	ReasonCode string
	Identity   string
	Issuer     string
	PolicyType string
}

type SignatureVerifier interface {
	Verify(context.Context, domain.ImageRef, TrustPolicy) SignatureResult
}

type ImageOccurrence struct {
	PodName        string `json:"pod_name"`
	ContainerName  string `json:"container_name"`
	DeclaredImage  string `json:"declared_image,omitempty"`
	IdentitySource string `json:"identity_source"`
}

type ImageAssessment struct {
	Image            domain.ImageRef   `json:"image"`
	Occurrences      []ImageOccurrence `json:"occurrences"`
	RuntimeConfirmed bool              `json:"runtime_confirmed"`
	ScanStatus       string            `json:"scan_status"`
	Signature        SignatureResult   `json:"signature"`
	Report           *ImageScanReport  `json:"report,omitempty"`
	TrivyErrorCode   string            `json:"trivy_error_code,omitempty"`
	Diagnostics      []string          `json:"diagnostics,omitempty"`
}

type Diagnostic struct {
	Code  string `json:"code"`
	Count int    `json:"count,omitempty"`
}

type Outcome struct {
	AnalysisRunID        string
	WorkloadRef          domain.WorkloadRef
	Basis                domain.AnalysisBasis
	Status               string
	CompleteCoverage     bool
	Scanner              ScannerMetadata
	Images               []ImageAssessment
	UnresolvedCount      int
	VulnerabilityCount   int
	UnknownSeverityCount int
	Diagnostics          []Diagnostic
	CompletedAt          time.Time
}

type Failure struct {
	Code  string
	cause error
}

func NewFailure(code string, cause error) error {
	if code == "" {
		code = DiagnosticScanFailed
	}
	return &Failure{Code: code, cause: cause}
}

func (f *Failure) Error() string {
	if f == nil || f.Code == "" {
		return "Q1 scanner failed"
	}
	return "Q1 scanner failed: " + f.Code
}

func (f *Failure) Unwrap() error {
	if f == nil {
		return nil
	}
	return f.cause
}

func FailureCode(err error) string {
	var failure *Failure
	if errors.As(err, &failure) && failure != nil {
		return failure.Code
	}
	return DiagnosticScanFailed
}

// Request binds Q1 to the same AnalysisRun snapshot already collected by M1.
type Request struct {
	Run     domain.AnalysisRun
	Context workloadcontext.WorkloadContext
}
