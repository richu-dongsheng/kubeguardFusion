package q1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

var (
	ErrInvalidOutcome  = errors.New("q1 result: invalid outcome or identity binding")
	ErrInvalidSeverity = errors.New("q1 result: invalid scanner severity")
)

type IDGenerator interface {
	NewID(prefix string) (string, error)
}

type MappedResult struct {
	Evidence domain.Evidence
	Findings []domain.Finding
	Artifact []byte
	Outcome  Outcome
}

type ResultMapper struct {
	ids IDGenerator
	now func() time.Time
}

func NewResultMapper(ids IDGenerator) (*ResultMapper, error) {
	if ids == nil {
		return nil, errors.New("q1 result mapper: id generator required")
	}
	return &ResultMapper{ids: ids, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (m *ResultMapper) Map(run domain.AnalysisRun, outcome Outcome) (MappedResult, error) {
	if m == nil || m.ids == nil || run.AnalysisRunID == "" || run.InputBasis == nil ||
		outcome.AnalysisRunID != run.AnalysisRunID || !sameWorkload(run.WorkloadRef, outcome.WorkloadRef) ||
		!sameBasis(*run.InputBasis, outcome.Basis) || (outcome.Status != ScanStatusCompleted && outcome.Status != ScanStatusPartial && outcome.Status != ScanStatusFailed) {
		return MappedResult{}, ErrInvalidOutcome
	}
	vulnerabilityCount, unknownSeverityCount := 0, 0
	for _, image := range outcome.Images {
		if image.Image.Digest == "" || image.Image.Registry == "" || image.Image.Repository == "" {
			return MappedResult{}, ErrInvalidOutcome
		}
		if image.Report != nil && !reportMatchesImage(*image.Report, image.Image) {
			return MappedResult{}, ErrInvalidOutcome
		}
		if image.Report != nil {
			for _, vulnerability := range image.Report.Vulnerabilities {
				if !IsValidSeverity(vulnerability.Severity) {
					return MappedResult{}, ErrInvalidSeverity
				}
				vulnerabilityCount++
				if isUnknownSeverity(vulnerability.Severity) {
					unknownSeverityCount++
				}
			}
		}
	}
	if vulnerabilityCount != outcome.VulnerabilityCount || unknownSeverityCount != outcome.UnknownSeverityCount {
		return MappedResult{}, ErrInvalidOutcome
	}
	if outcome.Status == ScanStatusCompleted && !outcome.CompleteCoverage {
		return MappedResult{}, ErrInvalidOutcome
	}
	if diagnosticCount(outcome.Diagnostics, DiagnosticUnknownSeverity) != unknownSeverityCount {
		return MappedResult{}, ErrInvalidOutcome
	}
	if unknownSeverityCount > 0 {
		if outcome.Status != ScanStatusPartial || outcome.CompleteCoverage {
			return MappedResult{}, ErrInvalidOutcome
		}
	}
	if outcome.CompleteCoverage {
		if DatabaseFreshnessDiagnostic(outcome.Scanner, outcome.CompletedAt) != "" {
			return MappedResult{}, ErrInvalidOutcome
		}
		for _, image := range outcome.Images {
			if image.Report == nil || image.Report.VulnerabilityTargetCount == 0 {
				return MappedResult{}, ErrInvalidOutcome
			}
		}
	}
	evidenceID, err := m.ids.NewID(domain.PrefixEvidence)
	if err != nil {
		return MappedResult{}, errors.New("q1 result mapper: generate Evidence ID")
	}
	collectedAt := outcome.CompletedAt.UTC()
	if collectedAt.IsZero() {
		collectedAt = m.now().UTC()
	}
	workloadRef := run.WorkloadRef
	workloadRef.UID = run.InputBasis.WorkloadUID
	artifactContent := safeArtifact(outcome, *run.InputBasis)
	artifact, err := json.Marshal(artifactContent)
	if err != nil || len(artifact) > 16<<20 {
		return MappedResult{}, errors.New("q1 result mapper: sanitized artifact is invalid or too large")
	}
	digest := sha256.Sum256(artifact)
	evidence := domain.Evidence{
		SchemaVersion: domain.SchemaVersion, EvidenceID: evidenceID, Source: "TRIVY", EvidenceType: "SCAN_RESULT",
		SubjectRef:     domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &workloadRef},
		AssertionLevel: domain.AssertionObserved,
		Summary:        fmt.Sprintf("Trivy %s scanned %d digest-identified image(s); %d vulnerabilities reported; Q1 coverage %s", outcome.Scanner.Version, len(outcome.Images), outcome.VulnerabilityCount, outcome.Status),
		Sensitive:      false, Redacted: true, CollectedAt: collectedAt, Producer: "KubeGuard Fusion Q1", ProducerVersion: "1",
		AnalysisRunID: run.AnalysisRunID,
		Attributes: map[string]any{
			"scanner_version": outcome.Scanner.Version, "database_version": outcome.Scanner.DatabaseVersion,
			"database_updated_at": outcome.Scanner.DatabaseUpdatedAt, "scan_status": outcome.Status,
			"coverage_complete": outcome.CompleteCoverage, "analysis_basis": safeBasis(*run.InputBasis),
			"image_count": len(outcome.Images), "image_digests": imageDigests(outcome.Images), "unresolved_count": outcome.UnresolvedCount,
			"vulnerability_count": outcome.VulnerabilityCount, "unknown_severity_count": outcome.UnknownSeverityCount,
			"vulnerability_target_count": vulnerabilityTargetCount(outcome.Images),
			"diagnostics":                safeDiagnostics(outcome.Diagnostics), "image_summaries": safeImageSummaries(outcome.Images),
			"artifact_sha256": hex.EncodeToString(digest[:]),
		},
	}
	mapped := MappedResult{Evidence: evidence, Artifact: artifact, Findings: []domain.Finding{}, Outcome: outcome}
	for _, assessment := range outcome.Images {
		if assessment.Report == nil {
			continue
		}
		for _, vuln := range assessment.Report.Vulnerabilities {
			if isUnknownSeverity(vuln.Severity) {
				continue
			}
			severity, known := mapSeverity(vuln.Severity)
			if !known {
				return MappedResult{}, ErrInvalidSeverity
			}
			findingID, idErr := m.ids.NewID(domain.PrefixFinding)
			if idErr != nil {
				return MappedResult{}, errors.New("q1 result mapper: generate Finding ID")
			}
			image := assessment.Image
			finding := domain.Finding{
				SchemaVersion: domain.SchemaVersion, FindingID: findingID, Stage: domain.StageQ1, Scope: domain.ScopeArtifact,
				SubjectRef: domain.Subject{Kind: domain.SubjectKindImage, Image: &image},
				RuleID:     "TRIVY-" + sanitizeRuleToken(vuln.ID), SourceRuleID: vuln.ID,
				CanonicalKey: "q1:trivy:" + strings.ToLower(image.Digest) + ":" + strings.ToLower(vuln.ID) + ":" + strings.ToLower(vuln.Package),
				Category:     "VULNERABILITY", Title: vuln.ID + ": " + bounded(vuln.Title, 240),
				Description: bounded(fmt.Sprintf("Package %s installed %s; fixed version: %s", vuln.Package, vuln.InstalledVersion, vuln.FixedVersion), 1000),
				Severity:    severity, EffectState: domain.RiskEffectActive, AssertionLevel: domain.AssertionObserved,
				Confidence: domain.ConfidenceHigh, EvidenceRefs: []domain.EvidenceRef{{EvidenceID: evidenceID}}, Fixable: false,
				Producer: "Trivy", ProducerVersion: outcome.Scanner.Version, AnalysisRunID: run.AnalysisRunID,
				Attributes: map[string]any{
					"image_digest": image.Digest, "image_identity_source": identitySourceFor(assessment),
					"package": bounded(vuln.Package, 256), "installed_version": bounded(vuln.InstalledVersion, 256),
					"fixed_version": bounded(vuln.FixedVersion, 256), "primary_url": safeURL(vuln.PrimaryURL),
					"scanner_severity": vuln.Severity, "auto_fixable": false,
				},
			}
			mapped.Findings = append(mapped.Findings, finding)
		}
	}
	return mapped, nil
}

func diagnosticCount(diagnostics []Diagnostic, code string) int {
	total := 0
	for _, diagnostic := range diagnostics {
		if diagnostic.Code == code {
			total += diagnostic.Count
		}
	}
	return total
}

type ImageSummary struct {
	Reference         string `json:"reference"`
	Digest            string `json:"digest"`
	IdentitySource    string `json:"identity_source"`
	RuntimeConfirmed  bool   `json:"runtime_confirmed"`
	ScanStatus        string `json:"scan_status"`
	SignatureStatus   string `json:"signature_status"`
	SignatureReason   string `json:"signature_reason,omitempty"`
	SignatureIdentity string `json:"signature_identity,omitempty"`
	SignatureIssuer   string `json:"signature_issuer,omitempty"`
}

func safeImageSummaries(images []ImageAssessment) []ImageSummary {
	out := make([]ImageSummary, 0, len(images))
	for _, assessment := range images {
		sig := safeSignature(assessment.Signature)
		out = append(out, ImageSummary{
			Reference: assessment.Image.StableIdentity(), Digest: assessment.Image.Digest, IdentitySource: identitySourceFor(assessment),
			RuntimeConfirmed: assessment.RuntimeConfirmed, ScanStatus: assessment.ScanStatus, SignatureStatus: sig.Status,
			SignatureReason: sig.ReasonCode, SignatureIdentity: sig.Identity, SignatureIssuer: sig.Issuer,
		})
	}
	return out
}

func safeArtifact(outcome Outcome, basis domain.AnalysisBasis) any {
	type safeImage struct {
		Image                    domain.ImageRef   `json:"image"`
		RuntimeConfirmed         bool              `json:"runtime_confirmed"`
		ScanStatus               string            `json:"scan_status"`
		ErrorCode                string            `json:"error_code,omitempty"`
		Occurrences              []ImageOccurrence `json:"occurrences"`
		Signature                SignatureResult   `json:"signature"`
		ResultCount              int               `json:"result_count"`
		VulnerabilityTargetCount int               `json:"vulnerability_target_count"`
		Vulnerabilities          []Vulnerability   `json:"vulnerabilities"`
		Diagnostics              []string          `json:"diagnostics,omitempty"`
	}
	images := make([]safeImage, 0, len(outcome.Images))
	for _, image := range outcome.Images {
		item := safeImage{Image: image.Image, RuntimeConfirmed: image.RuntimeConfirmed, ScanStatus: image.ScanStatus,
			ErrorCode: safeDiagnostic(image.TrivyErrorCode), Occurrences: append([]ImageOccurrence{}, image.Occurrences...),
			Signature: safeSignature(image.Signature), Diagnostics: safeStringCodes(image.Diagnostics), Vulnerabilities: []Vulnerability{}}
		if image.Report != nil {
			item.ResultCount = image.Report.ResultCount
			item.VulnerabilityTargetCount = image.Report.VulnerabilityTargetCount
			for _, vulnerability := range image.Report.Vulnerabilities {
				item.Vulnerabilities = append(item.Vulnerabilities, Vulnerability{
					ID: bounded(vulnerability.ID, 128), Severity: bounded(vulnerability.Severity, 32),
					Package: bounded(vulnerability.Package, 256), InstalledVersion: bounded(vulnerability.InstalledVersion, 256),
					FixedVersion: bounded(vulnerability.FixedVersion, 256), Title: bounded(vulnerability.Title, 240), PrimaryURL: safeURL(vulnerability.PrimaryURL),
				})
			}
		}
		images = append(images, item)
	}
	return struct {
		SchemaVersion                  string         `json:"schema_version"`
		ScannerVersion                 string         `json:"scanner_version"`
		DatabaseVersion                string         `json:"database_version,omitempty"`
		DatabaseUpdatedAt              string         `json:"database_updated_at,omitempty"`
		DatabaseFreshnessMaxAgeSeconds int64          `json:"database_freshness_max_age_seconds"`
		VulnerabilityTargetCount       int            `json:"vulnerability_target_count"`
		ScanStatus                     string         `json:"scan_status"`
		CompleteCoverage               bool           `json:"complete_coverage"`
		AnalysisBasis                  map[string]any `json:"analysis_basis"`
		Images                         []safeImage    `json:"images"`
		Diagnostics                    []Diagnostic   `json:"diagnostics"`
	}{"1.0", outcome.Scanner.Version, outcome.Scanner.DatabaseVersion, outcome.Scanner.DatabaseUpdatedAt,
		int64(DefaultVulnerabilityFreshnessMaxAge.Seconds()), vulnerabilityTargetCount(outcome.Images),
		outcome.Status, outcome.CompleteCoverage, safeBasis(basis), images, safeDiagnostics(outcome.Diagnostics)}
}

func vulnerabilityTargetCount(images []ImageAssessment) int {
	total := 0
	for _, image := range images {
		if image.Report != nil {
			total += image.Report.VulnerabilityTargetCount
		}
	}
	return total
}

func safeBasis(b domain.AnalysisBasis) map[string]any {
	return map[string]any{"workload_uid": b.WorkloadUID, "workload_generation": b.WorkloadGeneration,
		"workload_resource_version": b.WorkloadResourceVersion, "image_digests": append([]string{}, b.ImageDigests...)}
}
func safeDiagnostics(in []Diagnostic) []Diagnostic {
	out := make([]Diagnostic, 0, len(in))
	for _, d := range in {
		out = append(out, Diagnostic{Code: safeDiagnostic(d.Code), Count: d.Count})
	}
	return out
}
func safeStringCodes(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if c := safeDiagnostic(s); c != "" {
			out = append(out, c)
		}
	}
	return out
}
func safeDiagnostic(value string) string {
	switch value {
	case DiagnosticIdentityUnresolved, DiagnosticDeclaredDigestOnly, DiagnosticRepositoryUnknown, DiagnosticNoRunningImages,
		DiagnosticScannerUnavailable, DiagnosticScanFailed, DiagnosticDatabaseUnavailable, DiagnosticRegistryUnavailable,
		DiagnosticScanTimeout, DiagnosticScanOutputTooLarge, DiagnosticTrustNotConfigured, DiagnosticSignatureFailed,
		DiagnosticTrustScopeMismatch,
		DiagnosticCosignUnavailable, DiagnosticCosignToolError, DiagnosticInvalidSeverity, DiagnosticUnknownSeverity, DiagnosticBasisMismatch,
		DiagnosticNoVulnerabilityTargets, DiagnosticDatabaseMetadataMissing, DiagnosticDatabaseStale,
		DiagnosticDatabaseUpdateFailed, DiagnosticDatabaseUpdateTimeout, DiagnosticDatabaseUpdateInProgress, DiagnosticDatabaseDownloadUnavailable, DiagnosticDatabaseVersionUnsupported,
		"TRIVY_IDENTITY_MISMATCH", "TRIVY_CANCELLED", "COSIGN_TIMEOUT", "COSIGN_CANCELLED":
		return value
	default:
		return "Q1_ANALYSIS_INCOMPLETE"
	}
}
func safeSignature(s SignatureResult) SignatureResult {
	reason := s.ReasonCode
	if s.Status != SignatureVerified || reason != "" {
		reason = safeDiagnostic(reason)
	}
	return SignatureResult{Status: s.Status, ReasonCode: reason, PolicyType: s.PolicyType, Identity: bounded(s.Identity, 256), Issuer: bounded(s.Issuer, 256)}
}
func identitySourceFor(a ImageAssessment) string {
	if len(a.Occurrences) == 0 {
		return "UNKNOWN"
	}
	source := a.Occurrences[0].IdentitySource
	for _, o := range a.Occurrences {
		if o.IdentitySource != source {
			return "MIXED"
		}
	}
	return source
}
func safeURL(value string) string {
	if strings.HasPrefix(value, "https://") && len(value) <= 512 {
		return value
	}
	return ""
}
func bounded(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) > max {
		return value[:max]
	}
	return value
}
func sanitizeRuleToken(value string) string {
	value = strings.ToUpper(value)
	var b strings.Builder
	for _, r := range value {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "UNKNOWN"
	}
	return b.String()
}
func mapSeverity(s string) (domain.RiskLevel, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "LOW":
		return domain.RiskLevelLow, true
	case "MEDIUM":
		return domain.RiskLevelMedium, true
	case "HIGH":
		return domain.RiskLevelHigh, true
	case "CRITICAL":
		return domain.RiskLevelCritical, true
	default:
		return "", false
	}
}
func sameBasis(a, b domain.AnalysisBasis) bool {
	if a.WorkloadUID != b.WorkloadUID || a.WorkloadGeneration != b.WorkloadGeneration || a.WorkloadResourceVersion != b.WorkloadResourceVersion {
		return false
	}
	x := append([]string{}, a.ImageDigests...)
	y := append([]string{}, b.ImageDigests...)
	sort.Strings(x)
	sort.Strings(y)
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func imageDigests(images []ImageAssessment) []string {
	out := make([]string, 0, len(images))
	for _, image := range images {
		out = append(out, image.Image.Digest)
	}
	sort.Strings(out)
	return out
}
