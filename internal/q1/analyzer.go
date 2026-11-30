package q1

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
)

var manifestDigestPattern = regexp.MustCompile(`(?i)^sha256:[0-9a-f]{64}$`)

type Analyzer struct {
	scanner  ImageScanner
	verifier SignatureVerifier
	policy   TrustPolicy
	now      func() time.Time
}

func NewAnalyzer(scanner ImageScanner, verifier SignatureVerifier, policy TrustPolicy) *Analyzer {
	return &Analyzer{scanner: scanner, verifier: verifier, policy: policy, now: func() time.Time { return time.Now().UTC() }}
}

func (a *Analyzer) Analyze(ctx context.Context, request Request) Outcome {
	outcome := Outcome{
		AnalysisRunID: request.Run.AnalysisRunID,
		WorkloadRef:   request.Run.WorkloadRef,
		Images:        []ImageAssessment{},
		Diagnostics:   []Diagnostic{},
		CompletedAt:   time.Now().UTC(),
	}
	if a != nil && a.now != nil {
		outcome.CompletedAt = a.now().UTC()
	}
	if request.Run.InputBasis != nil {
		outcome.Basis = *request.Run.InputBasis
	}
	if ctx == nil || a == nil || a.scanner == nil || request.Run.AnalysisRunID == "" || request.Run.InputBasis == nil {
		outcome.Status = ScanStatusFailed
		outcome.Diagnostics = append(outcome.Diagnostics, Diagnostic{Code: DiagnosticScannerUnavailable})
		return outcome
	}
	if err := ctx.Err(); err != nil {
		outcome.Status = ScanStatusFailed
		outcome.Diagnostics = append(outcome.Diagnostics, Diagnostic{Code: DiagnosticScanTimeout})
		return outcome
	}
	if !sameWorkload(request.Run.WorkloadRef, request.Context.Ref) || !basisMatches(*request.Run.InputBasis, request.Context) {
		outcome.Status = ScanStatusFailed
		outcome.Diagnostics = append(outcome.Diagnostics, Diagnostic{Code: DiagnosticBasisMismatch})
		return outcome
	}

	groups, unresolved, noImages := collectImageAssessments(request.Context)
	outcome.UnresolvedCount = unresolved
	outcome.Images = groups
	if unresolved > 0 {
		outcome.Diagnostics = append(outcome.Diagnostics, Diagnostic{Code: DiagnosticIdentityUnresolved, Count: unresolved})
	}
	declaredOnly := 0
	for _, image := range groups {
		if !image.RuntimeConfirmed {
			declaredOnly += len(image.Occurrences)
		}
	}
	if declaredOnly > 0 {
		outcome.Diagnostics = append(outcome.Diagnostics, Diagnostic{Code: DiagnosticDeclaredDigestOnly, Count: declaredOnly})
	}
	if noImages {
		outcome.Diagnostics = append(outcome.Diagnostics, Diagnostic{Code: DiagnosticNoRunningImages})
	}

	metadata, metadataErr := a.scanner.Metadata(ctx)
	if metadataErr != nil {
		code := FailureCode(metadataErr)
		if code == DiagnosticScanFailed {
			code = DiagnosticScannerUnavailable
		}
		outcome.Diagnostics = appendDiagnostic(outcome.Diagnostics, code, 1)
	} else {
		outcome.Scanner = metadata
		if code := DatabaseFreshnessDiagnostic(metadata, outcome.CompletedAt); code != "" {
			outcome.Diagnostics = appendDiagnostic(outcome.Diagnostics, code, 1)
		}
	}

	successfulScans := 0
	failedScans := 0
	for i := range outcome.Images {
		image := &outcome.Images[i]
		if err := ctx.Err(); err != nil {
			image.ScanStatus = ImageScanFailed
			image.TrivyErrorCode = DiagnosticScanTimeout
			image.Diagnostics = append(image.Diagnostics, DiagnosticScanTimeout)
			failedScans++
			continue
		}
		if metadataErr != nil {
			image.ScanStatus = ImageScanFailed
			image.TrivyErrorCode = FailureCode(metadataErr)
			failedScans++
		} else {
			report, err := a.scanner.ScanImage(ctx, image.Image)
			if err != nil {
				code := FailureCode(err)
				image.ScanStatus = ImageScanFailed
				image.TrivyErrorCode = code
				image.Diagnostics = append(image.Diagnostics, code)
				outcome.Diagnostics = appendDiagnostic(outcome.Diagnostics, code, 1)
				failedScans++
			} else if !reportMatchesImage(report, image.Image) {
				image.ScanStatus = ImageScanFailed
				image.TrivyErrorCode = "TRIVY_IDENTITY_MISMATCH"
				image.Diagnostics = append(image.Diagnostics, image.TrivyErrorCode)
				outcome.Diagnostics = appendDiagnostic(outcome.Diagnostics, image.TrivyErrorCode, 1)
				failedScans++
			} else if !reportHasValidSeverities(report) {
				image.ScanStatus = ImageScanFailed
				image.TrivyErrorCode = DiagnosticInvalidSeverity
				image.Diagnostics = append(image.Diagnostics, image.TrivyErrorCode)
				outcome.Diagnostics = appendDiagnostic(outcome.Diagnostics, image.TrivyErrorCode, 1)
				failedScans++
			} else {
				image.ScanStatus = ImageScanCompleted
				image.Report = &report
				successfulScans++
				if report.VulnerabilityTargetCount == 0 {
					image.Diagnostics = append(image.Diagnostics, DiagnosticNoVulnerabilityTargets)
					outcome.Diagnostics = appendDiagnostic(outcome.Diagnostics, DiagnosticNoVulnerabilityTargets, 1)
				}
				outcome.VulnerabilityCount += len(report.Vulnerabilities)
				for _, vuln := range report.Vulnerabilities {
					if isUnknownSeverity(vuln.Severity) {
						outcome.UnknownSeverityCount++
					}
				}
			}
		}

		if !a.policy.Configured() {
			image.Signature = SignatureResult{Status: SignatureNotConfigured, ReasonCode: DiagnosticTrustNotConfigured}
			image.Diagnostics = append(image.Diagnostics, DiagnosticTrustNotConfigured)
			outcome.Diagnostics = appendDiagnostic(outcome.Diagnostics, DiagnosticTrustNotConfigured, 1)
		} else if !a.policy.AppliesTo(image.Image) {
			image.Signature = SignatureResult{Status: SignatureNotConfigured, ReasonCode: DiagnosticTrustScopeMismatch}
			image.Diagnostics = append(image.Diagnostics, DiagnosticTrustScopeMismatch)
			outcome.Diagnostics = appendDiagnostic(outcome.Diagnostics, DiagnosticTrustScopeMismatch, 1)
		} else if a.verifier == nil {
			image.Signature = SignatureResult{Status: SignatureToolError, ReasonCode: DiagnosticCosignUnavailable}
			image.Diagnostics = append(image.Diagnostics, DiagnosticCosignUnavailable)
			outcome.Diagnostics = appendDiagnostic(outcome.Diagnostics, DiagnosticCosignUnavailable, 1)
		} else {
			image.Signature = a.verifier.Verify(ctx, image.Image, a.policy)
			switch image.Signature.Status {
			case SignatureVerified, SignatureVerifyFailed:
				if image.Signature.Status == SignatureVerifyFailed {
					image.Diagnostics = append(image.Diagnostics, DiagnosticSignatureFailed)
					outcome.Diagnostics = appendDiagnostic(outcome.Diagnostics, DiagnosticSignatureFailed, 1)
				}
			case SignatureToolError:
				code := image.Signature.ReasonCode
				if code == "" {
					code = DiagnosticCosignToolError
				}
				image.Diagnostics = append(image.Diagnostics, code)
				outcome.Diagnostics = appendDiagnostic(outcome.Diagnostics, code, 1)
			default:
				image.Signature = SignatureResult{Status: SignatureToolError, ReasonCode: DiagnosticCosignToolError}
				image.Diagnostics = append(image.Diagnostics, DiagnosticCosignToolError)
				outcome.Diagnostics = appendDiagnostic(outcome.Diagnostics, DiagnosticCosignToolError, 1)
			}
		}
	}

	if outcome.UnknownSeverityCount > 0 {
		outcome.Diagnostics = append(outcome.Diagnostics, Diagnostic{Code: DiagnosticUnknownSeverity, Count: outcome.UnknownSeverityCount})
	}
	allSignaturesEvaluated := a.policy.Configured() && a.verifier != nil
	allSignaturesCompleted := allSignaturesEvaluated
	for i := range outcome.Images {
		status := outcome.Images[i].Signature.Status
		if status != SignatureVerified && status != SignatureVerifyFailed {
			allSignaturesCompleted = false
		}
	}

	allRuntimeConfirmed := unresolved == 0
	for _, image := range outcome.Images {
		if !image.RuntimeConfirmed {
			allRuntimeConfirmed = false
		}
	}
	allTrivyComplete := len(groups) > 0 && successfulScans == len(groups)
	for _, image := range outcome.Images {
		if image.Report == nil || image.Report.VulnerabilityTargetCount == 0 {
			allTrivyComplete = false
		}
	}
	databaseFresh := metadataErr == nil && DatabaseFreshnessDiagnostic(outcome.Scanner, outcome.CompletedAt) == ""
	outcome.CompleteCoverage = allRuntimeConfirmed && allTrivyComplete && allSignaturesCompleted && outcome.UnknownSeverityCount == 0 && databaseFresh
	switch {
	case len(groups) > 0 && successfulScans == 0:
		outcome.Status = ScanStatusFailed
	case outcome.CompleteCoverage:
		outcome.Status = ScanStatusCompleted
	default:
		outcome.Status = ScanStatusPartial
	}
	if failedScans > 0 && successfulScans == 0 && unresolved == 0 {
		outcome.Status = ScanStatusFailed
	}
	sortDiagnostics(outcome.Diagnostics)
	return outcome
}

func collectImageAssessments(workload workloadcontext.WorkloadContext) ([]ImageAssessment, int, bool) {
	byIdentity := make(map[string]*ImageAssessment)
	unresolved := 0
	activeContainerCount := 0
	for _, pod := range workload.Pods {
		for _, container := range pod.Containers {
			activeContainerCount++
			requested := container.RequestedImageRef
			identity := domain.ImageRef{}
			identitySource := ""
			runtimeConfirmed := false
			if runtimeRef, ok := domain.ParseResolvedImageID(container.ResolvedImageID); ok && isManifestDigest(runtimeRef.Digest) {
				identity = runtimeRef
				identitySource = "RUNTIME_IMAGE_ID"
				runtimeConfirmed = true
				if identity.Registry == "" && identity.Repository == "" {
					identity.Registry = requested.Registry
					identity.Repository = requested.Repository
				}
				identity.Platform = requested.Platform
			} else if isManifestDigest(requested.Digest) {
				identity = requested
				identitySource = "DECLARED_DIGEST"
			} else {
				unresolved++
				continue
			}
			identity.Tag = ""
			if identity.Registry == "" || identity.Repository == "" {
				unresolved++
				continue
			}
			key := identity.StableIdentity()
			assessment := byIdentity[key]
			if assessment == nil {
				assessment = &ImageAssessment{
					Image: identity, ScanStatus: ImageScanSkipped,
					Signature:   SignatureResult{Status: SignatureNotConfigured},
					Occurrences: []ImageOccurrence{}, Diagnostics: []string{},
				}
				byIdentity[key] = assessment
			}
			assessment.Occurrences = append(assessment.Occurrences, ImageOccurrence{
				PodName: pod.Name, ContainerName: container.Name, DeclaredImage: requested.StableIdentity(),
				IdentitySource: identitySource,
			})
			assessment.RuntimeConfirmed = assessment.RuntimeConfirmed || runtimeConfirmed
		}
	}
	images := make([]ImageAssessment, 0, len(byIdentity))
	for _, image := range byIdentity {
		// Runtime-confirmed means every occurrence represented by this grouped
		// image was identified by a runtime ImageID, not merely by the template.
		image.RuntimeConfirmed = len(image.Occurrences) > 0
		for _, occurrence := range image.Occurrences {
			if occurrence.IdentitySource != "RUNTIME_IMAGE_ID" {
				image.RuntimeConfirmed = false
			}
		}
		sort.Slice(image.Occurrences, func(i, j int) bool {
			if image.Occurrences[i].PodName != image.Occurrences[j].PodName {
				return image.Occurrences[i].PodName < image.Occurrences[j].PodName
			}
			return image.Occurrences[i].ContainerName < image.Occurrences[j].ContainerName
		})
		images = append(images, *image)
	}
	sort.Slice(images, func(i, j int) bool { return images[i].Image.StableIdentity() < images[j].Image.StableIdentity() })
	return images, unresolved, activeContainerCount == 0
}

func sameWorkload(left, right domain.WorkloadRef) bool {
	return left.Cluster == right.Cluster && left.Namespace == right.Namespace && left.Kind == right.Kind &&
		left.Name == right.Name && left.UID == right.UID && left.APIVersion == right.APIVersion
}

func basisMatches(basis domain.AnalysisBasis, workload workloadcontext.WorkloadContext) bool {
	if basis.WorkloadUID != workload.Ref.UID || basis.WorkloadGeneration != workload.Generation ||
		basis.WorkloadResourceVersion != workload.ResourceVersion {
		return false
	}
	want := append([]string{}, basis.ImageDigests...)
	got := append([]string{}, workload.ResolvedDigests.Digests...)
	sort.Strings(want)
	sort.Strings(got)
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		if want[i] != got[i] {
			return false
		}
	}
	return true
}

func isManifestDigest(digest string) bool { return manifestDigestPattern.MatchString(digest) }

func reportMatchesImage(report ImageScanReport, image domain.ImageRef) bool {
	if report.SchemaVersion != 2 {
		return false
	}
	needle := strings.ToLower(image.Digest)
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(report.ArtifactName)), "@"+needle) {
		return true
	}
	for _, repoDigest := range report.RepoDigests {
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(repoDigest)), "@"+needle) {
			return true
		}
	}
	return false
}

func reportHasValidSeverities(report ImageScanReport) bool {
	for _, vulnerability := range report.Vulnerabilities {
		if !IsValidSeverity(vulnerability.Severity) {
			return false
		}
	}
	return true
}

// DatabaseFreshnessDiagnostic evaluates Trivy DB metadata against the approved
// Q1 freshness window. It returns only a fixed diagnostic code.
func DatabaseFreshnessDiagnostic(metadata ScannerMetadata, at time.Time) string {
	if strings.TrimSpace(metadata.DatabaseVersion) == "" || strings.TrimSpace(metadata.DatabaseUpdatedAt) == "" || at.IsZero() {
		return DiagnosticDatabaseMetadataMissing
	}
	if strings.TrimSpace(metadata.DatabaseVersion) != SupportedTrivyDatabaseVersion {
		return DiagnosticDatabaseVersionUnsupported
	}
	updatedAt, err := parseDatabaseUpdatedAt(metadata.DatabaseUpdatedAt)
	if err != nil || updatedAt.After(at) {
		return DiagnosticDatabaseMetadataMissing
	}
	if at.Sub(updatedAt) > DefaultVulnerabilityFreshnessMaxAge {
		return DiagnosticDatabaseStale
	}
	return ""
}

func parseDatabaseUpdatedAt(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return parsed.UTC(), nil
	}
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999 -0700 MST",
		"2006-01-02 15:04:05 -0700 MST",
	} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, errors.New("invalid Trivy DB update time")
}

func appendDiagnostic(diagnostics []Diagnostic, code string, count int) []Diagnostic {
	for i := range diagnostics {
		if diagnostics[i].Code == code {
			diagnostics[i].Count += count
			return diagnostics
		}
	}
	return append(diagnostics, Diagnostic{Code: code, Count: count})
}

func sortDiagnostics(diagnostics []Diagnostic) {
	sort.Slice(diagnostics, func(i, j int) bool { return diagnostics[i].Code < diagnostics[j].Code })
}
