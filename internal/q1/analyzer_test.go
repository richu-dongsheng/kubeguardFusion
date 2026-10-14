package q1

import (
	"context"
	"errors"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
)

type scannerStub struct {
	metadata ScannerMetadata
	metaErr  error
	report   ImageScanReport
	scanErr  error
	calls    int
}

func (s *scannerStub) Metadata(context.Context) (ScannerMetadata, error) {
	return s.metadata, s.metaErr
}
func (s *scannerStub) ScanImage(context.Context, domain.ImageRef) (ImageScanReport, error) {
	s.calls++
	return s.report, s.scanErr
}

type verifierStub struct{ result SignatureResult }

func (v verifierStub) Verify(context.Context, domain.ImageRef, TrustPolicy) SignatureResult {
	return v.result
}

func analyzerRequest(runtimeImageID string, declared domain.ImageRef) Request {
	ref := domain.WorkloadRef{Cluster: "demo", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "uid-1", APIVersion: "apps/v1"}
	imageDigests := []string{analyzerDigest}
	if declared.Digest == "" {
		imageDigests = nil
	}
	basis := domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 2, WorkloadResourceVersion: "17", ImageDigests: imageDigests}
	return Request{
		Run: domain.AnalysisRun{AnalysisRunID: "run-q1-test", WorkloadRef: ref, InputBasis: &basis},
		Context: workloadcontext.WorkloadContext{Ref: ref, Generation: 2, ResourceVersion: "17",
			ResolvedDigests: workloadcontext.ImageDigestSet{Digests: imageDigests},
			Pods: []workloadcontext.PodInstance{{Name: "api-0", Containers: []workloadcontext.ContainerInstance{{
				Name: "api", RequestedImageRef: declared, ResolvedImageID: runtimeImageID,
			}}}}},
	}
}

const analyzerDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func matchingReport(vulnerabilities ...Vulnerability) ImageScanReport {
	return ImageScanReport{SchemaVersion: 2, ArtifactName: "ghcr.io/example/api@" + analyzerDigest,
		RepoDigests: []string{"ghcr.io/example/api@" + analyzerDigest}, Vulnerabilities: vulnerabilities}
}

func TestAnalyzerTreatsMissingCosignPolicyAsPartialNotUnsigned(t *testing.T) {
	declared := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "v1"}
	request := analyzerRequest("ghcr.io/example/api@"+analyzerDigest, declared)
	scanner := &scannerStub{metadata: ScannerMetadata{Version: "0.75.0", DatabaseVersion: "2"}, report: matchingReport()}
	outcome := NewAnalyzer(scanner, nil, TrustPolicy{}).Analyze(context.Background(), request)
	if outcome.Status != ScanStatusPartial || outcome.CompleteCoverage || len(outcome.Images) != 1 || outcome.Images[0].Signature.Status != SignatureNotConfigured {
		t.Fatalf("missing trust policy was not preserved as incomplete: %+v", outcome)
	}
	if !hasDiagnostic(outcome, DiagnosticTrustNotConfigured) || scanner.calls != 1 {
		t.Fatalf("trust diagnostic/Trivy call missing: diagnostics=%+v calls=%d", outcome.Diagnostics, scanner.calls)
	}
}

func TestAnalyzerSeparatesCompleteVulnerabilityScanFromSignatureFailure(t *testing.T) {
	declared := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "v1"}
	request := analyzerRequest("ghcr.io/example/api@"+analyzerDigest, declared)
	scanner := &scannerStub{metadata: ScannerMetadata{Version: "0.75.0", DatabaseVersion: "2"},
		report: matchingReport(Vulnerability{ID: "CVE-2026-1234", Severity: "HIGH", Package: "liba", InstalledVersion: "1.0"})}
	policy := TrustPolicy{PublicKeyPath: "release.pub"}
	verifier := verifierStub{result: SignatureResult{Status: SignatureVerifyFailed, ReasonCode: DiagnosticSignatureFailed, PolicyType: "PUBLIC_KEY"}}
	outcome := NewAnalyzer(scanner, verifier, policy).Analyze(context.Background(), request)
	if outcome.Status != ScanStatusCompleted || !outcome.CompleteCoverage || outcome.VulnerabilityCount != 1 ||
		outcome.Images[0].Signature.Status != SignatureVerifyFailed || !hasDiagnostic(outcome, DiagnosticSignatureFailed) {
		t.Fatalf("vulnerability and signature results were conflated: %+v", outcome)
	}
}

func TestAnalyzerKeepsUnknownSeverityAsIncompleteScanCoverage(t *testing.T) {
	declared := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "v1"}
	request := analyzerRequest("ghcr.io/example/api@"+analyzerDigest, declared)
	scanner := &scannerStub{metadata: ScannerMetadata{Version: "0.75.0", DatabaseVersion: "2"}, report: matchingReport(
		Vulnerability{ID: "CVE-2026-1234", Severity: "HIGH", Package: "known"},
		Vulnerability{ID: "CVE-2026-2345", Severity: "UNKNOWN", Package: "unrated"},
	)}
	outcome := NewAnalyzer(scanner, nil, TrustPolicy{}).Analyze(context.Background(), request)
	if outcome.Status != ScanStatusPartial || outcome.CompleteCoverage || outcome.VulnerabilityCount != 2 || outcome.UnknownSeverityCount != 1 {
		t.Fatalf("UNKNOWN severity was not retained as incomplete coverage: %+v", outcome)
	}
	if !hasDiagnostic(outcome, DiagnosticUnknownSeverity) || outcome.Images[0].Signature.Status != SignatureNotConfigured {
		t.Fatalf("UNKNOWN diagnostic or NOT_CONFIGURED Cosign state missing: %+v", outcome)
	}
}

func TestAnalyzerRejectsSeverityOutsideTrivyEnum(t *testing.T) {
	declared := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "v1"}
	request := analyzerRequest("ghcr.io/example/api@"+analyzerDigest, declared)
	scanner := &scannerStub{metadata: ScannerMetadata{Version: "0.75.0", DatabaseVersion: "2"}, report: matchingReport(
		Vulnerability{ID: "CVE-2026-1234", Severity: "SEVERE", Package: "invalid"},
	)}
	outcome := NewAnalyzer(scanner, nil, TrustPolicy{}).Analyze(context.Background(), request)
	if outcome.Status != ScanStatusFailed || outcome.CompleteCoverage || outcome.UnknownSeverityCount != 0 ||
		!hasDiagnostic(outcome, DiagnosticInvalidSeverity) {
		t.Fatalf("invalid severity was mistaken for legal UNKNOWN: %+v", outcome)
	}
}

func TestAnalyzerFailureAndIdentityUncertaintyDoNotBecomeZeroVulnerabilitySuccess(t *testing.T) {
	declared := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "v1"}
	request := analyzerRequest("ghcr.io/example/api@"+analyzerDigest, declared)
	scanner := &scannerStub{metadata: ScannerMetadata{Version: "0.75.0", DatabaseVersion: "2"}, scanErr: NewFailure(DiagnosticDatabaseUnavailable, errors.New("private path must not escape"))}
	outcome := NewAnalyzer(scanner, nil, TrustPolicy{}).Analyze(context.Background(), request)
	if outcome.Status != ScanStatusFailed || outcome.CompleteCoverage || outcome.VulnerabilityCount != 0 || !hasDiagnostic(outcome, DiagnosticDatabaseUnavailable) {
		t.Fatalf("scanner failure was represented as zero-vulnerability success: %+v", outcome)
	}
	if outcome.Images[0].TrivyErrorCode != DiagnosticDatabaseUnavailable {
		t.Fatalf("scanner failure code was lost: %+v", outcome.Images[0])
	}

	noDigest := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "latest"}
	request = analyzerRequest("", noDigest)
	scanner = &scannerStub{metadata: ScannerMetadata{Version: "0.75.0", DatabaseVersion: "2"}}
	outcome = NewAnalyzer(scanner, nil, TrustPolicy{}).Analyze(context.Background(), request)
	if outcome.Status != ScanStatusPartial || outcome.CompleteCoverage || outcome.UnresolvedCount != 1 || len(outcome.Images) != 0 ||
		!hasDiagnostic(outcome, DiagnosticIdentityUnresolved) {
		t.Fatalf("mutable Tag was treated as a confirmed scan: %+v", outcome)
	}
}

func TestCollectImageAssessmentsMarksDeclaredDigestAsUnconfirmed(t *testing.T) {
	ref := domain.WorkloadRef{Cluster: "demo", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "uid-1", APIVersion: "apps/v1"}
	workload := workloadcontext.WorkloadContext{Ref: ref, Pods: []workloadcontext.PodInstance{{Name: "api-0", Containers: []workloadcontext.ContainerInstance{{
		Name: "api", RequestedImageRef: domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Digest: analyzerDigest},
	}}}}}
	images, unresolved, noImages := collectImageAssessments(workload)
	if unresolved != 0 || noImages || len(images) != 1 || images[0].RuntimeConfirmed || images[0].Occurrences[0].IdentitySource != "DECLARED_DIGEST" {
		t.Fatalf("declared digest was misidentified as runtime identity: %+v unresolved=%d noImages=%v", images, unresolved, noImages)
	}
}

func hasDiagnostic(outcome Outcome, code string) bool {
	for _, diagnostic := range outcome.Diagnostics {
		if diagnostic.Code == code {
			return true
		}
	}
	return false
}
