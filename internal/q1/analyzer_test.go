package q1

import (
	"context"
	"errors"
	"testing"
	"time"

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
		RepoDigests: []string{"ghcr.io/example/api@" + analyzerDigest}, ResultCount: 1, VulnerabilityTargetCount: 1, Vulnerabilities: vulnerabilities}
}

func validScannerMetadata() ScannerMetadata {
	return ScannerMetadata{Version: "0.75.0", DatabaseVersion: "2", DatabaseUpdatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
}

func TestAnalyzerTreatsMissingCosignPolicyAsPartialNotUnsigned(t *testing.T) {
	declared := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "v1"}
	request := analyzerRequest("ghcr.io/example/api@"+analyzerDigest, declared)
	scanner := &scannerStub{metadata: validScannerMetadata(), report: matchingReport()}
	outcome := NewAnalyzer(scanner, nil, TrustPolicy{}).Analyze(context.Background(), request)
	if outcome.Status != ScanStatusPartial || outcome.CompleteCoverage || len(outcome.Images) != 1 || outcome.Images[0].Signature.Status != SignatureNotConfigured {
		t.Fatalf("missing trust policy was not preserved as incomplete: %+v", outcome)
	}
	if !hasDiagnostic(outcome, DiagnosticTrustNotConfigured) || scanner.calls != 1 {
		t.Fatalf("trust diagnostic/Trivy call missing: diagnostics=%+v calls=%d", outcome.Diagnostics, scanner.calls)
	}
}

func TestAnalyzerDoesNotApplyCosignTrustPolicyOutsideRepositoryScope(t *testing.T) {
	declared := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "v1"}
	request := analyzerRequest("ghcr.io/example/api@"+analyzerDigest, declared)
	scanner := &scannerStub{metadata: validScannerMetadata(), report: matchingReport()}
	policy := TrustPolicy{CertificateIdentity: "release@example.invalid", OIDCIssuer: "https://issuer.example.invalid",
		TrustedImageRepositories: []string{"reg.kyverno.io/kyverno/reports-controller"}}
	outcome := NewAnalyzer(scanner, nil, policy).Analyze(context.Background(), request)
	if outcome.Status != ScanStatusPartial || outcome.CompleteCoverage || len(outcome.Images) != 1 ||
		outcome.Images[0].Signature.Status != SignatureNotConfigured || outcome.Images[0].Signature.ReasonCode != DiagnosticTrustScopeMismatch {
		t.Fatalf("out-of-scope image inherited unrelated publisher trust: %+v", outcome)
	}
}

func TestAnalyzerSeparatesCompleteVulnerabilityScanFromSignatureFailure(t *testing.T) {
	declared := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "v1"}
	request := analyzerRequest("ghcr.io/example/api@"+analyzerDigest, declared)
	scanner := &scannerStub{metadata: validScannerMetadata(),
		report: matchingReport(Vulnerability{ID: "CVE-2026-1234", Severity: "HIGH", Package: "liba", InstalledVersion: "1.0"})}
	policy := TrustPolicy{PublicKeyPath: "release.pub", TrustedImageRepositories: []string{"ghcr.io/example/api"}}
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
	scanner := &scannerStub{metadata: validScannerMetadata(), report: matchingReport(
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

func TestAnalyzerRequiresStructuredVulnerabilityTargetCoverage(t *testing.T) {
	declared := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "v1"}
	request := analyzerRequest("ghcr.io/example/api@"+analyzerDigest, declared)
	policy := TrustPolicy{PublicKeyPath: "release.pub", TrustedImageRepositories: []string{"ghcr.io/example/api"}}
	verifier := verifierStub{result: SignatureResult{Status: SignatureVerified}}
	tests := []struct {
		name       string
		report     ImageScanReport
		complete   bool
		diagnostic string
	}{
		{name: "empty Results", report: func() ImageScanReport {
			r := matchingReport()
			r.ResultCount = 0
			r.VulnerabilityTargetCount = 0
			return r
		}(), complete: false, diagnostic: DiagnosticNoVulnerabilityTargets},
		{name: "non vulnerability result", report: func() ImageScanReport { r := matchingReport(); r.VulnerabilityTargetCount = 0; return r }(), complete: false, diagnostic: DiagnosticNoVulnerabilityTargets},
		{name: "valid target with zero vulnerabilities", report: matchingReport(), complete: true},
		{name: "valid target with rated vulnerability", report: matchingReport(Vulnerability{ID: "CVE-2026-1234", Severity: "HIGH", Package: "demo"}), complete: true},
		{name: "rated and UNKNOWN mix", report: matchingReport(Vulnerability{ID: "CVE-2026-1234", Severity: "HIGH", Package: "demo"}, Vulnerability{ID: "CVE-2026-2345", Severity: "UNKNOWN", Package: "other"}), complete: false, diagnostic: DiagnosticUnknownSeverity},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanner := &scannerStub{metadata: validScannerMetadata(), report: tt.report}
			outcome := NewAnalyzer(scanner, verifier, policy).Analyze(context.Background(), request)
			if outcome.CompleteCoverage != tt.complete {
				t.Fatalf("CompleteCoverage=%v, want %v; outcome=%+v", outcome.CompleteCoverage, tt.complete, outcome)
			}
			if tt.diagnostic != "" && !hasDiagnostic(outcome, tt.diagnostic) {
				t.Fatalf("missing fixed diagnostic %s: %+v", tt.diagnostic, outcome.Diagnostics)
			}
		})
	}
}

func TestAnalyzerRequiresFreshTrivyDatabaseMetadata(t *testing.T) {
	declared := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "v1"}
	request := analyzerRequest("ghcr.io/example/api@"+analyzerDigest, declared)
	policy := TrustPolicy{PublicKeyPath: "release.pub", TrustedImageRepositories: []string{"ghcr.io/example/api"}}
	verifier := verifierStub{result: SignatureResult{Status: SignatureVerified}}
	tests := []struct {
		name string
		meta ScannerMetadata
		want string
	}{
		{name: "missing metadata", meta: ScannerMetadata{Version: "0.75.0"}, want: DiagnosticDatabaseMetadataMissing},
		{name: "unsupported DB schema", meta: ScannerMetadata{Version: "0.75.0", DatabaseVersion: "99", DatabaseUpdatedAt: time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)}, want: DiagnosticDatabaseVersionUnsupported},
		{name: "expired database", meta: func() ScannerMetadata {
			m := validScannerMetadata()
			m.DatabaseUpdatedAt = time.Now().UTC().Add(-DefaultVulnerabilityFreshnessMaxAge - time.Second).Format(time.RFC3339Nano)
			return m
		}(), want: DiagnosticDatabaseStale},
		{name: "fresh database", meta: validScannerMetadata()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outcome := NewAnalyzer(&scannerStub{metadata: tt.meta, report: matchingReport()}, verifier, policy).Analyze(context.Background(), request)
			if tt.want == "" {
				if !outcome.CompleteCoverage {
					t.Fatalf("fresh database did not permit complete coverage: %+v", outcome)
				}
			} else if outcome.CompleteCoverage || !hasDiagnostic(outcome, tt.want) {
				t.Fatalf("stale/missing DB metadata was not held incomplete: want=%s outcome=%+v", tt.want, outcome)
			}
		})
	}
}

func TestAnalyzerRejectsSeverityOutsideTrivyEnum(t *testing.T) {
	declared := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "v1"}
	request := analyzerRequest("ghcr.io/example/api@"+analyzerDigest, declared)
	scanner := &scannerStub{metadata: validScannerMetadata(), report: matchingReport(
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
	scanner := &scannerStub{metadata: validScannerMetadata(), scanErr: NewFailure(DiagnosticDatabaseUnavailable, errors.New("private path must not escape"))}
	outcome := NewAnalyzer(scanner, nil, TrustPolicy{}).Analyze(context.Background(), request)
	if outcome.Status != ScanStatusFailed || outcome.CompleteCoverage || outcome.VulnerabilityCount != 0 || !hasDiagnostic(outcome, DiagnosticDatabaseUnavailable) {
		t.Fatalf("scanner failure was represented as zero-vulnerability success: %+v", outcome)
	}
	if outcome.Images[0].TrivyErrorCode != DiagnosticDatabaseUnavailable {
		t.Fatalf("scanner failure code was lost: %+v", outcome.Images[0])
	}

	noDigest := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Tag: "latest"}
	request = analyzerRequest("", noDigest)
	scanner = &scannerStub{metadata: validScannerMetadata()}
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
