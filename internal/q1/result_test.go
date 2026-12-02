package q1

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

type testIDs struct{ next int }

func (g *testIDs) NewID(prefix string) (string, error) {
	g.next++
	return prefix + "_test_" + string(rune('0'+g.next)), nil
}

const mapperDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func mapperInputs(vulnerabilities ...Vulnerability) (domain.AnalysisRun, Outcome) {
	ref := domain.WorkloadRef{Cluster: "demo", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "uid-1", APIVersion: "apps/v1"}
	basis := domain.AnalysisBasis{WorkloadUID: "uid-1", WorkloadGeneration: 2, WorkloadResourceVersion: "17", ImageDigests: []string{mapperDigest}}
	image := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Digest: mapperDigest}
	report := &ImageScanReport{SchemaVersion: 2, ArtifactName: "ghcr.io/example/api@" + mapperDigest,
		RepoDigests: []string{"ghcr.io/example/api@" + mapperDigest}, ResultCount: 1, VulnerabilityTargetCount: 1, Vulnerabilities: vulnerabilities}
	unknown := 0
	for _, vulnerability := range vulnerabilities {
		if isUnknownSeverity(vulnerability.Severity) {
			unknown++
		}
	}
	status := ScanStatusCompleted
	complete := true
	if unknown > 0 {
		status = ScanStatusPartial
		complete = false
	}
	run := domain.AnalysisRun{AnalysisRunID: "run-test-1", WorkloadRef: ref, InputBasis: &basis}
	outcome := Outcome{
		AnalysisRunID: run.AnalysisRunID, WorkloadRef: ref, Basis: basis, Status: status,
		CompleteCoverage: complete, Scanner: ScannerMetadata{Version: "0.75.0", DatabaseVersion: "2", DatabaseUpdatedAt: "2026-10-12T09:00:00Z"},
		Images: []ImageAssessment{{Image: image, RuntimeConfirmed: true, ScanStatus: ImageScanCompleted,
			Signature: SignatureResult{Status: SignatureVerified, PolicyType: "PUBLIC_KEY"}, Report: report,
			Occurrences: []ImageOccurrence{{PodName: "api-0", ContainerName: "api", IdentitySource: "RUNTIME_IMAGE_ID"}}}},
		VulnerabilityCount: len(vulnerabilities), UnknownSeverityCount: unknown,
		Diagnostics: []Diagnostic{}, CompletedAt: time.Date(2026, 10, 12, 10, 0, 0, 0, time.UTC),
	}
	if unknown > 0 {
		outcome.Diagnostics = append(outcome.Diagnostics, Diagnostic{Code: DiagnosticUnknownSeverity, Count: unknown})
	}
	return run, outcome
}

func TestResultMapperCompletedZeroAndMultipleFindings(t *testing.T) {
	mapper, err := NewResultMapper(&testIDs{})
	if err != nil {
		t.Fatalf("NewResultMapper(): %v", err)
	}
	t.Run("completed with zero vulnerabilities retains evidence", func(t *testing.T) {
		run, outcome := mapperInputs()
		mapped, err := mapper.Map(run, outcome)
		if err != nil {
			t.Fatalf("Map(): %v", err)
		}
		if mapped.Evidence.EvidenceID == "" || mapped.Evidence.AnalysisRunID != run.AnalysisRunID || len(mapped.Findings) != 0 || !outcome.CompleteCoverage {
			t.Fatalf("unexpected zero-finding result: evidence=%+v findings=%d", mapped.Evidence, len(mapped.Findings))
		}
		if mapped.Evidence.Source != "TRIVY" || mapped.Evidence.Attributes["scanner_version"] != "0.75.0" || mapped.Evidence.Attributes["database_version"] != "2" {
			t.Fatalf("Evidence omitted scanner provenance: %+v", mapped.Evidence.Attributes)
		}
	})
	t.Run("known vulnerabilities become linked Findings", func(t *testing.T) {
		run, outcome := mapperInputs(
			Vulnerability{ID: "CVE-2026-1234", Severity: "HIGH", Package: "liba", InstalledVersion: "1.0", FixedVersion: "1.1"},
			Vulnerability{ID: "CVE-2026-2345", Severity: "CRITICAL", Package: "libb", InstalledVersion: "2.0"},
		)
		mapped, err := mapper.Map(run, outcome)
		if err != nil {
			t.Fatalf("Map(): %v", err)
		}
		if len(mapped.Findings) != 2 {
			t.Fatalf("Finding count = %d, want 2", len(mapped.Findings))
		}
		for _, finding := range mapped.Findings {
			if finding.Stage != domain.StageQ1 || finding.SubjectRef.Image == nil || finding.SubjectRef.Image.Digest != mapperDigest ||
				finding.AnalysisRunID != run.AnalysisRunID || len(finding.EvidenceRefs) != 1 || finding.EvidenceRefs[0].EvidenceID != mapped.Evidence.EvidenceID {
				t.Fatalf("Finding lost its image/AnalysisRun/Evidence binding: %+v", finding)
			}
		}
		if mapped.Findings[0].Severity == "" || mapped.Findings[0].EffectState != domain.RiskEffectActive {
			t.Fatalf("Finding has invalid severity/effect: %+v", mapped.Findings[0])
		}
	})
}

func TestResultMapperRejectsWorkloadAndBasisMismatch(t *testing.T) {
	mapper, _ := NewResultMapper(&testIDs{})
	run, outcome := mapperInputs(Vulnerability{ID: "CVE-2026-1234", Severity: "HIGH", Package: "liba"})
	wrong := outcome
	wrong.WorkloadRef.UID = "recreated-uid"
	if _, err := mapper.Map(run, wrong); !errors.Is(err, ErrInvalidOutcome) {
		t.Fatalf("Map() workload mismatch error = %v", err)
	}
	wrong = outcome
	wrong.Basis.WorkloadResourceVersion = "18"
	if _, err := mapper.Map(run, wrong); !errors.Is(err, ErrInvalidOutcome) {
		t.Fatalf("Map() basis mismatch error = %v", err)
	}
}

func TestVerifiedSignatureKeepsEmptyReasonInBothProjections(t *testing.T) {
	run, outcome := mapperInputs()
	mapper, err := NewResultMapper(&testIDs{})
	if err != nil {
		t.Fatal(err)
	}
	mapped, err := mapper.Map(run, outcome)
	if err != nil {
		t.Fatal(err)
	}
	summary := safeImageSummaries(outcome.Images)[0]
	if summary.SignatureStatus != SignatureVerified || summary.SignatureReason != "" {
		t.Fatalf("unexpected signature summary: %+v", summary)
	}
	var artifact struct {
		Images []struct{ Signature SignatureResult }
	}
	if err := json.Unmarshal(mapped.Artifact, &artifact); err != nil {
		t.Fatal(err)
	}
	if len(artifact.Images) != 1 || artifact.Images[0].Signature.Status != SignatureVerified ||
		artifact.Images[0].Signature.ReasonCode != "" {
		t.Fatalf("unexpected signature artifact: %+v", artifact.Images)
	}
	failed := safeSignature(SignatureResult{Status: SignatureVerifyFailed, ReasonCode: "untrusted-provider-detail"})
	if failed.ReasonCode != "Q1_ANALYSIS_INCOMPLETE" {
		t.Fatal("signature failure reason lost its safe fallback")
	}
}

func TestUnknownSeverityRemainsDiagnosticAndKnownFindingIsMapped(t *testing.T) {
	mapper, _ := NewResultMapper(&testIDs{})
	run, outcome := mapperInputs(
		Vulnerability{ID: "CVE-2026-1234", Severity: "HIGH", Package: "known"},
		Vulnerability{ID: "CVE-2026-2345", Severity: "UNKNOWN", Package: "unknown", InstalledVersion: "2.0"},
	)
	mapped, err := mapper.Map(run, outcome)
	if err != nil {
		t.Fatalf("Map() error = %v, want successful partial normalization", err)
	}
	if len(mapped.Findings) != 1 || mapped.Findings[0].Severity != domain.RiskLevelHigh || mapped.Outcome.CompleteCoverage || mapped.Outcome.Status != ScanStatusPartial {
		t.Fatalf("unknown severity became a RiskLevel or coverage stayed complete: findings=%+v", mapped.Findings)
	}
	data := mapped.Artifact
	for _, expected := range []string{"CVE-2026-2345", "UNKNOWN", "UNKNOWN_SEVERITY", "uid-1", "0.75.0"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("sanitized Evidence omitted %q", expected)
		}
	}
	for _, forbidden := range []string{"Bearer secret", "kubeconfig", "/Users/"} {
		if strings.Contains(string(data), forbidden) {
			t.Errorf("sanitized Evidence contains %q", forbidden)
		}
	}
}

func TestAllUnknownSeverityProducesEvidenceAndNoFinding(t *testing.T) {
	mapper, _ := NewResultMapper(&testIDs{})
	run, outcome := mapperInputs(
		Vulnerability{ID: "CVE-2026-2345", Severity: "UNKNOWN", Package: "first", InstalledVersion: "2.0"},
		Vulnerability{ID: "CVE-2026-3456", Severity: "UNKNOWN", Package: "second", InstalledVersion: "3.0"},
	)
	mapped, err := mapper.Map(run, outcome)
	if err != nil {
		t.Fatalf("Map() error = %v", err)
	}
	if mapped.Evidence.EvidenceID == "" || len(mapped.Findings) != 0 || mapped.Outcome.CompleteCoverage || mapped.Outcome.UnknownSeverityCount != 2 {
		t.Fatalf("all-UNKNOWN result was not retained as incomplete Evidence: %+v", mapped)
	}
	if !strings.Contains(string(mapped.Artifact), "CVE-2026-3456") {
		t.Fatal("UNKNOWN vulnerability source details were omitted from sanitized Evidence")
	}
}

func TestInvalidSeverityFailsMappingWithoutEvidence(t *testing.T) {
	mapper, _ := NewResultMapper(&testIDs{})
	run, outcome := mapperInputs(Vulnerability{ID: "CVE-2026-1234", Severity: "SEVERE", Package: "invalid"})
	if _, err := mapper.Map(run, outcome); !errors.Is(err, ErrInvalidSeverity) {
		t.Fatalf("Map() error = %v, want ErrInvalidSeverity", err)
	}
}

func TestResultMapperRejectsCompleteCoverageWithoutVulnerabilityTarget(t *testing.T) {
	mapper, _ := NewResultMapper(&testIDs{})
	run, outcome := mapperInputs()
	outcome.Images[0].Report.ResultCount = 0
	outcome.Images[0].Report.VulnerabilityTargetCount = 0
	if _, err := mapper.Map(run, outcome); !errors.Is(err, ErrInvalidOutcome) {
		t.Fatalf("Map() error = %v, want ErrInvalidOutcome", err)
	}
}

func TestDatabaseFreshnessDiagnosticDistinguishesMissingInvalidAndExpired(t *testing.T) {
	at := time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name     string
		metadata ScannerMetadata
		want     string
	}{
		{name: "missing", metadata: ScannerMetadata{DatabaseVersion: "2"}, want: DiagnosticDatabaseMetadataMissing},
		{name: "invalid timestamp", metadata: ScannerMetadata{DatabaseVersion: "2", DatabaseUpdatedAt: "not-a-time"}, want: DiagnosticDatabaseMetadataMissing},
		{name: "expired", metadata: ScannerMetadata{DatabaseVersion: "2", DatabaseUpdatedAt: at.Add(-DefaultVulnerabilityFreshnessMaxAge - time.Second).Format(time.RFC3339Nano)}, want: DiagnosticDatabaseStale},
		{name: "fresh", metadata: ScannerMetadata{DatabaseVersion: "2", DatabaseUpdatedAt: at.Add(-time.Hour).Format(time.RFC3339Nano)}, want: ""},
		{name: "Trivy CLI timestamp", metadata: ScannerMetadata{DatabaseVersion: "2", DatabaseUpdatedAt: at.Add(-time.Hour).Format("2006-01-02 15:04:05.999999999 -0700 MST")}, want: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := DatabaseFreshnessDiagnostic(tt.metadata, at); got != tt.want {
				t.Fatalf("diagnostic=%q want=%q", got, tt.want)
			}
		})
	}
}
