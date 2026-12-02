package bootstrap

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

type q1EvidenceReaderFixture struct{ rows []domain.Evidence }

func (r q1EvidenceReaderFixture) Save(context.Context, domain.Evidence) error { return nil }
func (r q1EvidenceReaderFixture) GetByID(context.Context, string) (domain.Evidence, error) {
	return domain.Evidence{}, storage.ErrNotFound
}
func (r q1EvidenceReaderFixture) ListByAnalysisRun(context.Context, string) ([]domain.Evidence, error) {
	return r.rows, nil
}
func (r q1EvidenceReaderFixture) ListByWorkload(context.Context, domain.WorkloadRef, int) ([]domain.Evidence, error) {
	return nil, nil
}
func (r q1EvidenceReaderFixture) ListByIDs(context.Context, []string) ([]domain.Evidence, error) {
	return nil, nil
}

type q1FindingReaderFixture struct{ rows []domain.Finding }

func (r q1FindingReaderFixture) Save(context.Context, domain.Finding) error   { return nil }
func (r q1FindingReaderFixture) Update(context.Context, domain.Finding) error { return nil }
func (r q1FindingReaderFixture) GetByID(context.Context, string) (domain.Finding, error) {
	return domain.Finding{}, storage.ErrNotFound
}
func (r q1FindingReaderFixture) ListByWorkload(context.Context, domain.WorkloadRef, int) ([]domain.Finding, error) {
	return nil, nil
}
func (r q1FindingReaderFixture) ListByAnalysisRun(context.Context, string) ([]domain.Finding, error) {
	return r.rows, nil
}
func (r q1FindingReaderFixture) ListByCanonicalKey(context.Context, string, int) ([]domain.Finding, error) {
	return nil, nil
}

func TestQ1ProfileReaderProjectsFindingsAndDoesNotExposeEvidencePath(t *testing.T) {
	ref := domain.WorkloadRef{Cluster: "demo", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "uid-1", APIVersion: "apps/v1"}
	basis := domain.AnalysisBasis{WorkloadUID: "uid-1", WorkloadGeneration: 3, WorkloadResourceVersion: "17"}
	evidence := domain.Evidence{
		EvidenceID: "evd_q1_test", Source: "TRIVY", EvidenceType: "SCAN_RESULT", AnalysisRunID: "run_q1_test",
		SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &ref},
		RawRef:     `D:\private\evidence\token-secret.json`, Summary: "Trivy 0.75.0 scanned 1 digest-identified image(s); 1 vulnerabilities reported; Q1 coverage PARTIAL",
		Attributes: map[string]any{
			"analysis_basis":  map[string]any{"workload_uid": "uid-1", "workload_generation": int64(3), "workload_resource_version": "17"},
			"scanner_version": "0.75.0", "database_version": "2", "scan_status": "PARTIAL", "coverage_complete": false,
			"image_count": 2, "vulnerability_count": 1, "unknown_severity_count": 1,
			"image_summaries": []any{
				map[string]any{"reference": "ghcr.io/example/api@sha256:1111", "digest": "sha256:1111",
					"identity_source": "RUNTIME_IMAGE_ID", "runtime_confirmed": true, "scan_status": "COMPLETED",
					"signature_status": "NOT_CONFIGURED", "signature_reason": "COSIGN_TRUST_NOT_CONFIGURED"},
				map[string]any{"reference": "ghcr.io/example/worker@sha256:2222", "digest": "sha256:2222",
					"identity_source": "RUNTIME_IMAGE_ID", "runtime_confirmed": true, "scan_status": "COMPLETED",
					"signature_status": "VERIFIED"},
			},
			"diagnostics": []any{map[string]any{"code": "UNKNOWN_SEVERITY", "count": int64(1)}},
		},
	}
	image := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Digest: "sha256:1111"}
	finding := domain.Finding{FindingID: "fnd_q1_test", Stage: domain.StageQ1, AnalysisRunID: "run_q1_test", SourceRuleID: "CVE-2026-1234",
		SubjectRef: domain.Subject{Kind: domain.SubjectKindImage, Image: &image}, Severity: domain.RiskLevelHigh,
		EvidenceRefs: []domain.EvidenceRef{{EvidenceID: evidence.EvidenceID}},
		Attributes:   map[string]any{"package": "demo", "installed_version": "1.0", "fixed_version": "1.1"},
	}
	profile := analysis.ProfileSkeleton{AnalysisRunID: "run_q1_test", Profile: domain.WorkloadSecurityProfile{WorkloadRef: ref}, AnalysisBasis: &basis}
	reader := q1ProfileReaderAdapter{evidence: q1EvidenceReaderFixture{rows: []domain.Evidence{evidence}}, findings: q1FindingReaderFixture{rows: []domain.Finding{finding}}}
	projection, err := reader.ReadQ1Profile(context.Background(), profile)
	if err != nil {
		t.Fatalf("ReadQ1Profile(): %v", err)
	}
	if projection == nil || projection.ScanStatus != "PARTIAL" || projection.CompleteCoverage || projection.ScannerVersion != "0.75.0" ||
		projection.EvidenceID != evidence.EvidenceID || len(projection.Findings) != 1 || projection.Findings[0].EvidenceID != evidence.EvidenceID ||
		projection.Findings[0].Severity != domain.RiskLevelHigh || projection.UnknownSeverityCount != 1 || len(projection.Diagnostics) != 1 ||
		projection.Diagnostics[0].Code != "UNKNOWN_SEVERITY" || !strings.Contains(projection.Diagnostics[0].Message, "未评级") {
		t.Fatalf("unexpected Q1 Profile projection: %+v", projection)
	}
	if len(projection.Images) != 2 || projection.Images[0].SignatureReason != "COSIGN_TRUST_NOT_CONFIGURED" ||
		projection.Images[1].SignatureStatus != "VERIFIED" || projection.Images[1].SignatureReason != "" {
		t.Fatalf("unexpected image signature summaries: %+v", projection.Images)
	}
	data, err := json.Marshal(projection)
	if err != nil {
		t.Fatalf("marshal Q1 Profile projection: %v", err)
	}
	if strings.Contains(string(data), "D:\\private") || strings.Contains(string(data), "token-secret") {
		t.Fatalf("Q1 Profile leaked EvidenceFS path or sensitive marker: %s", data)
	}
}
