package bootstrap

import (
	"context"
	"errors"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

type q1ProfileReaderAdapter struct {
	evidence storage.EvidenceRepository
	findings storage.FindingRepository
}

func (r q1ProfileReaderAdapter) ReadQ1Profile(ctx context.Context, profile analysis.ProfileSkeleton) (*analysis.Q1ScanProfile, error) {
	if r.evidence == nil || r.findings == nil || profile.AnalysisRunID == "" {
		return nil, errors.New("Q1 profile metadata unavailable")
	}
	evidenceRows, err := r.evidence.ListByAnalysisRun(ctx, profile.AnalysisRunID)
	if err != nil {
		return nil, errors.New("Q1 evidence query failed")
	}
	var record *domain.Evidence
	for i := range evidenceRows {
		row := evidenceRows[i]
		if row.Source == "TRIVY" && row.EvidenceType == "SCAN_RESULT" {
			if record != nil {
				return nil, errors.New("multiple Q1 scan evidence records for one AnalysisRun")
			}
			record = &row
		}
	}
	if record == nil {
		return nil, nil
	}
	if record.AnalysisRunID != profile.AnalysisRunID || record.SubjectRef.Kind != domain.SubjectKindWorkload || record.SubjectRef.Workload == nil || profile.AnalysisBasis == nil ||
		!sameWorkloadSubject(record.SubjectRef, profile.Profile.WorkloadRef) || record.SubjectRef.Workload.UID != profile.AnalysisBasis.WorkloadUID {
		return nil, errors.New("Q1 evidence identity does not match Profile")
	}
	attrs := record.Attributes
	basis := stringAnyMap(attrs["analysis_basis"])
	if stringAttribute(basis, "workload_uid") != profile.AnalysisBasis.WorkloadUID || int64Attribute(basis, "workload_generation") != profile.AnalysisBasis.WorkloadGeneration ||
		stringAttribute(basis, "workload_resource_version") != profile.AnalysisBasis.WorkloadResourceVersion {
		return nil, errors.New("Q1 evidence basis does not match Profile")
	}
	status := stringAttribute(attrs, "scan_status")
	if status != "COMPLETED" && status != "PARTIAL" && status != "FAILED" {
		return nil, errors.New("Q1 evidence has invalid scan status")
	}
	projection := &analysis.Q1ScanProfile{
		AnalysisRunID: profile.AnalysisRunID, WorkloadUID: profile.AnalysisBasis.WorkloadUID, WorkloadGeneration: profile.AnalysisBasis.WorkloadGeneration,
		WorkloadResourceVersion: profile.AnalysisBasis.WorkloadResourceVersion, ScanStatus: status, ScannerVersion: stringAttribute(attrs, "scanner_version"),
		DatabaseVersion: stringAttribute(attrs, "database_version"), DatabaseUpdatedAt: stringAttribute(attrs, "database_updated_at"),
		CompleteCoverage: boolAttribute(attrs, "coverage_complete"), ImageCount: int(int64Attribute(attrs, "image_count")),
		VulnerabilityCount: int(int64Attribute(attrs, "vulnerability_count")), UnknownSeverityCount: int(int64Attribute(attrs, "unknown_severity_count")),
		EvidenceID: record.EvidenceID, EvidenceSummary: record.Summary, Images: []analysis.Q1ImageProfile{}, Findings: []analysis.Q1FindingProfile{}, Diagnostics: []analysis.Q1Diagnostic{},
	}
	imageDigests := map[string]bool{}
	for _, raw := range anySlice(attrs["image_summaries"]) {
		fields := stringAnyMap(raw)
		digest := stringAttribute(fields, "digest")
		reference := stringAttribute(fields, "reference")
		if digest == "" || reference == "" {
			continue
		}
		imageDigests[digest] = true
		signatureStatus := safeQ1SignatureStatus(stringAttribute(fields, "signature_status"))
		signatureReason := stringAttribute(fields, "signature_reason")
		if signatureStatus != "VERIFIED" || signatureReason != "" {
			signatureReason = safeQ1Diagnostic(signatureReason)
		}
		projection.Images = append(projection.Images, analysis.Q1ImageProfile{Reference: reference, Digest: digest, IdentitySource: stringAttribute(fields, "identity_source"),
			RuntimeConfirmed: boolAttribute(fields, "runtime_confirmed"), ScanStatus: safeQ1ImageScanStatus(stringAttribute(fields, "scan_status")),
			SignatureStatus: signatureStatus, SignatureReason: signatureReason,
			SignatureIdentity: stringAttribute(fields, "signature_identity"), SignatureIssuer: stringAttribute(fields, "signature_issuer")})
	}
	for _, raw := range anySlice(attrs["diagnostics"]) {
		fields := stringAnyMap(raw)
		code := safeQ1Diagnostic(stringAttribute(fields, "code"))
		if code != "" {
			projection.Diagnostics = append(projection.Diagnostics, analysis.Q1Diagnostic{Code: code, Count: int(int64Attribute(fields, "count")), Message: q1DiagnosticLabel(code)})
		}
	}
	findingRows, err := r.findings.ListByAnalysisRun(ctx, profile.AnalysisRunID)
	if err != nil {
		return nil, errors.New("Q1 finding query failed")
	}
	for _, finding := range findingRows {
		if finding.Stage != domain.StageQ1 || finding.AnalysisRunID != profile.AnalysisRunID || !referencesEvidence(finding, record.EvidenceID) {
			continue
		}
		if finding.SubjectRef.Kind != domain.SubjectKindImage || finding.SubjectRef.Image == nil || !imageDigests[finding.SubjectRef.Image.Digest] || !finding.Severity.IsValid() {
			return nil, errors.New("Q1 Finding identity does not match Evidence")
		}
		projection.Findings = append(projection.Findings, analysis.Q1FindingProfile{FindingID: finding.FindingID, EvidenceID: record.EvidenceID, CVE: finding.SourceRuleID,
			Severity: finding.Severity, Package: stringAttribute(finding.Attributes, "package"), InstalledVersion: stringAttribute(finding.Attributes, "installed_version"),
			FixedVersion: stringAttribute(finding.Attributes, "fixed_version"), ImageDigest: finding.SubjectRef.Image.Digest, Title: finding.Title})
	}
	return projection, nil
}

func safeQ1ImageScanStatus(v string) string {
	switch v {
	case "COMPLETED", "FAILED", "SKIPPED":
		return v
	default:
		return "FAILED"
	}
}
func safeQ1SignatureStatus(v string) string {
	switch v {
	case "VERIFIED", "VERIFY_FAILED", "NOT_CONFIGURED", "TOOL_ERROR":
		return v
	default:
		return "TOOL_ERROR"
	}
}
func safeQ1Diagnostic(v string) string {
	switch v {
	case "IMAGE_IDENTITY_UNRESOLVED", "RUNTIME_IDENTITY_UNCONFIRMED", "IMAGE_REPOSITORY_UNKNOWN", "NO_RUNNING_IMAGES", "TRIVY_UNAVAILABLE", "TRIVY_SCAN_FAILED", "TRIVY_DB_UNAVAILABLE", "TRIVY_DB_METADATA_MISSING", "TRIVY_DB_STALE", "TRIVY_NO_VULNERABILITY_TARGETS", "REGISTRY_UNAVAILABLE", "TRIVY_TIMEOUT", "TRIVY_OUTPUT_LIMIT", "TRIVY_INVALID_SEVERITY", "COSIGN_TRUST_NOT_CONFIGURED", "COSIGN_TRUST_SCOPE_MISMATCH", "COSIGN_VERIFY_FAILED", "COSIGN_UNAVAILABLE", "COSIGN_TOOL_ERROR", "UNKNOWN_SEVERITY", "ANALYSIS_BASIS_MISMATCH", "TRIVY_IDENTITY_MISMATCH", "TRIVY_CANCELLED", "COSIGN_TIMEOUT", "COSIGN_CANCELLED", "Q1_ANALYSIS_INCOMPLETE":
		return v
	default:
		return "Q1_ANALYSIS_INCOMPLETE"
	}
}
func q1DiagnosticLabel(v string) string {
	switch v {
	case "IMAGE_IDENTITY_UNRESOLVED":
		return "运行镜像没有可确认的 digest，未按可变 Tag 扫描。"
	case "RUNTIME_IDENTITY_UNCONFIRMED":
		return "仅有声明 digest，不能确认它就是当前运行镜像。"
	case "TRIVY_DB_UNAVAILABLE":
		return "Trivy 漏洞数据库不可用；扫描结果不代表零漏洞。"
	case "TRIVY_DB_METADATA_MISSING":
		return "Trivy 数据库版本或更新时间缺失或无效，Q1 覆盖不完整。"
	case "TRIVY_DB_STALE":
		return "Trivy 漏洞数据库超过批准的新鲜度窗口，Q1 覆盖不完整。"
	case "TRIVY_NO_VULNERABILITY_TARGETS":
		return "Trivy 未报告可评估的漏洞扫描目标，Q1 覆盖不完整。"
	case "REGISTRY_UNAVAILABLE":
		return "镜像 Registry 无法访问或拒绝读取。"
	case "COSIGN_TRUST_NOT_CONFIGURED":
		return "未配置 Cosign 可信公钥或精确证书身份策略。"
	case "COSIGN_TRUST_SCOPE_MISMATCH":
		return "当前镜像不在已配置的 Cosign 信任策略适用范围内。"
	case "UNKNOWN_SEVERITY":
		return "Trivy 报告了未评级漏洞；来源信息已保留，Q1 覆盖不完整，不能解释为无风险。"
	case "TRIVY_TIMEOUT", "COSIGN_TIMEOUT":
		return "扫描工具执行超时。"
	default:
		return "Q1 扫描覆盖不完整或工具执行失败。"
	}
}
