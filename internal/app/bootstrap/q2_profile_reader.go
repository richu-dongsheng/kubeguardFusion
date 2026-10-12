package bootstrap

import (
	"context"
	"errors"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// q2ProfileReaderAdapter builds the API/UI projection from committed metadata.
// It deliberately never reads Evidence.RawRef or the EvidenceFS filesystem.
type q2ProfileReaderAdapter struct {
	evidence storage.EvidenceRepository
	findings storage.FindingRepository
}

func (r q2ProfileReaderAdapter) ReadQ2Profile(ctx context.Context, profile analysis.ProfileSkeleton) (*analysis.Q2ScanProfile, error) {
	if r.evidence == nil || r.findings == nil || profile.AnalysisRunID == "" {
		return nil, errors.New("Q2 profile metadata is unavailable")
	}
	evidenceRows, err := r.evidence.ListByAnalysisRun(ctx, profile.AnalysisRunID)
	if err != nil {
		return nil, errors.New("Q2 evidence query failed")
	}
	var scanEvidence *domain.Evidence
	for i := range evidenceRows {
		row := evidenceRows[i]
		if row.Source != "KUBEGUARD" || row.EvidenceType != "SCAN_RESULT" {
			continue
		}
		if scanEvidence != nil {
			return nil, errors.New("multiple Q2 scan evidence records are bound to one AnalysisRun")
		}
		scanEvidence = &row
	}
	if scanEvidence == nil {
		return nil, nil
	}
	if err := validateQ2ProfileEvidence(profile, *scanEvidence); err != nil {
		return nil, err
	}

	attrs := scanEvidence.Attributes
	counts := stringAnyMap(attrs["resource_counts"])
	projection := &analysis.Q2ScanProfile{
		AnalysisRunID:           profile.AnalysisRunID,
		WorkloadUID:             profile.AnalysisBasis.WorkloadUID,
		WorkloadGeneration:      profile.AnalysisBasis.WorkloadGeneration,
		WorkloadResourceVersion: profile.AnalysisBasis.WorkloadResourceVersion,
		ScannerStatus:           safeScannerStatus(stringAttribute(attrs, "scanner_status")),
		ScannerVersion:          stringAttribute(attrs, "scanner_version"),
		SchemaVersion:           stringAttribute(attrs, "scanner_schema_version"),
		CompleteCoverage:        boolAttribute(attrs, "coverage_complete"),
		TotalResources:          int64Attribute(counts, "total"),
		ScannedResources:        int64Attribute(counts, "scanned"),
		SkippedResourceCount:    int64Attribute(attrs, "skipped_resource_count"),
		FindingCount:            int64Attribute(attrs, "finding_count"),
		UnknownSeverityCount:    int64Attribute(attrs, "unknown_finding_count"),
		EvidenceID:              scanEvidence.EvidenceID,
		EvidenceSummary:         scanEvidence.Summary,
		Findings:                []analysis.Q2FindingProfile{},
		SkippedResources:        projectSkippedResources(attrs["skipped_resources"]),
		Diagnostics:             projectDiagnostics("KUBEGUARD", attrs["scanner_diagnostics"]),
	}
	projection.Diagnostics = append(projection.Diagnostics,
		projectDiagnostics("MAPPER", attrs["mapper_diagnostics"])...)
	if projection.ScannerStatus == "" || projection.ScannerVersion == "" || projection.SchemaVersion == "" {
		return nil, errors.New("Q2 evidence is missing required scanner metadata")
	}

	findingRows, err := r.findings.ListByAnalysisRun(ctx, profile.AnalysisRunID)
	if err != nil {
		return nil, errors.New("Q2 finding query failed")
	}
	for _, finding := range findingRows {
		if finding.Stage != domain.StageQ2 || finding.AnalysisRunID != profile.AnalysisRunID || !referencesEvidence(finding, scanEvidence.EvidenceID) {
			continue
		}
		if !sameWorkloadSubject(finding.SubjectRef, *scanEvidence.SubjectRef.Workload) || !finding.Severity.IsValid() {
			return nil, errors.New("Q2 finding identity does not match its Evidence")
		}
		projection.Findings = append(projection.Findings, projectFinding(finding, scanEvidence.EvidenceID))
	}
	return projection, nil
}

func validateQ2ProfileEvidence(profile analysis.ProfileSkeleton, evidence domain.Evidence) error {
	if evidence.AnalysisRunID != profile.AnalysisRunID || evidence.SubjectRef.Kind != domain.SubjectKindWorkload ||
		evidence.SubjectRef.Workload == nil || profile.AnalysisBasis == nil ||
		!sameWorkloadSubject(evidence.SubjectRef, profile.Profile.WorkloadRef) {
		return errors.New("Q2 evidence identity does not match the Profile")
	}
	ref := evidence.SubjectRef.Workload
	basis := stringAnyMap(evidence.Attributes["analysis_basis"])
	if ref.UID == "" || ref.UID != profile.AnalysisBasis.WorkloadUID ||
		stringAttribute(basis, "workload_uid") != profile.AnalysisBasis.WorkloadUID ||
		int64Attribute(basis, "workload_generation") != profile.AnalysisBasis.WorkloadGeneration ||
		stringAttribute(basis, "workload_resource_version") != profile.AnalysisBasis.WorkloadResourceVersion {
		return errors.New("Q2 evidence AnalysisBasis does not match the Profile")
	}
	return nil
}

func sameWorkloadSubject(subject domain.Subject, ref domain.WorkloadRef) bool {
	return subject.Kind == domain.SubjectKindWorkload && subject.Workload != nil &&
		subject.Workload.Cluster == ref.Cluster && subject.Workload.Namespace == ref.Namespace &&
		subject.Workload.Kind == ref.Kind && subject.Workload.Name == ref.Name &&
		(ref.UID == "" || subject.Workload.UID == ref.UID)
}

func referencesEvidence(finding domain.Finding, evidenceID string) bool {
	for _, ref := range finding.EvidenceRefs {
		if ref.EvidenceID == evidenceID {
			return true
		}
	}
	return false
}

func projectFinding(finding domain.Finding, evidenceID string) analysis.Q2FindingProfile {
	ruleID := finding.SourceRuleID
	if ruleID == "" {
		ruleID = finding.RuleID
	}
	ref := finding.SubjectRef.Workload
	containerValues := stringAnyMap(finding.Attributes["source_container"])
	var container *analysis.Q2ContainerLocation
	if len(containerValues) > 0 {
		container = &analysis.Q2ContainerLocation{
			Type: stringAttribute(containerValues, "type"), Name: stringAttribute(containerValues, "name"),
		}
		if index, ok := containerValues["index"]; ok {
			value := int64Value(index)
			container.Index = &value
		}
	}
	return analysis.Q2FindingProfile{
		FindingID: finding.FindingID, EvidenceID: evidenceID, RuleID: ruleID, Severity: finding.Severity,
		Message: finding.Title, Reason: stringAttribute(finding.Attributes, "source_reason"),
		Suggestion:   stringAttribute(finding.Attributes, "source_suggestion"),
		ResourceKind: ref.Kind, Namespace: ref.Namespace, ResourceName: ref.Name,
		Path: stringAttribute(finding.Attributes, "source_path"), Container: container,
	}
}

func safeScannerStatus(value string) string {
	switch value {
	case "COMPLETED", "PARTIAL", "FAILED":
		return value
	default:
		return ""
	}
}

func projectSkippedResources(value any) []analysis.Q2SkippedResource {
	items := anySlice(value)
	out := make([]analysis.Q2SkippedResource, 0, len(items))
	for _, item := range items {
		fields := stringAnyMap(item)
		reason := safeSkipReason(stringAttribute(fields, "reason"))
		if reason == "" {
			continue
		}
		out = append(out, analysis.Q2SkippedResource{
			Kind: stringAttribute(fields, "kind"), Namespace: stringAttribute(fields, "namespace"),
			Name: stringAttribute(fields, "name"), Reason: reason,
		})
	}
	return out
}

func projectDiagnostics(source string, value any) []analysis.Q2ProfileDiagnostic {
	items := anySlice(value)
	out := make([]analysis.Q2ProfileDiagnostic, 0, len(items))
	for _, item := range items {
		fields := stringAnyMap(item)
		code := safeDiagnosticCode(source, stringAttribute(fields, "code"))
		if code == "" {
			continue
		}
		count := int64Attribute(fields, "count")
		out = append(out, analysis.Q2ProfileDiagnostic{
			Source: source, Code: code, Count: count, Message: diagnosticLabel(code),
		})
	}
	return out
}

func safeDiagnosticCode(source, code string) string {
	switch source {
	case "KUBEGUARD":
		switch code {
		case "INPUT_NOT_FOUND", "INPUT_READ_FAILED", "INPUT_INVALID", "EMPTY_INPUT", "NO_ANALYZABLE_TARGET", "SCAN_FAILED", "PARTIAL_COVERAGE":
			return code
		}
	case "MAPPER":
		if code == "UNKNOWN_SEVERITY" {
			return code
		}
	}
	return ""
}

func safeSkipReason(reason string) string {
	switch reason {
	case "UNSUPPORTED_KIND", "WINDOWS_LINUX_RULES_UNSUPPORTED", "OUT_OF_SCOPE", "SCAN_FAILED":
		return reason
	default:
		return ""
	}
}

func diagnosticLabel(code string) string {
	switch code {
	case "PARTIAL_COVERAGE":
		return "扫描覆盖不完整；未覆盖资源不代表安全。"
	case "UNKNOWN_SEVERITY":
		return "至少一条 Finding 的来源严重度为 UNKNOWN，未将其映射为 Fusion 风险等级。"
	case "INPUT_NOT_FOUND":
		return "扫描输入不存在。"
	case "INPUT_READ_FAILED":
		return "扫描输入无法读取。"
	case "INPUT_INVALID":
		return "扫描输入无效。"
	case "EMPTY_INPUT":
		return "扫描输入为空。"
	case "NO_ANALYZABLE_TARGET":
		return "没有可分析的目标资源。"
	case "SCAN_FAILED":
		return "扫描器无法完成本次分析。"
	default:
		return "扫描器返回诊断。"
	}
}

func anySlice(value any) []any {
	if items, ok := value.([]any); ok {
		return items
	}
	return nil
}

func stringAnyMap(value any) map[string]any {
	if fields, ok := value.(map[string]any); ok {
		return fields
	}
	return nil
}

func stringAttribute(fields map[string]any, key string) string {
	value, _ := fields[key].(string)
	return value
}

func boolAttribute(fields map[string]any, key string) bool {
	value, _ := fields[key].(bool)
	return value
}

func int64Attribute(fields map[string]any, key string) int64 { return int64Value(fields[key]) }

func int64Value(value any) int64 {
	switch number := value.(type) {
	case int:
		return int64(number)
	case int64:
		return number
	case float64:
		return int64(number)
	default:
		return 0
	}
}
