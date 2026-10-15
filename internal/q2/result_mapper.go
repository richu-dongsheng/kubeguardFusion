package q2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

const (
	q2ArtifactSchemaVersion = "1.0"
	q2UnknownSeverityCode   = "UNKNOWN_SEVERITY"
)

var (
	ErrInvalidResultMapper = errors.New("q2 result mapper: invalid configuration")
	ErrInvalidScanOutcome  = errors.New("q2 result mapper: invalid scan outcome")
	ErrUnknownSeverity     = errors.New("q2 result mapper: unknown scanner severity")
)

// ResultIDSource reuses the platform's centralized prefixed ID generator.
type ResultIDSource interface {
	NewID(prefix string) (string, error)
}

// ResultClock keeps timestamps deterministic in tests and consistent with the
// platform clock in production.
type ResultClock interface {
	Now() time.Time
}

// ResultMapper converts one validated KubeGuard Contract v1 outcome into the
// frozen Fusion Evidence/Finding types. It has no persistence or risk-scoring
// responsibility.
type ResultMapper struct {
	ids   ResultIDSource
	clock ResultClock
}

func NewResultMapper(ids ResultIDSource, clock ResultClock) (*ResultMapper, error) {
	if ids == nil || clock == nil {
		return nil, ErrInvalidResultMapper
	}
	return &ResultMapper{ids: ids, clock: clock}, nil
}

// MapperDiagnostic is a safe, stable mapping diagnostic. It deliberately does
// not include scanner messages, source paths, or input values.
type MapperDiagnostic struct {
	Code  string `json:"code"`
	Count int    `json:"count,omitempty"`
}

// MappedQ2Result keeps the scanner status independent from mapper errors and
// Fusion risk state. Artifact is an explicit, minimized JSON projection of the
// scanner result; it never contains the original Deployment or scanner process
// output bytes.
type MappedQ2Result struct {
	Evidence          domain.Evidence
	Findings          []domain.Finding
	Artifact          []byte
	ScannerStatus     kubeguard.Status
	CompleteCoverage  bool
	MapperDiagnostics []MapperDiagnostic
}

func (r MappedQ2Result) HasCompleteCoverage() bool { return r.CompleteCoverage }

// MappingError reports a normalization failure without replacing KGL's status.
type MappingError struct {
	Code string
}

func (e *MappingError) Error() string {
	if e == nil || e.Code == "" {
		return "q2 result mapping failed"
	}
	return "q2 result mapping failed: " + e.Code
}

func (e *MappingError) Is(target error) bool {
	return target == ErrUnknownSeverity && e != nil && e.Code == q2UnknownSeverityCode
}

// Map validates the run/source snapshot and contract summary before creating
// any canonical Findings. If one legal KGL severity is UNKNOWN, the returned
// result contains only sanitized Evidence with an UNKNOWN_SEVERITY diagnostic;
// no Finding from that batch is returned.
// 安全语义：UNKNOWN 是合法来源值，但无法映射到冻结 RiskLevel；因此整批丢弃标准 Finding，
// 保留真实 KGL 状态和脱敏证据诊断，并以错误阻止调用方把分析报告为完整成功。
func (m *ResultMapper) Map(run domain.AnalysisRun, outcome LiveScanOutcome) (MappedQ2Result, error) {
	if m == nil || m.ids == nil || m.clock == nil {
		return MappedQ2Result{}, ErrInvalidResultMapper
	}
	if err := validateRunSourceBasis(run, outcome.Source); err != nil {
		return MappedQ2Result{}, err
	}
	if outcome.Result == nil || outcome.Source == nil {
		return MappedQ2Result{}, ErrInvalidScanOutcome
	}
	result := *outcome.Result
	if err := validateResultCoverage(result); err != nil {
		return MappedQ2Result{}, err
	}
	if result.Status != kubeguard.StatusFailed && outcome.Failure != nil {
		return MappedQ2Result{}, ErrInvalidScanOutcome
	}

	ref := workloadSnapshotRef(run.WorkloadRef, outcome.Source.UID)
	unknownCount := 0
	for _, finding := range result.Findings {
		if err := validateFindingIdentity(ref, finding); err != nil {
			return MappedQ2Result{}, err
		}
		if _, ok := fusionSeverity(finding.Severity); !ok {
			if finding.Severity == "UNKNOWN" {
				unknownCount++
			} else {
				return MappedQ2Result{}, ErrInvalidScanOutcome
			}
		}
	}

	collectedAt := m.clock.Now().UTC()
	evidenceID, err := m.ids.NewID(domain.PrefixEvidence)
	if err != nil {
		return MappedQ2Result{}, fmt.Errorf("q2 result mapper: generate evidence identity")
	}
	diagnostics := []MapperDiagnostic(nil)
	if unknownCount > 0 {
		diagnostics = []MapperDiagnostic{{Code: q2UnknownSeverityCode, Count: unknownCount}}
	}
	artifact, err := makeScanArtifact(run, outcome, diagnostics)
	if err != nil {
		return MappedQ2Result{}, errors.New("q2 result mapper: serialize sanitized evidence")
	}
	digest := sha256.Sum256(artifact)

	evidence := domain.Evidence{
		SchemaVersion:   domain.SchemaVersion,
		EvidenceID:      evidenceID,
		Source:          "KUBEGUARD",
		EvidenceType:    "SCAN_RESULT",
		SubjectRef:      domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &ref},
		AssertionLevel:  domain.AssertionDerived,
		Summary:         evidenceSummary(ref, result),
		Sensitive:       false,
		Redacted:        true,
		CollectedAt:     collectedAt,
		Producer:        "KUBEGUARD_LITE",
		ProducerVersion: result.ScannerVersion,
		AnalysisRunID:   run.AnalysisRunID,
		Attributes: map[string]any{
			"artifact_schema_version": q2ArtifactSchemaVersion,
			"artifact_sha256":         hex.EncodeToString(digest[:]),
			"scanner_schema_version":  result.SchemaVersion,
			"scanner_version":         result.ScannerVersion,
			"scanner_status":          string(result.Status),
			"analysis_basis":          safeBasis(*run.InputBasis),
			// A tiny, explicit projection supports the approved Q5 context rules.
			// The raw Deployment and the normalized manifest are never persisted.
			"pod_security_facts":     outcome.Source.PodSecurity,
			"finding_count":          result.FindingCounts.Total,
			"unknown_finding_count":  result.FindingCounts.Unknown,
			"skipped_resource_count": result.ResourceCounts.Skipped,
			"resource_counts":        safeResourceCounts(result.ResourceCounts),
			"coverage_complete":      result.Status == kubeguard.StatusCompleted && unknownCount == 0,
			"skipped_resources":      safeSkippedResources(result.SkippedResources),
			"scanner_diagnostics":    safeScannerDiagnostics(result.Diagnostics),
			"mapper_diagnostics":     safeMapperDiagnostics(diagnostics),
		},
	}

	mapped := MappedQ2Result{
		Evidence:          evidence,
		Findings:          []domain.Finding{},
		Artifact:          artifact,
		ScannerStatus:     result.Status,
		CompleteCoverage:  result.Status == kubeguard.StatusCompleted && outcome.Failure == nil && unknownCount == 0,
		MapperDiagnostics: diagnostics,
	}
	if unknownCount > 0 {
		return mapped, &MappingError{Code: q2UnknownSeverityCode}
	}
	if result.Status == kubeguard.StatusCompleted || result.Status == kubeguard.StatusPartial {
		mapped.Findings = make([]domain.Finding, 0, len(result.Findings))
		for index, sourceFinding := range result.Findings {
			severity, _ := fusionSeverity(sourceFinding.Severity)
			findingID, idErr := m.ids.NewID(domain.PrefixFinding)
			if idErr != nil {
				return MappedQ2Result{}, errors.New("q2 result mapper: generate finding identity")
			}
			mapped.Findings = append(mapped.Findings, mapFinding(
				findingID, run, ref, evidenceID, sourceFinding, severity, index, result.ScannerVersion, collectedAt,
			))
		}
	}
	return mapped, nil
}

func validateRunSourceBasis(run domain.AnalysisRun, source *SourceMetadata) error {
	// 绑定不可变快照，避免对象删除重建或版本变化后的扫描结果落到错误 Workload。
	if strings.TrimSpace(run.AnalysisRunID) == "" || run.InputBasis == nil || source == nil {
		return ErrInvalidScanOutcome
	}
	ref := run.WorkloadRef
	if ref.Cluster == "" || ref.Namespace == "" || ref.Kind != "Deployment" || ref.Name == "" ||
		(ref.APIVersion != "" && ref.APIVersion != "apps/v1") {
		return ErrInvalidScanOutcome
	}
	if source.Ref.Cluster != ref.Cluster || source.Ref.Namespace != ref.Namespace ||
		source.Ref.Kind != ref.Kind || source.Ref.Name != ref.Name ||
		(source.Ref.APIVersion != "" && source.Ref.APIVersion != "apps/v1") ||
		(source.Ref.UID != "" && source.Ref.UID != source.UID) ||
		(ref.UID != "" && ref.UID != source.UID) {
		return ErrInvalidScanOutcome
	}
	basis := run.InputBasis
	if source.UID == "" || source.ResourceVersion == "" ||
		basis.WorkloadUID == "" || basis.WorkloadUID != source.UID ||
		basis.WorkloadGeneration != source.Generation ||
		basis.WorkloadResourceVersion == "" || basis.WorkloadResourceVersion != source.ResourceVersion {
		return ErrInvalidScanOutcome
	}
	return nil
}

func workloadSnapshotRef(ref domain.WorkloadRef, uid string) domain.WorkloadRef {
	return domain.WorkloadRef{
		SchemaVersion: ref.SchemaVersion,
		Cluster:       ref.Cluster,
		Namespace:     ref.Namespace,
		Kind:          ref.Kind,
		Name:          ref.Name,
		UID:           uid,
		APIVersion:    "apps/v1",
	}
}

func validateResultCoverage(result kubeguard.Result) error {
	if result.SchemaVersion != kubeguard.ContractSchemaVersion || result.ScannerVersion != kubeguard.ScannerVersion {
		return ErrInvalidScanOutcome
	}
	counts := result.ResourceCounts
	if counts.Total < 0 || counts.Scanned < 0 || counts.Skipped < 0 ||
		counts.Scanned > counts.Total || counts.Skipped != counts.Total-counts.Scanned ||
		int64(len(result.SkippedResources)) != counts.Skipped {
		return ErrInvalidScanOutcome
	}
	findings := result.FindingCounts
	if findings.Critical < 0 || findings.High < 0 || findings.Medium < 0 || findings.Low < 0 || findings.Unknown < 0 || findings.Total < 0 ||
		findings.Total != int64(len(result.Findings)) {
		return ErrInvalidScanOutcome
	}
	severityCounts := map[string]int64{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
	for _, finding := range result.Findings {
		if _, ok := severityCounts[finding.Severity]; !ok {
			return ErrInvalidScanOutcome
		}
		severityCounts[finding.Severity]++
	}
	if severityCounts["CRITICAL"] != findings.Critical || severityCounts["HIGH"] != findings.High || severityCounts["MEDIUM"] != findings.Medium ||
		severityCounts["LOW"] != findings.Low || severityCounts["UNKNOWN"] != findings.Unknown {
		return ErrInvalidScanOutcome
	}
	partial := false
	for _, skipped := range result.SkippedResources {
		if skipped.Reason == "UNSUPPORTED_KIND" || skipped.Reason == "WINDOWS_LINUX_RULES_UNSUPPORTED" {
			partial = true
		}
		if skipped.Reason == "SCAN_FAILED" && result.Status == kubeguard.StatusCompleted {
			return ErrInvalidScanOutcome
		}
	}
	partialDiagnostic := false
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "PARTIAL_COVERAGE" {
			partialDiagnostic = true
		}
	}
	switch result.Status {
	case kubeguard.StatusCompleted:
		if counts.Scanned == 0 || partial || len(result.Diagnostics) != 0 {
			return ErrInvalidScanOutcome
		}
	case kubeguard.StatusPartial:
		if counts.Scanned == 0 || !partial || !partialDiagnostic {
			return ErrInvalidScanOutcome
		}
	case kubeguard.StatusFailed:
		if counts.Scanned != 0 || len(result.Findings) != 0 || len(result.Diagnostics) == 0 || partialDiagnostic {
			return ErrInvalidScanOutcome
		}
	default:
		return ErrInvalidScanOutcome
	}
	return nil
}

func validateFindingIdentity(ref domain.WorkloadRef, finding kubeguard.Finding) error {
	if finding.RuleID == "" || finding.Category == "" ||
		finding.Resource.Kind == nil || finding.Resource.Namespace == nil || finding.Resource.Name == nil ||
		*finding.Resource.Kind != ref.Kind || *finding.Resource.Namespace != ref.Namespace || *finding.Resource.Name != ref.Name {
		return ErrInvalidScanOutcome
	}
	return nil
}

func fusionSeverity(severity string) (domain.RiskLevel, bool) {
	switch severity {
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

func mapFinding(
	findingID string,
	run domain.AnalysisRun,
	ref domain.WorkloadRef,
	evidenceID string,
	source kubeguard.Finding,
	severity domain.RiskLevel,
	ordinal int,
	scannerVersion string,
	collectedAt time.Time,
) domain.Finding {
	ruleToken := safeRuleToken(source.RuleID)
	platformRuleID := "KG." + safeRuleToken(source.Category) + "." + ruleToken
	identity := struct {
		RuleID    string                      `json:"rule_id"`
		Resource  kubeguard.ResourceIdentity  `json:"resource"`
		Path      *string                     `json:"path"`
		Container *kubeguard.ContainerLocator `json:"container"`
		Ordinal   int                         `json:"ordinal"`
	}{source.RuleID, source.Resource, source.Path, source.Container, ordinal}
	identityBytes, _ := json.Marshal(identity)
	identityHash := sha256.Sum256(identityBytes)
	canonicalKey := "Q2.KUBEGUARD." + ruleToken + "." + hex.EncodeToString(identityHash[:8])
	description := source.Reason
	if source.Suggestion != "" {
		if description != "" {
			description += "\n"
		}
		description += source.Suggestion
	}
	attributes := map[string]any{
		"scanner_category":    source.Category,
		"source_rule_id":      source.RuleID,
		"source_severity":     source.Severity,
		"source_reason":       source.Reason,
		"source_suggestion":   source.Suggestion,
		"source_path":         source.Path,
		"source_container":    source.Container,
		"source_resource":     source.Resource,
		"source_auto_fixable": source.AutoFixable,
	}
	return domain.Finding{
		SchemaVersion:   domain.SchemaVersion,
		FindingID:       findingID,
		Stage:           domain.StageQ2,
		Scope:           domain.ScopeWorkload,
		SubjectRef:      domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &ref},
		RuleID:          platformRuleID,
		SourceRuleID:    source.RuleID,
		CanonicalKey:    canonicalKey,
		Category:        source.Category,
		Title:           source.Message,
		Description:     description,
		Severity:        severity,
		EffectState:     domain.RiskEffectActive,
		AssertionLevel:  domain.AssertionDerived,
		Confidence:      domain.ConfidenceHigh,
		EvidenceRefs:    []domain.EvidenceRef{{EvidenceID: evidenceID}},
		Fixable:         false, // auto_fixable 仅保留来源元数据，不能授权 Fusion 自动修复。
		FirstSeenAt:     timePointer(collectedAt),
		LastSeenAt:      timePointer(collectedAt),
		Producer:        "KUBEGUARD_LITE",
		ProducerVersion: scannerVersion,
		AnalysisRunID:   run.AnalysisRunID,
		Attributes:      attributes,
	}
}

func safeRuleToken(value string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(value) {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else if b.Len() == 0 || !strings.HasSuffix(b.String(), "_") {
			b.WriteByte('_')
		}
	}
	token := strings.Trim(b.String(), "_")
	if token == "" {
		return "UNCLASSIFIED"
	}
	return token
}

func timePointer(value time.Time) *time.Time { return &value }

func safeBasis(basis domain.AnalysisBasis) map[string]any {
	return map[string]any{
		"workload_uid":              basis.WorkloadUID,
		"workload_generation":       basis.WorkloadGeneration,
		"workload_resource_version": basis.WorkloadResourceVersion,
	}
}

// Evidence attributes duplicate only the small, explicitly approved fields
// needed for Profile reads. They never include arbitrary scanner JSON or raw
// Deployment content.
func safeResourceCounts(counts kubeguard.ResourceCounts) map[string]int64 {
	return map[string]int64{"total": counts.Total, "scanned": counts.Scanned, "skipped": counts.Skipped}
}

func safeSkippedResources(resources []kubeguard.SkippedResource) []map[string]string {
	out := make([]map[string]string, 0, len(resources))
	for _, item := range resources {
		resource := map[string]string{"reason": item.Reason}
		if item.Resource.Kind != nil {
			resource["kind"] = *item.Resource.Kind
		}
		if item.Resource.Namespace != nil {
			resource["namespace"] = *item.Resource.Namespace
		}
		if item.Resource.Name != nil {
			resource["name"] = *item.Resource.Name
		}
		out = append(out, resource)
	}
	return out
}

func safeScannerDiagnostics(diagnostics []kubeguard.Diagnostic) []map[string]string {
	out := make([]map[string]string, 0, len(diagnostics))
	for _, item := range diagnostics {
		out = append(out, map[string]string{"code": item.Code, "message": item.Message})
	}
	return out
}

func safeMapperDiagnostics(diagnostics []MapperDiagnostic) []map[string]any {
	out := make([]map[string]any, 0, len(diagnostics))
	for _, item := range diagnostics {
		diagnostic := map[string]any{"code": item.Code}
		if item.Count > 0 {
			diagnostic["count"] = item.Count
		}
		out = append(out, diagnostic)
	}
	return out
}

func evidenceSummary(ref domain.WorkloadRef, result kubeguard.Result) string {
	return fmt.Sprintf("KubeGuard-Lite %s scan for %s/%s: %d finding(s), %d skipped resource(s).",
		result.Status, ref.Namespace, ref.Name, result.FindingCounts.Total, result.ResourceCounts.Skipped)
}

type scanArtifact struct {
	ArtifactSchemaVersion string                    `json:"artifact_schema_version"`
	AnalysisRunID         string                    `json:"analysis_run_id"`
	Workload              artifactWorkload          `json:"workload"`
	AnalysisBasis         artifactBasis             `json:"analysis_basis"`
	Scanner               artifactScanner           `json:"scanner"`
	LiveScanFailure       *artifactFailure          `json:"live_scan_failure,omitempty"`
	MapperDiagnostics     []MapperDiagnostic        `json:"mapper_diagnostics"`
	ResourceCounts        kubeguard.ResourceCounts  `json:"resource_counts"`
	FindingCounts         kubeguard.FindingCounts   `json:"finding_counts"`
	Findings              []artifactFinding         `json:"findings"`
	SkippedResources      []artifactSkippedResource `json:"skipped_resources"`
	Diagnostics           []kubeguard.Diagnostic    `json:"diagnostics"`
}

type artifactWorkload struct {
	Cluster         string `json:"cluster"`
	Namespace       string `json:"namespace"`
	Kind            string `json:"kind"`
	Name            string `json:"name"`
	UID             string `json:"uid"`
	APIVersion      string `json:"api_version"`
	Generation      int64  `json:"generation"`
	ResourceVersion string `json:"resource_version"`
}

type artifactBasis struct {
	WorkloadUID             string `json:"workload_uid"`
	WorkloadGeneration      int64  `json:"workload_generation"`
	WorkloadResourceVersion string `json:"workload_resource_version"`
}

type artifactScanner struct {
	SchemaVersion string           `json:"schema_version"`
	Version       string           `json:"version"`
	Status        kubeguard.Status `json:"status"`
	Failure       *artifactFailure `json:"failure,omitempty"`
}

type artifactFailure struct {
	Stage string `json:"stage"`
	Code  string `json:"code"`
}

type artifactFinding struct {
	RuleID      string                      `json:"rule_id"`
	Severity    string                      `json:"severity"`
	Category    string                      `json:"category"`
	Message     string                      `json:"message"`
	Reason      string                      `json:"reason"`
	Suggestion  string                      `json:"suggestion"`
	Resource    kubeguard.ResourceIdentity  `json:"resource"`
	Path        *string                     `json:"path"`
	Container   *kubeguard.ContainerLocator `json:"container"`
	AutoFixable *bool                       `json:"auto_fixable"`
}

type artifactSkippedResource struct {
	Resource kubeguard.ResourceIdentity `json:"resource"`
	Reason   string                     `json:"reason"`
}

func makeScanArtifact(run domain.AnalysisRun, outcome LiveScanOutcome, mapperDiagnostics []MapperDiagnostic) ([]byte, error) {
	// 仅显式投影可审计字段；不得序列化 Deployment、环境变量、进程错误或本地临时路径。
	result := outcome.Result
	ref := workloadSnapshotRef(run.WorkloadRef, outcome.Source.UID)
	artifact := scanArtifact{
		ArtifactSchemaVersion: q2ArtifactSchemaVersion,
		AnalysisRunID:         run.AnalysisRunID,
		Workload: artifactWorkload{
			Cluster: ref.Cluster, Namespace: ref.Namespace, Kind: ref.Kind, Name: ref.Name,
			UID: ref.UID, APIVersion: ref.APIVersion,
			Generation: outcome.Source.Generation, ResourceVersion: outcome.Source.ResourceVersion,
		},
		AnalysisBasis: artifactBasis{
			WorkloadUID:             run.InputBasis.WorkloadUID,
			WorkloadGeneration:      run.InputBasis.WorkloadGeneration,
			WorkloadResourceVersion: run.InputBasis.WorkloadResourceVersion,
		},
		Scanner: artifactScanner{
			SchemaVersion: result.SchemaVersion, Version: result.ScannerVersion, Status: result.Status,
		},
		MapperDiagnostics: append([]MapperDiagnostic{}, mapperDiagnostics...),
		ResourceCounts:    result.ResourceCounts,
		FindingCounts:     result.FindingCounts,
		Findings:          make([]artifactFinding, 0, len(result.Findings)),
		SkippedResources:  make([]artifactSkippedResource, 0, len(result.SkippedResources)),
		Diagnostics:       append([]kubeguard.Diagnostic{}, result.Diagnostics...),
	}
	if outcome.Failure != nil {
		failure := &artifactFailure{Stage: string(outcome.Failure.Stage), Code: outcome.Failure.Code}
		artifact.LiveScanFailure = failure
		artifact.Scanner.Failure = failure
	}
	for _, finding := range result.Findings {
		artifact.Findings = append(artifact.Findings, artifactFinding{
			RuleID: finding.RuleID, Severity: finding.Severity, Category: finding.Category,
			Message: finding.Message, Reason: finding.Reason, Suggestion: finding.Suggestion,
			Resource: finding.Resource, Path: finding.Path, Container: finding.Container,
			AutoFixable: finding.AutoFixable,
		})
	}
	for _, skipped := range result.SkippedResources {
		artifact.SkippedResources = append(artifact.SkippedResources,
			artifactSkippedResource{Resource: skipped.Resource, Reason: skipped.Reason})
	}
	return json.Marshal(artifact)
}
