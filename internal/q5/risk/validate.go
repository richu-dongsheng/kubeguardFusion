package risk

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q1module "github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
)

type basisProjection struct {
	WorkloadUID             string                   `json:"workload_uid"`
	WorkloadGeneration      int64                    `json:"workload_generation"`
	WorkloadResourceVersion string                   `json:"workload_resource_version"`
	ImageDigests            []string                 `json:"image_digests,omitempty"`
	ServiceAccount          *domain.ResourceVersion  `json:"service_account,omitempty"`
	RBACResources           []domain.ResourceVersion `json:"rbac_resources,omitempty"`
	NetworkPolicies         []domain.ResourceVersion `json:"network_policies,omitempty"`
	Services                []domain.ResourceVersion `json:"services,omitempty"`
	EndpointSlices          []domain.ResourceVersion `json:"endpoint_slices,omitempty"`
	Namespaces              []domain.ResourceVersion `json:"namespaces,omitempty"`
}

const (
	q1ArtifactSchemaVersion = "1.0"
	q2ScannerSchemaVersion  = "1.0"
	q2ArtifactSchemaVersion = "1.0"
)

type q1ArtifactProjection struct {
	SchemaVersion string          `json:"schema_version"`
	AnalysisBasis basisProjection `json:"analysis_basis"`
	Images        []struct {
		Image            domain.ImageRef            `json:"image"`
		RuntimeConfirmed bool                       `json:"runtime_confirmed"`
		ScanStatus       string                     `json:"scan_status"`
		Occurrences      []q1module.ImageOccurrence `json:"occurrences"`
	} `json:"images"`
}

func validateRun(input Input, add func(string, string, string)) {
	run := input.Run
	if run.Status != domain.RunStatusSucceeded {
		add("ANALYSIS_RUN_NOT_SUCCEEDED", "", "仅 SUCCEEDED AnalysisRun 可以生成新的权威 RiskDecision。")
	}
	if run.AnalysisRunID == "" || run.StartedAt.IsZero() || run.CompletedAt == nil || !run.CompletedAt.After(run.StartedAt) ||
		run.WorkloadRef.Cluster == "" || run.WorkloadRef.Namespace == "" || run.WorkloadRef.Name == "" ||
		run.WorkloadRef.Kind != "Deployment" || run.WorkloadRef.APIVersion != "apps/v1" || run.WorkloadRef.UID == "" ||
		run.InputBasis == nil || run.InputBasis.WorkloadUID != run.WorkloadRef.UID ||
		run.InputBasis.WorkloadGeneration <= 0 || run.InputBasis.WorkloadResourceVersion == "" || run.InputBasis.CollectedAt.IsZero() {
		add("ANALYSIS_BASIS_INVALID", "", "AnalysisRun 缺少与当前 Deployment UID 一致的完整 Basis 或时间边界。")
	}
	if run.InputBasis != nil {
		if !strictlySortedUnique(run.InputBasis.ImageDigests) {
			add("ANALYSIS_BASIS_IMAGE_SET_INVALID", "Q1", "AnalysisBasis 中的活动镜像 digest 集合为空、重复或不稳定。")
		}
	}
	wanted := map[domain.FindingStage]bool{
		domain.StageQ1: false, domain.StageQ2: false, domain.StageQ3: false, domain.StageQ4: false,
	}
	for _, status := range run.StageStatuses {
		if _, ok := wanted[status.Stage]; !ok {
			continue
		}
		if wanted[status.Stage] {
			add("DUPLICATE_STAGE_STATUS", string(status.Stage), "同一分析阶段出现重复执行状态。")
			continue
		}
		wanted[status.Stage] = true
		if status.Status != domain.StageStatusSucceeded {
			add("STAGE_NOT_SUCCEEDED", string(status.Stage), "该阶段没有 SUCCEEDED 执行结果。")
		}
		if status.Stage != domain.StageQ4 && status.Freshness != domain.FreshnessFresh {
			add("STAGE_NOT_FRESH", string(status.Stage), "该阶段的 Basis 未通过 FRESH 校验。")
		}
	}
	for stage, seen := range wanted {
		if !seen {
			add("STAGE_NOT_EXECUTED", string(stage), "本次 AnalysisRun 未执行该必要阶段。")
		}
	}
}

func validateEvidence(input Input, add func(string, string, string)) map[string]domain.Evidence {
	all := make([]domain.Evidence, 0, len(input.Evidence)+len(input.RuntimeEvidence))
	all = append(all, input.Evidence...)
	all = append(all, input.RuntimeEvidence...)
	byID := make(map[string]domain.Evidence, len(all))
	completedAt := time.Time{}
	if input.Run.CompletedAt != nil {
		completedAt = *input.Run.CompletedAt
	}
	for _, evidence := range all {
		if evidence.EvidenceID == "" || evidence.SchemaVersion != domain.SchemaVersion {
			add("EVIDENCE_INVALID", "", "Evidence 标识或 schema version 无效。")
			continue
		}
		if _, exists := byID[evidence.EvidenceID]; exists {
			add("DUPLICATE_EVIDENCE_ID", "", "Q5 输入中出现重复 Evidence 身份。")
			continue
		}
		byID[evidence.EvidenceID] = evidence
		isRuntime := evidence.Source == q4runtime.SourceFalco || evidence.Source == q4runtime.SourceTetragon
		if !isRuntime && evidence.Source != "TRIVY" && evidence.Source != "KUBEGUARD" && evidence.Source != "RBAC_ANALYZER" && evidence.Source != "NETWORK_ANALYZER" {
			add("EVIDENCE_SOURCE_UNSUPPORTED", stageForSource(evidence.Source), "Q5 输入包含不属于本次 Q1-Q4 分析契约的 Evidence 来源。")
		}
		if isRuntime {
			if evidence.AnalysisRunID != "" || evidence.EvidenceType != "RUNTIME_EVENT" {
				add("RUNTIME_EVIDENCE_INVALID", "Q4", "Runtime Evidence 的来源类型或 Run 关联无效。")
			}
		} else if evidence.AnalysisRunID != input.Run.AnalysisRunID {
			add("EVIDENCE_RUN_MISMATCH", stageForSource(evidence.Source), "Evidence 未绑定本次 AnalysisRun。")
		}
		if evidence.Source == "TRIVY" {
			if !validQ1EvidenceIdentity(evidence, input.Run, input.Q1.Artifact) {
				add("EVIDENCE_WORKLOAD_MISMATCH", "Q1", "Trivy Evidence 未绑定本次 AnalysisBasis 中的镜像 digest。")
			}
		} else if !isWorkloadSubject(evidence.SubjectRef, input.Run.WorkloadRef) {
			add("EVIDENCE_WORKLOAD_MISMATCH", stageForSource(evidence.Source), "Evidence 的 Workload UID 与本次 AnalysisRun 不一致。")
		}
		if !containsObjectRef(input.Run.OutputRefs, domain.RefTypeEvidence, evidence.EvidenceID) {
			add("EVIDENCE_NOT_LINKED_TO_RUN", stageForSource(evidence.Source), "Evidence 未由本次 AnalysisRun 输出引用。")
		}
		if !isRuntime && (completedAt.IsZero() || evidence.CollectedAt.Before(input.Run.StartedAt) || evidence.CollectedAt.After(completedAt)) {
			add("EVIDENCE_OUTSIDE_RUN_WINDOW", stageForSource(evidence.Source), "扫描 Evidence 的采集时间超出本次 AnalysisRun 时间范围。")
		}
		if !isRuntime && !evidenceBasisMatches(evidence, input.Run) {
			add("EVIDENCE_BASIS_MISMATCH", stageForSource(evidence.Source), "Evidence 记录的来源 Basis 与当前 AnalysisRun 不一致。")
		}
	}
	return byID
}

// validQ1EvidenceIdentity validates the frozen Q1 projection contract. One
// Evidence is workload-scoped; all image identities are carried as an exact,
// integrity-checked set in its attributes and artifact. Historical Image
// Subject rows are not accepted because they cannot bind the complete
// Workload identity required by the current gate contract.
func validQ1EvidenceIdentity(evidence domain.Evidence, run domain.AnalysisRun, artifact []byte) bool {
	if run.InputBasis == nil || !strictlySortedUnique(run.InputBasis.ImageDigests) || len(artifact) == 0 ||
		q1module.VerifyArtifact(evidence, artifact) != nil {
		return false
	}
	want := run.InputBasis.ImageDigests
	for _, digest := range want {
		if !validImageDigest(digest) {
			return false
		}
	}
	var evidenceBasis basisProjection
	if !decodeAttribute(evidence.Attributes["analysis_basis"], &evidenceBasis) ||
		evidenceBasis.WorkloadUID != run.InputBasis.WorkloadUID ||
		evidenceBasis.WorkloadGeneration != run.InputBasis.WorkloadGeneration ||
		evidenceBasis.WorkloadResourceVersion != run.InputBasis.WorkloadResourceVersion ||
		!strictlySortedUnique(evidenceBasis.ImageDigests) || !equalStrings(evidenceBasis.ImageDigests, want) {
		return false
	}
	switch evidence.SubjectRef.Kind {
	case domain.SubjectKindWorkload:
		if evidence.SubjectRef.Workload == nil || evidence.SubjectRef.Image != nil || evidence.SubjectRef.Resource != nil ||
			!sameWorkload(*evidence.SubjectRef.Workload, run.WorkloadRef) {
			return false
		}
	default:
		return false
	}

	var attributeDigests []string
	if !decodeAttribute(evidence.Attributes["image_digests"], &attributeDigests) ||
		!strictlySortedUnique(attributeDigests) || !equalStrings(attributeDigests, want) {
		return false
	}
	var summaries []q1module.ImageSummary
	if !decodeAttribute(evidence.Attributes["image_summaries"], &summaries) || len(summaries) != len(want) {
		return false
	}
	summaryDigests := make([]string, 0, len(summaries))
	for _, summary := range summaries {
		if summary.Digest == "" || !summary.RuntimeConfirmed || summary.IdentitySource != "RUNTIME_IMAGE_ID" ||
			summary.ScanStatus != q1module.ImageScanCompleted {
			return false
		}
		summaryDigests = append(summaryDigests, summary.Digest)
	}
	sort.Strings(summaryDigests)
	if hasDuplicates(summaryDigests) || !equalStrings(summaryDigests, want) {
		return false
	}

	var projected q1ArtifactProjection
	if json.Unmarshal(artifact, &projected) != nil || projected.SchemaVersion != q1ArtifactSchemaVersion ||
		projected.AnalysisBasis.WorkloadUID != run.InputBasis.WorkloadUID ||
		projected.AnalysisBasis.WorkloadGeneration != run.InputBasis.WorkloadGeneration ||
		projected.AnalysisBasis.WorkloadResourceVersion != run.InputBasis.WorkloadResourceVersion ||
		!strictlySortedUnique(projected.AnalysisBasis.ImageDigests) || !equalStrings(projected.AnalysisBasis.ImageDigests, want) ||
		len(projected.Images) != len(want) {
		return false
	}
	artifactDigests := make([]string, 0, len(projected.Images))
	for _, image := range projected.Images {
		if image.Image.Registry == "" || image.Image.Repository == "" || !image.Image.HasStableIdentity() ||
			!image.RuntimeConfirmed || image.ScanStatus != q1module.ImageScanCompleted || len(image.Occurrences) == 0 {
			return false
		}
		for _, occurrence := range image.Occurrences {
			if occurrence.IdentitySource != "RUNTIME_IMAGE_ID" {
				return false
			}
		}
		artifactDigests = append(artifactDigests, image.Image.Digest)
	}
	sort.Strings(artifactDigests)
	return !hasDuplicates(artifactDigests) && equalStrings(artifactDigests, want)
}

func validImageDigest(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil
}

func hasDuplicates(values []string) bool {
	for i := 1; i < len(values); i++ {
		if values[i] == values[i-1] {
			return true
		}
	}
	return false
}

func validateQ1(input Input, evidence map[string]domain.Evidence, add func(string, string, string)) {
	rows := evidenceFor(evidence, "TRIVY", "SCAN_RESULT")
	if len(rows) != 1 {
		add("Q1_EVIDENCE_MISSING_OR_DUPLICATE", "Q1", "本次活动 digest 集合必须对应唯一 Trivy 扫描 Evidence。")
		return
	}
	e := rows[0]
	attrs := e.Attributes
	if input.Q1.ScanStatus != "COMPLETED" || !input.Q1.CompleteCoverage ||
		stringAttr(attrs, "scan_status") != "COMPLETED" || !boolAttr(attrs, "coverage_complete") ||
		intAttr(attrs, "unknown_severity_count") != 0 {
		add("Q1_COVERAGE_INCOMPLETE", "Q1", "Trivy 状态、活动 digest 覆盖或 Severity 完整性不足。")
	}
	if e.ProducerVersion == "" || stringAttr(attrs, "scanner_version") == "" {
		add("Q1_SCANNER_VERSION_MISSING", "Q1", "Trivy scanner version 缺失，无法审计扫描来源。")
	}
	if input.Run.CompletedAt != nil {
		dbCode := q1module.DatabaseFreshnessDiagnostic(q1module.ScannerMetadata{
			DatabaseVersion: stringAttr(attrs, "database_version"), DatabaseUpdatedAt: stringAttr(attrs, "database_updated_at"),
		}, *input.Run.CompletedAt)
		switch dbCode {
		case q1module.DiagnosticDatabaseMetadataMissing:
			add("Q1_DB_METADATA_MISSING", "Q1", "Trivy 数据库版本或更新时间缺失或无效。")
		case q1module.DiagnosticDatabaseStale:
			add("Q1_DB_STALE", "Q1", "Trivy 漏洞数据库超过批准的新鲜度窗口。")
		}
	}
	if input.Run.CompletedAt != nil && input.Run.CompletedAt.Sub(e.CollectedAt) > Q1MaxAge {
		add("Q1_EVIDENCE_EXPIRED", "Q1", "Trivy 结果超过批准的 24 小时有效期。")
	}
	want := []string(nil)
	if input.Run.InputBasis != nil {
		want = sortedCopy(input.Run.InputBasis.ImageDigests)
	}
	got := make([]string, 0, len(input.Q1.Images))
	for _, image := range input.Q1.Images {
		got = append(got, image.Digest)
		if image.Digest == "" || !image.RuntimeConfirmed || image.ScanStatus != "COMPLETED" {
			add("Q1_IMAGE_IDENTITY_UNVERIFIED", "Q1", "运行镜像 digest 或扫描身份无法确认。")
		}
		switch image.SignatureStatus {
		case "VERIFIED":
		case "NOT_CONFIGURED":
			add("Q1_COSIGN_NOT_CONFIGURED", "Q1", "当前镜像没有经过已配置的可信 Cosign 策略评估。")
		case "VERIFY_FAILED":
			add("Q1_SIGNATURE_FAILURE_UNMAPPED", "Q1", "Cosign 验证失败，但批准策略没有定义可安全映射的 RiskLevel。")
		case "TOOL_ERROR", "":
			add("Q1_COSIGN_EVALUATION_UNAVAILABLE", "Q1", "当前镜像的 Cosign 信任评估不可用。")
		default:
			add("Q1_SIGNATURE_STATUS_INVALID", "Q1", "Cosign 返回了未知信任状态。")
		}
	}
	if !equalStrings(want, sortedCopy(got)) {
		add("Q1_ACTIVE_DIGEST_SET_MISMATCH", "Q1", "Trivy 扫描的 digest 集合未完全匹配本次运行镜像集合。")
	}
	if !equalStrings(want, sortedCopy(stringSliceAttr(attrs, "image_digests"))) {
		add("Q1_EVIDENCE_DIGEST_SET_MISMATCH", "Q1", "Trivy Evidence digest 集合与 AnalysisBasis 不一致。")
	}
}

func validateQ2(input Input, evidence map[string]domain.Evidence, add func(string, string, string)) {
	rows := evidenceFor(evidence, "KUBEGUARD", "SCAN_RESULT")
	if len(rows) != 1 {
		add("Q2_EVIDENCE_MISSING_OR_DUPLICATE", "Q2", "本次 Deployment 必须对应唯一 KubeGuard 扫描 Evidence。")
		return
	}
	e := rows[0]
	attrs := e.Attributes
	if input.Q2.ScannerStatus != "COMPLETED" || !input.Q2.CompleteCoverage ||
		stringAttr(attrs, "scanner_status") != "COMPLETED" || !boolAttr(attrs, "coverage_complete") ||
		intAttr(attrs, "unknown_finding_count") != 0 {
		add("Q2_COVERAGE_INCOMPLETE", "Q2", "KubeGuard 扫描状态或规则覆盖不完整。")
	}
	if stringAttr(attrs, "scanner_version") == "" || stringAttr(attrs, "artifact_schema_version") != q2ArtifactSchemaVersion ||
		stringAttr(attrs, "scanner_schema_version") != q2ScannerSchemaVersion {
		add("Q2_SCANNER_SCHEMA_MISSING", "Q2", "KubeGuard scanner/schema version 不完整。")
	}
	var persisted PodSecurityFacts
	if !decodeAttribute(attrs["pod_security_facts"], &persisted) || !samePodFacts(persisted, input.Q2.PodSecurity) {
		add("Q2_SECURITY_CONTEXT_UNAVAILABLE", "Q2", "Q2 Evidence 缺少可验证的最小 Pod 安全配置投影。")
	}
}

func validateQ3(input Input, evidence map[string]domain.Evidence, add func(string, string, string)) {
	rbac := evidenceFor(evidence, "RBAC_ANALYZER", "CONFIG_FRAGMENT")
	network := evidenceFor(evidence, "NETWORK_ANALYZER", "CONFIG_FRAGMENT")
	if len(rbac) != 1 || len(network) != 1 {
		add("Q3_EVIDENCE_MISSING_OR_DUPLICATE", "Q3", "RBAC 与 Network 必须各有一份本次 AnalysisRun Evidence。")
		return
	}
	if !input.Q3.CompleteCoverage || !input.Q3.RBACCompleteCoverage || !input.Q3.NetworkCompleteCoverage ||
		!boolAttr(rbac[0].Attributes, "complete_coverage") || !boolAttr(network[0].Attributes, "complete_coverage") {
		add("Q3_COVERAGE_INCOMPLETE", "Q3", "RBAC 或 Network 读取、Basis、新鲜度或语义覆盖不足。")
	}
	if input.Q3.RBACEvidenceID != rbac[0].EvidenceID || input.Q3.NetworkEvidenceID != network[0].EvidenceID {
		add("Q3_PROFILE_EVIDENCE_MISMATCH", "Q3", "Q3 风险上下文与持久化 RBAC/Network Evidence 未对齐。")
	}
	if stringAttr(rbac[0].Attributes, "artifact_schema_version") == "" || stringAttr(network[0].Attributes, "artifact_schema_version") == "" {
		add("Q3_ARTIFACT_SCHEMA_MISSING", "Q3", "Q3 Evidence 缺少可审计的 artifact schema version。")
	}
	name := input.Q2.PodSecurity.ServiceAccountName
	if name == "" {
		name = "default"
	}
	if input.Q3.ServiceAccountName != name || input.Q3.ServiceAccountNamespace != input.Run.WorkloadRef.Namespace {
		add("Q3_SERVICE_ACCOUNT_MISMATCH", "Q3", "RBAC 权限不属于当前 PodTemplate 的 ServiceAccount。")
	}
	if stringAttr(network[0].Attributes, "rbac_evidence_id") != rbac[0].EvidenceID {
		add("Q3_RBAC_NETWORK_LINK_MISMATCH", "Q3", "Network Evidence 引用的 RBAC Evidence 不属于本次 Q3 结果。")
	}
}

func validateQ4(input Input, add func(string, string, string)) {
	a := input.Q4
	if a == nil {
		add("Q4_ANALYSIS_MISSING", "Q4", "本次 AnalysisRun 没有 Q4 Incident 与来源覆盖分析。")
		return
	}
	run := input.Run
	if a.SchemaVersion != q4incident.SchemaVersion || a.AnalysisRunID != run.AnalysisRunID || !sameWorkload(a.WorkloadRef, run.WorkloadRef) ||
		run.InputBasis == nil || !sameBasisIdentity(a.AnalysisBasis, *run.InputBasis) ||
		a.AnalysisAt.Before(run.StartedAt) || run.CompletedAt == nil || a.AnalysisAt.After(*run.CompletedAt) ||
		!a.AnalysisWindow.Start.Before(a.AnalysisWindow.End) || !a.AnalysisWindow.End.Equal(a.AnalysisAt) {
		add("Q4_ANALYSIS_BASIS_OR_WINDOW_MISMATCH", "Q4", "Q4 AnalysisRun、Workload UID、Basis 或事件窗口不匹配。")
	}
	// TODO(frontend-productization): group aggregate and per-source Q4 coverage
	// blockers by code while retaining each distinct detail in the UI.
	if !a.CompleteCoverage || len(a.SourceCoverage) != 2 {
		add("Q4_SOURCE_COVERAGE_INCOMPLETE", "Q4", "Falco/Tetragon 来源、真实性、窗口或归属覆盖不足；无事件不代表无风险。")
	}
	sources := map[string]bool{}
	coverageFiles := map[string]map[string]bool{}
	for _, coverage := range a.SourceCoverage {
		if sources[coverage.Source] {
			add("Q4_SOURCE_DUPLICATE", "Q4", "Q4 来源覆盖重复。")
		}
		sources[coverage.Source] = true
		files := make(map[string]bool, len(coverage.SourceFileSHA256))
		for _, fileHash := range coverage.SourceFileSHA256 {
			if !validSHA256(fileHash) || files[fileHash] {
				add("Q4_SOURCE_COVERAGE_INCOMPLETE", "Q4", "Runtime 来源文件摘要缺失、重复或格式无效。")
			}
			files[fileHash] = true
		}
		coverageFiles[coverage.Source] = files
		if !coverage.Complete || !coverage.AuthenticityVerified || !coverage.WindowCovered || coverage.ImportCount <= 0 || coverage.UnresolvedEventCount != 0 || len(files) == 0 {
			add("Q4_SOURCE_COVERAGE_INCOMPLETE", "Q4", "至少一个 Runtime 来源未验证、未完整覆盖或存在未归属事件。")
		}
	}
	if !sources[q4runtime.SourceFalco] || !sources[q4runtime.SourceTetragon] {
		add("Q4_REQUIRED_SOURCE_MISSING", "Q4", "Falco 与 Tetragon 来源均须完成本次窗口覆盖。")
	}
	runtimeByID := make(map[string]domain.Evidence, len(input.RuntimeEvidence))
	for _, evidence := range input.RuntimeEvidence {
		runtimeByID[evidence.EvidenceID] = evidence
	}
	linked := map[string]bool{}
	for _, record := range a.Incidents {
		incident := record.Incident
		if incident.IncidentID == "" || !sameWorkload(incident.WorkloadRef, run.WorkloadRef) ||
			!incident.StartAt.Before(a.AnalysisWindow.End) || incident.StartAt.Before(a.AnalysisWindow.Start) ||
			incident.EndAt == nil || !inWindow(*incident.EndAt, a.AnalysisWindow) {
			add("Q4_INCIDENT_IDENTITY_OR_TIME_MISMATCH", "Q4", "RuntimeIncident 的 Workload 身份或事件时间不属于本次窗口。")
			continue
		}
		if !incident.IncidentState.IsValid() || !incident.RuntimeThreatSeverity.IsValid() || !incident.Confidence.IsValid() || !record.AssertionLevel.IsValid() {
			add("Q4_INCIDENT_ENUM_INVALID", "Q4", "RuntimeIncident 的严重度、状态、Confidence 或 Assertion 无效。")
		}
		if !containsObjectRef(run.OutputRefs, domain.RefTypeRuntimeIncident, incident.IncidentID) {
			add("Q4_INCIDENT_NOT_LINKED_TO_RUN", "Q4", "RuntimeIncident 未由本次 AnalysisRun 输出引用。")
		}
		refs := map[string]bool{}
		for _, ref := range incident.EvidenceRefs {
			refs[ref.EvidenceID] = true
		}
		seenTimeline := map[string]bool{}
		incidentProvenance := map[string]bool{}
		for _, provenance := range record.Provenance {
			key := runtimeProvenanceKey(provenance.Source, provenance.SourceFileSHA256)
			if !provenance.Authentic || !validSHA256(provenance.SourceFileSHA256) || !sources[provenance.Source] || !coverageFiles[provenance.Source][provenance.SourceFileSHA256] {
				add("Q4_INCIDENT_PROVENANCE_UNVERIFIED", "Q4", "RuntimeIncident 来源真实性或来源文件关联未通过验证。")
			}
			incidentProvenance[key] = true
		}
		for _, event := range record.Timeline {
			evidence, ok := runtimeByID[event.EvidenceID]
			if !ok || event.Source != evidence.Source || !sameWorkloadSubject(evidence.SubjectRef, run.WorkloadRef) ||
				evidence.ObservedAt == nil || !evidence.ObservedAt.Equal(event.ObservedAt) ||
				!inWindow(event.ObservedAt, a.AnalysisWindow) || event.AttributionResolution != q4runtime.AssignmentResolved {
				add("Q4_RUNTIME_EVIDENCE_UNVERIFIED", "Q4", "Incident 的 Runtime Evidence 来源、归属或事件时间无法核验。")
				continue
			}
			sourceFileHash := stringAttr(evidence.Attributes, "source_file_sha256")
			if !boolAttr(evidence.Attributes, "authenticity_verified") || !validSHA256(sourceFileHash) ||
				!incidentProvenance[runtimeProvenanceKey(event.Source, sourceFileHash)] || !coverageFiles[event.Source][sourceFileHash] {
				add("Q4_RUNTIME_PROVENANCE_MISMATCH", "Q4", "Runtime Evidence 未绑定到本次 Incident 与来源覆盖声明中的已验证文件摘要。")
			}
			if !containsObjectRef(run.OutputRefs, domain.RefTypeEvidence, event.EvidenceID) {
				add("Q4_EVIDENCE_NOT_LINKED_TO_RUN", "Q4", "Runtime Evidence 未由本次 AnalysisRun 输出引用。")
			}
			seenTimeline[event.EvidenceID] = true
			linked[event.EvidenceID] = true
		}
		if !sameSet(refs, seenTimeline) {
			add("Q4_INCIDENT_REFERENCES_INCOMPLETE", "Q4", "Incident EvidenceRefs 与本次 Timeline 不一致。")
		}
	}
	for _, evidence := range input.RuntimeEvidence {
		if !linked[evidence.EvidenceID] {
			add("Q4_UNLINKED_RUNTIME_EVIDENCE", "Q4", "Q5 收到未由本次 Q4 Incident 明确引用的 Runtime Evidence。")
		}
	}
}

func runtimeProvenanceKey(source, sha256 string) string {
	return source + ":" + sha256
}

func validSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func validateFindings(input Input, evidence map[string]domain.Evidence, add func(string, string, string)) {
	seen := map[string]bool{}
	for _, finding := range input.Findings {
		stage := string(finding.Stage)
		if finding.FindingID == "" || finding.RuleID == "" || finding.SchemaVersion != domain.SchemaVersion || finding.AnalysisRunID != input.Run.AnalysisRunID ||
			finding.CanonicalKey == "" || !finding.Severity.IsValid() || !finding.EffectState.IsValid() ||
			!finding.AssertionLevel.IsValid() || !finding.Confidence.IsValid() || !finding.Stage.IsValid() || !finding.Scope.IsValid() {
			add("FINDING_INVALID_OR_CROSS_RUN", stage, "Finding 的 Run、Severity、Effect、Assertion 或 Confidence 无效。")
			continue
		}
		if seen[finding.FindingID] {
			add("DUPLICATE_FINDING_ID", stage, "Q5 输入中出现重复 Finding 身份。")
		}
		seen[finding.FindingID] = true
		if !containsObjectRef(input.Run.OutputRefs, domain.RefTypeFinding, finding.FindingID) {
			add("FINDING_NOT_LINKED_TO_RUN", stage, "Finding 未由本次 AnalysisRun 输出引用。")
		}
		switch finding.Stage {
		case domain.StageQ1:
			if finding.SubjectRef.Kind != domain.SubjectKindImage || finding.SubjectRef.Image == nil || finding.SubjectRef.Workload != nil || finding.SubjectRef.Resource != nil ||
				input.Run.InputBasis == nil || !containsString(input.Run.InputBasis.ImageDigests, finding.SubjectRef.Image.Digest) {
				add("Q1_FINDING_IMAGE_MISMATCH", stage, "Q1 Finding 未绑定本次 AnalysisBasis 中的运行镜像 digest。")
			}
		case domain.StageQ2, domain.StageQ3:
			if !isWorkloadSubject(finding.SubjectRef, input.Run.WorkloadRef) {
				add("FINDING_WORKLOAD_MISMATCH", stage, "Finding 的 Workload UID 与本次 AnalysisRun 不一致。")
			}
		default:
			add("FINDING_STAGE_UNSUPPORTED", stage, "Q5 不接受 Q1-Q3 以外的 Finding 输入。")
		}
		if len(finding.EvidenceRefs) == 0 {
			add("FINDING_EVIDENCE_MISSING", stage, "Finding 缺少支撑 Evidence 引用。")
		}
		for _, ref := range finding.EvidenceRefs {
			e, ok := evidence[ref.EvidenceID]
			if !ok || e.AnalysisRunID != input.Run.AnalysisRunID || e.Source == q4runtime.SourceFalco || e.Source == q4runtime.SourceTetragon {
				add("FINDING_EVIDENCE_MISMATCH", stage, "Finding 引用了非本次分析的扫描 Evidence。")
				continue
			}
			if !findingEvidenceSourceMatches(finding, e) {
				add("FINDING_EVIDENCE_STAGE_MISMATCH", stage, "Finding 与支撑 Evidence 的分析阶段或扫描器来源不一致。")
			}
		}
	}
}

func findingEvidenceSourceMatches(finding domain.Finding, evidence domain.Evidence) bool {
	switch finding.Stage {
	case domain.StageQ1:
		return evidence.Source == "TRIVY" && evidence.EvidenceType == "SCAN_RESULT"
	case domain.StageQ2:
		return evidence.Source == "KUBEGUARD" && evidence.EvidenceType == "SCAN_RESULT"
	case domain.StageQ3:
		if strings.HasPrefix(finding.RuleID, "Q3.NETWORK.") {
			return evidence.Source == "NETWORK_ANALYZER" && evidence.EvidenceType == "CONFIG_FRAGMENT"
		}
		if strings.HasPrefix(finding.RuleID, "Q3.RBAC.") {
			return evidence.Source == "RBAC_ANALYZER" && evidence.EvidenceType == "CONFIG_FRAGMENT"
		}
	}
	return false
}

func evidenceBasisMatches(e domain.Evidence, run domain.AnalysisRun) bool {
	if run.InputBasis == nil {
		return false
	}
	var basis basisProjection
	if !decodeAttribute(e.Attributes["analysis_basis"], &basis) {
		return false
	}
	want := run.InputBasis
	if basis.WorkloadUID != want.WorkloadUID || basis.WorkloadGeneration != want.WorkloadGeneration || basis.WorkloadResourceVersion != want.WorkloadResourceVersion {
		return false
	}
	if basis.ImageDigests != nil && !equalStrings(sortedCopy(basis.ImageDigests), sortedCopy(want.ImageDigests)) {
		return false
	}
	if basis.ServiceAccount != nil && !sameResourceVersion(*basis.ServiceAccount, want.ServiceAccount) {
		return false
	}
	if basis.RBACResources != nil && !sameResourceVersions(basis.RBACResources, want.RBACResources) {
		return false
	}
	if basis.NetworkPolicies != nil && !sameResourceVersions(basis.NetworkPolicies, want.NetworkPolicies) {
		return false
	}
	if basis.Services != nil && !sameResourceVersions(basis.Services, want.Services) {
		return false
	}
	if basis.EndpointSlices != nil && !sameResourceVersions(basis.EndpointSlices, want.EndpointSlices) {
		return false
	}
	if basis.Namespaces != nil && !sameResourceVersions(basis.Namespaces, want.Namespaces) {
		return false
	}
	return true
}

func evidenceFor(rows map[string]domain.Evidence, source, kind string) []domain.Evidence {
	out := make([]domain.Evidence, 0, 1)
	for _, e := range rows {
		if e.Source == source && e.EvidenceType == kind {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EvidenceID < out[j].EvidenceID })
	return out
}

func stageForSource(source string) string {
	switch source {
	case "TRIVY":
		return "Q1"
	case "KUBEGUARD":
		return "Q2"
	case "RBAC_ANALYZER", "NETWORK_ANALYZER":
		return "Q3"
	case q4runtime.SourceFalco, q4runtime.SourceTetragon:
		return "Q4"
	default:
		return ""
	}
}

func isWorkloadSubject(subject domain.Subject, ref domain.WorkloadRef) bool {
	return subject.Kind == domain.SubjectKindWorkload && subject.Workload != nil && sameWorkload(*subject.Workload, ref) && subject.Image == nil && subject.Resource == nil
}

func sameWorkloadSubject(subject domain.Subject, ref domain.WorkloadRef) bool {
	return isWorkloadSubject(subject, ref)
}

func sameWorkload(a, b domain.WorkloadRef) bool {
	return a.Cluster == b.Cluster && a.Namespace == b.Namespace && a.Kind == b.Kind && a.Name == b.Name && a.UID == b.UID && a.APIVersion == b.APIVersion
}

func sameBasisIdentity(a, b domain.AnalysisBasis) bool {
	return a.WorkloadUID == b.WorkloadUID && a.WorkloadGeneration == b.WorkloadGeneration && a.WorkloadResourceVersion == b.WorkloadResourceVersion
}

func sameResourceVersion(a domain.ResourceVersion, b *domain.ResourceVersion) bool {
	if b == nil || a.Ref == nil || b.Ref == nil {
		return false
	}
	return a.Ref.LogicalKey() == b.Ref.LogicalKey() && a.Ref.APIVersion == b.Ref.APIVersion &&
		a.UID == b.UID && a.Generation == b.Generation && a.ResourceVersion == b.ResourceVersion
}

func sameResourceVersions(a, b []domain.ResourceVersion) bool {
	if len(a) != len(b) {
		return false
	}
	left, right := resourceVersionKeys(a), resourceVersionKeys(b)
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func resourceVersionKeys(values []domain.ResourceVersion) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value.Ref == nil {
			out = append(out, "<nil>")
			continue
		}
		out = append(out, fmt.Sprintf("%s|%s|%s|%d|%s", value.Ref.LogicalKey(), value.Ref.APIVersion, value.UID, value.Generation, value.ResourceVersion))
	}
	sort.Strings(out)
	return out
}

func samePodFacts(a, b PodSecurityFacts) bool {
	if a.ServiceAccountName != b.ServiceAccountName || !sameBool(a.AutomountServiceAccountToken, b.AutomountServiceAccountToken) {
		return false
	}
	return equalStrings(sortedCopy(a.PrivilegedContainers), sortedCopy(b.PrivilegedContainers))
}

func sameBool(a, b *bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func decodeAttribute(value any, target any) bool {
	if value == nil {
		return false
	}
	data, err := json.Marshal(value)
	if err != nil {
		return false
	}
	return json.Unmarshal(data, target) == nil
}

func stringAttr(attrs map[string]any, key string) string {
	value, _ := attrs[key].(string)
	return value
}

func boolAttr(attrs map[string]any, key string) bool {
	value, _ := attrs[key].(bool)
	return value
}

func intAttr(attrs map[string]any, key string) int {
	switch value := attrs[key].(type) {
	case int:
		return value
	case int64:
		return int(value)
	case float64:
		return int(value)
	default:
		return 0
	}
}

func stringSliceAttr(attrs map[string]any, key string) []string {
	var values []string
	if !decodeAttribute(attrs[key], &values) {
		return nil
	}
	return values
}

func containsObjectRef(refs []domain.ObjectRef, typ domain.ObjectRefType, id string) bool {
	for _, ref := range refs {
		if ref.Type == typ && ref.ID == id {
			return true
		}
	}
	return false
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for key := range a {
		if !b[key] {
			return false
		}
	}
	return true
}

func inWindow(value time.Time, window q4incident.Window) bool {
	return !value.Before(window.Start) && value.Before(window.End)
}

func strictlySortedUnique(values []string) bool {
	if len(values) == 0 {
		return false
	}
	for i, value := range values {
		if value == "" || i > 0 && strings.Compare(values[i-1], value) >= 0 {
			return false
		}
	}
	return true
}

func sortedCopy(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func uniqueBlockers(values []GateBlocker) []GateBlocker {
	seen := map[string]bool{}
	out := make([]GateBlocker, 0, len(values))
	for _, value := range values {
		key := value.Code + "|" + value.Stage + "|" + value.Detail
		if !seen[key] {
			seen[key] = true
			out = append(out, value)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Stage != out[j].Stage {
			return out[i].Stage < out[j].Stage
		}
		if out[i].Code != out[j].Code {
			return out[i].Code < out[j].Code
		}
		return out[i].Detail < out[j].Detail
	})
	return out
}

func refreshRecommendations(blockers []GateBlocker) []string {
	seen := map[string]bool{}
	for _, blocker := range blockers {
		switch blocker.Stage {
		case "Q1":
			seen["重新扫描当前运行镜像 digest，并完成可信 Cosign 策略评估。"] = true
		case "Q2":
			seen["重新运行当前 Deployment 的 KubeGuard 扫描并确认规则覆盖完整。"] = true
		case "Q3":
			seen["重新读取当前 ServiceAccount、RBAC、Service、EndpointSlice 与 NetworkPolicy 来源。"] = true
		case "Q4":
			seen["补齐 Falco/Tetragon 可信采集来源、窗口覆盖与 Workload 归属后重新分析。"] = true
		default:
			seen["检查本次 AnalysisRun 身份、Basis 和所有阶段终态，再重新执行完整分析。"] = true
		}
	}
	out := make([]string, 0, len(seen))
	for recommendation := range seen {
		out = append(out, recommendation)
	}
	sort.Strings(out)
	return out
}
