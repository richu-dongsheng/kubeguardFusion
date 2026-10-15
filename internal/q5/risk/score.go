package risk

import (
	"fmt"
	"sort"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
)

type driver struct {
	stage      domain.FindingStage
	severity   domain.RiskLevel
	confidence domain.Confidence
	ref        domain.ObjectRef
	group      string
	finding    *domain.Finding
	incident   *q4incident.IncidentRecord
}

func currentDrivers(input Input) ([]driver, []domain.ExcludedRiskRef) {
	incidentCount := 0
	if input.Q4 != nil {
		incidentCount = len(input.Q4.Incidents)
	}
	drivers := make([]driver, 0, len(input.Findings)+incidentCount)
	exclusions := make([]domain.ExcludedRiskRef, 0)
	groups := map[string]driver{}
	for i := range input.Findings {
		finding := input.Findings[i]
		ref := domain.ObjectRef{Type: domain.RefTypeFinding, ID: finding.FindingID}
		switch finding.EffectState {
		case domain.RiskEffectPrevented:
			exclusions = append(exclusions, domain.ExcludedRiskRef{Ref: ref, Reason: domain.ExclusionPrevented, Detail: "本次分析中风险效果已被控制阻止。"})
			continue
		case domain.RiskEffectBlocked:
			exclusions = append(exclusions, domain.ExcludedRiskRef{Ref: ref, Reason: domain.ExclusionBlocked, Detail: "本次分析中风险效果处于阻断状态。"})
			continue
		case domain.RiskEffectRemediated:
			exclusions = append(exclusions, domain.ExcludedRiskRef{Ref: ref, Reason: domain.ExclusionRemediated, Detail: "本次分析记录该风险已修复。"})
			continue
		case domain.RiskEffectActive:
		default:
			continue
		}
		key := finding.CanonicalKey + "|" + finding.SubjectRef.LogicalKey() + "|" + string(finding.Scope)
		candidate := driver{stage: finding.Stage, severity: finding.Severity, confidence: effectiveConfidence(finding.Confidence, finding.AssertionLevel),
			ref: ref, group: key, finding: &finding}
		if previous, ok := groups[key]; ok {
			if levelScore(previous.severity) > levelScore(candidate.severity) ||
				levelScore(previous.severity) == levelScore(candidate.severity) && previous.ref.ID < candidate.ref.ID {
				exclusions = append(exclusions, domain.ExcludedRiskRef{Ref: candidate.ref, Reason: domain.ExclusionDuplicateSemanticRisk, Detail: "与同一 canonical_key、subject 和 scope 的 Finding 重复。"})
				continue
			}
			exclusions = append(exclusions, domain.ExcludedRiskRef{Ref: previous.ref, Reason: domain.ExclusionDuplicateSemanticRisk, Detail: "与同一 canonical_key、subject 和 scope 的 Finding 重复。"})
		}
		groups[key] = candidate
	}
	for _, candidate := range groups {
		drivers = append(drivers, candidate)
	}
	if input.Q4 != nil {
		for i := range input.Q4.Incidents {
			record := input.Q4.Incidents[i]
			incident := record.Incident
			ref := domain.ObjectRef{Type: domain.RefTypeRuntimeIncident, ID: incident.IncidentID}
			if incident.IncidentState == domain.IncidentStateResolved || incident.IncidentState == domain.IncidentStateVerified {
				exclusions = append(exclusions, domain.ExcludedRiskRef{Ref: ref, Reason: domain.ExclusionRemediated, Detail: "历史 Incident 已验证解决，不作为当前残余风险驱动。"})
				continue
			}
			if !runtimeIncidentActive(incident.IncidentState) {
				continue
			}
			copy := record
			drivers = append(drivers, driver{stage: domain.StageQ4, severity: incident.RuntimeThreatSeverity,
				confidence: effectiveConfidence(incident.Confidence, record.AssertionLevel), ref: ref,
				group: "Q4|" + incident.IncidentID, incident: &copy})
		}
	}
	sort.Slice(drivers, func(i, j int) bool {
		if drivers[i].stage != drivers[j].stage {
			return drivers[i].stage < drivers[j].stage
		}
		if drivers[i].group != drivers[j].group {
			return drivers[i].group < drivers[j].group
		}
		return drivers[i].ref.ID < drivers[j].ref.ID
	})
	sort.Slice(exclusions, func(i, j int) bool {
		if exclusions[i].Ref.Type != exclusions[j].Ref.Type {
			return exclusions[i].Ref.Type < exclusions[j].Ref.Type
		}
		if exclusions[i].Ref.ID != exclusions[j].Ref.ID {
			return exclusions[i].Ref.ID < exclusions[j].Ref.ID
		}
		return exclusions[i].Reason < exclusions[j].Reason
	})
	return drivers, uniqueExclusions(exclusions)
}

func makeStageRisks(drivers []driver, exclusions []domain.ExcludedRiskRef, findings []domain.Finding) []domain.StageRisk {
	out := make([]domain.StageRisk, 0, 4)
	findingStages := map[string]domain.FindingStage{}
	for _, finding := range findings {
		findingStages[finding.FindingID] = finding.Stage
	}
	for _, stage := range []domain.FindingStage{domain.StageQ1, domain.StageQ2, domain.StageQ3, domain.StageQ4} {
		maxScore := 0
		activeCount, excludedCount := 0, 0
		for _, item := range drivers {
			if item.stage != stage {
				continue
			}
			if item.finding != nil {
				activeCount++
			}
			maxScore = max(maxScore, levelScore(item.severity))
		}
		for _, item := range exclusions {
			if item.Ref.Type == domain.RefTypeFinding && findingStages[item.Ref.ID] == stage {
				excludedCount++
			}
		}
		top := make([]domain.ObjectRef, 0)
		confidence := domain.ConfidenceHigh
		found := false
		for _, item := range drivers {
			if item.stage != stage || levelScore(item.severity) != maxScore || maxScore == 0 {
				continue
			}
			top = append(top, item.ref)
			confidence = lowerConfidence(confidence, item.confidence)
			found = true
		}
		if !found {
			// Owner decision: a fully covered stage without a risk driver uses the
			// same MEDIUM evidence-confidence baseline as a driver-free Unified Risk.
			confidence = domain.ConfidenceMedium
		}
		sortObjectRefs(top)
		out = append(out, domain.StageRisk{Stage: stage, RiskLevel: levelForScore(maxScore), TopDriverRefs: top,
			ActiveFindingCount: activeCount, BlockedOrPreventedCount: excludedCount, Confidence: confidence})
	}
	return out
}

func stageScore(stages []domain.StageRisk, stage domain.FindingStage) int {
	for _, item := range stages {
		if item.Stage == stage {
			if len(item.TopDriverRefs) == 0 {
				// LOW is the canonical display level for score 0..29, but a fully
				// covered stage with no current driver has the approved base score 0.
				return 0
			}
			return levelScore(item.RiskLevel)
		}
	}
	return 0
}

func applyAmplifications(input Input, drivers []driver, base int) []domain.AmplificationResult {
	results := make([]domain.AmplificationResult, 0, 3)
	applied := 0
	appendRule := func(ruleID string, configured int, refs []domain.ObjectRef, reason string) {
		if len(refs) == 0 {
			return
		}
		remaining := maxAmplification - applied
		bonus := min(configured, max(0, remaining))
		from := levelForScore(min(100, base+applied))
		applied += bonus
		to := levelForScore(min(100, base+applied))
		if bonus < configured {
			reason += fmt.Sprintf(" 按总放大上限 20，本规则本次实际增加 %d 分。", bonus)
		}
		results = append(results, domain.AmplificationResult{RuleID: ruleID, InputRefs: uniqueObjectRefs(refs), FromLevel: from, ToLevel: to, Reason: reason})
	}

	privileged := activePrivilegedFinding(input, drivers)
	service, externalFinding := allowedExternalService(input, drivers)
	if privileged != nil && service != nil && externalFinding != nil {
		appendRule("RISK.AMP.01", 10, []domain.ObjectRef{
			{Type: domain.RefTypeEvidence, ID: evidenceID(input, "KUBEGUARD")},
			{Type: domain.RefTypeEvidence, ID: input.Q3.NetworkEvidenceID},
			privileged.ref, externalFinding.ref,
		}, "当前 Q2 存在 privileged 容器，且 Q3 证明有关联 Endpoint 的外部入口 Service 被 NetworkPolicy 明确允许。此项表示潜在暴露，不证明集群外可达或已被利用。")
	}

	secretPermission := firstSecretReadPermission(input.Q3.Permissions)
	incident := verifiedTokenAccessIncident(input.Q4)
	amp02 := false
	if secretPermission != nil && incident != nil {
		refs := []domain.ObjectRef{{Type: domain.RefTypeEvidence, ID: input.Q3.RBACEvidenceID}, {Type: domain.RefTypeRuntimeIncident, ID: incident.Incident.IncidentID}}
		for _, event := range incident.Timeline {
			if event.EventType == "SERVICE_ACCOUNT_TOKEN_ACCESS" {
				refs = append(refs, domain.ObjectRef{Type: domain.RefTypeEvidence, ID: event.EvidenceID})
			}
		}
		appendRule("RISK.AMP.02", 15, refs, "Q3 证明该 ServiceAccount 具备读取 Secret 的能力，Q4 则在同一 Workload 与分析窗口内记录了可信、独立的 ServiceAccount Token Access Incident；这不证明 Secret 已被读取或外泄。")
		amp02 = true
	}

	if effectiveAutomount(input) && hasSensitivePermission(input.Q3.Permissions) {
		permissionFinding := firstSensitivePermissionFinding(drivers)
		if amp02 {
			// AMP.02 and AMP.03 share the same ServiceAccount permission chain.
			// The approved policy keeps AMP.02 and suppresses duplicate AMP.03.
			for i := range results {
				if results[i].RuleID == "RISK.AMP.02" {
					results[i].Reason += " AMP.03 因复用同一 Token Access + ServiceAccount 权限链而抑制。"
				}
			}
		} else if permissionFinding != nil {
			appendRule("RISK.AMP.03", 10, []domain.ObjectRef{
				{Type: domain.RefTypeEvidence, ID: evidenceID(input, "KUBEGUARD")},
				{Type: domain.RefTypeEvidence, ID: input.Q3.RBACEvidenceID},
				permissionFinding.ref,
			}, "Q2 证明 ServiceAccount Token 会自动挂载，Q3 证明该 ServiceAccount 具有敏感权限；这是组合配置暴露，不表示已发生 Token 滥用。")
		}
	}
	return results
}

func activePrivilegedFinding(input Input, drivers []driver) *driver {
	if len(input.Q2.PodSecurity.PrivilegedContainers) == 0 {
		return nil
	}
	for i := range drivers {
		item := drivers[i]
		if item.stage == domain.StageQ2 && item.finding != nil && item.finding.RuleID == "KGL-SEC-001" {
			return &drivers[i]
		}
	}
	return nil
}

func allowedExternalService(input Input, drivers []driver) (*NetworkService, *driver) {
	for i := range input.Q3.Services {
		service := &input.Q3.Services[i]
		if service.EndpointCount <= 0 || service.IngressState != "ALLOWED" || service.ExposureClass == "CLUSTER_INTERNAL" || service.ServiceName == "" {
			continue
		}
		for j := range drivers {
			item := &drivers[j]
			if item.stage == domain.StageQ3 && item.finding != nil && item.finding.RuleID == "Q3.NETWORK.EXTERNAL_SERVICE" &&
				stringAttr(item.finding.Attributes, "service_name") == service.ServiceName {
				return service, item
			}
		}
	}
	return nil, nil
}

func firstSecretReadPermission(permissions []Permission) *Permission {
	for i := range permissions {
		p := permissions[i]
		if permissionMatches(&p, []string{"secrets"}, []string{"get", "list", "watch", "*"}) && apiGroupMatches(p.APIGroups, "") {
			return &p
		}
	}
	return nil
}

func hasSensitivePermission(permissions []Permission) bool {
	for i := range permissions {
		p := &permissions[i]
		if firstSecretReadPermission([]Permission{*p}) != nil ||
			permissionMatches(p, []string{"serviceaccounts/token"}, []string{"create", "*"}) && apiGroupMatches(p.APIGroups, "") ||
			permissionMatches(p, []string{"deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs", "pods"}, []string{"create", "update", "patch", "delete", "*"}) && (apiGroupMatches(p.APIGroups, "apps") || apiGroupMatches(p.APIGroups, "batch") || apiGroupMatches(p.APIGroups, "")) ||
			permissionMatches(p, []string{"roles", "clusterroles", "rolebindings", "clusterrolebindings"}, []string{"create", "update", "patch", "delete", "bind", "escalate", "*"}) && apiGroupMatches(p.APIGroups, "rbac.authorization.k8s.io") {
			return true
		}
	}
	return false
}

func firstSensitivePermissionFinding(drivers []driver) *driver {
	for i := range drivers {
		item := drivers[i]
		if item.stage != domain.StageQ3 || item.finding == nil {
			continue
		}
		switch item.finding.RuleID {
		case "Q3.RBAC.SECRET_READ", "Q3.RBAC.SERVICEACCOUNT_TOKEN", "Q3.RBAC.WORKLOAD_MUTATION", "Q3.RBAC.RBAC_MUTATION", "Q3.RBAC.WILDCARD":
			return &drivers[i]
		}
	}
	return nil
}

func permissionMatches(p *Permission, resources, verbs []string) bool {
	if p == nil || !intersectsOrWildcard(p.Resources, resources) || !intersectsOrWildcard(p.Verbs, verbs) {
		return false
	}
	// ResourceNames narrows which objects the capability reaches; it does not
	// remove the capability. A named Secret remains sensitive access, and a
	// named workload remains a workload mutation permission.
	return true
}

func intersectsOrWildcard(values, wanted []string) bool {
	for _, value := range values {
		if value == "*" {
			return true
		}
		for _, want := range wanted {
			if value == want {
				return true
			}
		}
	}
	return false
}

func apiGroupMatches(groups []string, wanted string) bool {
	for _, group := range groups {
		if group == "*" || group == wanted {
			return true
		}
	}
	return false
}

func hasWildcard(values []string) bool {
	for _, value := range values {
		if value == "*" {
			return true
		}
	}
	return false
}

func effectiveAutomount(input Input) bool {
	if input.Q2.PodSecurity.AutomountServiceAccountToken != nil {
		return *input.Q2.PodSecurity.AutomountServiceAccountToken
	}
	if input.Q3.ServiceAccountAutomount != nil {
		return *input.Q3.ServiceAccountAutomount
	}
	// Kubernetes default: absent Pod and ServiceAccount overrides enable token automount.
	return true
}

func verifiedTokenAccessIncident(analysis *q4incident.Analysis) *q4incident.IncidentRecord {
	if analysis == nil {
		return nil
	}
	for i := range analysis.Incidents {
		record := &analysis.Incidents[i]
		if record.AssertionLevel != domain.AssertionCorroborated && record.AssertionLevel != domain.AssertionConfirmed {
			continue
		}
		if !runtimeIncidentActive(record.Incident.IncidentState) {
			continue
		}
		for _, event := range record.Timeline {
			if event.EventType == "SERVICE_ACCOUNT_TOKEN_ACCESS" && event.AttributionResolution == "RESOLVED" {
				return record
			}
		}
	}
	return nil
}

func runtimeIncidentActive(state domain.IncidentState) bool {
	switch state {
	case domain.IncidentStateOpen, domain.IncidentStateInvestigating, domain.IncidentStateResponseProposed,
		domain.IncidentStateAuthorized, domain.IncidentStateContained:
		return true
	default:
		return false
	}
}

func evidenceID(input Input, source string) string {
	for _, e := range input.Evidence {
		if e.Source == source {
			return e.EvidenceID
		}
	}
	return ""
}

func amplificationBonus(ruleID string) int {
	switch ruleID {
	case "RISK.AMP.01":
		return 10
	case "RISK.AMP.02":
		return 15
	case "RISK.AMP.03":
		return 10
	default:
		return 0
	}
}

func levelScore(level domain.RiskLevel) int {
	switch level {
	case domain.RiskLevelLow:
		return 20
	case domain.RiskLevelMedium:
		return 45
	case domain.RiskLevelHigh:
		return 70
	case domain.RiskLevelCritical:
		return 90
	default:
		return 0
	}
}

func levelForScore(score int) domain.RiskLevel {
	switch {
	case score >= 85:
		return domain.RiskLevelCritical
	case score >= 60:
		return domain.RiskLevelHigh
	case score >= 30:
		return domain.RiskLevelMedium
	default:
		return domain.RiskLevelLow
	}
}

func effectiveConfidence(confidence domain.Confidence, assertion domain.AssertionLevel) domain.Confidence {
	cap := domain.ConfidenceLow
	switch assertion {
	case domain.AssertionDerived, domain.AssertionObserved:
		cap = domain.ConfidenceMedium
	case domain.AssertionCorroborated, domain.AssertionConfirmed:
		cap = domain.ConfidenceHigh
	}
	return lowerConfidence(confidence, cap)
}

func confidenceForDecision(drivers []driver, base int) domain.Confidence {
	if base == 0 {
		// Project Owner decision: complete coverage without risk drivers uses MEDIUM.
		return domain.ConfidenceMedium
	}
	confidence := domain.ConfidenceHigh
	found := false
	for _, item := range drivers {
		if levelScore(item.severity) != base {
			continue
		}
		confidence = lowerConfidence(confidence, item.confidence)
		found = true
	}
	if !found {
		return domain.ConfidenceMedium
	}
	return confidence
}

func lowerConfidence(a, b domain.Confidence) domain.Confidence {
	if confidenceScore(a) <= confidenceScore(b) {
		return a
	}
	return b
}

func confidenceScore(value domain.Confidence) int {
	switch value {
	case domain.ConfidenceHigh:
		return 3
	case domain.ConfidenceMedium:
		return 2
	case domain.ConfidenceLow:
		return 1
	default:
		return 0
	}
}

func decisionStateFor(level domain.RiskLevel, noDrivers bool) domain.DecisionState {
	if level == domain.RiskLevelLow && noDrivers {
		return domain.DecisionStateNormal
	}
	if level == domain.RiskLevelLow || level == domain.RiskLevelMedium {
		return domain.DecisionStateWatch
	}
	// The frozen RuntimeIncident contract carries no explicit, basis-bound
	// isolation recommendation condition or target. Keep high-risk cases at
	// INVESTIGATE until an approved contract can prove that condition.
	return domain.DecisionStateInvestigate
}

func driverRefsForScore(drivers []driver, base int) []domain.ObjectRef {
	refs := make([]domain.ObjectRef, 0)
	if base == 0 {
		return refs
	}
	for _, item := range drivers {
		if levelScore(item.severity) == base {
			refs = append(refs, item.ref)
		}
	}
	return uniqueObjectRefs(refs)
}

func uniqueObjectRefs(refs []domain.ObjectRef) []domain.ObjectRef {
	seen := map[string]bool{}
	out := make([]domain.ObjectRef, 0, len(refs))
	for _, ref := range refs {
		if ref.ID == "" {
			continue
		}
		key := string(ref.Type) + "|" + ref.ID
		if !seen[key] {
			seen[key] = true
			out = append(out, ref)
		}
	}
	sortObjectRefs(out)
	return out
}

func sortObjectRefs(refs []domain.ObjectRef) {
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Type != refs[j].Type {
			return refs[i].Type < refs[j].Type
		}
		return refs[i].ID < refs[j].ID
	})
}

func uniqueExclusions(values []domain.ExcludedRiskRef) []domain.ExcludedRiskRef {
	seen := map[string]bool{}
	out := make([]domain.ExcludedRiskRef, 0, len(values))
	for _, value := range values {
		key := fmt.Sprintf("%s|%s|%s", value.Ref.Type, value.Ref.ID, value.Reason)
		if !seen[key] {
			seen[key] = true
			out = append(out, value)
		}
	}
	return out
}

func sortStageSummaries(values []StageSummary) {
	sort.Slice(values, func(i, j int) bool { return strings.Compare(values[i].Stage, values[j].Stage) < 0 })
}
