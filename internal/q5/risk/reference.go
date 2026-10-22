package risk

import (
	"sort"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
)

const ReferenceAlgorithmVersion = "reference-max-v1"

const (
	q3RBACArtifactSchemaVersion    = "1.0"
	q3NetworkArtifactSchemaVersion = "1.1"
	q3PreviousNetworkSchemaVersion = "1.0"
)

// ReferenceScore is a non-authoritative projection over individually
// qualified evidence-backed drivers. Its absence means there was not enough
// qualifying evidence to produce a score; zero is never emitted.
type ReferenceScore struct {
	AlgorithmVersion      string             `json:"algorithm_version"`
	Score                 int                `json:"score"`
	RiskLevel             domain.RiskLevel   `json:"risk_level"`
	Confidence            domain.Confidence  `json:"confidence"`
	QualifyingDriverCount int                `json:"qualifying_driver_count"`
	DriverRefs            []domain.ObjectRef `json:"driver_refs"`
	Stages                []string           `json:"stages"`
}

// referenceScore calculates a bounded facts-only score after the authority
// gate has blocked a RiskDecision. It uses the strongest eligible driver and
// intentionally omits cross-stage amplification because coverage may be
// incomplete. The score direction is higher-is-higher-risk; severity maps to
// LOW=20, MEDIUM=45, HIGH=70, CRITICAL=90 using the existing Q5 calibration.
// A zero score is never emitted: no qualifying driver means no reference score.
func referenceScore(input Input) *ReferenceScore {
	if input.Run.Status != domain.RunStatusPartial && input.Run.Status != domain.RunStatusSucceeded {
		return nil
	}

	findingIDs := make(map[string]int, len(input.Findings))
	for _, finding := range input.Findings {
		findingIDs[finding.FindingID]++
	}
	evidenceIDs := make(map[string]int, len(input.Evidence))
	evidenceByID := make(map[string]domain.Evidence, len(input.Evidence))
	for _, evidence := range input.Evidence {
		evidenceIDs[evidence.EvidenceID]++
		evidenceByID[evidence.EvidenceID] = evidence
	}
	qualifiedEvidence := make(map[string]bool, len(input.Evidence))
	for _, evidence := range input.Evidence {
		if evidenceIDs[evidence.EvidenceID] == 1 && validReferenceEvidence(evidence, input) {
			qualifiedEvidence[evidence.EvidenceID] = true
		}
	}

	eligible := make([]domain.Finding, 0, len(input.Findings))
	for _, finding := range input.Findings {
		if findingIDs[finding.FindingID] == 1 && validReferenceFinding(finding, input, evidenceByID, qualifiedEvidence) {
			eligible = append(eligible, finding)
		}
	}
	qualifiedInput := input
	qualifiedInput.Findings = eligible
	qualifiedInput.Q4 = validReferenceIncidents(input)
	drivers, _ := currentDrivers(qualifiedInput)
	if len(drivers) == 0 {
		return nil
	}

	maxScore := 0
	confidence := domain.ConfidenceHigh
	driverRefs := make([]domain.ObjectRef, 0)
	stages := make(map[string]bool)
	for _, item := range drivers {
		score := levelScore(item.severity)
		if score > maxScore {
			maxScore = score
			driverRefs = driverRefs[:0]
			confidence = domain.ConfidenceHigh
			stages = make(map[string]bool)
		}
		if score == maxScore {
			driverRefs = append(driverRefs, item.ref)
			confidence = lowerConfidence(confidence, item.confidence)
			stages[string(item.stage)] = true
		}
	}
	if maxScore == 0 || len(driverRefs) == 0 {
		return nil
	}
	stageNames := make([]string, 0, len(stages))
	for stage := range stages {
		stageNames = append(stageNames, stage)
	}
	sort.Strings(stageNames)
	return &ReferenceScore{
		AlgorithmVersion: ReferenceAlgorithmVersion,
		Score:            maxScore, RiskLevel: levelForScore(maxScore), Confidence: confidence,
		QualifyingDriverCount: len(drivers), DriverRefs: uniqueObjectRefs(driverRefs), Stages: stageNames,
	}
}

func validReferenceFinding(finding domain.Finding, input Input, evidenceByID map[string]domain.Evidence, qualifiedEvidence map[string]bool) bool {
	if finding.FindingID == "" || finding.RuleID == "" || finding.SchemaVersion != domain.SchemaVersion ||
		finding.AnalysisRunID != input.Run.AnalysisRunID || finding.CanonicalKey == "" ||
		!finding.Severity.IsValid() || !finding.EffectState.IsValid() || finding.EffectState != domain.RiskEffectActive ||
		!finding.AssertionLevel.IsValid() || !finding.Confidence.IsValid() || !finding.Stage.IsValid() || !finding.Scope.IsValid() ||
		!containsObjectRef(input.Run.OutputRefs, domain.RefTypeFinding, finding.FindingID) {
		return false
	}
	switch finding.Stage {
	case domain.StageQ1:
		if !stageFreshAndSucceeded(input.Run, domain.StageQ1) || finding.SubjectRef.Kind != domain.SubjectKindImage || finding.SubjectRef.Image == nil ||
			finding.SubjectRef.Workload != nil || finding.SubjectRef.Resource != nil || input.Run.InputBasis == nil ||
			!containsString(input.Run.InputBasis.ImageDigests, finding.SubjectRef.Image.Digest) {
			return false
		}
	case domain.StageQ2, domain.StageQ3:
		if !stageFreshAndSucceeded(input.Run, finding.Stage) || !isWorkloadSubject(finding.SubjectRef, input.Run.WorkloadRef) {
			return false
		}
	default:
		return false
	}
	if len(finding.EvidenceRefs) == 0 {
		return false
	}
	for _, ref := range finding.EvidenceRefs {
		evidence, ok := evidenceByID[ref.EvidenceID]
		if !ok || !qualifiedEvidence[ref.EvidenceID] || !findingEvidenceSourceMatches(finding, evidence) {
			return false
		}
	}
	return true
}

func validReferenceEvidence(evidence domain.Evidence, input Input) bool {
	run := input.Run
	if evidence.EvidenceID == "" || evidence.SchemaVersion != domain.SchemaVersion ||
		!evidence.AssertionLevel.IsValid() ||
		evidence.AnalysisRunID != run.AnalysisRunID || run.CompletedAt == nil ||
		evidence.CollectedAt.Before(run.StartedAt) || evidence.CollectedAt.After(*run.CompletedAt) ||
		!containsObjectRef(run.OutputRefs, domain.RefTypeEvidence, evidence.EvidenceID) || !evidenceBasisMatches(evidence, run) {
		return false
	}
	switch evidence.Source {
	case "TRIVY":
		return run.CompletedAt.Sub(evidence.CollectedAt) <= Q1MaxAge && evidence.EvidenceType == "SCAN_RESULT" &&
			validQ1EvidenceIdentity(evidence, run, input.Q1.Artifact)
	case "KUBEGUARD":
		return evidence.EvidenceType == "SCAN_RESULT" && isWorkloadSubject(evidence.SubjectRef, run.WorkloadRef) &&
			stringAttr(evidence.Attributes, "scanner_status") == "COMPLETED" &&
			stringAttr(evidence.Attributes, "scanner_version") != "" &&
			stringAttr(evidence.Attributes, "scanner_schema_version") == q2ScannerSchemaVersion &&
			stringAttr(evidence.Attributes, "artifact_schema_version") == q2ArtifactSchemaVersion &&
			decodePodFactsMatch(evidence.Attributes["pod_security_facts"], input.Q2.PodSecurity)
	case "RBAC_ANALYZER":
		return evidence.EvidenceType == "CONFIG_FRAGMENT" && isWorkloadSubject(evidence.SubjectRef, run.WorkloadRef) &&
			input.Q3.RBACEvidenceID == evidence.EvidenceID &&
			stringAttr(evidence.Attributes, "artifact_schema_version") == q3RBACArtifactSchemaVersion
	case "NETWORK_ANALYZER":
		schemaVersion := stringAttr(evidence.Attributes, "artifact_schema_version")
		return evidence.EvidenceType == "CONFIG_FRAGMENT" && isWorkloadSubject(evidence.SubjectRef, run.WorkloadRef) &&
			input.Q3.NetworkEvidenceID == evidence.EvidenceID &&
			(schemaVersion == q3NetworkArtifactSchemaVersion || schemaVersion == q3PreviousNetworkSchemaVersion) &&
			stringAttr(evidence.Attributes, "rbac_evidence_id") == input.Q3.RBACEvidenceID
	default:
		return false
	}
}

func decodePodFactsMatch(value any, expected PodSecurityFacts) bool {
	var persisted PodSecurityFacts
	if !decodeAttribute(value, &persisted) {
		return false
	}
	return samePodFacts(persisted, expected)
}

// validReferenceIncidents accepts only canonical, active Incidents with
// corroborated or confirmed assertions and directly linked authentic runtime
// evidence. Ordinary Runtime Events never become score drivers here.
func validReferenceIncidents(input Input) *q4incident.Analysis {
	analysis := input.Q4
	run := input.Run
	if analysis == nil || analysis.SchemaVersion != q4incident.SchemaVersion || analysis.AnalysisRunID != run.AnalysisRunID ||
		!stageFreshAndSucceeded(run, domain.StageQ4) ||
		!sameWorkload(analysis.WorkloadRef, run.WorkloadRef) || run.InputBasis == nil || !sameBasisIdentity(analysis.AnalysisBasis, *run.InputBasis) ||
		analysis.AnalysisAt.Before(run.StartedAt) || run.CompletedAt == nil || analysis.AnalysisAt.After(*run.CompletedAt) ||
		!analysis.AnalysisWindow.Start.Before(analysis.AnalysisWindow.End) || !analysis.AnalysisWindow.End.Equal(analysis.AnalysisAt) {
		return nil
	}

	coverageFiles := make(map[string]map[string]bool, len(analysis.SourceCoverage))
	for _, coverage := range analysis.SourceCoverage {
		files := make(map[string]bool, len(coverage.SourceFileSHA256))
		for _, hash := range coverage.SourceFileSHA256 {
			if validSHA256(hash) {
				files[hash] = coverage.AuthenticityVerified && coverage.WindowCovered
			}
		}
		coverageFiles[coverage.Source] = files
	}
	runtimeByID := make(map[string]domain.Evidence, len(input.RuntimeEvidence))
	for _, evidence := range input.RuntimeEvidence {
		runtimeByID[evidence.EvidenceID] = evidence
	}
	incidentIDs := make(map[string]int, len(analysis.Incidents))
	for _, record := range analysis.Incidents {
		incidentIDs[record.Incident.IncidentID]++
	}
	qualified := make([]q4incident.IncidentRecord, 0, len(analysis.Incidents))
	for _, record := range analysis.Incidents {
		incident := record.Incident
		if incidentIDs[incident.IncidentID] != 1 || incident.IncidentID == "" || incident.SchemaVersion != domain.SchemaVersion ||
			incident.AnalysisRunID != run.AnalysisRunID || !sameWorkload(incident.WorkloadRef, run.WorkloadRef) ||
			!incident.IncidentState.IsValid() || !runtimeIncidentActive(incident.IncidentState) ||
			!incident.RuntimeThreatSeverity.IsValid() || !incident.Confidence.IsValid() ||
			(record.AssertionLevel != domain.AssertionCorroborated && record.AssertionLevel != domain.AssertionConfirmed) ||
			incident.EndAt == nil || !inWindow(incident.StartAt, analysis.AnalysisWindow) || !inWindow(*incident.EndAt, analysis.AnalysisWindow) ||
			!containsObjectRef(run.OutputRefs, domain.RefTypeRuntimeIncident, incident.IncidentID) ||
			len(record.Timeline) == 0 || len(incident.EvidenceRefs) == 0 {
			continue
		}
		refs := make(map[string]bool, len(incident.EvidenceRefs))
		for _, ref := range incident.EvidenceRefs {
			refs[ref.EvidenceID] = true
		}
		seen := make(map[string]bool, len(record.Timeline))
		provenance := make(map[string]bool, len(record.Provenance))
		for _, item := range record.Provenance {
			if item.Authentic && validSHA256(item.SourceFileSHA256) {
				provenance[runtimeProvenanceKey(item.Source, item.SourceFileSHA256)] = true
			}
		}
		valid := true
		for _, event := range record.Timeline {
			evidence, ok := runtimeByID[event.EvidenceID]
			if !ok || event.EvidenceID == "" || event.Source != evidence.Source ||
				(evidence.Source != q4runtime.SourceFalco && evidence.Source != q4runtime.SourceTetragon) ||
				evidence.SchemaVersion != domain.SchemaVersion || !evidence.AssertionLevel.IsValid() || evidence.EvidenceType != "RUNTIME_EVENT" || evidence.AnalysisRunID != "" ||
				!sameWorkloadSubject(evidence.SubjectRef, run.WorkloadRef) || evidence.ObservedAt == nil || !evidence.ObservedAt.Equal(event.ObservedAt) ||
				!inWindow(event.ObservedAt, analysis.AnalysisWindow) || event.AttributionResolution != q4runtime.AssignmentResolved ||
				!containsObjectRef(run.OutputRefs, domain.RefTypeEvidence, event.EvidenceID) {
				valid = false
				break
			}
			hash := stringAttr(evidence.Attributes, "source_file_sha256")
			if !boolAttr(evidence.Attributes, "authenticity_verified") || !validSHA256(hash) ||
				!provenance[runtimeProvenanceKey(event.Source, hash)] || !coverageFiles[event.Source][hash] {
				valid = false
				break
			}
			seen[event.EvidenceID] = true
		}
		if !valid || !sameSet(refs, seen) {
			continue
		}
		qualified = append(qualified, record)
	}
	if len(qualified) == 0 {
		return nil
	}
	copy := *analysis
	copy.Incidents = qualified
	return &copy
}

func stageFreshAndSucceeded(run domain.AnalysisRun, stage domain.FindingStage) bool {
	for _, status := range run.StageStatuses {
		if status.Stage == stage {
			return status.Status == domain.StageStatusSucceeded && status.Freshness == domain.FreshnessFresh
		}
	}
	return false
}
