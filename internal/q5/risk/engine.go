// Package risk implements the approved deterministic Q5 risk calibration.
// It consumes only canonical records and minimized stage summaries.
package risk

import (
	"errors"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q1module "github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
)

const (
	EngineVersion      = "0.1.0"
	PolicyVersion      = "risk-policy-v1"
	CalibrationVersion = "heuristic-v1.0.0"
	Q1MaxAge           = q1module.DefaultVulnerabilityFreshnessMaxAge
	maxAmplification   = 20
)

var ErrInvalidDecisionMetadata = errors.New("q5: decision ID and creation time are required")

type StageSummary struct {
	Stage            string                `json:"stage"`
	Status           domain.StageStatus    `json:"status"`
	Freshness        domain.FreshnessState `json:"freshness"`
	CompleteCoverage bool                  `json:"complete_coverage"`
	EvidenceCount    int                   `json:"evidence_count"`
	FindingCount     int                   `json:"finding_count"`
	IncidentCount    int                   `json:"incident_count,omitempty"`
}

type GateBlocker struct {
	Code   string `json:"code"`
	Stage  string `json:"stage,omitempty"`
	Detail string `json:"detail"`
}

// Assessment is a non-authoritative read model when Decision is nil. Blockers
// never carry an estimated score or a fabricated RiskLevel.
type Assessment struct {
	Authoritative          bool                 `json:"authoritative"`
	RiskDecisionID         string               `json:"risk_decision_id,omitempty"`
	ReferenceScore         *ReferenceScore      `json:"reference_score,omitempty"`
	Blockers               []GateBlocker        `json:"blockers"`
	StageSummaries         []StageSummary       `json:"stage_summaries"`
	RefreshRecommendations []string             `json:"refresh_recommendations"`
	Decision               *domain.RiskDecision `json:"-"`
}

type DecisionMetadata struct {
	RiskDecisionID string
	CreatedAt      time.Time
}

type Q1Image struct {
	Digest           string
	RuntimeConfirmed bool
	ScanStatus       string
	SignatureStatus  string
}

type Q1Context struct {
	ScanStatus       string
	CompleteCoverage bool
	Images           []Q1Image
	Artifact         []byte
}

type PodSecurityFacts struct {
	ServiceAccountName           string   `json:"service_account_name"`
	AutomountServiceAccountToken *bool    `json:"automount_service_account_token,omitempty"`
	PrivilegedContainers         []string `json:"privileged_containers"`
}

type Q2Context struct {
	ScannerStatus    string
	CompleteCoverage bool
	PodSecurity      PodSecurityFacts
}

type Permission struct {
	APIGroups       []string `json:"api_groups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	Verbs           []string `json:"verbs,omitempty"`
	ResourceNames   []string `json:"resource_names,omitempty"`
	NonResourceURLs []string `json:"non_resource_urls,omitempty"`
	BindingKind     string   `json:"binding_kind"`
	Binding         string   `json:"binding"`
	Role            string   `json:"role"`
	Namespace       string   `json:"namespace,omitempty"`
}

type NetworkService struct {
	ServiceName   string
	ExposureClass string
	EndpointCount int
	IngressState  string
}

type Q3Context struct {
	CompleteCoverage        bool
	RBACCompleteCoverage    bool
	NetworkCompleteCoverage bool
	RBACEvidenceID          string
	NetworkEvidenceID       string
	ServiceAccountName      string
	ServiceAccountNamespace string
	ServiceAccountAutomount *bool
	Permissions             []Permission
	Services                []NetworkService
}

type Input struct {
	Run               domain.AnalysisRun
	Q1                Q1Context
	Q2                Q2Context
	Q3                Q3Context
	Q4                *q4incident.Analysis
	Evidence          []domain.Evidence // Q1-Q3 Evidence from this run only.
	Findings          []domain.Finding  // Q1-Q3 canonical Findings from this run.
	RuntimeEvidence   []domain.Evidence // Event Evidence explicitly linked by Q4.
	PreparationErrors []string
}

type Engine struct{}

func NewEngine() Engine { return Engine{} }

func (Engine) Evaluate(input Input, metadata DecisionMetadata) (Assessment, error) {
	if metadata.RiskDecisionID == "" || metadata.CreatedAt.IsZero() {
		return Assessment{}, ErrInvalidDecisionMetadata
	}
	assessment := Assessment{
		Blockers:               []GateBlocker{},
		StageSummaries:         stageSummaries(input),
		RefreshRecommendations: []string{},
	}
	add := func(code, stage, detail string) {
		assessment.Blockers = append(assessment.Blockers, GateBlocker{Code: code, Stage: stage, Detail: detail})
	}
	validateRun(input, add)
	for _, code := range input.PreparationErrors {
		if code != "" {
			add(code, "Q4", "Q5 无法读取本次 Q4 明确引用的 Runtime Evidence。")
		}
	}
	evidenceByID := validateEvidence(input, add)
	validateQ1(input, evidenceByID, add)
	validateQ2(input, evidenceByID, add)
	validateQ3(input, evidenceByID, add)
	validateQ4(input, add)
	validateFindings(input, evidenceByID, add)
	assessment.Blockers = uniqueBlockers(assessment.Blockers)
	if len(assessment.Blockers) != 0 {
		assessment.ReferenceScore = referenceScore(input)
		assessment.RefreshRecommendations = refreshRecommendations(assessment.Blockers)
		sortStageSummaries(assessment.StageSummaries)
		return assessment, nil
	}

	drivers, exclusions := currentDrivers(input)
	stageRisks := makeStageRisks(drivers, exclusions, input.Findings)
	postureScore := max(stageScore(stageRisks, domain.StageQ1), stageScore(stageRisks, domain.StageQ2), stageScore(stageRisks, domain.StageQ3))
	runtimeScore := stageScore(stageRisks, domain.StageQ4)
	base := max(postureScore, runtimeScore)
	amplifications := applyAmplifications(input, drivers, base)
	bonus := 0
	for _, item := range amplifications {
		bonus += amplificationBonus(item.RuleID)
	}
	if bonus > maxAmplification {
		bonus = maxAmplification
	}
	priority := min(100, base+bonus)
	level := levelForScore(priority)
	keyRefs := driverRefsForScore(drivers, base)
	decision := domain.RiskDecision{
		SchemaVersion: domain.SchemaVersion, RiskDecisionID: metadata.RiskDecisionID,
		WorkloadRef: input.Run.WorkloadRef, StageRisks: stageRisks,
		PostureRisk: levelForScore(postureScore), RuntimeThreat: levelForScore(runtimeScore),
		UnifiedRiskLevel: level, PriorityScore: priority,
		Confidence: confidenceForDecision(drivers, base), KeyDriverRefs: keyRefs,
		AmplificationResults: amplifications, ExcludedFromCurrentRiskRefs: exclusions,
		DecisionState: decisionStateFor(level, len(drivers) == 0),
		EngineVersion: EngineVersion, PolicyVersion: PolicyVersion, CalibrationVersion: CalibrationVersion,
		CreatedAt: metadata.CreatedAt.UTC(), AnalysisRunID: input.Run.AnalysisRunID,
	}
	assessment.Authoritative = true
	assessment.RiskDecisionID = decision.RiskDecisionID
	assessment.Decision = &decision
	sortStageSummaries(assessment.StageSummaries)
	return assessment, nil
}

func stageSummaries(input Input) []StageSummary {
	findingCounts := map[domain.FindingStage]int{}
	for _, finding := range input.Findings {
		findingCounts[finding.Stage]++
	}
	evidenceCounts := map[domain.FindingStage]int{}
	for _, evidence := range input.Evidence {
		switch evidence.Source {
		case "TRIVY":
			evidenceCounts[domain.StageQ1]++
		case "KUBEGUARD":
			evidenceCounts[domain.StageQ2]++
		case "RBAC_ANALYZER", "NETWORK_ANALYZER":
			evidenceCounts[domain.StageQ3]++
		}
	}
	for _, evidence := range input.RuntimeEvidence {
		if evidence.Source == q4runtime.SourceFalco || evidence.Source == q4runtime.SourceTetragon {
			evidenceCounts[domain.StageQ4]++
		}
	}
	coverage := map[domain.FindingStage]bool{
		domain.StageQ1: input.Q1.CompleteCoverage,
		domain.StageQ2: input.Q2.CompleteCoverage,
		domain.StageQ3: input.Q3.CompleteCoverage,
		domain.StageQ4: input.Q4 != nil && input.Q4.CompleteCoverage,
	}
	out := make([]StageSummary, 0, 4)
	for _, stage := range []domain.FindingStage{domain.StageQ1, domain.StageQ2, domain.StageQ3, domain.StageQ4} {
		status, freshness := domain.StageStatusSkipped, domain.FreshnessUnknown
		for _, runStage := range input.Run.StageStatuses {
			if runStage.Stage == stage {
				status, freshness = runStage.Status, runStage.Freshness
				break
			}
		}
		incidentCount := 0
		if stage == domain.StageQ4 && input.Q4 != nil {
			incidentCount = len(input.Q4.Incidents)
		}
		out = append(out, StageSummary{Stage: string(stage), Status: status, Freshness: freshness,
			CompleteCoverage: coverage[stage], EvidenceCount: evidenceCounts[stage], FindingCount: findingCounts[stage], IncidentCount: incidentCount})
	}
	return out
}
