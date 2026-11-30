package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
)

var (
	secretAssignment = regexp.MustCompile(`(?i)((?:api[_-]?key|authorization|credential|client[_-]?secret|access[_-]?key|secret[_-]?key|token|access[_-]?token|refresh[_-]?token|password|passwd|secret|private[_-]?key)\s*[:=]\s*)[^\s,;]+`)
	bearerValue      = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	jwtValue         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	openAIKey        = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`)
	knownCloudKey    = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	// Environment variable names can be sensitive even when the value is not
	// present. Limit this to conventional all-caps names containing an explicit
	// credential marker; ordinary prose such as "secret" is left intact.
	sensitiveEnvName      = regexp.MustCompile(`(?i)\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:API[_-]?KEY|ACCESS[_-]?(?:KEY|TOKEN)|AUTH(?:ORIZATION)?|BEARER|TOKEN|PASSWORD|PASSWD|SECRET|PRIVATE[_-]?KEY|KUBECONFIG)(?:_[A-Z0-9]+)*\b|\bKUBECONFIG\b`)
	absoluteLocalPath     = regexp.MustCompile(`(?i)\b[A-Z]:\\[^\s"'<>|]+|/(?:home|Users|private|secrets|etc|var)/[^\s"'<>|]+`)
	pemBlock              = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
	contextConfirmedWords = regexp.MustCompile(`(?i)\b(?:compromised|breached|exfiltrated|confirmed)\b|(?:已|已经)?(?:证实|确认)(?:入侵|攻陷|读取|窃取|成功)?|已(?:经)?(?:入侵|攻陷|读取|窃取)`)
	contextObservedWords  = regexp.MustCompile(`(?i)\b(?:observed|witnessed|captured)\b|观察到|已观测|捕获到`)
	lowRiskWords          = regexp.MustCompile(`(?i)\b(?:risk is low|low risk|risk level\s*[:=]?\s*low)\b|低风险|风险(?:等级)?(?:为|是|：|:)?低`)
	safeConclusionWords   = regexp.MustCompile(`(?i)\b(?:safe|no risk|no security issues)\b|安全结论|判定为安全|(?:未发现|没有|暂无|不存在)(?:任何)?(?:风险|安全问题)|无风险`)
)

type workloadView = WorkloadIdentity

type basisView struct {
	WorkloadUID     string `json:"workload_uid"`
	Generation      int64  `json:"generation"`
	ResourceVersion string `json:"resource_version"`
	CollectedAt     string `json:"collected_at"`
}

type stageView struct {
	Stage     string `json:"stage"`
	State     string `json:"state"`
	Freshness string `json:"freshness,omitempty"`
	Note      string `json:"note,omitempty"`
}

type runView struct {
	AnalysisRunID string      `json:"analysis_run_id"`
	Status        string      `json:"status"`
	StartedAt     string      `json:"started_at"`
	CompletedAt   string      `json:"completed_at,omitempty"`
	Stages        []stageView `json:"stages"`
}

type q1FindingView struct {
	FindingID        string `json:"finding_id"`
	EvidenceID       string `json:"evidence_id"`
	CVE              string `json:"cve"`
	Severity         string `json:"severity"`
	Package          string `json:"package"`
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version,omitempty"`
	Title            string `json:"title,omitempty"`
}

type q1ImageView struct {
	Digest           string `json:"digest,omitempty"`
	RuntimeConfirmed bool   `json:"runtime_confirmed"`
	ScanStatus       string `json:"scan_status"`
	SignatureStatus  string `json:"signature_status"`
	SignatureReason  string `json:"signature_reason,omitempty"`
}

type q1View struct {
	ScanStatus           string          `json:"scan_status"`
	ScannerVersion       string          `json:"scanner_version,omitempty"`
	DatabaseVersion      string          `json:"database_version,omitempty"`
	CompleteCoverage     bool            `json:"complete_coverage"`
	TotalImageCount      int             `json:"total_image_count"`
	TotalFindingCount    int             `json:"total_finding_count"`
	SeverityCounts       map[string]int  `json:"severity_counts"`
	UnknownSeverityCount int             `json:"unknown_severity_count"`
	EvidenceID           string          `json:"evidence_id,omitempty"`
	Diagnostics          []string        `json:"diagnostics,omitempty"`
	Images               []q1ImageView   `json:"images,omitempty"`
	Findings             []q1FindingView `json:"findings,omitempty"`
}

type q2FindingView struct {
	FindingID  string `json:"finding_id"`
	EvidenceID string `json:"evidence_id"`
	RuleID     string `json:"rule_id"`
	Severity   string `json:"severity"`
	Message    string `json:"message"`
	Reason     string `json:"reason,omitempty"`
	Suggestion string `json:"suggestion,omitempty"`
	Resource   string `json:"resource"`
	Namespace  string `json:"namespace,omitempty"`
	Container  string `json:"container,omitempty"`
}

type q2View struct {
	ScannerStatus        string          `json:"scanner_status"`
	ScannerVersion       string          `json:"scanner_version,omitempty"`
	CompleteCoverage     bool            `json:"complete_coverage"`
	FindingCount         int64           `json:"finding_count"`
	SeverityCounts       map[string]int  `json:"severity_counts"`
	SkippedResourceCount int64           `json:"skipped_resource_count"`
	EvidenceID           string          `json:"evidence_id,omitempty"`
	Findings             []q2FindingView `json:"findings,omitempty"`
	Diagnostics          []string        `json:"diagnostics,omitempty"`
}

type q3FindingView struct {
	FindingID      string          `json:"finding_id"`
	EvidenceID     string          `json:"evidence_id"`
	RuleID         string          `json:"rule_id"`
	Severity       string          `json:"severity"`
	Title          string          `json:"title"`
	Message        string          `json:"message"`
	AssertionLevel string          `json:"assertion_level"`
	Permission     *permissionView `json:"permission,omitempty"`
	ServiceName    string          `json:"service_name,omitempty"`
}

type permissionView struct {
	APIGroups     []string `json:"api_groups,omitempty"`
	Resources     []string `json:"resources,omitempty"`
	Verbs         []string `json:"verbs,omitempty"`
	ResourceNames []string `json:"resource_names,omitempty"`
	BindingKind   string   `json:"binding_kind"`
	Binding       string   `json:"binding"`
	Role          string   `json:"role"`
	Namespace     string   `json:"namespace,omitempty"`
}

type pathView struct {
	PathID         string   `json:"path_id"`
	AssertionLevel string   `json:"assertion_level"`
	Reachability   string   `json:"reachability"`
	SensitiveRule  string   `json:"sensitive_rule"`
	Unverified     []string `json:"unverified,omitempty"`
	EvidenceIDs    []string `json:"evidence_ids,omitempty"`
}

type networkPortView struct {
	ServicePort        int32  `json:"service_port"`
	ServicePortName    string `json:"service_port_name,omitempty"`
	Protocol           string `json:"protocol"`
	TargetPort         int32  `json:"target_port,omitempty"`
	EndpointPort       int32  `json:"endpoint_port,omitempty"`
	EndpointSliceCount int    `json:"endpoint_slice_count"`
	Diagnostic         string `json:"diagnostic,omitempty"`
}

type serviceView struct {
	ServiceName             string            `json:"service_name"`
	Namespace               string            `json:"namespace"`
	Type                    string            `json:"type"`
	ExposureClass           string            `json:"exposure_class"`
	ExternalAddressSet      bool              `json:"external_address_set"`
	SelectorMatchesTemplate bool              `json:"selector_matches_template"`
	EndpointCount           int               `json:"endpoint_count"`
	EndpointSlices          []string          `json:"endpoint_slices"`
	IngressState            string            `json:"ingress_policy_state"`
	IngressReasons          []string          `json:"ingress_reasons"`
	Ports                   []networkPortView `json:"ports"`
}

type networkView struct {
	CompleteCoverage  bool            `json:"complete_coverage"`
	TotalServiceCount int             `json:"total_service_count"`
	TotalPathCount    int             `json:"total_potential_path_count"`
	TotalFindingCount int             `json:"total_finding_count"`
	SeverityCounts    map[string]int  `json:"severity_counts"`
	EvidenceID        string          `json:"evidence_id,omitempty"`
	HubbleObserved    bool            `json:"hubble_observed"`
	CiliumPolicyCount int             `json:"cilium_policy_count"`
	Diagnostics       []string        `json:"diagnostics,omitempty"`
	Services          []serviceView   `json:"services,omitempty"`
	PotentialPaths    []pathView      `json:"potential_paths,omitempty"`
	Findings          []q3FindingView `json:"findings,omitempty"`
}

type q3View struct {
	CompleteCoverage         bool             `json:"complete_coverage"`
	RBACCompleteCoverage     bool             `json:"rbac_complete_coverage"`
	ServiceAccount           string           `json:"service_account"`
	EffectivePermissionCount int              `json:"effective_permission_count"`
	TotalFindingCount        int              `json:"total_finding_count"`
	SeverityCounts           map[string]int   `json:"severity_counts"`
	EvidenceID               string           `json:"evidence_id,omitempty"`
	Diagnostics              []string         `json:"diagnostics,omitempty"`
	Permissions              []permissionView `json:"effective_permissions,omitempty"`
	Findings                 []q3FindingView  `json:"findings,omitempty"`
	Network                  *networkView     `json:"network,omitempty"`
}

type runtimeSourceView struct {
	Source               string   `json:"source"`
	EventCount           int      `json:"event_count"`
	UnresolvedEventCount int      `json:"unresolved_event_count"`
	WindowCovered        bool     `json:"window_covered"`
	AuthenticityVerified bool     `json:"authenticity_verified"`
	Complete             bool     `json:"complete"`
	ProvenanceKinds      []string `json:"provenance_kinds,omitempty"`
	Diagnostics          []string `json:"diagnostics,omitempty"`
}

type timelineView struct {
	Source                 string   `json:"source"`
	EventKey               string   `json:"event_key"`
	EventType              string   `json:"event_type"`
	ObservedAt             string   `json:"observed_at"`
	AttributionResolution  string   `json:"attribution_resolution,omitempty"`
	AttributionDiagnostics []string `json:"attribution_diagnostics,omitempty"`
	RuleName               string   `json:"rule_name,omitempty"`
	Priority               string   `json:"priority,omitempty"`
	ProcessName            string   `json:"process_name,omitempty"`
	EvidenceID             string   `json:"evidence_id"`
}

type incidentView struct {
	IncidentID              string              `json:"incident_id"`
	AssertionLevel          string              `json:"assertion_level"`
	TotalTimelineCount      int                 `json:"total_timeline_count"`
	PodUID                  string              `json:"pod_uid,omitempty"`
	WorkloadVersionRelation string              `json:"workload_version_relation"`
	SourceCoverage          []runtimeSourceView `json:"source_coverage,omitempty"`
	Timeline                []timelineView      `json:"timeline,omitempty"`
	ProvenanceVerified      bool                `json:"provenance_verified"`
	Diagnostics             []string            `json:"diagnostics,omitempty"`
}

type q4View struct {
	CompleteCoverage    bool                `json:"complete_coverage"`
	TotalIncidentCount  int                 `json:"total_incident_count"`
	TotalSourceCount    int                 `json:"total_source_count"`
	AnalysisWindowStart string              `json:"analysis_window_start"`
	AnalysisWindowEnd   string              `json:"analysis_window_end"`
	Diagnostics         []string            `json:"diagnostics,omitempty"`
	SourceCoverage      []runtimeSourceView `json:"source_coverage,omitempty"`
	Incidents           []incidentView      `json:"incidents,omitempty"`
}

type q5View struct {
	Evaluated        bool                `json:"evaluated"`
	Authoritative    bool                `json:"authoritative"`
	RiskDecisionID   string              `json:"risk_decision_id,omitempty"`
	UnifiedRiskLevel string              `json:"unified_risk_level,omitempty"`
	DecisionState    string              `json:"decision_state,omitempty"`
	Confidence       string              `json:"confidence,omitempty"`
	ReferenceScore   *referenceScoreView `json:"reference_score,omitempty"`
	Blockers         []string            `json:"gate_blockers,omitempty"`
	StageSummaries   []stageRiskView     `json:"stage_summaries,omitempty"`
}

// referenceScoreView is a backend-computed hint, never an authoritative decision.
type referenceScoreView struct {
	AlgorithmVersion      string             `json:"algorithm_version"`
	Score                 int                `json:"score"`
	RiskLevel             string             `json:"risk_level"`
	Confidence            string             `json:"confidence"`
	QualifyingDriverCount int                `json:"qualifying_driver_count"`
	DriverRefs            []domain.ObjectRef `json:"driver_refs"`
	Stages                []string           `json:"stages"`
}

type stageRiskView struct {
	Stage            string `json:"stage"`
	Status           string `json:"status"`
	Freshness        string `json:"freshness"`
	CompleteCoverage bool   `json:"complete_coverage"`
	FindingCount     int    `json:"finding_count"`
	IncidentCount    int    `json:"incident_count,omitempty"`
}

type safeSnapshot struct {
	Run             runView           `json:"run"`
	Workload        workloadView      `json:"workload"`
	Basis           basisView         `json:"basis"`
	SourceHealth    map[string]string `json:"source_health"`
	Q1              *q1View           `json:"q1,omitempty"`
	Q2              *q2View           `json:"q2,omitempty"`
	Q3              *q3View           `json:"q3,omitempty"`
	Q4              *q4View           `json:"q4,omitempty"`
	Q5              *q5View           `json:"q5,omitempty"`
	citations       map[string]citationFact
	citationAliases map[string]string
	trustedFacts    []Claim
	outputRefs      map[string]struct{}
}

type toolScope struct {
	CapturedAt   string            `json:"captured_at"`
	SourceHealth map[string]string `json:"source_health"`
}

type citationFact struct {
	Kind      string
	Level     string
	Authentic bool
	Exposed   bool
	Stage     string
	Supports  []string
}

type citationCatalogEntry struct {
	Kind      string   `json:"kind"`
	ID        string   `json:"id"`
	Stage     string   `json:"stage,omitempty"`
	Level     string   `json:"level"`
	Authentic bool     `json:"authentic"`
	Supports  []string `json:"supports"`
}

func citationKey(kind, id string) string { return kind + "\x00" + id }
func hasCitation(c []Citation, kind, id string) bool {
	for _, x := range c {
		if x.Kind == kind && x.ID == id {
			return true
		}
	}
	return false
}

func buildSnapshot(run domain.AnalysisRun, profile analysis.ProfileSkeleton) (safeSnapshot, error) {
	if run.AnalysisRunID == "" || run.AnalysisRunID != profile.AnalysisRunID || run.InputBasis == nil || profile.AnalysisBasis == nil || !run.Status.IsTerminal() {
		return safeSnapshot{}, errors.New("agent: run identity or basis is unavailable")
	}
	basis := *run.InputBasis
	if run.WorkloadRef.Cluster == "" || run.WorkloadRef.Namespace == "" || run.WorkloadRef.Kind == "" || run.WorkloadRef.Name == "" ||
		run.WorkloadRef.UID == "" || basis.WorkloadUID == "" || run.WorkloadRef.UID != basis.WorkloadUID || basis.CollectedAt.IsZero() ||
		basis.WorkloadResourceVersion == "" || profile.AnalysisBasis.WorkloadUID != basis.WorkloadUID ||
		profile.AnalysisBasis.WorkloadGeneration != basis.WorkloadGeneration ||
		profile.AnalysisBasis.WorkloadResourceVersion != basis.WorkloadResourceVersion ||
		!reflect.DeepEqual(*profile.AnalysisBasis, basis) ||
		!sameWorkloadIdentity(run.WorkloadRef, profile.Profile.WorkloadRef) || profile.Profile.WorkloadRef.UID != run.WorkloadRef.UID || profile.RunStatus != run.Status {
		return safeSnapshot{}, errors.New("agent: workload identity or analysis basis mismatch")
	}
	if profile.Q1Scan != nil && (profile.Q1Scan.AnalysisRunID != run.AnalysisRunID || profile.Q1Scan.WorkloadUID != run.WorkloadRef.UID ||
		profile.Q1Scan.WorkloadGeneration != basis.WorkloadGeneration || profile.Q1Scan.WorkloadResourceVersion != basis.WorkloadResourceVersion) {
		return safeSnapshot{}, errors.New("agent: stage result identity mismatch")
	}
	if profile.Q2Scan != nil && (profile.Q2Scan.AnalysisRunID != run.AnalysisRunID || profile.Q2Scan.WorkloadUID != run.WorkloadRef.UID ||
		profile.Q2Scan.WorkloadGeneration != basis.WorkloadGeneration || profile.Q2Scan.WorkloadResourceVersion != basis.WorkloadResourceVersion) {
		return safeSnapshot{}, errors.New("agent: stage result identity mismatch")
	}
	if profile.Q3Scan != nil && (profile.Q3Scan.AnalysisRunID != run.AnalysisRunID || profile.Q3Scan.WorkloadUID != run.WorkloadRef.UID ||
		profile.Q3Scan.WorkloadGeneration != basis.WorkloadGeneration || profile.Q3Scan.WorkloadResourceVersion != basis.WorkloadResourceVersion) {
		return safeSnapshot{}, errors.New("agent: stage result identity mismatch")
	}
	if profile.Q1Scan != nil {
		for _, image := range profile.Q1Scan.Images {
			if image.Digest != "" && !containsString(basis.ImageDigests, image.Digest) {
				return safeSnapshot{}, errors.New("agent: image identity is outside the AnalysisBasis")
			}
		}
		for _, finding := range profile.Q1Scan.Findings {
			if finding.ImageDigest != "" && !containsString(basis.ImageDigests, finding.ImageDigest) {
				return safeSnapshot{}, errors.New("agent: image finding is outside the AnalysisBasis")
			}
		}
	}
	if q4 := profile.Q4Scan; q4 != nil {
		if q4.AnalysisRunID != run.AnalysisRunID ||
			!sameWorkloadIdentity(q4.WorkloadRef, run.WorkloadRef) || q4.WorkloadRef.UID != run.WorkloadRef.UID ||
			!sameBasis(q4.AnalysisBasis, basis) {
			return safeSnapshot{}, errors.New("agent: runtime result identity mismatch")
		}
		if err := validateQ4References(run, *q4); err != nil {
			return safeSnapshot{}, err
		}
	}
	if q5 := profile.Q5Risk; q5 != nil {
		if (q5.Authoritative && q5.Decision == nil) || (q5.Decision == nil && q5.RiskDecisionID != "") {
			return safeSnapshot{}, errors.New("agent: risk decision identity mismatch")
		}
		if q5.Decision != nil && (!q5.Authoritative || q5.RiskDecisionID != q5.Decision.RiskDecisionID ||
			!run.Status.MayProduceRiskDecision() || q5.Decision.AnalysisRunID != run.AnalysisRunID ||
			!sameWorkloadIdentity(q5.Decision.WorkloadRef, run.WorkloadRef) || q5.Decision.WorkloadRef.UID != run.WorkloadRef.UID ||
			!hasOutputRef(run, domain.RefTypeRiskDecision, q5.Decision.RiskDecisionID)) {
			return safeSnapshot{}, errors.New("agent: risk decision identity mismatch")
		}
		if ref := q5.ReferenceScore; ref != nil && !q5.Authoritative && q5.Evaluated &&
			(run.Status == domain.RunStatusPartial || run.Status == domain.RunStatusSucceeded) {
			for _, driver := range ref.DriverRefs {
				if (driver.Type != domain.RefTypeFinding && driver.Type != domain.RefTypeRuntimeIncident) || driver.ID == "" || !hasOutputRef(run, driver.Type, driver.ID) {
					return safeSnapshot{}, errors.New("agent: reference score driver is outside the AnalysisRun")
				}
			}
		}
	}

	s := safeSnapshot{
		Run:          runView{AnalysisRunID: run.AnalysisRunID, Status: string(run.Status), StartedAt: run.StartedAt.UTC().Format("2006-01-02T15:04:05Z07:00"), Stages: []stageView{}},
		Workload:     workloadView{Cluster: safeText(run.WorkloadRef.Cluster, 120), Namespace: safeText(run.WorkloadRef.Namespace, 120), Kind: safeText(run.WorkloadRef.Kind, 60), Name: safeText(run.WorkloadRef.Name, 120), UID: run.WorkloadRef.UID},
		Basis:        basisView{WorkloadUID: basis.WorkloadUID, Generation: basis.WorkloadGeneration, ResourceVersion: basis.WorkloadResourceVersion, CollectedAt: basis.CollectedAt.UTC().Format("2006-01-02T15:04:05Z07:00")},
		SourceHealth: projectSourceHealth(profile.SourceHealth),
		citations:    map[string]citationFact{}, citationAliases: map[string]string{}, outputRefs: map[string]struct{}{},
	}
	for _, ref := range run.OutputRefs {
		s.outputRefs[string(ref.Type)+"\x00"+ref.ID] = struct{}{}
	}
	s.citations[citationKey("ANALYSIS_RUN", run.AnalysisRunID)] = citationFact{Kind: "ANALYSIS_RUN", Level: "POTENTIAL", Exposed: true, Supports: []string{"POTENTIAL", "DERIVED"}}
	if run.CompletedAt != nil {
		s.Run.CompletedAt = run.CompletedAt.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	for _, stage := range profile.StageAnalysis {
		view := stageView{Stage: stage.Stage, State: string(stage.State), Note: safeText(stage.Note, 240)}
		for _, status := range run.StageStatuses {
			if string(status.Stage) == stage.Stage {
				view.Freshness = string(status.Freshness)
				if view.Note == "" {
					view.Note = safeText(status.Error, 240)
				}
				break
			}
		}
		s.Run.Stages = append(s.Run.Stages, view)
	}
	if profile.Q1Scan != nil {
		s.Q1 = projectQ1(profile.Q1Scan, &s)
	}
	if profile.Q2Scan != nil {
		s.Q2 = projectQ2(profile.Q2Scan, &s)
	}
	if profile.Q3Scan != nil {
		s.Q3 = projectQ3(profile.Q3Scan, &s)
	}
	if profile.Q4Scan != nil {
		s.Q4 = projectQ4(profile.Q4Scan, &s)
	}
	if profile.Q5Risk != nil {
		s.Q5 = projectQ5(profile.Q5Risk)
		if run.Status != domain.RunStatusPartial && run.Status != domain.RunStatusSucceeded {
			s.Q5.ReferenceScore = nil
		}
	}
	for _, ref := range run.OutputRefs {
		kind := string(ref.Type)
		if kind == string(domain.RefTypeFinding) || kind == string(domain.RefTypeEvidence) || kind == string(domain.RefTypeRuntimeIncident) || kind == string(domain.RefTypeAttackPath) {
			ck := kind
			if kind == string(domain.RefTypeRuntimeIncident) {
				ck = "INCIDENT"
			}
			if kind == string(domain.RefTypeAttackPath) {
				ck = "PATH"
			}
			if _, ok := s.citations[citationKey(ck, ref.ID)]; !ok {
				s.citations[citationKey(ck, ref.ID)] = citationFact{Kind: ck, Level: "POTENTIAL", Exposed: true, Supports: []string{"POTENTIAL"}}
			}
		}
	}
	for key, fact := range s.citations {
		if strings.Contains(key, "\x00") && fact.Kind != "ANALYSIS_RUN" && fact.Exposed {
			parts := strings.SplitN(key, "\x00", 2)
			if len(parts) == 2 {
				if fact.Kind == "FINDING" || fact.Kind == "INCIDENT" || fact.Kind == "PATH" {
					text := "A " + strings.ToLower(fact.Kind) + " is recorded in the authorized analysis snapshot."
					if fact.Level == "DERIVED" {
						text = "Static analysis derived a security fact for this workload."
					}
					if fact.Level == "OBSERVED" || fact.Level == "CORROBORATED" || fact.Level == "CONFIRMED" {
						text = "A trusted runtime observation is recorded for this workload."
					}
					s.trustedFacts = append(s.trustedFacts, Claim{Text: text, AssertionLevel: fact.Level, Citations: []Citation{{Kind: parts[0], ID: parts[1]}}})
				}
			}
		}
	}
	sort.Slice(s.trustedFacts, func(i, j int) bool {
		return s.trustedFacts[i].Citations[0].Kind+"\x00"+s.trustedFacts[i].Citations[0].ID < s.trustedFacts[j].Citations[0].Kind+"\x00"+s.trustedFacts[j].Citations[0].ID
	})
	return s, nil
}

func sameWorkloadIdentity(a, b domain.WorkloadRef) bool {
	return a.Cluster == b.Cluster && a.Namespace == b.Namespace && a.Kind == b.Kind && a.Name == b.Name
}

func sameBasis(a, b domain.AnalysisBasis) bool {
	return a.WorkloadUID == b.WorkloadUID && a.WorkloadGeneration == b.WorkloadGeneration &&
		a.WorkloadResourceVersion == b.WorkloadResourceVersion && a.CollectedAt.Equal(b.CollectedAt)
}

// validateQ4References prevents a profile containing a cross-run or
// cross-workload incident from expanding the Agent's citation scope. Each
// incident's EvidenceRefs must be exactly the set represented by its timeline.
func validateQ4References(run domain.AnalysisRun, result q4incident.Analysis) error {
	seenIncidents := make(map[string]struct{}, len(result.Incidents))
	for _, record := range result.Incidents {
		incident := record.Incident
		if !strings.HasPrefix(incident.IncidentID, domain.PrefixIncident) || len(incident.IncidentID) > 128 || incident.AnalysisRunID != run.AnalysisRunID ||
			!sameWorkloadIdentity(incident.WorkloadRef, run.WorkloadRef) || incident.WorkloadRef.UID == "" || incident.WorkloadRef.UID != run.WorkloadRef.UID ||
			!hasOutputRef(run, domain.RefTypeRuntimeIncident, incident.IncidentID) {
			return errors.New("agent: runtime incident reference is outside the authorized run")
		}
		if _, exists := seenIncidents[incident.IncidentID]; exists {
			return errors.New("agent: duplicate runtime incident reference")
		}
		seenIncidents[incident.IncidentID] = struct{}{}
		if record.PodUID == "" || len(record.Timeline) == 0 || len(record.Provenance) == 0 {
			return errors.New("agent: runtime incident attribution is incomplete")
		}

		provenanceSources := make(map[string]struct{}, len(record.Provenance))
		for _, provenance := range record.Provenance {
			if provenance.Source != "" {
				provenanceSources[provenance.Source] = struct{}{}
			}
		}
		timelineEvidence := make(map[string]struct{}, len(record.Timeline))
		eventKeys := make(map[string]struct{}, len(record.Timeline))
		for _, entry := range record.Timeline {
			if !strings.HasPrefix(entry.EvidenceID, domain.PrefixEvidence) || len(entry.EvidenceID) > 128 || entry.Source == "" || len(entry.EventKey) != 64 || entry.ObservedAt.IsZero() ||
				!hasOutputRef(run, domain.RefTypeEvidence, entry.EvidenceID) {
				return errors.New("agent: runtime timeline evidence is outside the authorized run")
			}
			if _, err := hex.DecodeString(entry.EventKey); err != nil {
				return errors.New("agent: runtime timeline event key is invalid")
			}
			if _, ok := provenanceSources[entry.Source]; !ok {
				return errors.New("agent: runtime timeline source has no matching provenance")
			}
			eventKey := entry.Source + "\x00" + entry.EventKey
			if _, exists := eventKeys[eventKey]; exists {
				return errors.New("agent: duplicate runtime timeline event")
			}
			eventKeys[eventKey] = struct{}{}
			if _, exists := timelineEvidence[entry.EvidenceID]; exists {
				return errors.New("agent: duplicate runtime timeline evidence")
			}
			timelineEvidence[entry.EvidenceID] = struct{}{}
		}
		incidentEvidence := make(map[string]struct{}, len(incident.EvidenceRefs))
		for _, ref := range incident.EvidenceRefs {
			if !strings.HasPrefix(ref.EvidenceID, domain.PrefixEvidence) || len(ref.EvidenceID) > 128 || !hasOutputRef(run, domain.RefTypeEvidence, ref.EvidenceID) {
				return errors.New("agent: runtime incident evidence is outside the authorized run")
			}
			if _, exists := incidentEvidence[ref.EvidenceID]; exists {
				return errors.New("agent: duplicate runtime incident evidence reference")
			}
			incidentEvidence[ref.EvidenceID] = struct{}{}
		}
		if len(incidentEvidence) != len(timelineEvidence) {
			return errors.New("agent: runtime incident evidence does not match its timeline")
		}
		for evidenceID := range timelineEvidence {
			if _, ok := incidentEvidence[evidenceID]; !ok {
				return errors.New("agent: runtime incident evidence does not match its timeline")
			}
		}
	}
	return nil
}

func hasOutputRef(run domain.AnalysisRun, kind domain.ObjectRefType, id string) bool {
	for _, ref := range run.OutputRefs {
		if ref.Type == kind && ref.ID == id {
			return true
		}
	}
	return false
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func projectSourceHealth(sourceHealth map[string]domain.SourceHealthState) map[string]string {
	keys := make([]string, 0, len(sourceHealth))
	for key := range sourceHealth {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make(map[string]string, len(keys))
	for _, key := range keys {
		name := safeText(key, 80)
		if name == "" {
			continue
		}
		state := sourceHealth[key]
		if !state.IsValid() {
			state = domain.SourceHealthUnknown
		}
		out[name] = string(state)
	}
	return out
}

func (s safeSnapshot) toolScope() toolScope {
	return toolScope{CapturedAt: s.Basis.CollectedAt, SourceHealth: s.SourceHealth}
}

func (s safeSnapshot) stageSummary(name string) stageView {
	for _, stage := range s.Run.Stages {
		if stage.Stage == name {
			return stage
		}
	}
	return stageView{Stage: name, State: "NOT_ANALYZED", Freshness: string(domain.FreshnessUnknown)}
}

func projectQ1(in *analysis.Q1ScanProfile, s *safeSnapshot) *q1View {
	out := &q1View{ScanStatus: safeText(in.ScanStatus, 40), ScannerVersion: safeText(in.ScannerVersion, 80), DatabaseVersion: safeText(in.DatabaseVersion, 80), CompleteCoverage: in.CompleteCoverage, TotalImageCount: len(in.Images), TotalFindingCount: maxInt(in.VulnerabilityCount, len(in.Findings)), SeverityCounts: riskCountsQ1(in.Findings), UnknownSeverityCount: in.UnknownSeverityCount, EvidenceID: in.EvidenceID, Diagnostics: safeStrings(q1DiagnosticTexts(in.Diagnostics), 32, 240), Images: []q1ImageView{}, Findings: []q1FindingView{}}
	addEvidence(s, in.EvidenceID, "POTENTIAL", false)
	setCitationStage(s, "EVIDENCE", in.EvidenceID, "Q1")
	for _, image := range in.Images[:boundedLen(len(in.Images), 24)] {
		out.Images = append(out.Images, q1ImageView{Digest: safeText(image.Digest, 100), RuntimeConfirmed: image.RuntimeConfirmed, ScanStatus: safeText(image.ScanStatus, 40), SignatureStatus: safeText(image.SignatureStatus, 40), SignatureReason: safeText(image.SignatureReason, 160)})
	}
	for _, index := range topFindingIndexes(q1Severities(in.Findings), 100) {
		f := in.Findings[index]
		out.Findings = append(out.Findings, q1FindingView{FindingID: f.FindingID, EvidenceID: f.EvidenceID, CVE: safeText(f.CVE, 80), Severity: string(f.Severity), Package: safeText(f.Package, 160), InstalledVersion: safeText(f.InstalledVersion, 100), FixedVersion: safeText(f.FixedVersion, 100), Title: safeText(f.Title, 300)})
		addFinding(s, f.FindingID, "POTENTIAL")
		addEvidence(s, f.EvidenceID, "POTENTIAL", false)
		setCitationStage(s, "EVIDENCE", f.EvidenceID, "Q1")
	}
	return out
}

func riskCountsQ1(findings []analysis.Q1FindingProfile) map[string]int {
	counts := map[string]int{}
	for _, finding := range findings {
		counts[string(finding.Severity)]++
	}
	return counts
}

func riskCountsQ2(findings []analysis.Q2FindingProfile) map[string]int {
	counts := map[string]int{}
	for _, finding := range findings {
		counts[string(finding.Severity)]++
	}
	return counts
}

func riskCountsQ3(findings []analysis.Q3FindingProfile) map[string]int {
	counts := map[string]int{}
	for _, finding := range findings {
		counts[string(finding.Severity)]++
	}
	return counts
}

func riskCountsNetwork(findings []analysis.Q3NetworkFindingProfile) map[string]int {
	counts := map[string]int{}
	for _, finding := range findings {
		counts[string(finding.Severity)]++
	}
	return counts
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func q1Severities(findings []analysis.Q1FindingProfile) []domain.RiskLevel {
	levels := make([]domain.RiskLevel, len(findings))
	for index, finding := range findings {
		levels[index] = finding.Severity
	}
	return levels
}

func q2Severities(findings []analysis.Q2FindingProfile) []domain.RiskLevel {
	levels := make([]domain.RiskLevel, len(findings))
	for index, finding := range findings {
		levels[index] = finding.Severity
	}
	return levels
}

func q3Severities(findings []analysis.Q3FindingProfile) []domain.RiskLevel {
	levels := make([]domain.RiskLevel, len(findings))
	for index, finding := range findings {
		levels[index] = finding.Severity
	}
	return levels
}

func networkFindingSeverities(findings []analysis.Q3NetworkFindingProfile) []domain.RiskLevel {
	levels := make([]domain.RiskLevel, len(findings))
	for index, finding := range findings {
		levels[index] = finding.Severity
	}
	return levels
}

func topFindingIndexes(severities []domain.RiskLevel, limit int) []int {
	indexes := make([]int, len(severities))
	for index := range indexes {
		indexes[index] = index
	}
	sort.SliceStable(indexes, func(i, j int) bool {
		return riskSeverityRank(severities[indexes[i]]) > riskSeverityRank(severities[indexes[j]])
	})
	return indexes[:boundedLen(len(indexes), limit)]
}

func riskSeverityRank(level domain.RiskLevel) int {
	switch level {
	case domain.RiskLevelCritical:
		return 4
	case domain.RiskLevelHigh:
		return 3
	case domain.RiskLevelMedium:
		return 2
	case domain.RiskLevelLow:
		return 1
	default:
		return 0
	}
}

func projectQ2(in *analysis.Q2ScanProfile, s *safeSnapshot) *q2View {
	out := &q2View{ScannerStatus: safeText(in.ScannerStatus, 40), ScannerVersion: safeText(in.ScannerVersion, 80), CompleteCoverage: in.CompleteCoverage, FindingCount: in.FindingCount, SeverityCounts: riskCountsQ2(in.Findings), SkippedResourceCount: in.SkippedResourceCount, EvidenceID: in.EvidenceID, Diagnostics: safeStrings(q2DiagnosticTexts(in.Diagnostics), 32, 240), Findings: []q2FindingView{}}
	addEvidence(s, in.EvidenceID, "DERIVED", false)
	setCitationStage(s, "EVIDENCE", in.EvidenceID, "Q2")
	for _, index := range topFindingIndexes(q2Severities(in.Findings), 100) {
		f := in.Findings[index]
		container := ""
		if f.Container != nil {
			container = safeText(f.Container.Type+"/"+f.Container.Name, 160)
		}
		out.Findings = append(out.Findings, q2FindingView{FindingID: f.FindingID, EvidenceID: f.EvidenceID, RuleID: safeText(f.RuleID, 120), Severity: string(f.Severity), Message: safeText(f.Message, 800), Reason: safeText(f.Reason, 500), Suggestion: safeText(f.Suggestion, 500), Resource: safeText(f.ResourceKind+"/"+f.ResourceName, 200), Namespace: safeText(f.Namespace, 120), Container: container})
		addFinding(s, f.FindingID, "DERIVED")
		addRuleAlias(s, f.RuleID, f.FindingID)
		addEvidence(s, f.EvidenceID, "DERIVED", false)
		setCitationStage(s, "EVIDENCE", f.EvidenceID, "Q2")
	}
	return out
}

func projectQ3(in *analysis.Q3ScanProfile, s *safeSnapshot) *q3View {
	out := &q3View{CompleteCoverage: in.CompleteCoverage, RBACCompleteCoverage: in.RBACCompleteCoverage, ServiceAccount: safeText(in.ServiceAccountNamespace+"/"+in.ServiceAccountName, 200), EffectivePermissionCount: in.EffectivePermissionCount, TotalFindingCount: len(in.Findings), SeverityCounts: riskCountsQ3(in.Findings), EvidenceID: in.EvidenceID, Diagnostics: safeStrings(in.Diagnostics, 48, 240), Permissions: []permissionView{}, Findings: []q3FindingView{}}
	addEvidence(s, in.EvidenceID, "DERIVED", false)
	setCitationStage(s, "EVIDENCE", in.EvidenceID, "Q3")
	for _, p := range in.Permissions[:boundedLen(len(in.Permissions), 100)] {
		out.Permissions = append(out.Permissions, permissionView{APIGroups: safeStrings(p.APIGroups, 32, 120), Resources: safeStrings(p.Resources, 32, 120), Verbs: safeStrings(p.Verbs, 32, 80), ResourceNames: safeStrings(p.ResourceNames, 32, 120), BindingKind: safeText(p.BindingKind, 80), Binding: safeText(p.Binding, 160), Role: safeText(p.Role, 160), Namespace: safeText(p.Namespace, 120)})
	}
	for _, index := range topFindingIndexes(q3Severities(in.Findings), 100) {
		f := in.Findings[index]
		permission := &permissionView{APIGroups: safeStrings(f.Permission.APIGroups, 20, 100), Resources: safeStrings(f.Permission.Resources, 20, 100), Verbs: safeStrings(f.Permission.Verbs, 20, 80), ResourceNames: safeStrings(f.Permission.ResourceNames, 20, 120), BindingKind: safeText(f.Permission.BindingKind, 80), Binding: safeText(f.Permission.Binding, 160), Role: safeText(f.Permission.Role, 160), Namespace: safeText(f.Permission.Namespace, 120)}
		out.Findings = append(out.Findings, q3FindingView{FindingID: f.FindingID, EvidenceID: f.EvidenceID, RuleID: safeText(f.RuleID, 120), Severity: string(f.Severity), Title: safeText(f.Title, 300), Message: safeText(f.Message, 800), AssertionLevel: string(f.AssertionLevel), Permission: permission})
		addFinding(s, f.FindingID, string(f.AssertionLevel))
		addRuleAlias(s, f.RuleID, f.FindingID)
		addEvidence(s, f.EvidenceID, "DERIVED", false)
		setCitationStage(s, "EVIDENCE", f.EvidenceID, "Q3")
	}
	if in.Network != nil {
		n := in.Network
		view := &networkView{CompleteCoverage: n.CompleteCoverage, TotalServiceCount: len(n.Services), TotalPathCount: len(n.PotentialPaths), TotalFindingCount: len(in.NetworkFindings), SeverityCounts: riskCountsNetwork(in.NetworkFindings), EvidenceID: n.EvidenceID, HubbleObserved: n.HubbleObserved, CiliumPolicyCount: n.CiliumPolicyCount, Diagnostics: safeStrings(n.Diagnostics, 48, 240), Services: []serviceView{}, PotentialPaths: []pathView{}, Findings: []q3FindingView{}}
		for _, service := range n.Services[:boundedLen(len(n.Services), 100)] {
			serviceView := serviceView{ServiceName: safeText(service.ServiceName, 160), Namespace: safeText(service.Namespace, 120), Type: safeText(service.Type, 40), ExposureClass: safeText(service.ExposureClass, 60), ExternalAddressSet: service.ExternalAddressSet, SelectorMatchesTemplate: service.SelectorMatchesTemplate, EndpointCount: service.EndpointCount, EndpointSlices: safeStrings(service.EndpointSlices, 20, 160), IngressState: safeText(service.IngressState, 60), IngressReasons: safeStrings(service.IngressReasons, 24, 240), Ports: []networkPortView{}}
			for _, port := range service.Ports[:boundedLen(len(service.Ports), 32)] {
				serviceView.Ports = append(serviceView.Ports, networkPortView{ServicePort: port.ServicePort, ServicePortName: safeText(port.ServicePortName, 80), Protocol: safeText(port.Protocol, 20), TargetPort: port.TargetPort, EndpointPort: port.EndpointPort, EndpointSliceCount: port.EndpointSliceCount, Diagnostic: safeText(port.Diagnostic, 200)})
			}
			view.Services = append(view.Services, serviceView)
		}
		for _, p := range n.PotentialPaths[:boundedLen(len(n.PotentialPaths), 50)] {
			view.PotentialPaths = append(view.PotentialPaths, pathView{PathID: p.PathID, AssertionLevel: safeText(p.AssertionLevel, 40), Reachability: safeText(p.Reachability, 40), SensitiveRule: safeText(p.SensitiveRule, 160), Unverified: safeStrings(p.Unverified, 32, 240), EvidenceIDs: append([]string(nil), p.EvidenceIDs...)})
			addPath(s, p.PathID)
			for _, evidenceID := range p.EvidenceIDs {
				addEvidence(s, evidenceID, safeText(p.AssertionLevel, 40), false)
			}
		}
		for _, index := range topFindingIndexes(networkFindingSeverities(in.NetworkFindings), 100) {
			f := in.NetworkFindings[index]
			view.Findings = append(view.Findings, q3FindingView{FindingID: f.FindingID, EvidenceID: f.EvidenceID, RuleID: safeText(f.RuleID, 120), Severity: string(f.Severity), Title: safeText(f.Title, 300), Message: safeText(f.Message, 800), AssertionLevel: string(f.AssertionLevel), ServiceName: safeText(f.ServiceName, 160)})
			addFinding(s, f.FindingID, string(f.AssertionLevel))
			addRuleAlias(s, f.RuleID, f.FindingID)
			addEvidence(s, f.EvidenceID, "DERIVED", false)
		}
		addEvidence(s, n.EvidenceID, "DERIVED", false)
		out.Network = view
	}
	return out
}

func projectQ4(in *q4incident.Analysis, s *safeSnapshot) *q4View {
	out := &q4View{CompleteCoverage: in.CompleteCoverage, TotalIncidentCount: len(in.Incidents), TotalSourceCount: len(in.SourceCoverage), AnalysisWindowStart: in.AnalysisWindow.Start.UTC().Format("2006-01-02T15:04:05Z07:00"), AnalysisWindowEnd: in.AnalysisWindow.End.UTC().Format("2006-01-02T15:04:05Z07:00"), Diagnostics: safeStrings(in.Diagnostics, 64, 180), SourceCoverage: []runtimeSourceView{}, Incidents: []incidentView{}}
	for _, coverage := range in.SourceCoverage[:boundedLen(len(in.SourceCoverage), 20)] {
		out.SourceCoverage = append(out.SourceCoverage, runtimeSourceView{Source: safeText(coverage.Source, 40), EventCount: coverage.EventCount, UnresolvedEventCount: coverage.UnresolvedEventCount, WindowCovered: coverage.WindowCovered, AuthenticityVerified: coverage.AuthenticityVerified, Complete: coverage.Complete, ProvenanceKinds: safeStrings(coverage.ProvenanceKinds, 10, 60), Diagnostics: safeStrings(coverage.Diagnostics, 32, 180)})
	}
	for _, record := range in.Incidents[:boundedLen(len(in.Incidents), 100)] {
		authentic := len(record.Provenance) > 0
		for _, provenance := range record.Provenance {
			authentic = authentic && provenance.Authentic
		}
		iv := incidentView{IncidentID: record.Incident.IncidentID, AssertionLevel: string(record.AssertionLevel), TotalTimelineCount: len(record.Timeline), PodUID: record.PodUID, WorkloadVersionRelation: safeText(record.WorkloadVersionRelation, 100), ProvenanceVerified: authentic, Diagnostics: safeStrings(record.Diagnostics, 32, 180), SourceCoverage: []runtimeSourceView{}, Timeline: []timelineView{}}
		for _, coverage := range record.SourceCoverage[:boundedLen(len(record.SourceCoverage), 20)] {
			iv.SourceCoverage = append(iv.SourceCoverage, runtimeSourceView{Source: safeText(coverage.Source, 40), EventCount: coverage.EventCount, UnresolvedEventCount: coverage.UnresolvedEventCount, WindowCovered: coverage.WindowCovered, AuthenticityVerified: coverage.AuthenticityVerified, Complete: coverage.Complete, ProvenanceKinds: safeStrings(coverage.ProvenanceKinds, 10, 60), Diagnostics: safeStrings(coverage.Diagnostics, 24, 180)})
		}
		for _, entry := range record.Timeline[:boundedLen(len(record.Timeline), 100)] {
			iv.Timeline = append(iv.Timeline, timelineView{Source: safeText(entry.Source, 40), EventKey: entry.EventKey, EventType: safeText(entry.EventType, 60), ObservedAt: entry.ObservedAt.UTC().Format("2006-01-02T15:04:05Z07:00"), AttributionResolution: safeText(entry.AttributionResolution, 60), AttributionDiagnostics: safeStrings(entry.AttributionDiagnostics, 16, 120), RuleName: safeText(entry.RuleName, 160), Priority: safeText(entry.Priority, 40), ProcessName: safeText(filepath.Base(entry.Process.Binary), 80), EvidenceID: entry.EvidenceID})
			addEvidence(s, entry.EvidenceID, "POTENTIAL", false)
			setCitationStage(s, "EVIDENCE", entry.EvidenceID, "Q4")
		}
		out.Incidents = append(out.Incidents, iv)
		addIncident(s, record.Incident.IncidentID, string(record.AssertionLevel), authentic)
		setCitationStage(s, "INCIDENT", record.Incident.IncidentID, "Q4")
		for _, ref := range record.Incident.EvidenceRefs {
			if _, exists := s.citations[citationKey("EVIDENCE", ref.EvidenceID)]; !exists {
				addEvidence(s, ref.EvidenceID, "POTENTIAL", false)
			}
			setCitationStage(s, "EVIDENCE", ref.EvidenceID, "Q4")
		}
	}
	return out
}

func projectQ5(in *analysis.Q5RiskProfile) *q5View {
	out := &q5View{Evaluated: in.Evaluated, Authoritative: in.Authoritative, RiskDecisionID: in.RiskDecisionID, Blockers: []string{}, StageSummaries: []stageRiskView{}}
	for _, blocker := range in.Blockers {
		out.Blockers = append(out.Blockers, safeText(blocker.Code+": "+blocker.Detail, 300))
	}
	for _, stage := range in.StageSummaries {
		out.StageSummaries = append(out.StageSummaries, stageRiskView{Stage: stage.Stage, Status: string(stage.Status), Freshness: string(stage.Freshness), CompleteCoverage: stage.CompleteCoverage, FindingCount: stage.FindingCount, IncidentCount: stage.IncidentCount})
	}
	if in.Authoritative && in.Decision != nil {
		out.UnifiedRiskLevel = string(in.Decision.UnifiedRiskLevel)
		out.DecisionState = string(in.Decision.DecisionState)
		out.Confidence = string(in.Decision.Confidence)
	}
	if ref := in.ReferenceScore; ref != nil && in.Evaluated && !in.Authoritative {
		stages := make([]string, 0, len(ref.Stages))
		for _, stage := range ref.Stages {
			stages = append(stages, safeText(stage, 20))
		}
		out.ReferenceScore = &referenceScoreView{
			AlgorithmVersion: safeText(ref.AlgorithmVersion, 80), Score: ref.Score,
			RiskLevel: string(ref.RiskLevel), Confidence: string(ref.Confidence),
			QualifyingDriverCount: ref.QualifyingDriverCount,
			DriverRefs:            append([]domain.ObjectRef{}, ref.DriverRefs...), Stages: stages,
		}
	}
	return out
}

func addEvidence(s *safeSnapshot, id, level string, authentic bool) {
	if id != "" {
		key := citationKey("EVIDENCE", id)
		if !s.allowedOutput("EVIDENCE", id) {
			return
		}
		if old, ok := s.citations[key]; ok {
			if old.Kind != "EVIDENCE" || old.Level != level || old.Authentic != authentic {
				s.citations[key] = citationFact{Kind: "EVIDENCE", Exposed: false}
				s.citations[id] = citationFact{Kind: "EVIDENCE", Exposed: false}
			}
			return
		}
		fact := citationFact{Kind: "EVIDENCE", Level: level, Authentic: authentic, Exposed: true, Supports: supportedLevels("EVIDENCE", level, authentic)}
		s.citations[key] = fact
		s.citations[id] = fact
	}
}
func addFinding(s *safeSnapshot, id, level string) {
	if id != "" {
		if !s.allowedOutput("FINDING", id) {
			return
		}
		key := citationKey("FINDING", id)
		s.citations[key] = citationFact{Kind: "FINDING", Level: level, Exposed: true, Supports: supportedLevels("FINDING", level, false)}
	}
}
func addIncident(s *safeSnapshot, id, level string, authentic bool) {
	if id != "" {
		if !s.allowedOutput("RUNTIME_INCIDENT", id) {
			return
		}
		key := citationKey("INCIDENT", id)
		s.citations[key] = citationFact{Kind: "INCIDENT", Level: level, Authentic: authentic, Exposed: true, Supports: supportedLevels("INCIDENT", level, authentic)}
	}
}
func addPath(s *safeSnapshot, id string) {
	if id != "" {
		if !s.allowedOutput("FINDING", id) && !s.allowedOutput("ATTACK_PATH", id) {
			return
		}
		s.citations[citationKey("PATH", id)] = citationFact{Kind: "PATH", Level: "POTENTIAL", Exposed: true, Supports: []string{"POTENTIAL"}}
	}
}

func (s *safeSnapshot) allowedOutput(kind, id string) bool {
	if kind == "RUNTIME_INCIDENT" {
		kind = string(domain.RefTypeRuntimeIncident)
	}
	if kind == "FINDING" {
		return hasOutputRefKey(s.outputRefs, domain.RefTypeFinding, id) || hasOutputRefKey(s.outputRefs, domain.RefTypeAttackPath, id)
	}
	if kind == "EVIDENCE" {
		return hasOutputRefKey(s.outputRefs, domain.RefTypeEvidence, id)
	}
	return hasOutputRefKey(s.outputRefs, domain.ObjectRefType(kind), id)
}
func hasOutputRefKey(refs map[string]struct{}, kind domain.ObjectRefType, id string) bool {
	_, ok := refs[string(kind)+"\x00"+id]
	return ok
}
func addRuleAlias(s *safeSnapshot, ruleID, findingID string) {
	if ruleID != "" && findingID != "" {
		s.citationAliases[ruleID] = findingID
	}
}
func setCitationStage(s *safeSnapshot, kind, id, stage string) {
	if f, ok := s.citations[citationKey(kind, id)]; ok {
		f.Stage = stage
		s.citations[citationKey(kind, id)] = f
	}
}

func supportedLevels(kind, level string, authentic bool) []string {
	if kind == "INCIDENT" && authentic {
		switch level {
		case "CONFIRMED":
			return []string{"POTENTIAL", "OBSERVED", "CORROBORATED", "CONFIRMED"}
		case "CORROBORATED":
			return []string{"POTENTIAL", "OBSERVED", "CORROBORATED"}
		case "OBSERVED":
			return []string{"POTENTIAL", "OBSERVED"}
		}
	}
	if level == "DERIVED" {
		return []string{"POTENTIAL", "DERIVED"}
	}
	return []string{"POTENTIAL"}
}

func safeText(value string, max int) string {
	value = strings.TrimSpace(value)
	value = secretAssignment.ReplaceAllString(value, "$1[REDACTED]")
	value = bearerValue.ReplaceAllString(value, "$1[REDACTED]")
	value = jwtValue.ReplaceAllString(value, "[REDACTED]")
	value = openAIKey.ReplaceAllString(value, "[REDACTED]")
	value = knownCloudKey.ReplaceAllString(value, "[REDACTED]")
	value = sensitiveEnvName.ReplaceAllString(value, "[REDACTED_ENV]")
	value = absoluteLocalPath.ReplaceAllString(value, "[REDACTED_PATH]")
	value = pemBlock.ReplaceAllString(value, "[REDACTED PRIVATE KEY]")
	var b strings.Builder
	for _, r := range value {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			b.WriteRune(r)
		}
	}
	value = strings.TrimSpace(b.String())
	if max < 0 {
		max = 0
	}
	runes := []rune(value)
	if len(runes) > max {
		value = string(runes[:max])
	}
	return value
}

func hasSensitiveText(value string) bool {
	return safeText(value, len(value)+1) != value || knownCloudKey.MatchString(value) || absoluteLocalPath.MatchString(value)
}
func safeStrings(values []string, maxCount, maxLen int) []string {
	if len(values) > maxCount {
		values = values[:maxCount]
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, safeText(value, maxLen))
	}
	return out
}
func boundedLen(length int, max int) int {
	if length > max {
		return max
	}
	return length
}

func (s safeSnapshot) fingerprint(task Task) (string, error) {
	copy := s
	copy.citations = nil
	doc, err := json.Marshal(struct {
		Task     Task         `json:"task"`
		Snapshot safeSnapshot `json:"snapshot"`
	}{task, copy})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(doc)
	return hex.EncodeToString(sum[:]), nil
}

func (s safeSnapshot) toolData(name string, args []byte) (any, error) {
	data, err := s.toolDataRaw(name, args)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	var projected any
	if err := json.Unmarshal(encoded, &projected); err != nil {
		return nil, err
	}
	compactToolProjection(name, projected)
	refs := collectCitationRefs(projected)
	refs[citationKey("ANALYSIS_RUN", s.Run.AnalysisRunID)] = struct{}{}
	catalog, truncated := s.citationCatalogFor(refs)
	return map[string]any{"data": projected, "citation_catalog": catalog, "citation_catalog_truncated": truncated}, nil
}

const (
	maxToolOutputFindings  = 6
	maxToolOutputImages    = 4
	maxToolOutputItems     = 6
	maxToolOutputIncidents = 4
	maxToolOutputTimeline  = 6
	maxToolCatalogEntries  = 128
)

func (s safeSnapshot) citationCatalogFor(refs map[string]struct{}) ([]citationCatalogEntry, bool) {
	out := []citationCatalogEntry{}
	keys := make([]string, 0, len(refs))
	for key := range refs {
		if _, exists := s.citations[key]; exists {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	truncated := len(keys) > maxToolCatalogEntries
	if truncated {
		keys = keys[:maxToolCatalogEntries]
	}
	for _, k := range keys {
		f := s.citations[k]
		if !f.Exposed {
			continue
		}
		p := strings.SplitN(k, "\x00", 2)
		if len(p) != 2 {
			continue
		}
		out = append(out, citationCatalogEntry{Kind: p[0], ID: p[1], Stage: f.Stage, Level: f.Level, Authentic: f.Authentic, Supports: f.Supports})
	}
	return out, truncated
}

// compactToolProjection bounds arrays after the trusted snapshot projection,
// retaining authoritative totals and explicit truncation metadata. The
// underlying AnalysisRun/Profile and its trusted Facts are not modified.
func compactToolProjection(tool string, value any) {
	root, ok := value.(map[string]any)
	if !ok {
		return
	}
	profileProjection := tool == "get_workload_security_profile"
	findingsLimit, itemsLimit, imagesLimit := maxToolOutputFindings, maxToolOutputItems, maxToolOutputImages
	servicesLimit, pathsLimit := maxToolOutputItems, maxToolOutputItems
	if profileProjection {
		// The combined profile tool gives the model a compact cross-stage index;
		// the stage-specific tool supplies more detail when requested.
		findingsLimit, itemsLimit, imagesLimit = 3, 4, 3
		servicesLimit, pathsLimit = 3, 2
	}
	if q1, ok := root["q1"].(map[string]any); ok {
		boundArray(q1, "images", imagesLimit, "total_image_count", "images_returned", "images_truncated")
		boundArray(q1, "findings", findingsLimit, "total_finding_count", "findings_returned", "findings_truncated")
		boundArray(q1, "diagnostics", itemsLimit, "", "diagnostics_returned", "diagnostics_truncated")
	}
	if q2, ok := root["q2"].(map[string]any); ok {
		boundArray(q2, "findings", findingsLimit, "finding_count", "findings_returned", "findings_truncated")
		boundArray(q2, "diagnostics", itemsLimit, "", "diagnostics_returned", "diagnostics_truncated")
	}
	if q3, ok := root["q3"].(map[string]any); ok {
		boundArray(q3, "effective_permissions", itemsLimit, "effective_permission_count", "permissions_returned", "permissions_truncated")
		boundArray(q3, "findings", findingsLimit, "total_finding_count", "findings_returned", "findings_truncated")
		boundArray(q3, "diagnostics", itemsLimit, "", "diagnostics_returned", "diagnostics_truncated")
		compactPermissions(q3["effective_permissions"], itemsLimit)
		compactQ3Findings(q3["findings"], itemsLimit)
		if network, ok := q3["network"].(map[string]any); ok {
			boundArray(network, "services", servicesLimit, "total_service_count", "services_returned", "services_truncated")
			boundArray(network, "potential_paths", pathsLimit, "total_potential_path_count", "potential_paths_returned", "potential_paths_truncated")
			boundArray(network, "findings", findingsLimit, "total_finding_count", "findings_returned", "findings_truncated")
			boundArray(network, "diagnostics", itemsLimit, "", "diagnostics_returned", "diagnostics_truncated")
			compactQ3Findings(network["findings"], itemsLimit)
			compactStringArrays(network["potential_paths"], map[string]int{"unverified": 4, "evidence_ids": 4})
			if services, ok := network["services"].([]any); ok {
				for _, item := range services {
					if service, ok := item.(map[string]any); ok {
						boundArray(service, "ports", itemsLimit, "", "ports_returned", "ports_truncated")
						boundArray(service, "endpoint_slices", itemsLimit, "", "endpoint_slices_returned", "endpoint_slices_truncated")
						boundArray(service, "ingress_reasons", itemsLimit, "", "ingress_reasons_returned", "ingress_reasons_truncated")
					}
				}
			}
		}
	}
	if q4, ok := root["q4"].(map[string]any); ok {
		boundArray(q4, "source_coverage", itemsLimit, "total_source_count", "source_coverage_returned", "source_coverage_truncated")
		boundArray(q4, "incidents", maxToolOutputIncidents, "total_incident_count", "incidents_returned", "incidents_truncated")
		boundArray(q4, "diagnostics", itemsLimit, "", "diagnostics_returned", "diagnostics_truncated")
		boundIncidentTimelines(q4["incidents"])
	}
	if incidents, ok := root["incidents"].([]any); ok {
		boundArray(root, "source_coverage", itemsLimit, "total_source_count", "source_coverage_returned", "source_coverage_truncated")
		boundArray(root, "incidents", maxToolOutputIncidents, "total_incident_count", "incidents_returned", "incidents_truncated")
		boundArray(root, "diagnostics", itemsLimit, "", "diagnostics_returned", "diagnostics_truncated")
		compactSourceCoverage(root["source_coverage"], itemsLimit)
		boundIncidentTimelines(incidents)
	}
	if coverage, ok := root["q4_coverage"].([]any); ok && len(coverage) > maxToolOutputItems {
		total := len(coverage)
		if count, ok := root["q4_coverage_total"].(float64); ok && int(count) > total {
			total = int(count)
		}
		root["q4_coverage_total"] = total
		root["q4_coverage_truncated"] = true
		root["q4_coverage"] = coverage[:maxToolOutputItems]
	} else if _, ok := root["q4_coverage"].([]any); ok {
		if _, exists := root["q4_coverage_truncated"]; !exists {
			root["q4_coverage_truncated"] = false
		}
	}
	if stage, ok := root["stage"].(string); ok {
		_ = stage
		boundArray(root, "findings", maxToolOutputFindings, "total_finding_count", "findings_returned", "findings_truncated")
		boundArray(root, "diagnostics", maxToolOutputItems, "", "diagnostics_returned", "diagnostics_truncated")
		boundArray(root, "effective_permissions", maxToolOutputItems, "effective_permission_count", "permissions_returned", "permissions_truncated")
		compactPermissions(root["effective_permissions"], maxToolOutputItems)
		compactQ3Findings(root["findings"], maxToolOutputItems)
		if network, ok := root["network"].(map[string]any); ok {
			boundArray(network, "services", maxToolOutputItems, "total_service_count", "services_returned", "services_truncated")
			boundArray(network, "potential_paths", maxToolOutputItems, "total_potential_path_count", "potential_paths_returned", "potential_paths_truncated")
			boundArray(network, "findings", maxToolOutputFindings, "total_finding_count", "findings_returned", "findings_truncated")
			compactQ3Findings(network["findings"], maxToolOutputItems)
			compactStringArrays(network["potential_paths"], map[string]int{"unverified": 4, "evidence_ids": 4})
		}
	}
	if q5, ok := root["risk_decision_or_gate"].(map[string]any); ok {
		boundArray(q5, "stage_summaries", 5, "", "stage_summaries_returned", "stage_summaries_truncated")
		boundArray(q5, "gate_blockers", itemsLimit, "", "gate_blockers_returned", "gate_blockers_truncated")
		if ref, ok := q5["reference_score"].(map[string]any); ok {
			boundArray(ref, "driver_refs", itemsLimit, "", "driver_refs_returned", "driver_refs_truncated")
		}
	}
}

func boundIncidentTimelines(value any) {
	incidents, ok := value.([]any)
	if !ok {
		return
	}
	for _, item := range incidents {
		if incident, ok := item.(map[string]any); ok {
			boundArray(incident, "timeline", maxToolOutputTimeline, "total_timeline_count", "timeline_returned", "timeline_truncated")
			boundArray(incident, "source_coverage", maxToolOutputItems, "", "source_coverage_returned", "source_coverage_truncated")
			boundArray(incident, "diagnostics", maxToolOutputItems, "", "diagnostics_returned", "diagnostics_truncated")
			compactSourceCoverage(incident["source_coverage"], maxToolOutputItems)
			compactStringArrays(incident["timeline"], map[string]int{"attribution_diagnostics": 4})
		}
	}
}

func compactPermissions(value any, limit int) {
	bounds := map[string]int{"api_groups": limit, "resources": limit, "verbs": limit, "resource_names": limit}
	switch typed := value.(type) {
	case map[string]any:
		for field, max := range bounds {
			boundArray(typed, field, max, "", field+"_returned", field+"_truncated")
		}
	case []any:
		for _, item := range typed {
			if permission, ok := item.(map[string]any); ok {
				for field, max := range bounds {
					boundArray(permission, field, max, "", field+"_returned", field+"_truncated")
				}
			}
		}
	}
}

func compactQ3Findings(value any, limit int) {
	findings, ok := value.([]any)
	if !ok {
		return
	}
	for _, item := range findings {
		if finding, ok := item.(map[string]any); ok {
			compactPermissions(finding["permission"], limit)
		}
	}
}

func compactSourceCoverage(value any, limit int) {
	coverage, ok := value.([]any)
	if !ok {
		return
	}
	for _, item := range coverage {
		if source, ok := item.(map[string]any); ok {
			compactStringArrays(source, map[string]int{"provenance_kinds": limit, "diagnostics": limit})
		}
	}
}

func compactStringArrays(value any, bounds map[string]int) {
	items, ok := value.([]any)
	if !ok {
		return
	}
	for _, item := range items {
		object, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for field, limit := range bounds {
			boundArray(object, field, limit, "", field+"_returned", field+"_truncated")
		}
	}
}

func compactStringMap(value any, limit int) {
	object, ok := value.(map[string]any)
	if !ok || len(object) <= limit {
		return
	}
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys[limit:] {
		delete(object, key)
	}
}

func boundArray(object map[string]any, field string, limit int, totalField, returnedField, truncatedField string) {
	items, ok := object[field].([]any)
	if !ok {
		return
	}
	total := len(items)
	if totalField != "" {
		if number, ok := object[totalField].(float64); ok && number > float64(total) {
			total = int(number)
		}
	}
	if len(items) > limit {
		object[field] = items[:limit]
		items = items[:limit]
	}
	if returnedField != "" {
		object[returnedField] = len(items)
	}
	if truncatedField != "" {
		wasTruncated, _ := object[truncatedField].(bool)
		object[truncatedField] = wasTruncated || total > len(items)
	}
}

func collectCitationRefs(value any) map[string]struct{} {
	refs := map[string]struct{}{}
	var walk func(any, string)
	walk = func(current any, field string) {
		switch typed := current.(type) {
		case map[string]any:
			// ObjectRef uses type/id rather than finding_id. Recognize only
			// the reference driver list, whose scope was validated above.
			if field == "driver_refs" {
				kind, _ := typed["type"].(string)
				id, _ := typed["id"].(string)
				if kind == string(domain.RefTypeRuntimeIncident) {
					kind = "INCIDENT"
				}
				if id != "" && (kind == "FINDING" || kind == "INCIDENT") {
					refs[citationKey(kind, id)] = struct{}{}
				}
			}
			for key, child := range typed {
				walk(child, key)
			}
		case []any:
			for _, child := range typed {
				walk(child, field)
			}
		case string:
			kind := ""
			switch field {
			case "analysis_run_id":
				kind = "ANALYSIS_RUN"
			case "finding_id":
				kind = "FINDING"
			case "evidence_id", "evidence_ids":
				kind = "EVIDENCE"
			case "incident_id":
				kind = "INCIDENT"
			case "path_id":
				kind = "PATH"
			case "risk_decision_id":
				kind = "RISK_DECISION"
			}
			if kind != "" && typed != "" {
				refs[citationKey(kind, typed)] = struct{}{}
			}
		}
	}
	walk(value, "")
	return refs
}

func (s safeSnapshot) toolDataRaw(name string, args []byte) (any, error) {
	switch name {
	case "get_analysis_run_summary":
		if !emptyObject(args) {
			return nil, errors.New("invalid tool arguments")
		}
		return struct {
			Run      runView      `json:"run"`
			Workload workloadView `json:"workload"`
			Basis    basisView    `json:"basis"`
			Scope    toolScope    `json:"scope"`
		}{s.Run, s.Workload, s.Basis, s.toolScope()}, nil
	case "get_workload_security_profile":
		if !emptyObject(args) {
			return nil, errors.New("invalid tool arguments")
		}
		return struct {
			Workload            workloadView        `json:"workload"`
			Stages              []stageView         `json:"stages"`
			Scope               toolScope           `json:"scope"`
			Q1                  *q1View             `json:"q1,omitempty"`
			Q2                  *q2View             `json:"q2,omitempty"`
			Q3                  *q3View             `json:"q3,omitempty"`
			Q4Coverage          []runtimeSourceView `json:"q4_coverage,omitempty"`
			Q4CoverageTotal     int                 `json:"q4_coverage_total,omitempty"`
			Q4CoverageTruncated bool                `json:"q4_coverage_truncated"`
		}{s.Workload, s.Run.Stages, s.toolScope(), s.Q1, s.Q2, s.Q3, func() []runtimeSourceView {
			if s.Q4 == nil {
				return nil
			}
			return s.Q4.SourceCoverage
		}(), func() int {
			if s.Q4 == nil {
				return 0
			}
			return s.Q4.TotalSourceCount
		}(), s.Q4 != nil && s.Q4.TotalSourceCount > len(s.Q4.SourceCoverage)}, nil
	case "get_stage_findings":
		var request struct {
			Stage string `json:"stage"`
		}
		if err := decodeStrict(args, &request); err != nil {
			return nil, errors.New("invalid tool arguments")
		}
		switch request.Stage {
		case "Q1":
			if s.Q1 == nil {
				return map[string]any{"stage": "Q1", "state": "NOT_ANALYZED", "stage_analysis": s.stageSummary("Q1"), "scope": s.toolScope()}, nil
			}
			return map[string]any{"stage": "Q1", "stage_analysis": s.stageSummary("Q1"), "findings": s.Q1.Findings, "total_finding_count": s.Q1.TotalFindingCount, "severity_counts": s.Q1.SeverityCounts, "complete_coverage": s.Q1.CompleteCoverage, "diagnostics": s.Q1.Diagnostics, "scope": s.toolScope()}, nil
		case "Q2":
			if s.Q2 == nil {
				return map[string]any{"stage": "Q2", "state": "NOT_ANALYZED", "stage_analysis": s.stageSummary("Q2"), "scope": s.toolScope()}, nil
			}
			return map[string]any{"stage": "Q2", "stage_analysis": s.stageSummary("Q2"), "findings": s.Q2.Findings, "total_finding_count": s.Q2.FindingCount, "severity_counts": s.Q2.SeverityCounts, "complete_coverage": s.Q2.CompleteCoverage, "diagnostics": s.Q2.Diagnostics, "scope": s.toolScope()}, nil
		case "Q3":
			if s.Q3 == nil {
				return map[string]any{"stage": "Q3", "state": "NOT_ANALYZED", "stage_analysis": s.stageSummary("Q3"), "scope": s.toolScope()}, nil
			}
			return map[string]any{"stage": "Q3", "stage_analysis": s.stageSummary("Q3"), "findings": s.Q3.Findings, "total_finding_count": s.Q3.TotalFindingCount, "severity_counts": s.Q3.SeverityCounts, "effective_permissions": s.Q3.Permissions, "effective_permission_count": s.Q3.EffectivePermissionCount, "network": s.Q3.Network, "complete_coverage": s.Q3.CompleteCoverage, "diagnostics": s.Q3.Diagnostics, "scope": s.toolScope()}, nil
		default:
			return nil, errors.New("unsupported stage")
		}
	case "get_runtime_incidents":
		if !emptyObject(args) {
			return nil, errors.New("invalid tool arguments")
		}
		if s.Q4 == nil {
			return struct {
				State string    `json:"state"`
				Scope toolScope `json:"scope"`
			}{"NOT_ANALYZED", s.toolScope()}, nil
		}
		return struct {
			AnalysisWindowStart string              `json:"analysis_window_start"`
			AnalysisWindowEnd   string              `json:"analysis_window_end"`
			CompleteCoverage    bool                `json:"complete_coverage"`
			TotalIncidentCount  int                 `json:"total_incident_count"`
			TotalSourceCount    int                 `json:"total_source_count"`
			SourceCoverage      []runtimeSourceView `json:"source_coverage"`
			Diagnostics         []string            `json:"diagnostics"`
			Incidents           []incidentView      `json:"incidents"`
			Scope               toolScope           `json:"scope"`
		}{s.Q4.AnalysisWindowStart, s.Q4.AnalysisWindowEnd, s.Q4.CompleteCoverage, s.Q4.TotalIncidentCount, s.Q4.TotalSourceCount, s.Q4.SourceCoverage, s.Q4.Diagnostics, s.Q4.Incidents, s.toolScope()}, nil
	case "get_risk_decision_or_gate_diagnostics":
		if !emptyObject(args) {
			return nil, errors.New("invalid tool arguments")
		}
		if s.Q5 == nil {
			return struct {
				State         string    `json:"state"`
				Authoritative bool      `json:"authoritative"`
				Scope         toolScope `json:"scope"`
			}{"NOT_ANALYZED", false, s.toolScope()}, nil
		}
		return struct {
			RiskDecisionOrGate *q5View   `json:"risk_decision_or_gate"`
			Scope              toolScope `json:"scope"`
		}{s.Q5, s.toolScope()}, nil
	default:
		return nil, errors.New("unknown tool")
	}
}

func emptyObject(raw []byte) bool {
	var value map[string]json.RawMessage
	return json.Unmarshal(raw, &value) == nil && len(value) == 0
}

func decodeStrict(raw []byte, target any) error {
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if err := scanJSONValue(decoder, 0); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func scanJSONValue(decoder *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("JSON nesting limit exceeded")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("invalid object key")
			}
			if _, exists := seen[key]; exists {
				return errors.New("duplicate object key")
			}
			seen[key] = struct{}{}
			if err := scanJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("invalid object")
		}
	case '[':
		for decoder.More() {
			if err := scanJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("invalid array")
		}
	default:
		return errors.New("invalid JSON delimiter")
	}
	return nil
}

func q1DiagnosticTexts(in []analysis.Q1Diagnostic) []string {
	out := make([]string, 0, len(in))
	for _, d := range in {
		out = append(out, d.Code+": "+d.Message)
	}
	return out
}
func q2DiagnosticTexts(in []analysis.Q2ProfileDiagnostic) []string {
	out := make([]string, 0, len(in))
	for _, d := range in {
		out = append(out, d.Code+": "+d.Message)
	}
	return out
}
