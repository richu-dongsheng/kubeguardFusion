package analysis

import "github.com/richu-dongsheng/kubeguard-fusion/internal/domain"

// Q2ScanProfile is a read-only projection of the persisted KubeGuard scan
// Evidence and its canonical Findings. It is independent of RiskDecision and
// carries only fields needed by the Workload Profile UI.
type Q2ScanProfile struct {
	AnalysisRunID           string                `json:"analysis_run_id"`
	WorkloadUID             string                `json:"workload_uid"`
	WorkloadGeneration      int64                 `json:"workload_generation"`
	WorkloadResourceVersion string                `json:"workload_resource_version"`
	ScannerStatus           string                `json:"scanner_status"`
	ScannerVersion          string                `json:"scanner_version"`
	SchemaVersion           string                `json:"schema_version"`
	CompleteCoverage        bool                  `json:"complete_coverage"`
	TotalResources          int64                 `json:"total_resources"`
	ScannedResources        int64                 `json:"scanned_resources"`
	SkippedResourceCount    int64                 `json:"skipped_resource_count"`
	FindingCount            int64                 `json:"finding_count"`
	UnknownSeverityCount    int64                 `json:"unknown_severity_count"`
	EvidenceID              string                `json:"evidence_id"`
	EvidenceSummary         string                `json:"evidence_summary"`
	Findings                []Q2FindingProfile    `json:"findings"`
	SkippedResources        []Q2SkippedResource   `json:"skipped_resources"`
	Diagnostics             []Q2ProfileDiagnostic `json:"diagnostics"`
}

// Q2FindingProfile is a presentation projection, not another persisted Finding
// model. FindingID and EvidenceID preserve the source relationship.
type Q2FindingProfile struct {
	FindingID    string               `json:"finding_id"`
	EvidenceID   string               `json:"evidence_id"`
	RuleID       string               `json:"rule_id"`
	Severity     domain.RiskLevel     `json:"severity"`
	Message      string               `json:"message"`
	Reason       string               `json:"reason,omitempty"`
	Suggestion   string               `json:"suggestion,omitempty"`
	ResourceKind string               `json:"resource_kind"`
	Namespace    string               `json:"namespace"`
	ResourceName string               `json:"resource_name"`
	Path         string               `json:"path,omitempty"`
	Container    *Q2ContainerLocation `json:"container,omitempty"`
}

type Q2ContainerLocation struct {
	Type  string `json:"type,omitempty"`
	Name  string `json:"name,omitempty"`
	Index *int64 `json:"index,omitempty"`
}

type Q2SkippedResource struct {
	Kind      string `json:"kind,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	Reason    string `json:"reason"`
}

type Q2ProfileDiagnostic struct {
	Source  string `json:"source"`
	Code    string `json:"code"`
	Count   int64  `json:"count,omitempty"`
	Message string `json:"message"`
}
