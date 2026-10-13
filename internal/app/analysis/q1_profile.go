package analysis

import "github.com/richu-dongsheng/kubeguard-fusion/internal/domain"

// Q1ScanProfile is a read-only projection of persisted Trivy/Cosign Evidence.
// Scan status and Finding severity remain separate from RiskDecision.
type Q1ScanProfile struct {
	AnalysisRunID           string             `json:"analysis_run_id"`
	WorkloadUID             string             `json:"workload_uid"`
	WorkloadGeneration      int64              `json:"workload_generation"`
	WorkloadResourceVersion string             `json:"workload_resource_version"`
	ScanStatus              string             `json:"scan_status"`
	ScannerVersion          string             `json:"scanner_version"`
	DatabaseVersion         string             `json:"database_version,omitempty"`
	DatabaseUpdatedAt       string             `json:"database_updated_at,omitempty"`
	CompleteCoverage        bool               `json:"complete_coverage"`
	ImageCount              int                `json:"image_count"`
	VulnerabilityCount      int                `json:"vulnerability_count"`
	UnknownSeverityCount    int                `json:"unknown_severity_count"`
	EvidenceID              string             `json:"evidence_id"`
	EvidenceSummary         string             `json:"evidence_summary"`
	Diagnostics             []Q1Diagnostic     `json:"diagnostics"`
	Images                  []Q1ImageProfile   `json:"images"`
	Findings                []Q1FindingProfile `json:"findings"`
}

type Q1ImageProfile struct {
	Reference         string `json:"reference"`
	Digest            string `json:"digest"`
	IdentitySource    string `json:"identity_source"`
	RuntimeConfirmed  bool   `json:"runtime_confirmed"`
	ScanStatus        string `json:"scan_status"`
	SignatureStatus   string `json:"signature_status"`
	SignatureReason   string `json:"signature_reason,omitempty"`
	SignatureIdentity string `json:"signature_identity,omitempty"`
	SignatureIssuer   string `json:"signature_issuer,omitempty"`
}

type Q1FindingProfile struct {
	FindingID        string           `json:"finding_id"`
	EvidenceID       string           `json:"evidence_id"`
	CVE              string           `json:"cve"`
	Severity         domain.RiskLevel `json:"severity"`
	Package          string           `json:"package"`
	InstalledVersion string           `json:"installed_version"`
	FixedVersion     string           `json:"fixed_version,omitempty"`
	ImageDigest      string           `json:"image_digest"`
	Title            string           `json:"title"`
}

type Q1Diagnostic struct {
	Code    string `json:"code"`
	Count   int    `json:"count,omitempty"`
	Message string `json:"message"`
}
