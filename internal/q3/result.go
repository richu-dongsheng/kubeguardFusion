package q3

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

const artifactSchemaVersion = "1.0"

var ErrInvalidResult = errors.New("q3: invalid analysis result")

type IDSource interface {
	NewID(prefix string) (string, error)
}
type ResultClock interface{ Now() time.Time }
type ResultMapper struct {
	IDs   IDSource
	Clock ResultClock
}
type MappedResult struct {
	Evidence         domain.Evidence
	Findings         []domain.Finding
	Artifact         []byte
	CompleteCoverage bool
}

// Artifact is the versioned, minimized Q3 evidence payload. It intentionally
// contains only identity metadata, RBAC rules and diagnostics; never Secret
// values or Kubernetes credentials.
type Artifact struct {
	SchemaVersion  string                 `json:"artifact_schema_version"`
	AnalysisRunID  string                 `json:"analysis_run_id"`
	Workload       domain.WorkloadRef     `json:"workload"`
	ServiceAccount ServiceAccountIdentity `json:"service_account"`
	Basis          domain.AnalysisBasis   `json:"analysis_basis"`
	Complete       bool                   `json:"complete_coverage"`
	Permissions    []Permission           `json:"effective_permissions"`
	Risks          []Risk                 `json:"risks"`
	Diagnostics    []string               `json:"diagnostics,omitempty"`
}

type ServiceAccountIdentity struct {
	Name                         string `json:"name"`
	Namespace                    string `json:"namespace"`
	UID                          string `json:"uid"`
	ResourceVersion              string `json:"resource_version"`
	AutomountServiceAccountToken *bool  `json:"automount_service_account_token,omitempty"`
}

// Map converts a Q3 outcome into an explicitly minimized artifact and frozen
// Fusion records. It never records Secret values or claims observed access.
func (m ResultMapper) Map(run domain.AnalysisRun, outcome Outcome) (MappedResult, error) {
	if m.IDs == nil || m.Clock == nil || run.AnalysisRunID == "" || run.InputBasis == nil || run.WorkloadRef.Kind != "Deployment" || run.WorkloadRef.APIVersion != "apps/v1" || !sameWorkloadIdentity(run.WorkloadRef, outcome.Workload) {
		return MappedResult{}, ErrInvalidResult
	}
	basis := *run.InputBasis
	if basis.WorkloadUID == "" || basis.WorkloadUID != run.WorkloadRef.UID || basis.WorkloadGeneration == 0 || basis.WorkloadResourceVersion == "" {
		return MappedResult{}, ErrInvalidResult
	}
	if outcome.ServiceAccount.Name == "" || outcome.ServiceAccount.Namespace != run.WorkloadRef.Namespace || outcome.ServiceAccount.UID == "" || outcome.ServiceAccount.ResourceVersion == "" {
		return MappedResult{}, ErrInvalidResult
	}
	if !sameResourceVersion(outcome.ServiceAccountVersion, basis.ServiceAccount) || !sameResourceVersions(outcome.RBACVersions, basis.RBACResources) {
		return MappedResult{}, ErrInvalidResult
	}
	if !outcome.Complete && len(outcome.Diagnostics) == 0 {
		return MappedResult{}, ErrInvalidResult
	}
	if err := validateResourceVersions(run.WorkloadRef, outcome); err != nil {
		return MappedResult{}, ErrInvalidResult
	}
	collected := m.Clock.Now().UTC()
	if collected.IsZero() {
		return MappedResult{}, ErrInvalidResult
	}
	evidenceID, err := m.IDs.NewID(domain.PrefixEvidence)
	if err != nil {
		return MappedResult{}, errors.New("q3: generate evidence id")
	}
	findings := make([]domain.Finding, 0, len(outcome.Risks))
	seenRisks := map[string]bool{}
	for _, risk := range outcome.Risks {
		if !risk.Severity.IsValid() || risk.ID == "" || (risk.Permission.BindingKind != "RoleBinding" && risk.Permission.BindingKind != "ClusterRoleBinding") || risk.Permission.Binding == "" || risk.Permission.Role == "" {
			return MappedResult{}, ErrInvalidResult
		}
		permissionKnown := false
		for _, permission := range outcome.Permissions {
			if permissionKey(permission) == permissionKey(risk.Permission) {
				permissionKnown = true
				break
			}
		}
		if !permissionKnown {
			return MappedResult{}, ErrInvalidResult
		}
		validRule := false
		for _, expected := range risksFor(risk.Permission) {
			if expected.ID == risk.ID && expected.Title == risk.Title && expected.Reason == risk.Reason && expected.Severity == risk.Severity {
				validRule = true
				break
			}
		}
		riskKey := risk.ID + "|" + permissionKey(risk.Permission)
		if !validRule || seenRisks[riskKey] {
			return MappedResult{}, ErrInvalidResult
		}
		seenRisks[riskKey] = true
		id, err := m.IDs.NewID(domain.PrefixFinding)
		if err != nil {
			return MappedResult{}, errors.New("q3: generate finding id")
		}
		keyMaterial := outcome.Workload.LogicalKey() + "|" + risk.ID + "|" + risk.Permission.BindingKind + "|" + risk.Permission.Binding + "|" + risk.Permission.Role + "|" + permissionKey(risk.Permission)
		keyHash := sha256.Sum256([]byte(keyMaterial))
		findings = append(findings, domain.Finding{SchemaVersion: domain.SchemaVersion, FindingID: id, Stage: domain.StageQ3, Scope: domain.ScopeWorkload, SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: ptrWorkload(cleanWorkloadRef(run.WorkloadRef))}, RuleID: risk.ID, SourceRuleID: risk.ID, CanonicalKey: "Q3.RBAC." + hex.EncodeToString(keyHash[:]), Category: "RBAC", Title: risk.Title, Description: risk.Reason, Severity: risk.Severity, EffectState: domain.RiskEffectActive, AssertionLevel: domain.AssertionPotential, Confidence: domain.ConfidenceMedium, EvidenceRefs: []domain.EvidenceRef{{EvidenceID: evidenceID}}, Fixable: false, Producer: "KUBEGUARD_FUSION_Q3", ProducerVersion: "1", AnalysisRunID: run.AnalysisRunID, Attributes: map[string]any{"binding_kind": risk.Permission.BindingKind, "binding": risk.Permission.Binding, "binding_namespace": risk.Permission.Namespace, "role": risk.Permission.Role, "api_groups": clone(risk.Permission.APIGroups), "resources": clone(risk.Permission.Resources), "verbs": clone(risk.Permission.Verbs), "resource_names": clone(risk.Permission.ResourceNames), "non_resource_urls": clone(risk.Permission.NonResourceURLs), "assertion": "POTENTIAL"}})
	}
	q3Basis := domain.AnalysisBasis{WorkloadUID: basis.WorkloadUID, WorkloadGeneration: basis.WorkloadGeneration, WorkloadResourceVersion: basis.WorkloadResourceVersion, ServiceAccount: basis.ServiceAccount, RBACResources: append([]domain.ResourceVersion(nil), basis.RBACResources...), CollectedAt: basis.CollectedAt}
	artifactModel := Artifact{
		SchemaVersion:  artifactSchemaVersion,
		AnalysisRunID:  run.AnalysisRunID,
		Workload:       cleanWorkloadRef(run.WorkloadRef),
		ServiceAccount: ServiceAccountIdentity{Name: outcome.ServiceAccount.Name, Namespace: outcome.ServiceAccount.Namespace, UID: outcome.ServiceAccount.UID, ResourceVersion: outcome.ServiceAccount.ResourceVersion, AutomountServiceAccountToken: cloneBool(outcome.ServiceAccount.AutomountServiceAccountToken)},
		Basis:          q3Basis,
		Complete:       outcome.Complete,
		Permissions:    outcome.Permissions,
		Risks:          outcome.Risks,
		Diagnostics:    outcome.Diagnostics,
	}
	artifact, err := json.Marshal(artifactModel)
	if err != nil {
		return MappedResult{}, errors.New("q3: encode minimized evidence")
	}
	digest := sha256.Sum256(artifact)
	serviceAccountAutomountConfigured := outcome.ServiceAccount.AutomountServiceAccountToken != nil
	serviceAccountAutomount := true // Kubernetes default when the ServiceAccount field is omitted.
	if outcome.ServiceAccount.AutomountServiceAccountToken != nil {
		serviceAccountAutomount = *outcome.ServiceAccount.AutomountServiceAccountToken
	}
	evidence := domain.Evidence{SchemaVersion: domain.SchemaVersion, EvidenceID: evidenceID, Source: "RBAC_ANALYZER", EvidenceType: "CONFIG_FRAGMENT", SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: ptrWorkload(cleanWorkloadRef(run.WorkloadRef))}, AssertionLevel: domain.AssertionDerived, Summary: fmt.Sprintf("RBAC analysis for %s/%s produced %d effective permission rule(s) and %d potential risk finding(s)", run.WorkloadRef.Namespace, run.WorkloadRef.Name, len(outcome.Permissions), len(findings)), Sensitive: false, Redacted: true, CollectedAt: collected, Producer: "KUBEGUARD_FUSION_Q3", ProducerVersion: "1", AnalysisRunID: run.AnalysisRunID, Attributes: map[string]any{"artifact_schema_version": artifactSchemaVersion, "artifact_sha256": hex.EncodeToString(digest[:]), "analysis_basis": q3Basis, "service_account": outcome.ServiceAccount.Name, "service_account_automount_service_account_token_configured": serviceAccountAutomountConfigured, "service_account_automount_service_account_token": serviceAccountAutomount, "effective_permission_count": len(outcome.Permissions), "finding_count": len(findings), "complete_coverage": outcome.Complete, "diagnostic_codes": append([]string(nil), outcome.Diagnostics...)}}
	return MappedResult{Evidence: evidence, Findings: findings, Artifact: artifact, CompleteCoverage: outcome.Complete}, nil
}

func cloneBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

// DecodeArtifact strictly decodes a Q3 evidence payload for read-only Profile
// projections. Unknown versions/fields fail closed rather than being presented
// as complete coverage.
func DecodeArtifact(data []byte) (Artifact, error) {
	var out Artifact
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&out); err != nil {
		return Artifact{}, ErrInvalidResult
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return Artifact{}, ErrInvalidResult
	}
	if out.SchemaVersion != artifactSchemaVersion || out.AnalysisRunID == "" || out.Workload.Kind != "Deployment" || out.Workload.APIVersion != "apps/v1" || out.ServiceAccount.Name == "" || out.ServiceAccount.Namespace != out.Workload.Namespace || out.ServiceAccount.UID == "" || out.ServiceAccount.ResourceVersion == "" {
		return Artifact{}, ErrInvalidResult
	}
	if !out.Complete && len(out.Diagnostics) == 0 {
		return Artifact{}, ErrInvalidResult
	}
	if out.Basis.WorkloadUID != out.Workload.UID || out.Basis.WorkloadGeneration <= 0 || out.Basis.WorkloadResourceVersion == "" || out.Basis.ServiceAccount == nil || out.Basis.ServiceAccount.Ref == nil || out.Basis.ServiceAccount.Ref.Cluster != out.Workload.Cluster || out.Basis.ServiceAccount.Ref.Namespace != out.ServiceAccount.Namespace || out.Basis.ServiceAccount.Ref.Kind != "ServiceAccount" || out.Basis.ServiceAccount.Ref.APIVersion != "v1" || out.Basis.ServiceAccount.Ref.Name != out.ServiceAccount.Name || out.Basis.ServiceAccount.UID != out.ServiceAccount.UID || out.Basis.ServiceAccount.ResourceVersion != out.ServiceAccount.ResourceVersion {
		return Artifact{}, ErrInvalidResult
	}
	return out, nil
}

func ptrWorkload(w domain.WorkloadRef) *domain.WorkloadRef { return &w }
func sameWorkloadIdentity(a, b domain.WorkloadRef) bool {
	return a.Cluster == b.Cluster && a.Namespace == b.Namespace && a.Kind == b.Kind && a.Name == b.Name && a.UID == b.UID && a.APIVersion == b.APIVersion
}
func sameResourceVersion(a domain.ResourceVersion, b *domain.ResourceVersion) bool {
	return b != nil && a.Ref != nil && b.Ref != nil && a.Ref.LogicalKey() == b.Ref.LogicalKey() && a.Ref.APIVersion == b.Ref.APIVersion && a.UID == b.UID && a.Generation == b.Generation && a.ResourceVersion == b.ResourceVersion
}
func sameResourceVersions(a, b []domain.ResourceVersion) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]domain.ResourceVersion{}
	for _, v := range a {
		if v.Ref == nil {
			return false
		}
		m[v.Ref.LogicalKey()] = v
	}
	for _, v := range b {
		if v.Ref == nil {
			return false
		}
		got, ok := m[v.Ref.LogicalKey()]
		if !ok || got.UID != v.UID || got.Generation != v.Generation || got.ResourceVersion != v.ResourceVersion || got.Ref.APIVersion != v.Ref.APIVersion {
			return false
		}
	}
	return true
}

// SameReadBasis reports whether two reads observed the same Workload-linked
// ServiceAccount and RBAC objects. It intentionally compares opaque
// resourceVersions for equality and never interprets them numerically.
func SameReadBasis(a, b Outcome) bool {
	return sameWorkloadIdentity(a.Workload, b.Workload) &&
		sameResourceVersion(a.ServiceAccountVersion, &b.ServiceAccountVersion) &&
		sameResourceVersions(a.RBACVersions, b.RBACVersions)
}

func validateResourceVersions(ref domain.WorkloadRef, o Outcome) error {
	sa := o.ServiceAccountVersion
	if sa.Ref == nil || sa.Ref.Cluster != ref.Cluster || sa.Ref.Namespace != ref.Namespace || sa.Ref.Kind != "ServiceAccount" || sa.Ref.APIVersion != "v1" || sa.Ref.Name != o.ServiceAccount.Name || sa.Ref.UID != sa.UID || sa.UID == "" || sa.ResourceVersion == "" || sa.UID != o.ServiceAccount.UID || sa.ResourceVersion != o.ServiceAccount.ResourceVersion {
		return ErrInvalidResult
	}
	seen := map[string]bool{}
	for _, v := range o.RBACVersions {
		if v.Ref == nil || v.Ref.Cluster != ref.Cluster || v.Ref.APIVersion != "rbac.authorization.k8s.io/v1" || v.UID == "" || v.Ref.UID != v.UID || v.ResourceVersion == "" || seen[v.Ref.LogicalKey()] {
			return ErrInvalidResult
		}
		seen[v.Ref.LogicalKey()] = true
		switch v.Ref.Kind {
		case "Role", "RoleBinding":
			if v.Ref.Namespace != ref.Namespace {
				return ErrInvalidResult
			}
		case "ClusterRole", "ClusterRoleBinding":
			if v.Ref.Namespace != "" {
				return ErrInvalidResult
			}
		default:
			return ErrInvalidResult
		}
	}
	return nil
}
