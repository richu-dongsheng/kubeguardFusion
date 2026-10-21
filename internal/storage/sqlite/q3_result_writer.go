package sqlite

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

var _ storage.Q3ResultWriter = (*Store)(nil)
var _ storage.Q3NetworkResultWriter = (*Store)(nil)

// SaveQ3Result inserts the sanitized Q3 Evidence metadata and every Finding
// under one SQLite transaction. EvidenceFS bytes are written by q3.ResultService.
func (s *Store) SaveQ3Result(ctx context.Context, evidence domain.Evidence, findings []domain.Finding) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if s == nil || s.db == nil {
		return errors.New("sqlite: store is not open")
	}
	if err := validateQ3Result(evidence, findings); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin Q3 result transaction")
	}
	defer func() { _ = tx.Rollback() }()
	if err := validateQ3AnalysisRunBinding(ctx, tx, evidence); err != nil {
		return err
	}
	if err := insertEvidence(ctx, tx, evidence); err != nil {
		return err
	}
	for _, finding := range findings {
		if err := insertFinding(ctx, tx, finding); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: Q3 result for AnalysisRun", storage.ErrAlreadyExists)
		}
		return fmt.Errorf("sqlite: commit Q3 result transaction")
	}
	return nil
}

// SaveQ3NetworkResult inserts one network Evidence and its Findings atomically.
// The v7 source-scoped unique index allows the same AnalysisRun to retain its
// independent RBAC result from migration v6.
func (s *Store) SaveQ3NetworkResult(ctx context.Context, evidence domain.Evidence, hubbleEvidence *domain.Evidence, findings []domain.Finding) error {
	if err := requireContext(ctx); err != nil {
		return err
	}
	if s == nil || s.db == nil {
		return errors.New("sqlite: store is not open")
	}
	if err := validateQ3NetworkResult(evidence, findings); err != nil {
		return err
	}
	if hubbleEvidence != nil {
		hubbleEvidenceID, _ := evidence.Attributes["hubble_evidence_id"].(string)
		hubbleObserved, _ := evidence.Attributes["hubble_observed"].(bool)
		if !hubbleObserved || hubbleEvidenceID != hubbleEvidence.EvidenceID {
			return fmt.Errorf("%w: Q3 network Evidence does not authorize linked Hubble Evidence", storage.ErrInvalidArgument)
		}
		if err := validateQ3HubbleEvidence(*hubbleEvidence, evidence); err != nil {
			return err
		}
	} else if hubbleEvidenceID, _ := evidence.Attributes["hubble_evidence_id"].(string); hubbleEvidenceID != "" {
		return fmt.Errorf("%w: Q3 network Evidence references missing Hubble Evidence", storage.ErrInvalidArgument)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin Q3 network result transaction")
	}
	defer func() { _ = tx.Rollback() }()
	if err := validateQ3AnalysisRunBinding(ctx, tx, evidence); err != nil {
		return err
	}
	if err := insertEvidence(ctx, tx, evidence); err != nil {
		return err
	}
	if hubbleEvidence != nil {
		if err := validateQ3AnalysisRunBinding(ctx, tx, *hubbleEvidence); err != nil {
			return err
		}
		if err := insertEvidence(ctx, tx, *hubbleEvidence); err != nil {
			return err
		}
	}
	for _, finding := range findings {
		if err := insertFinding(ctx, tx, finding); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: Q3 network result for AnalysisRun", storage.ErrAlreadyExists)
		}
		return fmt.Errorf("sqlite: commit Q3 network result transaction")
	}
	return nil
}

func validateQ3AnalysisRunBinding(ctx context.Context, tx *sql.Tx, e domain.Evidence) error {
	var runDoc, basisDoc string
	err := tx.QueryRowContext(ctx, `SELECT r.doc,b.doc FROM analysis_runs r JOIN analysis_bases b ON b.analysis_run_id=r.analysis_run_id WHERE r.analysis_run_id=?`, e.AnalysisRunID).Scan(&runDoc, &basisDoc)
	if err != nil {
		return fmt.Errorf("%w: AnalysisRun basis missing", storage.ErrInvalidArgument)
	}
	var persistedRun domain.AnalysisRun
	if err := json.Unmarshal([]byte(runDoc), &persistedRun); err != nil {
		return errors.New("sqlite: decode persisted Q3 AnalysisRun")
	}
	var persistedBasis domain.AnalysisBasis
	if err := json.Unmarshal([]byte(basisDoc), &persistedBasis); err != nil {
		return errors.New("sqlite: decode persisted Q3 AnalysisBasis")
	}
	ref := e.SubjectRef.Workload
	if persistedRun.AnalysisRunID != e.AnalysisRunID || persistedRun.WorkloadRef.Kind != "Deployment" || persistedRun.WorkloadRef.APIVersion != "apps/v1" || ref.Cluster == "" || ref.Namespace == "" || !sameWorkloadRef(&persistedRun.WorkloadRef, ref) || ref.UID == "" || ref.UID != persistedBasis.WorkloadUID || persistedRun.InputBasis == nil || !sameQ3Basis(*persistedRun.InputBasis, persistedBasis) || ((e.Source == "NETWORK_ANALYZER" || e.Source == "HUBBLE") && !sameQ3NetworkBasis(*persistedRun.InputBasis, persistedBasis)) {
		return fmt.Errorf("%w: Q3 Evidence workload identity mismatch", storage.ErrConflict)
	}
	if !validQ3Basis(persistedBasis, *ref) {
		return fmt.Errorf("%w: Q3 AnalysisBasis is invalid", storage.ErrConflict)
	}
	rawBasis, ok := e.Attributes["analysis_basis"]
	if !ok {
		return fmt.Errorf("%w: Q3 Evidence basis missing", storage.ErrConflict)
	}
	encoded, err := json.Marshal(rawBasis)
	if err != nil {
		return fmt.Errorf("%w: invalid Q3 Evidence basis", storage.ErrInvalidArgument)
	}
	var evidenceBasis domain.AnalysisBasis
	if err := json.Unmarshal(encoded, &evidenceBasis); err != nil {
		return fmt.Errorf("%w: invalid Q3 Evidence basis", storage.ErrInvalidArgument)
	}
	if !sameQ3Basis(evidenceBasis, persistedBasis) || ((e.Source == "NETWORK_ANALYZER" || e.Source == "HUBBLE") && !sameQ3NetworkBasis(evidenceBasis, persistedBasis)) {
		return fmt.Errorf("%w: Q3 Evidence basis does not match persisted AnalysisBasis", storage.ErrConflict)
	}
	if e.Source == "NETWORK_ANALYZER" {
		rbacEvidenceID, ok := e.Attributes["rbac_evidence_id"].(string)
		if !ok {
			return fmt.Errorf("%w: Q3 network Evidence RBAC link is invalid", storage.ErrConflict)
		}
		if rbacEvidenceID != "" {
			var document string
			if err := tx.QueryRowContext(ctx, `SELECT doc FROM evidence WHERE evidence_id=? AND analysis_run_id=? AND source='RBAC_ANALYZER'`, rbacEvidenceID, e.AnalysisRunID).Scan(&document); err != nil {
				return fmt.Errorf("%w: Q3 network Evidence references missing RBAC Evidence", storage.ErrConflict)
			}
			var rbacEvidence domain.Evidence
			if err := json.Unmarshal([]byte(document), &rbacEvidence); err != nil || !sameWorkloadRef(rbacEvidence.SubjectRef.Workload, e.SubjectRef.Workload) {
				return fmt.Errorf("%w: Q3 network Evidence references unrelated RBAC Evidence", storage.ErrConflict)
			}
		}
	}
	if e.Source == "HUBBLE" {
		networkEvidenceID, ok := e.Attributes["network_evidence_id"].(string)
		if !ok || networkEvidenceID == "" {
			return fmt.Errorf("%w: Hubble Evidence network link is invalid", storage.ErrConflict)
		}
		var document string
		if err := tx.QueryRowContext(ctx, `SELECT doc FROM evidence WHERE evidence_id=? AND analysis_run_id=? AND source='NETWORK_ANALYZER'`, networkEvidenceID, e.AnalysisRunID).Scan(&document); err != nil {
			return fmt.Errorf("%w: Hubble Evidence references missing network Evidence", storage.ErrConflict)
		}
		var networkEvidence domain.Evidence
		if err := json.Unmarshal([]byte(document), &networkEvidence); err != nil || !sameWorkloadRef(networkEvidence.SubjectRef.Workload, e.SubjectRef.Workload) {
			return fmt.Errorf("%w: Hubble Evidence references unrelated network Evidence", storage.ErrConflict)
		}
	}
	return nil
}

func sameQ3Basis(a, b domain.AnalysisBasis) bool {
	return a.WorkloadUID != "" && a.WorkloadUID == b.WorkloadUID &&
		a.WorkloadGeneration != 0 && a.WorkloadGeneration == b.WorkloadGeneration &&
		a.WorkloadResourceVersion != "" && a.WorkloadResourceVersion == b.WorkloadResourceVersion &&
		a.ServiceAccount != nil && b.ServiceAccount != nil && sameResourceBasis(a.ServiceAccount, b.ServiceAccount) && sameRBACBasis(a.RBACResources, b.RBACResources)
}

func validQ3Basis(b domain.AnalysisBasis, workload domain.WorkloadRef) bool {
	if b.WorkloadUID != workload.UID || b.WorkloadGeneration <= 0 || b.WorkloadResourceVersion == "" || b.ServiceAccount == nil {
		return false
	}
	sa := b.ServiceAccount
	if sa.Ref == nil || sa.Ref.Cluster != workload.Cluster || sa.Ref.Namespace != workload.Namespace || sa.Ref.Kind != "ServiceAccount" || sa.Ref.APIVersion != "v1" || sa.Ref.Name == "" || sa.UID == "" || sa.Ref.UID != sa.UID || sa.ResourceVersion == "" {
		return false
	}
	seen := map[string]bool{}
	for _, resource := range b.RBACResources {
		if resource.Ref == nil || resource.Ref.Cluster != workload.Cluster || resource.UID == "" || resource.Ref.UID != resource.UID || resource.ResourceVersion == "" || resource.Ref.APIVersion != "rbac.authorization.k8s.io/v1" || seen[resource.Ref.LogicalKey()] {
			return false
		}
		seen[resource.Ref.LogicalKey()] = true
		switch resource.Ref.Kind {
		case "Role", "RoleBinding":
			if resource.Ref.Namespace != workload.Namespace {
				return false
			}
		case "ClusterRole", "ClusterRoleBinding":
			if resource.Ref.Namespace != "" {
				return false
			}
		default:
			return false
		}
	}
	return validQ3NetworkBasis(b, workload)
}

func sameQ3NetworkBasis(a, b domain.AnalysisBasis) bool {
	return sameQ3ResourceVersions(a.NetworkPolicies, b.NetworkPolicies) && sameQ3ResourceVersions(a.Services, b.Services) && sameQ3ResourceVersions(a.EndpointSlices, b.EndpointSlices) && sameQ3ResourceVersions(a.Namespaces, b.Namespaces)
}

func sameQ3ResourceVersions(a, b []domain.ResourceVersion) bool {
	if len(a) != len(b) {
		return false
	}
	byKey := make(map[string]domain.ResourceVersion, len(a))
	for _, value := range a {
		if value.Ref == nil {
			return false
		}
		key := value.Ref.LogicalKey()
		if _, exists := byKey[key]; exists {
			return false
		}
		byKey[key] = value
	}
	for _, value := range b {
		if value.Ref == nil {
			return false
		}
		previous, exists := byKey[value.Ref.LogicalKey()]
		if !exists || !sameResourceBasis(&previous, &value) {
			return false
		}
	}
	return true
}

func validQ3NetworkBasis(b domain.AnalysisBasis, workload domain.WorkloadRef) bool {
	sets := []struct {
		values            []domain.ResourceVersion
		kind, api         string
		namespaceRequired bool
	}{
		{b.NetworkPolicies, "NetworkPolicy", "networking.k8s.io/v1", true},
		{b.Services, "Service", "v1", true},
		{b.EndpointSlices, "EndpointSlice", "discovery.k8s.io/v1", true},
		{b.Namespaces, "Namespace", "v1", false},
	}
	seen := map[string]bool{}
	for _, set := range sets {
		for _, resource := range set.values {
			if resource.Ref == nil || resource.Ref.Cluster != workload.Cluster || resource.UID == "" || resource.Ref.UID != resource.UID || resource.ResourceVersion == "" || seen[resource.Ref.LogicalKey()] {
				return false
			}
			seen[resource.Ref.LogicalKey()] = true
			validKind := resource.Ref.Kind == set.kind && resource.Ref.APIVersion == set.api
			if set.kind == "NetworkPolicy" && resource.Ref.APIVersion == "cilium.io/v2" {
				switch resource.Ref.Kind {
				case "CiliumNetworkPolicy":
					validKind = resource.Ref.Namespace != ""
				case "CiliumClusterwideNetworkPolicy":
					validKind = resource.Ref.Namespace == ""
				}
			}
			if !validKind {
				return false
			}
			if set.kind == "NetworkPolicy" {
				if resource.Ref.Kind == "NetworkPolicy" && resource.Ref.Namespace != workload.Namespace {
					return false
				}
				if resource.Ref.Kind == "CiliumNetworkPolicy" && resource.Ref.Namespace != workload.Namespace {
					return false
				}
				continue
			}
			if set.namespaceRequired && (resource.Ref.Namespace != workload.Namespace || resource.Ref.Namespace == "") {
				return false
			}
			if !set.namespaceRequired && (resource.Ref.Namespace != "" || resource.Ref.APIVersion != "v1") {
				return false
			}
		}
	}
	return true
}

func validateQ3Result(e domain.Evidence, findings []domain.Finding) error {
	if e.SchemaVersion != domain.SchemaVersion || e.EvidenceID == "" || e.Source != "RBAC_ANALYZER" || e.EvidenceType != "CONFIG_FRAGMENT" || e.AnalysisRunID == "" || e.RawRef != "q3/"+e.AnalysisRunID+"/"+e.EvidenceID+".json" || e.SubjectRef.Kind != domain.SubjectKindWorkload || e.SubjectRef.Workload == nil || e.SubjectRef.Workload.Kind != "Deployment" || e.SubjectRef.Workload.APIVersion != "apps/v1" || e.SubjectRef.Image != nil || e.SubjectRef.Resource != nil || e.Sensitive || !e.Redacted || e.AssertionLevel != domain.AssertionDerived || e.CollectedAt.IsZero() || e.Producer != "KUBEGUARD_FUSION_Q3" || e.ProducerVersion != "1" {
		return fmt.Errorf("%w: invalid Q3 Evidence", storage.ErrInvalidArgument)
	}
	digest, ok := e.Attributes["artifact_sha256"].(string)
	if !ok || len(digest) != 64 {
		return fmt.Errorf("%w: Q3 Evidence integrity digest missing", storage.ErrInvalidArgument)
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return fmt.Errorf("%w: Q3 Evidence integrity digest is invalid", storage.ErrInvalidArgument)
	}
	allowedAttributes := map[string]bool{"artifact_schema_version": true, "artifact_sha256": true, "analysis_basis": true, "service_account": true, "service_account_automount_service_account_token_configured": true, "service_account_automount_service_account_token": true, "effective_permission_count": true, "finding_count": true, "complete_coverage": true, "diagnostic_codes": true}
	if len(e.Attributes) != len(allowedAttributes) {
		return fmt.Errorf("%w: invalid Q3 Evidence attribute set", storage.ErrInvalidArgument)
	}
	for key := range e.Attributes {
		if !allowedAttributes[key] {
			return fmt.Errorf("%w: invalid Q3 Evidence attribute set", storage.ErrInvalidArgument)
		}
	}
	seen := map[string]bool{}
	canonicalKeys := map[string]bool{}
	for _, f := range findings {
		if f.SchemaVersion != domain.SchemaVersion || f.FindingID == "" || f.Stage != domain.StageQ3 || f.Scope != domain.ScopeWorkload || f.SubjectRef.Kind != domain.SubjectKindWorkload || f.SubjectRef.Image != nil || f.SubjectRef.Resource != nil || f.AnalysisRunID != e.AnalysisRunID || !sameWorkloadRef(f.SubjectRef.Workload, e.SubjectRef.Workload) || !strings.HasPrefix(f.RuleID, "Q3.RBAC.") || f.SourceRuleID != f.RuleID || !strings.HasPrefix(f.CanonicalKey, "Q3.RBAC.") || f.Category != "RBAC" || f.Title == "" || f.Description == "" || f.Producer != "KUBEGUARD_FUSION_Q3" || f.ProducerVersion != "1" || f.Fixable || f.AssertionLevel != domain.AssertionPotential || !f.Severity.IsValid() || !f.EffectState.IsValid() || !f.AssertionLevel.IsValid() || !f.Confidence.IsValid() || seen[f.FindingID] || canonicalKeys[f.CanonicalKey] {
			return fmt.Errorf("%w: invalid Q3 Finding identity or state", storage.ErrInvalidArgument)
		}
		seen[f.FindingID] = true
		canonicalKeys[f.CanonicalKey] = true
		if len(f.EvidenceRefs) != 1 {
			return fmt.Errorf("%w: Q3 Finding must link exactly one Q3 Evidence record", storage.ErrInvalidArgument)
		}
		linked := false
		for _, ref := range f.EvidenceRefs {
			if ref.EvidenceID == e.EvidenceID {
				linked = true
				break
			}
		}
		if !linked {
			return fmt.Errorf("%w: Q3 Finding has no supporting Evidence reference", storage.ErrInvalidArgument)
		}
		if assertion, ok := f.Attributes["assertion"].(string); !ok || assertion != "POTENTIAL" {
			return fmt.Errorf("%w: Q3 Finding assertion must remain potential", storage.ErrInvalidArgument)
		}
	}
	return nil
}

func validateQ3NetworkResult(e domain.Evidence, findings []domain.Finding) error {
	if e.SchemaVersion != domain.SchemaVersion || e.EvidenceID == "" || e.Source != "NETWORK_ANALYZER" || e.EvidenceType != "CONFIG_FRAGMENT" || e.AnalysisRunID == "" || e.RawRef != "q3-network/"+e.AnalysisRunID+"/"+e.EvidenceID+".json" || e.SubjectRef.Kind != domain.SubjectKindWorkload || e.SubjectRef.Workload == nil || e.SubjectRef.Workload.Kind != "Deployment" || e.SubjectRef.Workload.APIVersion != "apps/v1" || e.SubjectRef.Image != nil || e.SubjectRef.Resource != nil || e.Sensitive || !e.Redacted || e.AssertionLevel != domain.AssertionDerived || e.CollectedAt.IsZero() || e.Producer != "KUBEGUARD_FUSION_Q3" || e.ProducerVersion != "1" {
		return fmt.Errorf("%w: invalid Q3 network Evidence", storage.ErrInvalidArgument)
	}
	digest, ok := e.Attributes["artifact_sha256"].(string)
	if !ok || len(digest) != 64 {
		return fmt.Errorf("%w: Q3 network Evidence digest missing", storage.ErrInvalidArgument)
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return fmt.Errorf("%w: Q3 network Evidence digest invalid", storage.ErrInvalidArgument)
	}
	hubbleEvidenceID, ok := e.Attributes["hubble_evidence_id"].(string)
	if !ok || (hubbleEvidenceID != "" && strings.ContainsAny(hubbleEvidenceID, "\x00\r\n")) {
		return fmt.Errorf("%w: Q3 network Hubble Evidence reference invalid", storage.ErrInvalidArgument)
	}
	hubbleObserved, ok := e.Attributes["hubble_observed"].(bool)
	if !ok || hubbleObserved != (hubbleEvidenceID != "") {
		return fmt.Errorf("%w: Q3 network Hubble observation link is inconsistent", storage.ErrInvalidArgument)
	}
	allowed := map[string]bool{"artifact_schema_version": true, "artifact_sha256": true, "analysis_basis": true, "finding_count": true, "complete_coverage": true, "diagnostic_codes": true, "cilium_policy_count": true, "hubble_observed": true, "rbac_evidence_id": true, "hubble_evidence_id": true}
	if len(e.Attributes) != len(allowed) {
		return fmt.Errorf("%w: invalid Q3 network Evidence attributes", storage.ErrInvalidArgument)
	}
	for key := range e.Attributes {
		if !allowed[key] {
			return fmt.Errorf("%w: invalid Q3 network Evidence attributes", storage.ErrInvalidArgument)
		}
	}
	seen := map[string]bool{}
	canonical := map[string]bool{}
	for _, finding := range findings {
		if finding.SchemaVersion != domain.SchemaVersion || finding.FindingID == "" || finding.Stage != domain.StageQ3 || finding.Scope != domain.ScopeWorkload || finding.SubjectRef.Kind != domain.SubjectKindWorkload || finding.SubjectRef.Workload == nil || finding.SubjectRef.Image != nil || finding.SubjectRef.Resource != nil || finding.AnalysisRunID != e.AnalysisRunID || !sameWorkloadRef(finding.SubjectRef.Workload, e.SubjectRef.Workload) || !strings.HasPrefix(finding.RuleID, "Q3.NETWORK.") || finding.SourceRuleID != finding.RuleID || !strings.HasPrefix(finding.CanonicalKey, "Q3.NETWORK.") || finding.Category != "NETWORK" || finding.Title == "" || finding.Description == "" || finding.Producer != "KUBEGUARD_FUSION_Q3" || finding.ProducerVersion != "1" || finding.Fixable || finding.AssertionLevel != domain.AssertionPotential || !finding.Severity.IsValid() || !finding.EffectState.IsValid() || !finding.Confidence.IsValid() || seen[finding.FindingID] || canonical[finding.CanonicalKey] {
			return fmt.Errorf("%w: invalid Q3 network Finding", storage.ErrInvalidArgument)
		}
		seen[finding.FindingID], canonical[finding.CanonicalKey] = true, true
		if len(finding.EvidenceRefs) != 1 || finding.EvidenceRefs[0].EvidenceID != e.EvidenceID {
			return fmt.Errorf("%w: Q3 network Finding evidence link invalid", storage.ErrInvalidArgument)
		}
		if assertion, ok := finding.Attributes["assertion"].(string); !ok || assertion != "POTENTIAL" {
			return fmt.Errorf("%w: Q3 network Finding assertion invalid", storage.ErrInvalidArgument)
		}
	}
	return nil
}

func validateQ3HubbleEvidence(e, network domain.Evidence) error {
	if e.SchemaVersion != domain.SchemaVersion || e.EvidenceID == "" || e.Source != "HUBBLE" || e.EvidenceType != "NETWORK_FLOW" || e.AnalysisRunID != network.AnalysisRunID || e.RawRef != "q3-hubble/"+e.AnalysisRunID+"/"+e.EvidenceID+".json" || e.SubjectRef.Kind != domain.SubjectKindWorkload || !sameWorkloadRef(e.SubjectRef.Workload, network.SubjectRef.Workload) || e.SubjectRef.Image != nil || e.SubjectRef.Resource != nil || e.AssertionLevel != domain.AssertionObserved || e.Sensitive || !e.Redacted || e.CollectedAt.IsZero() || e.Producer != "KUBEGUARD_FUSION_Q3_HUBBLE" || e.ProducerVersion != "1" {
		return fmt.Errorf("%w: invalid Q3 Hubble Evidence", storage.ErrInvalidArgument)
	}
	sha, ok := e.Attributes["artifact_sha256"].(string)
	if !ok || len(sha) != 64 {
		return fmt.Errorf("%w: Q3 Hubble artifact digest missing", storage.ErrInvalidArgument)
	}
	if _, err := hex.DecodeString(sha); err != nil {
		return fmt.Errorf("%w: Q3 Hubble artifact digest invalid", storage.ErrInvalidArgument)
	}
	allowed := map[string]bool{"artifact_sha256": true, "analysis_basis": true, "capture_status": true, "window_start": true, "window_end": true, "flow_count": true, "forwarded_count": true, "dropped_count": true, "lost_events": true, "truncated": true, "hubble_evidence_id": true, "network_evidence_id": true}
	if len(e.Attributes) != len(allowed) {
		return fmt.Errorf("%w: invalid Q3 Hubble Evidence attributes", storage.ErrInvalidArgument)
	}
	for key := range e.Attributes {
		if !allowed[key] {
			return fmt.Errorf("%w: invalid Q3 Hubble Evidence attributes", storage.ErrInvalidArgument)
		}
	}
	if e.Attributes["hubble_evidence_id"] != e.EvidenceID || e.Attributes["network_evidence_id"] != network.EvidenceID {
		return fmt.Errorf("%w: Q3 Hubble Evidence links are inconsistent", storage.ErrInvalidArgument)
	}
	if _, ok := e.Attributes["analysis_basis"]; !ok {
		return fmt.Errorf("%w: Q3 Hubble AnalysisBasis missing", storage.ErrInvalidArgument)
	}
	captureStatus, ok := e.Attributes["capture_status"].(string)
	if !ok || (captureStatus != "OBSERVED" && captureStatus != "PARTIAL") {
		return fmt.Errorf("%w: Q3 Hubble capture status invalid", storage.ErrInvalidArgument)
	}
	windowStart, ok := e.Attributes["window_start"].(time.Time)
	if !ok || windowStart.IsZero() {
		return fmt.Errorf("%w: Q3 Hubble window start invalid", storage.ErrInvalidArgument)
	}
	windowEnd, ok := e.Attributes["window_end"].(time.Time)
	if !ok || !windowStart.Before(windowEnd) || windowEnd.After(e.CollectedAt) {
		return fmt.Errorf("%w: Q3 Hubble window end invalid", storage.ErrInvalidArgument)
	}
	flowCount, ok := evidenceInt(e.Attributes["flow_count"])
	if !ok || flowCount <= 0 || flowCount > 5000 {
		return fmt.Errorf("%w: Q3 Hubble flow count invalid", storage.ErrInvalidArgument)
	}
	forwardedCount, ok := evidenceInt(e.Attributes["forwarded_count"])
	if !ok || forwardedCount > flowCount {
		return fmt.Errorf("%w: Q3 Hubble forwarded count invalid", storage.ErrInvalidArgument)
	}
	droppedCount, ok := evidenceInt(e.Attributes["dropped_count"])
	if !ok || droppedCount > flowCount || forwardedCount+droppedCount > flowCount {
		return fmt.Errorf("%w: Q3 Hubble dropped count invalid", storage.ErrInvalidArgument)
	}
	if _, ok := evidenceUint(e.Attributes["lost_events"]); !ok {
		return fmt.Errorf("%w: Q3 Hubble lost event count invalid", storage.ErrInvalidArgument)
	}
	if _, ok := e.Attributes["truncated"].(bool); !ok {
		return fmt.Errorf("%w: Q3 Hubble truncation marker invalid", storage.ErrInvalidArgument)
	}
	return nil
}

func evidenceInt(value any) (int64, bool) {
	switch v := value.(type) {
	case int:
		return int64(v), v >= 0
	case int32:
		return int64(v), v >= 0
	case int64:
		return v, v >= 0
	case float64:
		return int64(v), v >= 0 && float64(int64(v)) == v
	default:
		return 0, false
	}
}

func evidenceUint(value any) (uint64, bool) {
	switch v := value.(type) {
	case uint:
		return uint64(v), true
	case uint32:
		return uint64(v), true
	case uint64:
		return v, true
	case int:
		return uint64(v), v >= 0
	case int64:
		return uint64(v), v >= 0
	case float64:
		return uint64(v), v >= 0 && float64(uint64(v)) == v
	default:
		return 0, false
	}
}
func sameWorkloadRef(a, b *domain.WorkloadRef) bool {
	return a != nil && b != nil && a.Cluster == b.Cluster && a.Namespace == b.Namespace && a.Kind == b.Kind && a.Name == b.Name && a.UID == b.UID && a.APIVersion == b.APIVersion
}
func sameResourceBasis(a, b *domain.ResourceVersion) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Ref != nil && b.Ref != nil && a.Ref.LogicalKey() == b.Ref.LogicalKey() && a.Ref.APIVersion == b.Ref.APIVersion && a.Ref.UID == a.UID && b.Ref.UID == b.UID && a.UID == b.UID && a.Generation == b.Generation && a.ResourceVersion == b.ResourceVersion
}
func sameRBACBasis(a, b []domain.ResourceVersion) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]domain.ResourceVersion{}
	seen := map[string]bool{}
	for _, x := range a {
		if x.Ref == nil || x.UID == "" || x.ResourceVersion == "" || x.Ref.UID != x.UID || seen[x.Ref.LogicalKey()] {
			return false
		}
		seen[x.Ref.LogicalKey()] = true
		m[x.Ref.LogicalKey()] = x
	}
	seen = map[string]bool{}
	for _, x := range b {
		if x.Ref == nil || x.UID == "" || x.ResourceVersion == "" || x.Ref.UID != x.UID || seen[x.Ref.LogicalKey()] {
			return false
		}
		seen[x.Ref.LogicalKey()] = true
		y, ok := m[x.Ref.LogicalKey()]
		if !ok || !sameResourceBasis(&x, &y) {
			return false
		}
	}
	return true
}
