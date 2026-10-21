package q3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	rawEvidence "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

const (
	previousNetworkArtifactSchemaVersion = "1.0"
	networkArtifactSchemaVersion         = "1.1"
)

var ErrInvalidNetworkResult = errors.New("q3: invalid network result")
var ErrNetworkDuplicateResult = errors.New("q3: AnalysisRun already has a network result")

type NetworkArtifact struct {
	SchemaVersion     string                              `json:"artifact_schema_version"`
	AnalysisRunID     string                              `json:"analysis_run_id"`
	Workload          domain.WorkloadRef                  `json:"workload"`
	Basis             domain.AnalysisBasis                `json:"analysis_basis"`
	ResourceVersions  []domain.ResourceVersion            `json:"source_resource_versions"`
	Complete          bool                                `json:"complete_coverage"`
	HubbleObserved    bool                                `json:"hubble_observed"`
	Hubble            *HubbleCapture                      `json:"hubble,omitempty"`
	CiliumPolicyCount int                                 `json:"cilium_policy_count"`
	ReadStatus        []cluster.NetworkResourceReadStatus `json:"read_status"`
	Diagnostics       []string                            `json:"diagnostics,omitempty"`
	Services          []ServiceExposure                   `json:"services"`
	Policies          []PolicyAssessment                  `json:"policies"`
	Risks             []NetworkRisk                       `json:"risks"`
	Paths             []PotentialPath                     `json:"potential_paths"`
	RBACEvidenceID    string                              `json:"rbac_evidence_id,omitempty"`
}

type MappedNetworkResult struct {
	Evidence         domain.Evidence
	HubbleEvidence   *domain.Evidence
	Findings         []domain.Finding
	Artifact         []byte
	HubbleArtifact   []byte
	CompleteCoverage bool
}

type NetworkResultMapper struct {
	IDs   IDSource
	Clock ResultClock
}

func (m NetworkResultMapper) Map(run domain.AnalysisRun, outcome NetworkOutcome) (MappedNetworkResult, error) {
	if m.IDs == nil || m.Clock == nil || run.AnalysisRunID == "" || run.InputBasis == nil || run.WorkloadRef.Kind != "Deployment" || run.WorkloadRef.APIVersion != "apps/v1" || !sameWorkloadIdentity(run.WorkloadRef, outcome.Workload) {
		return MappedNetworkResult{}, ErrInvalidNetworkResult
	}
	inputBasis := *run.InputBasis
	basis := domain.AnalysisBasis{
		WorkloadUID: inputBasis.WorkloadUID, WorkloadGeneration: inputBasis.WorkloadGeneration, WorkloadResourceVersion: inputBasis.WorkloadResourceVersion,
		ServiceAccount: inputBasis.ServiceAccount, RBACResources: append([]domain.ResourceVersion(nil), inputBasis.RBACResources...),
		NetworkPolicies: append([]domain.ResourceVersion(nil), inputBasis.NetworkPolicies...), Services: append([]domain.ResourceVersion(nil), inputBasis.Services...),
		EndpointSlices: append([]domain.ResourceVersion(nil), inputBasis.EndpointSlices...), Namespaces: append([]domain.ResourceVersion(nil), inputBasis.Namespaces...),
		CollectedAt: inputBasis.CollectedAt,
	}
	if basis.WorkloadUID != run.WorkloadRef.UID || basis.WorkloadGeneration <= 0 || basis.WorkloadResourceVersion == "" || outcome.WorkloadGeneration != basis.WorkloadGeneration || outcome.WorkloadResourceVersion != basis.WorkloadResourceVersion {
		return MappedNetworkResult{}, ErrInvalidNetworkResult
	}
	if !sameResourceVersions(outcome.NetworkPolicies, basis.NetworkPolicies) || !sameResourceVersions(outcome.Services, basis.Services) || !sameResourceVersions(outcome.EndpointSlices, basis.EndpointSlices) || !sameResourceVersions(outcome.Namespaces, basis.Namespaces) {
		return MappedNetworkResult{}, ErrInvalidNetworkResult
	}
	if (!outcome.Complete && len(outcome.Diagnostics) == 0) || !validNetworkDiagnostics(outcome.Diagnostics) {
		return MappedNetworkResult{}, ErrInvalidNetworkResult
	}
	if !validNetworkReadCoverage(outcome.ReadStatus, outcome.Complete) {
		return MappedNetworkResult{}, ErrInvalidNetworkResult
	}
	if err := validateNetworkResourceVersions(run.WorkloadRef, outcome.ResourceVersions); err != nil {
		return MappedNetworkResult{}, ErrInvalidNetworkResult
	}
	collected := m.Clock.Now().UTC()
	if collected.IsZero() {
		return MappedNetworkResult{}, ErrInvalidNetworkResult
	}
	evidenceID, err := m.IDs.NewID(domain.PrefixEvidence)
	if err != nil {
		return MappedNetworkResult{}, errors.New("q3: generate network evidence id")
	}
	hubbleCapture, hubbleEvidence, hubbleArtifact, err := mapHubbleCapture(m.IDs, evidenceID, run, inputBasis, outcome)
	if err != nil {
		return MappedNetworkResult{}, err
	}
	paths := clonePotentialPaths(outcome.Paths)
	if len(paths) > 0 && outcome.RBACEvidenceID == "" {
		return MappedNetworkResult{}, ErrInvalidNetworkResult
	}
	for i := range paths {
		if len(paths[i].Nodes) < 5 || len(paths[i].Edges) < 4 || paths[i].AssertionLevel != string(domain.AssertionPotential) || paths[i].Reachability != NetworkUnknown || paths[i].SensitiveRule == "" {
			return MappedNetworkResult{}, ErrInvalidNetworkResult
		}
		paths[i].EvidenceIDs = appendUniqueString(paths[i].EvidenceIDs, evidenceID)
		if outcome.RBACEvidenceID != "" {
			paths[i].EvidenceIDs = appendUniqueString(paths[i].EvidenceIDs, outcome.RBACEvidenceID)
		}
		for edgeIndex := range paths[i].Edges {
			if paths[i].Edges[edgeIndex].Relation == "HAS_POTENTIAL_PERMISSION" && outcome.RBACEvidenceID != "" {
				paths[i].Edges[edgeIndex].EvidenceIDs = appendUniqueString(paths[i].Edges[edgeIndex].EvidenceIDs, outcome.RBACEvidenceID)
			} else {
				paths[i].Edges[edgeIndex].EvidenceIDs = appendUniqueString(paths[i].Edges[edgeIndex].EvidenceIDs, evidenceID)
			}
		}
		paths[i].PathID = fmt.Sprintf("q3-path-%x", sha256.Sum256([]byte(run.AnalysisRunID+"|"+paths[i].SensitiveRule+"|"+paths[i].Nodes[1].LogicalKey)))
	}
	findings := make([]domain.Finding, 0, len(outcome.Risks))
	seenRisk := map[string]bool{}
	for _, risk := range outcome.Risks {
		if (risk.ID != "Q3.NETWORK.EXTERNAL_SERVICE" && risk.ID != "Q3.NETWORK.EXTERNAL_TO_SENSITIVE_RBAC") || risk.ServiceName == "" || risk.Title == "" || risk.Reason == "" || !risk.Severity.IsValid() {
			return MappedNetworkResult{}, ErrInvalidNetworkResult
		}
		serviceFound := false
		for _, service := range outcome.ServiceAssessments {
			if service.ServiceName == risk.ServiceName && service.EndpointCount > 0 && service.ExposureClass != "CLUSTER_INTERNAL" && (service.IngressState == NetworkAllowed || service.IngressState == NetworkPartiallyBlocked) {
				serviceFound = true
				break
			}
		}
		if !serviceFound {
			return MappedNetworkResult{}, ErrInvalidNetworkResult
		}
		if risk.ID == "Q3.NETWORK.EXTERNAL_TO_SENSITIVE_RBAC" {
			pathFound := false
			for _, path := range outcome.Paths {
				if path.SensitiveRule != "" {
					pathFound = true
					break
				}
			}
			if !pathFound || outcome.RBACEvidenceID == "" {
				return MappedNetworkResult{}, ErrInvalidNetworkResult
			}
		}
		key := risk.ID + "|" + risk.ServiceName
		if seenRisk[key] {
			return MappedNetworkResult{}, ErrInvalidNetworkResult
		}
		seenRisk[key] = true
		findingID, idErr := m.IDs.NewID(domain.PrefixFinding)
		if idErr != nil {
			return MappedNetworkResult{}, errors.New("q3: generate network finding id")
		}
		hash := sha256.Sum256([]byte(run.WorkloadRef.LogicalKey() + "|" + key))
		findings = append(findings, domain.Finding{
			SchemaVersion: domain.SchemaVersion, FindingID: findingID, Stage: domain.StageQ3, Scope: domain.ScopeWorkload,
			SubjectRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: ptrWorkload(cleanWorkloadRef(run.WorkloadRef))},
			RuleID:     risk.ID, SourceRuleID: risk.ID, CanonicalKey: "Q3.NETWORK." + hex.EncodeToString(hash[:]), Category: "NETWORK",
			Title: risk.Title, Description: risk.Reason, Severity: risk.Severity, EffectState: domain.RiskEffectActive,
			AssertionLevel: domain.AssertionPotential, Confidence: domain.ConfidenceMedium, EvidenceRefs: []domain.EvidenceRef{{EvidenceID: evidenceID}},
			Fixable: false, Producer: "KUBEGUARD_FUSION_Q3", ProducerVersion: "1", AnalysisRunID: run.AnalysisRunID,
			Attributes: map[string]any{"service_name": risk.ServiceName, "assertion": "POTENTIAL"},
		})
	}
	artifactModel := NetworkArtifact{
		SchemaVersion: networkArtifactSchemaVersion, AnalysisRunID: run.AnalysisRunID, Workload: cleanWorkloadRef(run.WorkloadRef),
		Basis: basis, ResourceVersions: append([]domain.ResourceVersion(nil), outcome.ResourceVersions...), Complete: outcome.Complete,
		HubbleObserved: outcome.HubbleObserved, Hubble: hubbleCapture, CiliumPolicyCount: outcome.CiliumPolicyCount,
		ReadStatus: append([]cluster.NetworkResourceReadStatus(nil), outcome.ReadStatus...), Diagnostics: append([]string(nil), outcome.Diagnostics...),
		Services: append([]ServiceExposure(nil), outcome.ServiceAssessments...), Policies: append([]PolicyAssessment(nil), outcome.Policies...),
		Risks: append([]NetworkRisk(nil), outcome.Risks...), Paths: paths, RBACEvidenceID: outcome.RBACEvidenceID,
	}
	artifact, err := json.Marshal(artifactModel)
	if err != nil {
		return MappedNetworkResult{}, errors.New("q3: encode minimized network evidence")
	}
	digest := sha256.Sum256(artifact)
	evidence := domain.Evidence{
		SchemaVersion: domain.SchemaVersion, EvidenceID: evidenceID, Source: "NETWORK_ANALYZER", EvidenceType: "CONFIG_FRAGMENT",
		SubjectRef:     domain.Subject{Kind: domain.SubjectKindWorkload, Workload: ptrWorkload(cleanWorkloadRef(run.WorkloadRef))},
		AssertionLevel: domain.AssertionDerived,
		Summary:        fmt.Sprintf("Network configuration analysis for %s/%s produced %d Service assessment(s), %d policy assessment(s), and %d potential finding(s)", run.WorkloadRef.Namespace, run.WorkloadRef.Name, len(outcome.ServiceAssessments), len(outcome.Policies), len(findings)),
		Sensitive:      false, Redacted: true, CollectedAt: collected, Producer: "KUBEGUARD_FUSION_Q3", ProducerVersion: "1", AnalysisRunID: run.AnalysisRunID,
		Attributes: map[string]any{
			"artifact_schema_version": networkArtifactSchemaVersion, "artifact_sha256": hex.EncodeToString(digest[:]), "analysis_basis": basis,
			"finding_count": len(findings), "complete_coverage": outcome.Complete, "diagnostic_codes": append([]string(nil), outcome.Diagnostics...),
			"cilium_policy_count": outcome.CiliumPolicyCount, "hubble_observed": outcome.HubbleObserved, "rbac_evidence_id": outcome.RBACEvidenceID,
			"hubble_evidence_id": hubbleEvidenceID(hubbleEvidence),
		},
	}
	return MappedNetworkResult{Evidence: evidence, HubbleEvidence: hubbleEvidence, Findings: findings, Artifact: artifact, HubbleArtifact: hubbleArtifact, CompleteCoverage: outcome.Complete}, nil
}

func DecodeNetworkArtifact(data []byte) (NetworkArtifact, error) {
	var out NetworkArtifact
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&out); err != nil {
		return NetworkArtifact{}, ErrInvalidNetworkResult
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return NetworkArtifact{}, ErrInvalidNetworkResult
	}
	if (out.SchemaVersion != networkArtifactSchemaVersion && out.SchemaVersion != previousNetworkArtifactSchemaVersion) || out.AnalysisRunID == "" || out.Workload.Kind != "Deployment" || out.Workload.APIVersion != "apps/v1" || out.Basis.WorkloadUID != out.Workload.UID || out.Basis.WorkloadGeneration <= 0 || out.Basis.WorkloadResourceVersion == "" || (!out.Complete && len(out.Diagnostics) == 0) || !validNetworkDiagnostics(out.Diagnostics) {
		return NetworkArtifact{}, ErrInvalidNetworkResult
	}
	if out.SchemaVersion == previousNetworkArtifactSchemaVersion && (out.Hubble != nil || out.HubbleObserved) {
		return NetworkArtifact{}, ErrInvalidNetworkResult
	}
	if (out.Hubble == nil && out.HubbleObserved) || (out.Hubble != nil && validateHubbleCapture(*out.Hubble, out.Workload, out.HubbleObserved) != nil) {
		return NetworkArtifact{}, ErrInvalidNetworkResult
	}
	if err := validateNetworkResourceVersions(out.Workload, out.ResourceVersions); err != nil {
		return NetworkArtifact{}, ErrInvalidNetworkResult
	}
	if !validNetworkReadCoverage(out.ReadStatus, out.Complete) {
		return NetworkArtifact{}, ErrInvalidNetworkResult
	}
	if !sameResourceVersions(versionsOfKind(out.ResourceVersions, "NetworkPolicy", "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"), out.Basis.NetworkPolicies) || !sameResourceVersions(versionsOfKind(out.ResourceVersions, "Service"), out.Basis.Services) || !sameResourceVersions(versionsOfKind(out.ResourceVersions, "EndpointSlice"), out.Basis.EndpointSlices) || !sameResourceVersions(versionsOfKind(out.ResourceVersions, "Namespace"), out.Basis.Namespaces) {
		return NetworkArtifact{}, ErrInvalidNetworkResult
	}
	return out, nil
}

func versionsOfKind(versions []domain.ResourceVersion, kinds ...string) []domain.ResourceVersion {
	wanted := make(map[string]bool, len(kinds))
	for _, kind := range kinds {
		wanted[kind] = true
	}
	out := make([]domain.ResourceVersion, 0)
	for _, version := range versions {
		if version.Ref != nil && wanted[version.Ref.Kind] {
			out = append(out, version)
		}
	}
	return out
}

func validateNetworkResourceVersions(workload domain.WorkloadRef, versions []domain.ResourceVersion) error {
	seen := map[string]bool{}
	workloadFound := false
	for _, version := range versions {
		if version.Ref == nil || version.Ref.Cluster != workload.Cluster || version.UID == "" || version.Ref.UID != version.UID || version.ResourceVersion == "" || seen[version.Ref.LogicalKey()] {
			return ErrInvalidNetworkResult
		}
		seen[version.Ref.LogicalKey()] = true
		switch version.Ref.Kind {
		case "Deployment":
			if version.Ref.Namespace != workload.Namespace || version.Ref.Name != workload.Name || version.UID != workload.UID || version.Ref.APIVersion != "apps/v1" || version.Generation <= 0 {
				return ErrInvalidNetworkResult
			}
			workloadFound = true
		case "Namespace":
			if version.Ref.Namespace != "" || version.Ref.APIVersion != "v1" {
				return ErrInvalidNetworkResult
			}
		case "ReplicaSet":
			if version.Ref.Namespace != workload.Namespace || version.Ref.APIVersion != "apps/v1" {
				return ErrInvalidNetworkResult
			}
		case "Pod":
			if version.Ref.Namespace == "" || version.Ref.APIVersion != "v1" {
				return ErrInvalidNetworkResult
			}
		case "Service":
			if version.Ref.Namespace != workload.Namespace || version.Ref.APIVersion != "v1" {
				return ErrInvalidNetworkResult
			}
		case "EndpointSlice":
			if version.Ref.Namespace != workload.Namespace || version.Ref.APIVersion != "discovery.k8s.io/v1" {
				return ErrInvalidNetworkResult
			}
		case "NetworkPolicy":
			if version.Ref.Namespace != workload.Namespace || version.Ref.APIVersion != "networking.k8s.io/v1" {
				return ErrInvalidNetworkResult
			}
		case "CiliumNetworkPolicy":
			if version.Ref.Namespace == "" || version.Ref.APIVersion != "cilium.io/v2" {
				return ErrInvalidNetworkResult
			}
		case "CiliumClusterwideNetworkPolicy":
			if version.Ref.Namespace != "" || version.Ref.APIVersion != "cilium.io/v2" {
				return ErrInvalidNetworkResult
			}
		default:
			return ErrInvalidNetworkResult
		}
	}
	if !workloadFound {
		return ErrInvalidNetworkResult
	}
	return nil
}

func validNetworkReadCoverage(statuses []cluster.NetworkResourceReadStatus, complete bool) bool {
	required := map[string]bool{"deployment": false, "namespace": false, "namespaces": false, "pods": false, "replicasets": false, "services": false, "endpointslices": false, "networkpolicies": false, "cilium_policies": false}
	for _, status := range statuses {
		if _, ok := required[status.Resource]; !ok || (!status.Complete && !validNetworkCode(status.Code)) || (status.Complete && status.Code != "" && !validNetworkCode(status.Code)) {
			return false
		}
		if required[status.Resource] {
			return false
		}
		required[status.Resource] = true
		if complete && !status.Complete {
			return false
		}
	}
	for _, present := range required {
		if !present {
			return false
		}
	}
	return true
}

func validNetworkCode(value string) bool {
	if len(value) == 0 || len(value) > 96 {
		return false
	}
	for _, char := range value {
		if (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '_' {
			return false
		}
	}
	return true
}

func validNetworkDiagnostics(values []string) bool {
	for _, value := range values {
		if !validNetworkCode(value) {
			return false
		}
	}
	return true
}

func clonePotentialPaths(in []PotentialPath) []PotentialPath {
	out := make([]PotentialPath, len(in))
	for i := range in {
		out[i] = in[i]
		out[i].Nodes = append([]PathNode(nil), in[i].Nodes...)
		out[i].Edges = append([]PathEdge(nil), in[i].Edges...)
		for j := range out[i].Edges {
			out[i].Edges[j].EvidenceIDs = append([]string(nil), in[i].Edges[j].EvidenceIDs...)
		}
		out[i].EvidenceIDs = append([]string(nil), in[i].EvidenceIDs...)
		out[i].Unverified = append([]string(nil), in[i].Unverified...)
	}
	return out
}

type NetworkRawWriter interface {
	Put(key string, data []byte) (string, error)
	Delete(key string) error
}
type NetworkResultWriter interface {
	SaveQ3NetworkResult(context.Context, domain.Evidence, *domain.Evidence, []domain.Finding) error
}
type PersistedNetworkResult struct {
	Evidence          domain.Evidence
	HubbleEvidence    *domain.Evidence
	Findings          []domain.Finding
	CompleteCoverage  bool
	MetadataPersisted bool
}
type NetworkResultService struct {
	Mapper NetworkResultMapper
	Raw    NetworkRawWriter
	Writer NetworkResultWriter
}

func (s NetworkResultService) Process(ctx context.Context, run domain.AnalysisRun, outcome NetworkOutcome) (PersistedNetworkResult, error) {
	if ctx == nil || ctx.Err() != nil || s.Raw == nil || s.Writer == nil {
		return PersistedNetworkResult{}, ErrPersistence
	}
	mapped, err := s.Mapper.Map(run, outcome)
	if err != nil {
		return PersistedNetworkResult{}, err
	}
	digest := sha256.Sum256(mapped.Artifact)
	want, ok := mapped.Evidence.Attributes["artifact_sha256"].(string)
	if !ok || !equalHex(want, digest[:]) {
		return PersistedNetworkResult{}, ErrInvalidNetworkResult
	}
	key := "q3-network/" + run.AnalysisRunID + "/" + mapped.Evidence.EvidenceID + ".json"
	rawRef, err := s.Raw.Put(key, mapped.Artifact)
	if err != nil {
		if errors.Is(err, rawEvidence.ErrAlreadyExists) {
			return PersistedNetworkResult{}, ErrNetworkDuplicateResult
		}
		return PersistedNetworkResult{}, ErrPersistence
	}
	evidence := mapped.Evidence
	evidence.RawRef = rawRef
	var hubbleEvidence *domain.Evidence
	if mapped.HubbleEvidence != nil {
		hubbleKey := "q3-hubble/" + run.AnalysisRunID + "/" + mapped.HubbleEvidence.EvidenceID + ".json"
		hubbleRawRef, putErr := s.Raw.Put(hubbleKey, mapped.HubbleArtifact)
		if putErr != nil {
			_ = s.Raw.Delete(rawRef)
			if errors.Is(putErr, rawEvidence.ErrAlreadyExists) {
				return PersistedNetworkResult{}, ErrNetworkDuplicateResult
			}
			return PersistedNetworkResult{}, ErrPersistence
		}
		e := *mapped.HubbleEvidence
		e.RawRef = hubbleRawRef
		hubbleEvidence = &e
	}
	if err := s.Writer.SaveQ3NetworkResult(ctx, evidence, hubbleEvidence, mapped.Findings); err != nil {
		if hubbleEvidence != nil {
			_ = s.Raw.Delete(hubbleEvidence.RawRef)
		}
		cleanupErr := s.Raw.Delete(rawRef)
		if errors.Is(err, storage.ErrAlreadyExists) {
			if cleanupErr != nil {
				return PersistedNetworkResult{}, fmt.Errorf("%w (orphan artifact cleanup failed)", ErrNetworkDuplicateResult)
			}
			return PersistedNetworkResult{}, ErrNetworkDuplicateResult
		}
		if cleanupErr != nil {
			return PersistedNetworkResult{}, fmt.Errorf("%w (orphan artifact cleanup failed)", ErrPersistence)
		}
		return PersistedNetworkResult{}, ErrPersistence
	}
	return PersistedNetworkResult{Evidence: evidence, HubbleEvidence: hubbleEvidence, Findings: append([]domain.Finding(nil), mapped.Findings...), CompleteCoverage: mapped.CompleteCoverage, MetadataPersisted: true}, nil
}

func mapHubbleCapture(ids IDSource, networkEvidenceID string, run domain.AnalysisRun, basis domain.AnalysisBasis, outcome NetworkOutcome) (*HubbleCapture, *domain.Evidence, []byte, error) {
	if outcome.Hubble == nil {
		if outcome.HubbleObserved {
			return nil, nil, nil, ErrInvalidNetworkResult
		}
		return nil, nil, nil, nil
	}
	capture := cloneHubbleCapture(*outcome.Hubble)
	capture.EvidenceID = ""
	if err := validateHubbleCapture(capture, run.WorkloadRef, outcome.HubbleObserved); err != nil {
		return nil, nil, nil, err
	}
	if len(capture.Flows) == 0 {
		return &capture, nil, nil, nil
	}
	// Preserve incomplete or unassigned flows in the Network Artifact, but do
	// not create workload-scoped OBSERVED Evidence until a Flow is bound to the
	// authorized Workload UID with a usable verdict.
	if !outcome.HubbleObserved {
		return &capture, nil, nil, nil
	}
	id, err := ids.NewID(domain.PrefixEvidence)
	if err != nil {
		return nil, nil, nil, errors.New("q3: generate Hubble evidence id")
	}
	capture.EvidenceID = id
	artifact, err := json.Marshal(capture)
	if err != nil {
		return nil, nil, nil, errors.New("q3: encode Hubble flow evidence")
	}
	digest := sha256.Sum256(artifact)
	observed := 0
	forwarded, dropped := 0, 0
	for _, flow := range capture.Flows {
		if len(flow.TargetPodUIDs) > 0 && !flow.ObservedAt.IsZero() && flowEndpointsComplete(flow) && (flow.Verdict == HubbleVerdictForwarded || flow.Verdict == HubbleVerdictDropped) {
			observed++
		}
		if flow.Verdict == HubbleVerdictForwarded {
			forwarded++
		}
		if flow.Verdict == HubbleVerdictDropped {
			dropped++
		}
	}
	if outcome.HubbleObserved != (observed > 0) {
		return nil, nil, nil, ErrInvalidNetworkResult
	}
	evidence := domain.Evidence{
		SchemaVersion: domain.SchemaVersion, EvidenceID: id, Source: "HUBBLE", EvidenceType: "NETWORK_FLOW",
		SubjectRef:     domain.Subject{Kind: domain.SubjectKindWorkload, Workload: ptrWorkload(cleanWorkloadRef(run.WorkloadRef))},
		AssertionLevel: domain.AssertionObserved,
		Summary:        fmt.Sprintf("Hubble returned %d flow event(s) for the authorized Q3 query window (%d forwarded, %d dropped)", len(capture.Flows), forwarded, dropped),
		Sensitive:      false, Redacted: true, CollectedAt: capture.CollectedAt, Producer: "KUBEGUARD_FUSION_Q3_HUBBLE", ProducerVersion: "1", AnalysisRunID: run.AnalysisRunID,
		Attributes: map[string]any{"artifact_sha256": hex.EncodeToString(digest[:]), "analysis_basis": basis, "capture_status": string(capture.Status), "window_start": capture.WindowStart, "window_end": capture.WindowEnd, "flow_count": len(capture.Flows), "forwarded_count": forwarded, "dropped_count": dropped, "lost_events": capture.LostEvents, "truncated": capture.Truncated, "hubble_evidence_id": id, "network_evidence_id": networkEvidenceID},
	}
	return &capture, &evidence, artifact, nil
}

func hubbleEvidenceID(evidence *domain.Evidence) string {
	if evidence == nil {
		return ""
	}
	return evidence.EvidenceID
}

func cloneHubbleCapture(in HubbleCapture) HubbleCapture {
	out := in
	out.Nodes = append([]HubbleNodeStatus(nil), in.Nodes...)
	out.TargetPods = append([]HubblePodFilter(nil), in.TargetPods...)
	out.Flows = append([]HubbleFlow(nil), in.Flows...)
	out.DiagnosticCodes = append([]string(nil), in.DiagnosticCodes...)
	for i := range out.Flows {
		if in.Flows[i].Source.Port != nil {
			value := *in.Flows[i].Source.Port
			out.Flows[i].Source.Port = &value
		}
		if in.Flows[i].Destination.Port != nil {
			value := *in.Flows[i].Destination.Port
			out.Flows[i].Destination.Port = &value
		}
		out.Flows[i].TargetPodUIDs = append([]string(nil), in.Flows[i].TargetPodUIDs...)
	}
	return out
}

func validateHubbleCapture(capture HubbleCapture, workload domain.WorkloadRef, hubbleObserved bool) error {
	validStatus := map[HubbleStatus]bool{HubbleStatusDisabled: true, HubbleStatusNotRequested: true, HubbleStatusObserved: true, HubbleStatusEmpty: true, HubbleStatusUnavailable: true, HubbleStatusTimeout: true, HubbleStatusPartial: true}
	if !validStatus[capture.Status] || capture.RequestedLimit < 0 || capture.RequestedLimit > maxHubbleFlows || capture.FlowCount != len(capture.Flows) || capture.FlowCount > maxHubbleFlows || capture.ReceivedCount < capture.FlowCount || capture.WindowStart.IsZero() != capture.WindowEnd.IsZero() || (!capture.WindowStart.IsZero() && !capture.WindowStart.Before(capture.WindowEnd)) || (!capture.CollectedAt.IsZero() && (capture.CollectedAt.Before(capture.WindowEnd) || capture.CollectedAt.Sub(capture.WindowEnd) > time.Minute)) || !validHubbleDiagnostics(capture.DiagnosticCodes) {
		return ErrInvalidNetworkResult
	}
	for _, node := range capture.Nodes {
		if node.Code != "" && !validHubbleNodeCode(node.Code) {
			return ErrInvalidNetworkResult
		}
	}
	seenPods := map[string]bool{}
	for _, pod := range capture.TargetPods {
		if pod.Namespace != workload.Namespace || !validKubernetesName(pod.Namespace) || !validKubernetesName(pod.PodName) || pod.PodUID == "" || pod.PodIP == "" || pod.CreatedAt.IsZero() || seenPods[pod.PodUID] {
			return ErrInvalidNetworkResult
		}
		if _, err := netip.ParseAddr(pod.PodIP); err != nil {
			return ErrInvalidNetworkResult
		}
		seenPods[pod.PodUID] = true
	}
	seenFlows := map[string]bool{}
	observedForWorkload := false
	for _, flow := range capture.Flows {
		normalized, ok := normalizeHubbleFlow(flow)
		if !ok || normalized.FlowID != flow.FlowID || seenFlows[flow.FlowID] || flow.ObservedAt.IsZero() || capture.WindowStart.IsZero() || flow.ObservedAt.Before(capture.WindowStart) || flow.ObservedAt.After(capture.WindowEnd) {
			return ErrInvalidNetworkResult
		}
		seenFlows[flow.FlowID] = true
		targetUIDs := make(map[string]bool, len(flow.TargetPodUIDs))
		for _, podUID := range flow.TargetPodUIDs {
			if !seenPods[podUID] {
				return ErrInvalidNetworkResult
			}
			if targetUIDs[podUID] {
				return ErrInvalidNetworkResult
			}
			targetUIDs[podUID] = true
		}
		resolvedUIDs := make(map[string]bool, len(flow.TargetPodUIDs))
		if len(flow.TargetPodUIDs) > 0 && flowEndpointsComplete(flow) && (flow.Verdict == HubbleVerdictForwarded || flow.Verdict == HubbleVerdictDropped) {
			for _, endpoint := range []HubbleEndpoint{flow.Source, flow.Destination} {
				if endpoint.Assignment == HubbleAssignmentResolved && endpoint.WorkloadUID == workload.UID {
					observedForWorkload = true
				}
			}
		}
		for _, endpoint := range []HubbleEndpoint{flow.Source, flow.Destination} {
			if endpoint.Assignment != HubbleAssignmentResolved && endpoint.Assignment != HubbleAssignmentUnresolved && endpoint.Assignment != HubbleAssignmentOutOfScope {
				return ErrInvalidNetworkResult
			}
			if endpoint.Assignment == HubbleAssignmentResolved && endpoint.WorkloadUID != workload.UID {
				return ErrInvalidNetworkResult
			}
			if endpoint.Assignment != HubbleAssignmentResolved && endpoint.WorkloadUID != "" {
				return ErrInvalidNetworkResult
			}
			if endpoint.Assignment == HubbleAssignmentResolved {
				podUID := endpointPodUID(endpoint, capture.TargetPods)
				if !hasHubbleTargetUID(flow.TargetPodUIDs, podUID) {
					return ErrInvalidNetworkResult
				}
				resolvedUIDs[podUID] = true
			}
		}
		if len(targetUIDs) != len(resolvedUIDs) {
			return ErrInvalidNetworkResult
		}
	}
	if (capture.Status == HubbleStatusObserved && capture.FlowCount == 0) ||
		(capture.Status == HubbleStatusEmpty && capture.FlowCount != 0) ||
		(capture.FlowCount > 0 && capture.Status != HubbleStatusObserved && capture.Status != HubbleStatusPartial) ||
		(capture.FlowCount == 0 && capture.EvidenceID != "") ||
		(capture.FlowCount > 0 && capture.EvidenceID != "" && strings.TrimSpace(capture.EvidenceID) == "") {
		return ErrInvalidNetworkResult
	}
	if hubbleObserved != observedForWorkload {
		return ErrInvalidNetworkResult
	}
	return nil
}

func validHubbleDiagnostics(values []string) bool {
	for _, value := range values {
		if !validHubbleDiagnostic(value) {
			return false
		}
	}
	return true
}

func hasHubbleTargetUID(values []string, target string) bool {
	for _, value := range values {
		if value == target && target != "" {
			return true
		}
	}
	return false
}

func endpointPodUID(endpoint HubbleEndpoint, pods []HubblePodFilter) string {
	if endpoint.Assignment != HubbleAssignmentResolved {
		return ""
	}
	for _, pod := range pods {
		if endpoint.Namespace == pod.Namespace && endpoint.PodName == pod.PodName && sameIP(endpoint.IP, pod.PodIP) {
			return pod.PodUID
		}
	}
	return ""
}

func VerifyNetworkArtifact(e domain.Evidence, data []byte) error { return VerifyArtifact(e, data) }

func DecodeHubbleArtifact(data []byte, workload domain.WorkloadRef, observed bool) (HubbleCapture, error) {
	var capture HubbleCapture
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&capture); err != nil {
		return HubbleCapture{}, ErrInvalidNetworkResult
	}
	if decoder.Decode(new(any)) != io.EOF || validateHubbleCapture(capture, workload, observed) != nil || len(capture.Flows) == 0 || capture.EvidenceID == "" {
		return HubbleCapture{}, ErrInvalidNetworkResult
	}
	return capture, nil
}

func SameHubbleCapture(a, b HubbleCapture) bool {
	aa, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(aa, bb)
}
