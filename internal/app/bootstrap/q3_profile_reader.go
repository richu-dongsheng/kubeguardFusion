package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	q3module "github.com/richu-dongsheng/kubeguard-fusion/internal/q3"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

type q3ProfileReaderAdapter struct {
	evidence storage.EvidenceRepository
	findings storage.FindingRepository
	raw      interface{ Get(string) ([]byte, error) }
}

func (r q3ProfileReaderAdapter) ReadQ3Profile(ctx context.Context, profile analysis.ProfileSkeleton) (*analysis.Q3ScanProfile, error) {
	if r.evidence == nil || r.findings == nil || r.raw == nil || profile.AnalysisRunID == "" {
		return nil, errors.New("q3 profile reader is not initialized")
	}
	evidenceRows, err := r.evidence.ListByAnalysisRun(ctx, profile.AnalysisRunID)
	if err != nil {
		return nil, errors.New("q3 profile evidence query failed")
	}
	var rbacEvidence, networkEvidence, hubbleEvidence *domain.Evidence
	for i := range evidenceRows {
		switch evidenceRows[i].Source {
		case "RBAC_ANALYZER":
			if rbacEvidence != nil {
				return nil, errors.New("multiple Q3 RBAC evidence records for one AnalysisRun")
			}
			rbacEvidence = &evidenceRows[i]
		case "NETWORK_ANALYZER":
			if networkEvidence != nil {
				return nil, errors.New("multiple Q3 network evidence records for one AnalysisRun")
			}
			networkEvidence = &evidenceRows[i]
		case "HUBBLE":
			if hubbleEvidence != nil {
				return nil, errors.New("multiple Q3 Hubble Evidence records for one AnalysisRun")
			}
			hubbleEvidence = &evidenceRows[i]
		}
	}
	if hubbleEvidence != nil && networkEvidence == nil {
		return nil, errors.New("Q3 Hubble Evidence has no matching network Evidence")
	}
	if rbacEvidence == nil && networkEvidence == nil {
		return nil, nil
	}
	workload := profile.Profile.WorkloadRef
	if profile.AnalysisBasis == nil || profile.AnalysisBasis.WorkloadUID != workload.UID || profile.AnalysisBasis.WorkloadGeneration <= 0 || profile.AnalysisBasis.WorkloadResourceVersion == "" {
		return nil, errors.New("q3 profile AnalysisBasis is invalid")
	}
	findings, err := r.findings.ListByAnalysisRun(ctx, profile.AnalysisRunID)
	if err != nil {
		return nil, errors.New("q3 profile finding query failed")
	}
	projection := &analysis.Q3ScanProfile{
		AnalysisRunID: profile.AnalysisRunID, WorkloadUID: profile.AnalysisBasis.WorkloadUID,
		WorkloadGeneration: profile.AnalysisBasis.WorkloadGeneration, WorkloadResourceVersion: profile.AnalysisBasis.WorkloadResourceVersion,
		Permissions: []analysis.Q3PermissionProfile{}, Findings: []analysis.Q3FindingProfile{}, NetworkFindings: []analysis.Q3NetworkFindingProfile{},
	}
	matchedFindingIDs := map[string]bool{}
	var rbacArtifact *q3module.Artifact
	if rbacEvidence != nil {
		e := *rbacEvidence
		if err := validateQ3ProfileEvidence(e, profile, workload, "RBAC_ANALYZER"); err != nil {
			return nil, err
		}
		raw, getErr := r.raw.Get(e.RawRef)
		if getErr != nil || q3module.VerifyArtifact(e, raw) != nil {
			return nil, errors.New("q3 profile RBAC evidence integrity verification failed")
		}
		artifact, decodeErr := q3module.DecodeArtifact(raw)
		if decodeErr != nil || artifact.AnalysisRunID != profile.AnalysisRunID || !sameQ3Workload(&artifact.Workload, &workload) || !sameProfileQ3Basis(artifact.Basis, *profile.AnalysisBasis) {
			return nil, errors.New("q3 profile RBAC artifact does not match AnalysisBasis")
		}
		rbacArtifact = &artifact
		projection.AnalyzerVersion = e.ProducerVersion
		projection.ArtifactSchemaVersion = artifact.SchemaVersion
		projection.ServiceAccountName, projection.ServiceAccountNamespace = artifact.ServiceAccount.Name, artifact.ServiceAccount.Namespace
		projection.ServiceAccountUID, projection.ServiceAccountResourceVersion = artifact.ServiceAccount.UID, artifact.ServiceAccount.ResourceVersion
		projection.RBACCompleteCoverage = artifact.Complete
		projection.EffectivePermissionCount = len(artifact.Permissions)
		projection.EvidenceID, projection.EvidenceSummary = e.EvidenceID, e.Summary
		projection.Diagnostics = append([]string(nil), artifact.Diagnostics...)
		for _, permission := range artifact.Permissions {
			projection.Permissions = append(projection.Permissions, q3PermissionProfile(permission))
		}
		riskByKey := make(map[string]q3module.Risk, len(artifact.Risks))
		for _, risk := range artifact.Risks {
			key, keyErr := q3RiskKey(risk.ID, risk.Permission)
			if keyErr != nil {
				return nil, errors.New("q3 artifact permission cannot be indexed")
			}
			if _, exists := riskByKey[key]; exists {
				return nil, errors.New("q3 artifact contains duplicate risk identity")
			}
			riskByKey[key] = risk
		}
		for _, finding := range findings {
			if !findingReferences(finding, e.EvidenceID) {
				continue
			}
			if err := validateQ3ProfileFinding(finding, profile, workload); err != nil {
				return nil, err
			}
			permission := q3PermissionFromAttributes(finding.Attributes)
			key, keyErr := q3RiskKey(finding.RuleID, permission)
			if keyErr != nil {
				return nil, errors.New("q3 finding permission attributes are invalid")
			}
			risk, ok := riskByKey[key]
			if !ok || risk.Severity != finding.Severity || risk.Title != finding.Title || risk.Reason != finding.Description {
				return nil, errors.New("q3 profile finding is not supported by its Evidence")
			}
			delete(riskByKey, key)
			matchedFindingIDs[finding.FindingID] = true
			projection.Findings = append(projection.Findings, analysis.Q3FindingProfile{FindingID: finding.FindingID, EvidenceID: e.EvidenceID, RuleID: finding.RuleID, Severity: finding.Severity, Title: finding.Title, Message: finding.Description, AssertionLevel: finding.AssertionLevel, Permission: q3PermissionProfile(risk.Permission)})
		}
		if len(riskByKey) != 0 || len(projection.Findings) != len(artifact.Risks) {
			return nil, fmt.Errorf("q3 Profile has %d unmatched RBAC Evidence risks", len(riskByKey))
		}
	}
	var networkArtifact *q3module.NetworkArtifact
	if networkEvidence != nil {
		e := *networkEvidence
		if err := validateQ3ProfileEvidence(e, profile, workload, "NETWORK_ANALYZER"); err != nil {
			return nil, err
		}
		raw, getErr := r.raw.Get(e.RawRef)
		if getErr != nil || q3module.VerifyNetworkArtifact(e, raw) != nil {
			return nil, errors.New("q3 profile network evidence integrity verification failed")
		}
		artifact, decodeErr := q3module.DecodeNetworkArtifact(raw)
		if decodeErr != nil || artifact.AnalysisRunID != profile.AnalysisRunID || !sameQ3Workload(&artifact.Workload, &workload) || !sameProfileQ3FullBasis(artifact.Basis, *profile.AnalysisBasis) {
			return nil, errors.New("q3 profile network artifact does not match AnalysisBasis")
		}
		if artifact.RBACEvidenceID != "" && (rbacEvidence == nil || artifact.RBACEvidenceID != rbacEvidence.EvidenceID) {
			return nil, errors.New("q3 network path references unrelated RBAC Evidence")
		}
		if artifact.Hubble == nil {
			if hubbleEvidence != nil || q3StringAttribute(e.Attributes, "hubble_evidence_id") != "" {
				return nil, errors.New("Q3 Hubble Evidence reference has no capture in network artifact")
			}
		} else if len(artifact.Hubble.Flows) == 0 {
			if hubbleEvidence != nil || artifact.Hubble.EvidenceID != "" || q3StringAttribute(e.Attributes, "hubble_evidence_id") != "" {
				return nil, errors.New("empty Q3 Hubble capture has an Evidence reference")
			}
		} else if !artifact.HubbleObserved {
			// Retain unresolved/incomplete source events in the verified network
			// artifact, but never project them as workload-scoped OBSERVED Evidence.
			if hubbleEvidence != nil || artifact.Hubble.EvidenceID != "" || q3StringAttribute(e.Attributes, "hubble_evidence_id") != "" {
				return nil, errors.New("unattributed Q3 Hubble capture has workload Evidence")
			}
		} else {
			if hubbleEvidence == nil || artifact.Hubble.EvidenceID == "" || artifact.Hubble.EvidenceID != hubbleEvidence.EvidenceID || q3StringAttribute(e.Attributes, "hubble_evidence_id") != hubbleEvidence.EvidenceID {
				return nil, errors.New("Q3 Hubble capture and Evidence are not linked")
			}
			if err := r.validateQ3HubbleProfileEvidence(*hubbleEvidence, e, profile, workload, *artifact.Hubble, artifact.HubbleObserved); err != nil {
				return nil, err
			}
		}
		for _, path := range artifact.Paths {
			if path.AssertionLevel != string(domain.AssertionPotential) || path.Reachability != q3module.NetworkUnknown || !containsString(path.EvidenceIDs, e.EvidenceID) || (artifact.RBACEvidenceID != "" && !containsString(path.EvidenceIDs, artifact.RBACEvidenceID)) {
				return nil, errors.New("q3 network path evidence or assertion is invalid")
			}
			for _, edge := range path.Edges {
				if len(edge.EvidenceIDs) == 0 {
					return nil, errors.New("q3 network path edge has no supporting Evidence")
				}
				for _, evidenceID := range edge.EvidenceIDs {
					if evidenceID != e.EvidenceID && evidenceID != artifact.RBACEvidenceID {
						return nil, errors.New("q3 network path edge references unrelated Evidence")
					}
				}
			}
		}
		networkArtifact = &artifact
		projection.Network = q3NetworkProfile(e, artifact)
		networkRiskByKey := map[string]q3module.NetworkRisk{}
		for _, risk := range artifact.Risks {
			key := risk.ID + "|" + risk.ServiceName
			if _, exists := networkRiskByKey[key]; exists {
				return nil, errors.New("q3 network artifact contains duplicate risk identity")
			}
			networkRiskByKey[key] = risk
		}
		for _, finding := range findings {
			if !findingReferences(finding, e.EvidenceID) {
				continue
			}
			if err := validateQ3ProfileFinding(finding, profile, workload); err != nil {
				return nil, err
			}
			serviceName, _ := finding.Attributes["service_name"].(string)
			key := finding.RuleID + "|" + serviceName
			risk, ok := networkRiskByKey[key]
			if !ok || risk.Severity != finding.Severity || risk.Title != finding.Title || risk.Reason != finding.Description {
				return nil, errors.New("q3 network Finding is not supported by its Evidence")
			}
			delete(networkRiskByKey, key)
			matchedFindingIDs[finding.FindingID] = true
			projection.NetworkFindings = append(projection.NetworkFindings, analysis.Q3NetworkFindingProfile{FindingID: finding.FindingID, EvidenceID: e.EvidenceID, RuleID: finding.RuleID, Severity: finding.Severity, Title: finding.Title, Message: finding.Description, AssertionLevel: finding.AssertionLevel, ServiceName: risk.ServiceName})
		}
		if len(networkRiskByKey) != 0 || len(projection.NetworkFindings) != len(artifact.Risks) {
			return nil, fmt.Errorf("q3 Profile has %d unmatched network Evidence risks", len(networkRiskByKey))
		}
	}
	for _, finding := range findings {
		if finding.Stage == domain.StageQ3 && (strings.HasPrefix(finding.RuleID, "Q3.RBAC.") || strings.HasPrefix(finding.RuleID, "Q3.NETWORK.")) && !matchedFindingIDs[finding.FindingID] {
			return nil, errors.New("q3 Finding has no matching source Evidence")
		}
	}
	projection.CompleteCoverage = rbacArtifact != nil && networkArtifact != nil && rbacArtifact.Complete && networkArtifact.Complete
	return projection, nil
}

func validateQ3ProfileEvidence(e domain.Evidence, profile analysis.ProfileSkeleton, workload domain.WorkloadRef, source string) error {
	if e.AnalysisRunID != profile.AnalysisRunID || e.Source != source || e.SubjectRef.Kind != domain.SubjectKindWorkload || !sameQ3Workload(e.SubjectRef.Workload, &workload) {
		return errors.New("q3 profile Evidence identity mismatch")
	}
	return nil
}

func (r q3ProfileReaderAdapter) validateQ3HubbleProfileEvidence(e, networkEvidence domain.Evidence, profile analysis.ProfileSkeleton, workload domain.WorkloadRef, embedded q3module.HubbleCapture, observed bool) error {
	if e.AnalysisRunID != profile.AnalysisRunID || e.Source != "HUBBLE" || e.EvidenceType != "NETWORK_FLOW" || e.SubjectRef.Kind != domain.SubjectKindWorkload || !sameQ3Workload(e.SubjectRef.Workload, &workload) || e.AssertionLevel != domain.AssertionObserved || e.Sensitive || !e.Redacted || e.CollectedAt.IsZero() || e.Producer != "KUBEGUARD_FUSION_Q3_HUBBLE" || e.ProducerVersion != "1" || e.RawRef != "q3-hubble/"+e.AnalysisRunID+"/"+e.EvidenceID+".json" {
		return errors.New("q3 profile Hubble Evidence identity mismatch")
	}
	raw, err := r.raw.Get(e.RawRef)
	if err != nil || q3module.VerifyNetworkArtifact(e, raw) != nil {
		return errors.New("q3 profile Hubble evidence integrity verification failed")
	}
	capture, err := q3module.DecodeHubbleArtifact(raw, workload, observed)
	if err != nil || !q3module.SameHubbleCapture(capture, embedded) {
		return errors.New("q3 profile Hubble capture does not match its network artifact")
	}
	if q3StringAttribute(e.Attributes, "network_evidence_id") != networkEvidence.EvidenceID || q3StringAttribute(e.Attributes, "hubble_evidence_id") != e.EvidenceID {
		return errors.New("q3 profile Hubble Evidence references unrelated network Evidence")
	}
	if profile.AnalysisBasis == nil {
		return errors.New("q3 profile Hubble AnalysisBasis is missing")
	}
	basis, ok := q3BasisAttribute(e.Attributes)
	if !ok || !sameProfileQ3FullBasis(basis, *profile.AnalysisBasis) {
		return errors.New("q3 profile Hubble Evidence does not match AnalysisBasis")
	}
	return nil
}

func findingReferences(finding domain.Finding, evidenceID string) bool {
	return len(finding.EvidenceRefs) == 1 && finding.EvidenceRefs[0].EvidenceID == evidenceID
}

func validateQ3ProfileFinding(finding domain.Finding, profile analysis.ProfileSkeleton, workload domain.WorkloadRef) error {
	if finding.Stage != domain.StageQ3 || finding.SubjectRef.Kind != domain.SubjectKindWorkload || !sameQ3Workload(finding.SubjectRef.Workload, &workload) || finding.AnalysisRunID != profile.AnalysisRunID || finding.AssertionLevel != domain.AssertionPotential {
		return errors.New("q3 profile Finding identity mismatch")
	}
	return nil
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func q3NetworkProfile(e domain.Evidence, artifact q3module.NetworkArtifact) *analysis.Q3NetworkProfile {
	projection := &analysis.Q3NetworkProfile{CompleteCoverage: artifact.Complete, EvidenceID: e.EvidenceID, EvidenceSummary: e.Summary, ArtifactSchemaVersion: artifact.SchemaVersion, HubbleObserved: artifact.HubbleObserved, Hubble: q3HubbleProfile(artifact.Hubble), CiliumPolicyCount: artifact.CiliumPolicyCount, Diagnostics: append([]string(nil), artifact.Diagnostics...), ReadStatus: []analysis.Q3NetworkReadStatus{}, Services: []analysis.Q3NetworkService{}, Policies: []analysis.Q3NetworkPolicy{}, PotentialPaths: []analysis.Q3PotentialPath{}}
	for _, status := range artifact.ReadStatus {
		projection.ReadStatus = append(projection.ReadStatus, analysis.Q3NetworkReadStatus{Resource: status.Resource, Complete: status.Complete, Code: status.Code})
	}
	for _, service := range artifact.Services {
		item := analysis.Q3NetworkService{ServiceName: service.ServiceName, Namespace: service.Namespace, Type: service.Type, ExposureClass: service.ExposureClass, ExternalAddressSet: service.ExternalAddressSet, SelectorMatchesTemplate: service.SelectorMatchesTemplate, EndpointCount: service.EndpointCount, EndpointSlices: append([]string(nil), service.EndpointSlices...), IngressState: string(service.IngressState), IngressReasons: append([]string(nil), service.IngressReasons...), Ports: []analysis.Q3NetworkPortAssessment{}}
		for _, port := range service.Ports {
			item.Ports = append(item.Ports, analysis.Q3NetworkPortAssessment{ServicePort: port.ServicePort, ServicePortName: port.ServicePortName, Protocol: port.Protocol, TargetPort: port.TargetPort, EndpointPort: port.EndpointPort, EndpointSliceCount: port.EndpointSliceCount, Diagnostic: port.Diagnostic})
		}
		projection.Services = append(projection.Services, item)
	}
	for _, policy := range artifact.Policies {
		projection.Policies = append(projection.Policies, analysis.Q3NetworkPolicy{Name: policy.Name, Namespace: policy.Namespace, UID: policy.UID, ResourceVersion: policy.ResourceVersion, SelectedPodCount: policy.SelectedPodCount, PolicyTypes: append([]string(nil), policy.PolicyTypes...)})
	}
	for _, path := range artifact.Paths {
		item := analysis.Q3PotentialPath{PathID: path.PathID, AssertionLevel: path.AssertionLevel, Reachability: string(path.Reachability), EvidenceIDs: append([]string(nil), path.EvidenceIDs...), Unverified: append([]string(nil), path.Unverified...), SensitiveRule: path.SensitiveRule, Nodes: []analysis.Q3PathNode{}, Edges: []analysis.Q3PathEdge{}}
		for _, node := range path.Nodes {
			item.Nodes = append(item.Nodes, analysis.Q3PathNode{ID: node.ID, Kind: node.Kind, Name: node.Name, Namespace: node.Namespace, LogicalKey: node.LogicalKey})
		}
		for _, edge := range path.Edges {
			item.Edges = append(item.Edges, analysis.Q3PathEdge{From: edge.From, To: edge.To, Relation: edge.Relation, State: string(edge.State), Assertion: edge.Assertion, Reason: edge.Reason, EvidenceIDs: append([]string(nil), edge.EvidenceIDs...)})
		}
		projection.PotentialPaths = append(projection.PotentialPaths, item)
	}
	return projection
}

func q3HubbleProfile(capture *q3module.HubbleCapture) *analysis.Q3HubbleCaptureProfile {
	if capture == nil {
		return nil
	}
	out := &analysis.Q3HubbleCaptureProfile{
		Status: string(capture.Status), WindowStart: capture.WindowStart, WindowEnd: capture.WindowEnd, CollectedAt: capture.CollectedAt,
		RequestedLimit: capture.RequestedLimit, ReceivedCount: capture.ReceivedCount, FlowCount: capture.FlowCount,
		DeduplicatedCount: capture.DeduplicatedCount, OutOfScopeCount: capture.OutOfScopeCount, LostEvents: capture.LostEvents,
		Truncated: capture.Truncated, DiagnosticCodes: append([]string(nil), capture.DiagnosticCodes...), EvidenceID: capture.EvidenceID,
		Nodes: []analysis.Q3HubbleNodeProfile{}, TargetPods: []analysis.Q3HubblePodProfile{}, Flows: []analysis.Q3HubbleFlowProfile{},
	}
	for _, node := range capture.Nodes {
		out.Nodes = append(out.Nodes, analysis.Q3HubbleNodeProfile{NodeName: node.NodeName, Status: node.Status, Code: node.Code})
	}
	for _, pod := range capture.TargetPods {
		out.TargetPods = append(out.TargetPods, analysis.Q3HubblePodProfile{Namespace: pod.Namespace, PodName: pod.PodName, PodUID: pod.PodUID, PodIP: pod.PodIP, CreatedAt: pod.CreatedAt})
	}
	for _, flow := range capture.Flows {
		out.Flows = append(out.Flows, analysis.Q3HubbleFlowProfile{FlowID: flow.FlowID, UUID: flow.UUID, ObservedAt: flow.ObservedAt, NodeName: flow.NodeName,
			Source: q3HubbleEndpointProfile(flow.Source), Destination: q3HubbleEndpointProfile(flow.Destination), Protocol: flow.Protocol,
			Verdict: string(flow.Verdict), DropReason: flow.DropReason, TargetPodUIDs: append([]string(nil), flow.TargetPodUIDs...)})
	}
	return out
}

func q3HubbleEndpointProfile(endpoint q3module.HubbleEndpoint) analysis.Q3HubbleEndpointProfile {
	var port *uint32
	if endpoint.Port != nil {
		value := *endpoint.Port
		port = &value
	}
	return analysis.Q3HubbleEndpointProfile{IP: endpoint.IP, Namespace: endpoint.Namespace, PodName: endpoint.PodName, NodeName: endpoint.NodeName, Port: port, WorkloadUID: endpoint.WorkloadUID, Assignment: string(endpoint.Assignment)}
}

func q3RiskKey(ruleID string, permission q3module.Permission) (string, error) {
	encoded, err := json.Marshal(permission)
	if err != nil {
		return "", err
	}
	return ruleID + "|" + string(encoded), nil
}

func q3StringAttribute(attributes map[string]any, key string) string {
	value, _ := attributes[key].(string)
	return value
}

func q3StringSliceAttribute(attributes map[string]any, key string) []string {
	switch value := attributes[key].(type) {
	case []string:
		return append([]string(nil), value...)
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			text, ok := item.(string)
			if !ok {
				return nil
			}
			out = append(out, text)
		}
		return out
	default:
		return nil
	}
}

func q3BasisAttribute(attributes map[string]any) (domain.AnalysisBasis, bool) {
	value, ok := attributes["analysis_basis"]
	if !ok {
		return domain.AnalysisBasis{}, false
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return domain.AnalysisBasis{}, false
	}
	var basis domain.AnalysisBasis
	if err := json.Unmarshal(encoded, &basis); err != nil {
		return domain.AnalysisBasis{}, false
	}
	return basis, basis.WorkloadUID != "" && basis.WorkloadGeneration > 0 && basis.WorkloadResourceVersion != ""
}

func q3PermissionFromAttributes(attributes map[string]any) q3module.Permission {
	return q3module.Permission{
		BindingKind:     q3StringAttribute(attributes, "binding_kind"),
		Binding:         q3StringAttribute(attributes, "binding"),
		Namespace:       q3StringAttribute(attributes, "binding_namespace"),
		Role:            q3StringAttribute(attributes, "role"),
		APIGroups:       q3StringSliceAttribute(attributes, "api_groups"),
		Resources:       q3StringSliceAttribute(attributes, "resources"),
		Verbs:           q3StringSliceAttribute(attributes, "verbs"),
		ResourceNames:   q3StringSliceAttribute(attributes, "resource_names"),
		NonResourceURLs: q3StringSliceAttribute(attributes, "non_resource_urls"),
	}
}

func q3PermissionProfile(permission q3module.Permission) analysis.Q3PermissionProfile {
	return analysis.Q3PermissionProfile{
		APIGroups:       append([]string(nil), permission.APIGroups...),
		Resources:       append([]string(nil), permission.Resources...),
		Verbs:           append([]string(nil), permission.Verbs...),
		ResourceNames:   append([]string(nil), permission.ResourceNames...),
		NonResourceURLs: append([]string(nil), permission.NonResourceURLs...),
		BindingKind:     permission.BindingKind,
		Binding:         permission.Binding,
		Role:            permission.Role,
		Namespace:       permission.Namespace,
	}
}

func sameQ3Workload(a, b *domain.WorkloadRef) bool {
	return a != nil && b != nil && a.Cluster == b.Cluster && a.Namespace == b.Namespace && a.Kind == b.Kind && a.Name == b.Name && a.UID == b.UID && a.APIVersion == b.APIVersion
}

func sameProfileQ3Basis(a, b domain.AnalysisBasis) bool {
	if a.WorkloadUID == "" || a.WorkloadUID != b.WorkloadUID || a.WorkloadGeneration == 0 || a.WorkloadGeneration != b.WorkloadGeneration || a.WorkloadResourceVersion == "" || a.WorkloadResourceVersion != b.WorkloadResourceVersion || !sameProfileResourceVersion(a.ServiceAccount, b.ServiceAccount) || len(a.RBACResources) != len(b.RBACResources) {
		return false
	}
	byKey := make(map[string]domain.ResourceVersion, len(a.RBACResources))
	for _, version := range a.RBACResources {
		if version.Ref == nil {
			return false
		}
		key := version.Ref.LogicalKey()
		if _, exists := byKey[key]; exists {
			return false
		}
		byKey[key] = version
	}
	for _, version := range b.RBACResources {
		if version.Ref == nil {
			return false
		}
		stored, ok := byKey[version.Ref.LogicalKey()]
		if !ok || !sameProfileResourceVersion(&stored, &version) {
			return false
		}
	}
	return true
}

func sameProfileQ3FullBasis(a, b domain.AnalysisBasis) bool {
	return sameProfileQ3Basis(a, b) && sameProfileResourceVersions(a.NetworkPolicies, b.NetworkPolicies) && sameProfileResourceVersions(a.Services, b.Services) && sameProfileResourceVersions(a.EndpointSlices, b.EndpointSlices) && sameProfileResourceVersions(a.Namespaces, b.Namespaces)
}

func sameProfileResourceVersions(a, b []domain.ResourceVersion) bool {
	if len(a) != len(b) {
		return false
	}
	byKey := make(map[string]domain.ResourceVersion, len(a))
	for _, version := range a {
		if version.Ref == nil {
			return false
		}
		key := version.Ref.LogicalKey()
		if _, exists := byKey[key]; exists {
			return false
		}
		byKey[key] = version
	}
	for _, version := range b {
		if version.Ref == nil {
			return false
		}
		stored, ok := byKey[version.Ref.LogicalKey()]
		if !ok || !sameProfileResourceVersion(&stored, &version) {
			return false
		}
	}
	return true
}

func sameProfileResourceVersion(a, b *domain.ResourceVersion) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Ref != nil && b.Ref != nil && a.Ref.LogicalKey() == b.Ref.LogicalKey() && a.Ref.APIVersion == b.Ref.APIVersion && a.Ref.UID == a.UID && b.Ref.UID == b.UID && a.UID == b.UID && a.Generation == b.Generation && a.ResourceVersion == b.ResourceVersion
}
