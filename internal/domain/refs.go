package domain

// This file implements the canonical reference and identity types from 01 §2–§3.
//
// Stable identity rule (01 §3.2, agent.md §6):
//
//	Workload logical identity = cluster + namespace + kind + name
//
// A Pod name is never a long-term workload key. Workload UID may change when
// the object is deleted and recreated while the logical WorkloadRef stays the
// same business location.

// ID prefixes frozen by 01 §2.1. Keep in sync with the architecture document.
//
// Only prefixes the architecture actually freezes are defined. There is
// deliberately no prefix for Subject, ObjectRef or a ResponseAction result: a
// Subject is identified by its own logical key, a typed reference carries the
// referenced object's ID, and an action result is not a separately addressable
// canonical object in 01.
const (
	PrefixWorkload    = "wl_"
	PrefixEvidence    = "evd_"
	PrefixFinding     = "fnd_"
	PrefixControl     = "ctl_"
	PrefixAttackPath  = "path_"
	PrefixIncident    = "inc_"
	PrefixRisk        = "risk_"
	PrefixAction      = "act_"
	PrefixSnapshot    = "snap_"
	PrefixAnalysisRun = "run_"
)

// KnownIDPrefixes is the complete set of prefixes the platform may issue.
//
// The centralized generator (internal/platform/idgen) validates every prefix
// against this list, so no module may invent its own ID format. The generator
// cannot import this package (that would invert the dependency direction), so
// it keeps its own copy of the prefix table and a test asserts the two stay
// identical.
var KnownIDPrefixes = []string{
	PrefixWorkload,
	PrefixEvidence,
	PrefixFinding,
	PrefixControl,
	PrefixAttackPath,
	PrefixIncident,
	PrefixRisk,
	PrefixAction,
	PrefixSnapshot,
	PrefixAnalysisRun,
}

// IsKnownIDPrefix reports whether prefix is issued by the platform.
func IsKnownIDPrefix(prefix string) bool {
	for _, p := range KnownIDPrefixes {
		if p == prefix {
			return true
		}
	}
	return false
}

// PrefixedID joins a frozen prefix with an ID body produced by the centralized
// generator (internal/platform/idgen).
func PrefixedID(prefix, body string) string {
	return prefix + body
}

// ObjectRefType is the typed reference discriminator (01 §3.1).
type ObjectRefType string

const (
	RefTypeWorkload         ObjectRefType = "WORKLOAD"
	RefTypeImage            ObjectRefType = "IMAGE"
	RefTypeK8sResource      ObjectRefType = "K8S_RESOURCE"
	RefTypeFinding          ObjectRefType = "FINDING"
	RefTypeEvidence         ObjectRefType = "EVIDENCE"
	RefTypeControlDecision  ObjectRefType = "CONTROL_DECISION"
	RefTypeAttackPath       ObjectRefType = "ATTACK_PATH"
	RefTypeRuntimeIncident  ObjectRefType = "RUNTIME_INCIDENT"
	RefTypeRiskDecision     ObjectRefType = "RISK_DECISION"
	RefTypeResponseAction   ObjectRefType = "RESPONSE_ACTION"
	RefTypeSecuritySnapshot ObjectRefType = "SECURITY_SNAPSHOT"
)

// IsValid reports whether the ObjectRefType is one of the frozen values.
func (v ObjectRefType) IsValid() bool {
	return validateEnum("ref_type", v,
		RefTypeWorkload, RefTypeImage, RefTypeK8sResource, RefTypeFinding,
		RefTypeEvidence, RefTypeControlDecision, RefTypeAttackPath,
		RefTypeRuntimeIncident, RefTypeRiskDecision, RefTypeResponseAction,
		RefTypeSecuritySnapshot) == nil
}

// SubjectKind is the discriminator for a Subject, the object an Evidence,
// Finding or ControlDecision is asserted about. Subject is more general than
// ObjectRef: it also covers IMAGE and K8S_RESOURCE, which are not themselves
// persisted canonical objects with a platform ID.
type SubjectKind string

const (
	SubjectKindWorkload    SubjectKind = "WORKLOAD"
	SubjectKindImage       SubjectKind = "IMAGE"
	SubjectKindK8sResource SubjectKind = "K8S_RESOURCE"
)

// Subject is the "subject_ref" field used by Evidence, Finding and
// ControlDecision. One of the typed pointers is set, matching Kind.
type Subject struct {
	Kind     SubjectKind     `json:"kind"`
	Workload *WorkloadRef    `json:"workload,omitempty"`
	Image    *ImageRef       `json:"image,omitempty"`
	Resource *K8sResourceRef `json:"k8s_resource,omitempty"`
}

// Ref returns the Subject rendered as a typed ObjectRef-like value for display.
// It never invents an ID: a Workload subject renders as its logical key.
func (s Subject) LogicalKey() string {
	switch {
	case s.Workload != nil:
		return s.Workload.LogicalKey()
	case s.Image != nil:
		return s.Image.StableIdentity()
	case s.Resource != nil:
		return s.Resource.LogicalKey()
	default:
		return ""
	}
}

// WorkloadRef is the platform's most important logical locator (01 §3.2).
type WorkloadRef struct {
	SchemaVersion string `json:"schema_version,omitempty"`

	// Cluster is the platform-configured logical cluster identifier.
	Cluster string `json:"cluster"`
	// Namespace is the Kubernetes namespace.
	Namespace string `json:"namespace"`
	// Kind is Deployment / StatefulSet / DaemonSet / ...
	Kind string `json:"kind"`
	// Name is the workload name.
	Name string `json:"name"`

	// UID is the current live Kubernetes object UID. It proves the current
	// instance but is NOT the long-term logical primary key.
	UID string `json:"uid,omitempty"`
	// APIVersion is the Kubernetes API version of the live object.
	APIVersion string `json:"api_version,omitempty"`
	// Labels is a label snapshot kept only for analysis needs.
	Labels map[string]string `json:"labels,omitempty"`
}

// LogicalKey is the stable identity: cluster + namespace + kind + name.
func (w WorkloadRef) LogicalKey() string {
	return w.Cluster + "/" + w.Namespace + "/" + w.Kind + "/" + w.Name
}

// IsZero reports whether the ref carries no identity at all.
func (w WorkloadRef) IsZero() bool {
	return w.Cluster == "" && w.Namespace == "" && w.Kind == "" && w.Name == ""
}

// K8sResourceRef references a non-workload Kubernetes resource (01 §3.3).
//
// Secret values are NEVER stored here. A Secret may only be referenced by
// name/UID; its contents must not enter the domain model.
type K8sResourceRef struct {
	Cluster    string `json:"cluster"`
	Namespace  string `json:"namespace,omitempty"`
	APIVersion string `json:"api_version"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid,omitempty"`
}

// LogicalKey is the stable identity of a referenced Kubernetes resource.
func (r K8sResourceRef) LogicalKey() string {
	return r.Cluster + "/" + r.Namespace + "/" + r.Kind + "/" + r.Name
}

// ImageRef identifies a container image (01 §3.4).
//
// Digest is the stable supply-chain identity. A tag alone means the identity is
// not stable and Q1 must treat that as an explicit fact, not as a detail.
type ImageRef struct {
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Tag        string `json:"tag,omitempty"`
	Digest     string `json:"digest,omitempty"`
	Platform   string `json:"platform,omitempty"`
}

// StableIdentity returns the best available stable identity for the image.
// It prefers digest and falls back to the tag so callers can display something,
// but callers that need supply-chain trust MUST check HasStableIdentity first.
func (i ImageRef) StableIdentity() string {
	base := i.Registry
	if base != "" && i.Repository != "" {
		base += "/"
	}
	base += i.Repository
	switch {
	case i.Digest != "":
		return base + "@" + i.Digest
	case i.Tag != "":
		return base + ":" + i.Tag
	default:
		return base
	}
}

// HasStableIdentity reports whether the image is identified by digest.
// When false, Q1 image identity freshness is UNKNOWN (03 §7.1 rule 3).
func (i ImageRef) HasStableIdentity() bool {
	return i.Digest != ""
}

// ObjectRef is a typed cross-object reference (01 §3.1).
// Bare reference strings are forbidden; always use this type.
type ObjectRef struct {
	Type ObjectRefType `json:"type"`
	ID   string        `json:"id"`
}

// EvidenceRef references an Evidence object.
type EvidenceRef struct {
	EvidenceID string `json:"evidence_id"`
}

// FindingRef references a Finding object.
type FindingRef struct {
	FindingID string `json:"finding_id"`
}

// ControlDecisionRef references a ControlDecision object.
type ControlDecisionRef struct {
	ControlDecisionID string `json:"control_decision_id"`
}

// AttackPathRef references an AttackPath object.
type AttackPathRef struct {
	AttackPathID string `json:"attack_path_id"`
}

// IncidentRef references a RuntimeIncident object.
type IncidentRef struct {
	IncidentID string `json:"incident_id"`
}

// RiskDecisionRef references a RiskDecision object.
type RiskDecisionRef struct {
	RiskDecisionID string `json:"risk_decision_id"`
}

// ResponseActionRef references a ResponseAction object.
type ResponseActionRef struct {
	ActionID string `json:"action_id"`
}

// SnapshotRef references a SecuritySnapshot object.
type SnapshotRef struct {
	SnapshotID string `json:"snapshot_id"`
}
