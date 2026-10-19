package policy

import (
	"errors"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

const Version = "agent-policy-v1.0.0"

var ErrDenied = errors.New("response policy denied")

type Options struct {
	WriteEnabled     bool
	DelegatedEnabled bool
	AllowedCluster   string
	AllowedNamespace string
	AllowedName      string
	AllowedUID       string
	LeaseDuration    time.Duration
}

type Request struct {
	Action     domain.ResponseAction
	OperatorID string
	Now        time.Time
}

type Decision struct {
	Action  domain.ResponseAction
	Allowed bool
	Reason  string
}

// Evaluate is the trusted, deterministic policy boundary. It never trusts a
// risk class supplied by an agent and fails closed when write prerequisites are
// absent.
func Evaluate(req Request, opts Options) Decision {
	a := req.Action
	a.RiskClass = classify(a.ActionType)
	a.AuthorizationMode = domain.AuthorizationNone
	if a.SchemaVersion == "" {
		a.SchemaVersion = domain.SchemaVersion
	}
	if req.Now.IsZero() {
		req.Now = time.Now().UTC()
	}
	if a.ActionID == "" || !a.ActionType.IsValid() {
		return denied(a, "ACTION_NOT_ALLOWED")
	}
	if a.TargetRef.Kind != domain.SubjectKindWorkload || a.TargetRef.Workload == nil {
		return denied(a, "TARGET_WORKLOAD_REQUIRED")
	}
	w := a.TargetRef.Workload
	if opts.AllowedCluster != "" && w.Cluster != opts.AllowedCluster {
		return denied(a, "CLUSTER_NOT_ALLOWED")
	}
	if opts.AllowedNamespace != "" && w.Namespace != opts.AllowedNamespace {
		return denied(a, "NAMESPACE_NOT_ALLOWED")
	}
	if opts.AllowedName != "" && w.Name != opts.AllowedName {
		return denied(a, "DEPLOYMENT_NOT_ALLOWED")
	}
	if opts.AllowedUID != "" && w.UID != opts.AllowedUID {
		return denied(a, "WORKLOAD_UID_NOT_ALLOWED")
	}
	a.SemanticImpact = impact(a.ActionType)
	a.Preview = &domain.ResponseActionPreview{Target: w.LogicalKey(), Impact: a.SemanticImpact, CreatedAt: req.Now}
	a.ActionState = domain.ResponseActionProposed
	if a.ActionType == domain.ActionQuarantineWorkload || a.ActionType == domain.ActionRollbackQuarantine {
		a.ActionState = domain.ResponseActionAwaitingApproval
		return Decision{Action: a, Reason: "R2_PREVIEW_ONLY"}
	}
	if a.ActionType != domain.ActionAddReviewLabel {
		return Decision{Action: a, Allowed: true}
	}
	if !opts.WriteEnabled || !opts.DelegatedEnabled {
		return denied(a, "WRITE_PLANE_DISABLED")
	}
	if w.Kind != "Deployment" || strings.TrimSpace(w.UID) == "" ||
		strings.TrimSpace(opts.AllowedCluster) == "" || strings.TrimSpace(opts.AllowedNamespace) == "" ||
		strings.TrimSpace(opts.AllowedName) == "" || strings.TrimSpace(opts.AllowedUID) == "" {
		return denied(a, "LAB_ALLOWLIST_REQUIRED")
	}
	if opts.LeaseDuration <= 0 || opts.LeaseDuration > 15*time.Minute {
		return denied(a, "LEASE_POLICY_INVALID")
	}
	a.AuthorizationMode = domain.AuthorizationExplicit
	a.ExpiresAt = ptr(req.Now.Add(opts.LeaseDuration))
	if strings.TrimSpace(req.OperatorID) == "" {
		return denied(a, "OPERATOR_REQUIRED")
	}
	return Decision{Action: a, Allowed: true}
}

func classify(t domain.ActionType) domain.ActionRiskClass {
	switch t {
	case domain.ActionAddReviewLabel:
		return domain.ActionRiskR1
	case domain.ActionQuarantineWorkload, domain.ActionRollbackQuarantine, domain.ActionApplyManifestPatch:
		return domain.ActionRiskR2
	case domain.ActionGenerateReport, domain.ActionGenerateManifestPatch, domain.ActionGenerateRBACCandidate, domain.ActionGenerateNetworkPolicyCandidate:
		return domain.ActionRiskR0
	default:
		// Unknown or future side effects are treated as the highest class and
		// denied before authorization. This prevents a malformed proposal from
		// inheriting the permissive R0 default.
		return domain.ActionRiskR3
	}
}
func impact(t domain.ActionType) string {
	if t == domain.ActionAddReviewLabel {
		return "modify Deployment metadata label only"
	}
	return "preview only; no cluster mutation"
}
func denied(a domain.ResponseAction, reason string) Decision {
	a.ActionState = domain.ResponseActionDenied
	a.SemanticImpact = impact(a.ActionType)
	return Decision{Action: a, Allowed: false, Reason: reason}
}
func ptr(t time.Time) *time.Time { return &t }
