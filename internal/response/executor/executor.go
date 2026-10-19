package executor

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/response"
)

var (
	ErrDenied  = errors.New("response action execution denied")
	ErrUnknown = errors.New("response action execution result unknown")
)

type Executor struct {
	Repo   response.Repository
	Writer DeploymentWriter
	Now    func() time.Time
}

func (e *Executor) now() time.Time {
	if e != nil && e.Now != nil {
		return e.Now()
	}
	return time.Now().UTC()
}

// Preview performs the read-only target snapshot required for an R1 action.
// It never mutates Kubernetes and records the exact UID/resourceVersion and
// original value of the fixed review label for the later CAS check.
func (e *Executor) Preview(ctx context.Context, a domain.ResponseAction) (domain.ResponseAction, error) {
	if e == nil || e.Repo == nil || e.Writer == nil || a.ActionType != domain.ActionAddReviewLabel || a.RiskClass != domain.ActionRiskR1 {
		return a, ErrDenied
	}
	w := a.TargetRef.Workload
	if a.TargetRef.Kind != domain.SubjectKindWorkload || w == nil || w.Kind != "Deployment" || w.UID == "" || e.Writer.ClusterIdentity() != w.Cluster {
		return a, ErrDenied
	}
	d, err := e.Writer.Get(ctx, w.Namespace, w.Name)
	if err != nil {
		return a, err
	}
	if string(d.UID) != w.UID || d.ResourceVersion == "" {
		return a, ErrDenied
	}
	state := map[string]string{"review_label_present": "false"}
	if value, ok := d.Labels[ReviewLabelKey]; ok {
		state["review_label_present"] = "true"
		state["review_label_value"] = value
	}
	now := e.now()
	a.PreconditionBasis = &domain.PreconditionBasis{
		TargetUID:              string(d.UID),
		TargetGeneration:       d.Generation,
		TargetResourceVersion:  d.ResourceVersion,
		PolicyResourceVersions: state,
		PreviewCreatedAt:       now,
	}
	if a.Preview != nil {
		a.Preview.CreatedAt = now
	} else {
		a.Preview = &domain.ResponseActionPreview{Target: w.LogicalKey(), Impact: "modify Deployment metadata label only", CreatedAt: now}
	}
	return a, nil
}

func (e *Executor) Execute(ctx context.Context, actionID, operatorID string) (domain.ResponseAction, error) {
	if strings.TrimSpace(operatorID) == "" {
		return domain.ResponseAction{}, ErrDenied
	}
	a, ok, err := e.Repo.Get(ctx, actionID)
	if err != nil {
		return domain.ResponseAction{}, err
	}
	if !ok {
		return domain.ResponseAction{}, errors.New("response action not found")
	}
	if a.ActionType != domain.ActionAddReviewLabel || a.RiskClass != domain.ActionRiskR1 {
		return a, ErrDenied
	}
	// EXECUTING/SUCCEEDED are recoverable after a process crash or a database
	// update failure. Reconcile them with a read-only GET; never repeat a patch
	// when the external result is uncertain.
	if a.ActionState == domain.ResponseActionVerified {
		return a, nil
	}
	if a.ActionState == domain.ResponseActionExecuting || a.ActionState == domain.ResponseActionSucceeded {
		return e.verify(ctx, a, operatorID)
	}
	if a.ActionState != domain.ResponseActionAuthorized {
		return a, ErrDenied
	}
	if a.ExpiresAt != nil && e.now().After(*a.ExpiresAt) {
		return a, ErrDenied
	}
	if e.Writer == nil {
		return a, ErrDenied
	}
	w := a.TargetRef.Workload
	if a.TargetRef.Kind != domain.SubjectKindWorkload || w == nil || w.Kind != "Deployment" || w.UID == "" {
		return a, ErrDenied
	}
	if e.Writer.ClusterIdentity() != w.Cluster {
		return a, ErrDenied
	}
	d, err := e.Writer.Get(ctx, w.Namespace, w.Name)
	if err != nil {
		return a, err
	}
	if string(d.UID) != w.UID {
		return a, ErrDenied
	}
	if a.PreconditionBasis != nil && a.PreconditionBasis.TargetResourceVersion != "" && a.PreconditionBasis.TargetResourceVersion != d.ResourceVersion {
		return a, ErrDenied
	}
	if a.PreconditionBasis == nil {
		a.PreconditionBasis = &domain.PreconditionBasis{TargetUID: w.UID, TargetResourceVersion: d.ResourceVersion, PreviewCreatedAt: e.now()}
	}
	if a.PreconditionBasis.PolicyResourceVersions == nil {
		a.PreconditionBasis.PolicyResourceVersions = map[string]string{}
	}
	if _, exists := a.PreconditionBasis.PolicyResourceVersions["review_label_present"]; !exists {
		if v, ok := d.Labels[ReviewLabelKey]; ok {
			a.PreconditionBasis.PolicyResourceVersions["review_label_present"] = "true"
			a.PreconditionBasis.PolicyResourceVersions["review_label_value"] = v
		} else {
			a.PreconditionBasis.PolicyResourceVersions["review_label_present"] = "false"
		}
	}
	a.ActionState = domain.ResponseActionExecuting
	a.UpdatedAt = e.now()
	if _, err = e.Repo.Save(ctx, a, response.AuditEntry{ActionID: a.ActionID, OperatorID: operatorID, Event: "EXECUTING", At: e.now()}); err != nil {
		return a, err
	}
	patched, err := e.Writer.AddReviewLabel(ctx, w.Namespace, w.Name, w.UID, d.ResourceVersion)
	if err != nil {
		return a, err
	}
	if _, err = e.Writer.VerifyReviewLabel(ctx, w.Namespace, w.Name, w.UID); err != nil {
		return a, ErrUnknown
	}
	now := e.now()
	a.Result = &domain.ResponseActionResult{StatusCode: "PATCHED", Message: "review label applied", CompletedAt: &now}
	a.ActionState = domain.ResponseActionSucceeded
	a.UpdatedAt = now
	if patched.ResourceVersion != "" {
		a.PreconditionBasis.TargetResourceVersion = patched.ResourceVersion
	}
	if _, err = e.Repo.Save(ctx, a, response.AuditEntry{ActionID: a.ActionID, OperatorID: operatorID, Event: "SUCCEEDED", At: now}); err != nil {
		return a, err
	}
	// Verification is a separate persisted transition; callers may safely
	// distinguish an executor success from independently verified state.
	return e.verify(ctx, a, operatorID)
}

// Verify reconciles a persisted execution intent with the current Kubernetes
// object. It is deliberately read-only and is the recovery path after a
// process crash, timeout, or a SQLite update failure following a successful
// patch.
func (e *Executor) Verify(ctx context.Context, actionID, operatorID string) (domain.ResponseAction, error) {
	if strings.TrimSpace(operatorID) == "" {
		return domain.ResponseAction{}, ErrDenied
	}
	a, ok, err := e.Repo.Get(ctx, actionID)
	if err != nil {
		return domain.ResponseAction{}, err
	}
	if !ok {
		return domain.ResponseAction{}, errors.New("response action not found")
	}
	return e.verify(ctx, a, operatorID)
}

func (e *Executor) verify(ctx context.Context, a domain.ResponseAction, operatorID string) (domain.ResponseAction, error) {
	if e == nil || e.Repo == nil || e.Writer == nil || a.ActionType != domain.ActionAddReviewLabel || a.RiskClass != domain.ActionRiskR1 {
		return a, ErrDenied
	}
	if a.ActionState != domain.ResponseActionExecuting && a.ActionState != domain.ResponseActionSucceeded && a.ActionState != domain.ResponseActionVerified {
		return a, ErrDenied
	}
	w := a.TargetRef.Workload
	if a.TargetRef.Kind != domain.SubjectKindWorkload || w == nil || w.Kind != "Deployment" || w.UID == "" {
		return a, ErrDenied
	}
	if e.Writer.ClusterIdentity() != w.Cluster {
		return a, ErrDenied
	}
	d, err := e.Writer.Get(ctx, w.Namespace, w.Name)
	if err != nil {
		return a, ErrUnknown
	}
	if string(d.UID) != w.UID {
		return a, ErrDenied
	}
	if d.Labels[ReviewLabelKey] != "true" {
		// A previously VERIFIED action is retained as historical fact, but a
		// later GET must not be mistaken for a current verification.
		if a.ActionState == domain.ResponseActionExecuting || a.ActionState == domain.ResponseActionSucceeded {
			now := e.now()
			a.ActionState = domain.ResponseActionFailed
			a.UpdatedAt = now
			a.Result = &domain.ResponseActionResult{StatusCode: "VERIFY_FAILED", Message: "review label was not observed", CompletedAt: &now}
			if _, saveErr := e.Repo.Save(ctx, a, response.AuditEntry{ActionID: a.ActionID, OperatorID: operatorID, Event: "FAILED", Reason: "verification label not observed", At: now}); saveErr != nil {
				return a, saveErr
			}
		}
		return a, ErrUnknown
	}
	if a.ActionState == domain.ResponseActionExecuting {
		now := e.now()
		a.ActionState = domain.ResponseActionSucceeded
		a.UpdatedAt = now
		if a.Result == nil {
			a.Result = &domain.ResponseActionResult{StatusCode: "PATCHED", Message: "review label applied", CompletedAt: &now}
		}
		if _, err := e.Repo.Save(ctx, a, response.AuditEntry{ActionID: a.ActionID, OperatorID: operatorID, Event: "SUCCEEDED", At: now}); err != nil {
			return a, err
		}
	}
	if a.ActionState == domain.ResponseActionSucceeded {
		now := e.now()
		a.ActionState = domain.ResponseActionVerified
		a.UpdatedAt = now
		if _, err := e.Repo.Save(ctx, a, response.AuditEntry{ActionID: a.ActionID, OperatorID: operatorID, Event: "VERIFIED", At: now}); err != nil {
			return a, err
		}
	}
	return a, nil
}

func (e *Executor) Rollback(ctx context.Context, actionID, operatorID string) (domain.ResponseAction, error) {
	a, ok, err := e.Repo.Get(ctx, actionID)
	if err != nil {
		return domain.ResponseAction{}, err
	}
	if !ok {
		return domain.ResponseAction{}, errors.New("response action not found")
	}
	if a.ActionType != domain.ActionAddReviewLabel || a.ActionState != domain.ResponseActionVerified || strings.TrimSpace(operatorID) == "" || e.Writer == nil {
		return a, ErrDenied
	}
	w := a.TargetRef.Workload
	if w == nil {
		return a, ErrDenied
	}
	if e.Writer.ClusterIdentity() != w.Cluster {
		return a, ErrDenied
	}
	d, err := e.Writer.Get(ctx, w.Namespace, w.Name)
	if err != nil {
		return a, err
	}
	if string(d.UID) != w.UID || d.Labels[ReviewLabelKey] != "true" {
		return a, ErrDenied
	}
	p := a.PreconditionBasis
	if p == nil || p.TargetResourceVersion == "" {
		return a, ErrDenied
	}
	if d.ResourceVersion != p.TargetResourceVersion {
		return a, ErrDenied
	}
	present := p.PolicyResourceVersions["review_label_present"] == "true"
	value := p.PolicyResourceVersions["review_label_value"]
	if present && value == "" {
		value = "true"
	}
	if _, err = e.Writer.RestoreReviewLabel(ctx, w.Namespace, w.Name, w.UID, d.ResourceVersion, present, value); err != nil {
		return a, err
	}
	check, err := e.Writer.Get(ctx, w.Namespace, w.Name)
	if err != nil {
		return a, ErrUnknown
	}
	if string(check.UID) != w.UID {
		return a, ErrDenied
	}
	if present && check.Labels[ReviewLabelKey] != value {
		return a, ErrUnknown
	}
	if !present {
		if _, exists := check.Labels[ReviewLabelKey]; exists {
			return a, ErrUnknown
		}
	}
	a.ActionState = domain.ResponseActionRolledBack
	a.UpdatedAt = e.now()
	_, err = e.Repo.Save(ctx, a, response.AuditEntry{ActionID: a.ActionID, OperatorID: operatorID, Event: "ROLLED_BACK", At: e.now()})
	return a, err
}

var _ response.ActionExecutor = (*Executor)(nil)
var _ response.ActionVerifier = (*Executor)(nil)
var _ response.ActionPreviewer = (*Executor)(nil)
