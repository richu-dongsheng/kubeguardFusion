package response

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/response/policy"
)

type Gateway struct {
	Repo      Repository
	Policy    policy.Options
	Now       func() time.Time
	Executor  ActionExecutor
	Verifier  ActionVerifier
	Previewer ActionPreviewer
	mu        sync.Mutex
}

func (g *Gateway) Execute(ctx context.Context, actionID, operatorID string) (domain.ResponseAction, error) {
	if g == nil || g.Repo == nil || g.Executor == nil {
		return domain.ResponseAction{}, ErrUnavailable
	}
	if strings.TrimSpace(operatorID) == "" {
		return domain.ResponseAction{}, ErrOperatorRequired
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a, ok, err := g.Repo.Get(ctx, actionID)
	if err != nil {
		return domain.ResponseAction{}, err
	}
	if !ok {
		return domain.ResponseAction{}, ErrNotFound
	}
	if a.RiskClass == domain.ActionRiskR3 {
		return a, ErrDenied
	}
	if a.AuthorizationRef != "" && a.AuthorizationRef != "operator:"+strings.TrimSpace(operatorID) {
		return a, ErrDenied
	}
	if a.ActionState == domain.ResponseActionVerified {
		return a, nil
	}
	if a.ExpiresAt != nil && g.now().After(*a.ExpiresAt) {
		return a, ErrExpired
	}
	decision := policy.Evaluate(policy.Request{Action: a, OperatorID: strings.TrimSpace(operatorID), Now: g.now()}, g.Policy)
	if !decision.Allowed || decision.Action.RiskClass != a.RiskClass {
		return a, ErrDenied
	}
	if a.ActionType == domain.ActionAddReviewLabel && a.ActionState == domain.ResponseActionAuthorized && !hasR1Preview(a) {
		return a, ErrDenied
	}
	return g.Executor.Execute(ctx, actionID, operatorID)
}

func (g *Gateway) Rollback(ctx context.Context, actionID, operatorID string) (domain.ResponseAction, error) {
	if g == nil || g.Repo == nil || g.Executor == nil {
		return domain.ResponseAction{}, ErrUnavailable
	}
	if strings.TrimSpace(operatorID) == "" {
		return domain.ResponseAction{}, ErrOperatorRequired
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a, ok, err := g.Repo.Get(ctx, actionID)
	if err != nil {
		return domain.ResponseAction{}, err
	}
	if !ok {
		return domain.ResponseAction{}, ErrNotFound
	}
	if a.AuthorizationRef != "" && a.AuthorizationRef != "operator:"+strings.TrimSpace(operatorID) {
		return a, ErrDenied
	}
	return g.Executor.Rollback(ctx, actionID, operatorID)
}

func (g *Gateway) Verify(ctx context.Context, actionID, operatorID string) (domain.ResponseAction, error) {
	if g == nil || g.Repo == nil || g.Verifier == nil {
		return domain.ResponseAction{}, ErrUnavailable
	}
	if strings.TrimSpace(operatorID) == "" {
		return domain.ResponseAction{}, ErrOperatorRequired
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a, ok, err := g.Repo.Get(ctx, actionID)
	if err != nil {
		return domain.ResponseAction{}, err
	}
	if !ok {
		return domain.ResponseAction{}, ErrNotFound
	}
	if a.AuthorizationRef != "" && a.AuthorizationRef != "operator:"+strings.TrimSpace(operatorID) {
		return a, ErrDenied
	}
	return g.Verifier.Verify(ctx, actionID, operatorID)
}

func (g *Gateway) Get(ctx context.Context, actionID string) (domain.ResponseAction, bool, error) {
	if g == nil || g.Repo == nil {
		return domain.ResponseAction{}, false, ErrUnavailable
	}
	if strings.TrimSpace(actionID) == "" {
		return domain.ResponseAction{}, false, ErrInvalidRequest
	}
	return g.Repo.Get(ctx, actionID)
}

func (g *Gateway) Audit(ctx context.Context, actionID string) ([]AuditEntry, error) {
	if g == nil || g.Repo == nil {
		return nil, ErrUnavailable
	}
	if strings.TrimSpace(actionID) == "" {
		return nil, ErrInvalidRequest
	}
	return g.Repo.ListAudit(ctx, actionID)
}

func (g *Gateway) Reject(ctx context.Context, actionID, operatorID, reason string) (domain.ResponseAction, error) {
	if g == nil || g.Repo == nil {
		return domain.ResponseAction{}, ErrUnavailable
	}
	if strings.TrimSpace(operatorID) == "" {
		return domain.ResponseAction{}, ErrOperatorRequired
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a, ok, err := g.Repo.Get(ctx, actionID)
	if err != nil {
		return domain.ResponseAction{}, err
	}
	if !ok {
		return domain.ResponseAction{}, ErrNotFound
	}
	if a.ActionState == domain.ResponseActionDenied {
		return a, nil
	}
	if a.ActionState != domain.ResponseActionProposed && a.ActionState != domain.ResponseActionAwaitingApproval {
		return a, ErrConflict
	}
	a.ActionState = domain.ResponseActionDenied
	a.AuthorizationMode = domain.AuthorizationNone
	a.UpdatedAt = g.now()
	if strings.TrimSpace(reason) == "" {
		reason = "operator denied action"
	}
	_, err = g.Repo.Save(ctx, a, AuditEntry{ActionID: a.ActionID, OperatorID: operatorID, Event: "DENIED", Reason: reason, At: g.now()})
	return a, err
}

func (g *Gateway) now() time.Time {
	if g != nil && g.Now != nil {
		return g.Now()
	}
	return time.Now().UTC()
}

func (g *Gateway) Preview(ctx context.Context, action domain.ResponseAction, requestedBy domain.RequestedBy, operatorID string) (domain.ResponseAction, error) {
	if g == nil || g.Repo == nil {
		return domain.ResponseAction{}, ErrUnavailable
	}
	if strings.TrimSpace(operatorID) == "" || !requestedBy.IsValid() {
		return domain.ResponseAction{}, ErrInvalidRequest
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	action.RequestedBy = requestedBy
	action.CreatedAt = g.now()
	action.UpdatedAt = action.CreatedAt
	d := policy.Evaluate(policy.Request{Action: action, OperatorID: operatorID, Now: action.CreatedAt}, g.Policy)
	action = d.Action
	if !d.Allowed && action.ActionState != domain.ResponseActionDenied && action.ActionType == domain.ActionAddReviewLabel {
		action.ActionState = domain.ResponseActionDenied
	}
	if d.Allowed && action.ActionType == domain.ActionAddReviewLabel {
		if g.Previewer == nil {
			action.ActionState = domain.ResponseActionDenied
			d.Reason = "WRITE_PLANE_UNAVAILABLE"
		} else {
			previewed, previewErr := g.Previewer.Preview(ctx, action)
			if previewErr != nil {
				action.ActionState = domain.ResponseActionDenied
				d.Reason = "TARGET_PREVIEW_FAILED"
			} else {
				action = previewed
			}
		}
	}
	_, err := g.Repo.Save(ctx, action, AuditEntry{ActionID: action.ActionID, OperatorID: operatorID, Event: "PREVIEW", Reason: d.Reason, At: g.now()})
	if err != nil {
		return domain.ResponseAction{}, err
	}
	if d.Allowed && action.ActionState == domain.ResponseActionDenied {
		return action, ErrDenied
	}
	return action, nil
}

func (g *Gateway) Authorize(ctx context.Context, actionID, operatorID string) (domain.ResponseAction, error) {
	if strings.TrimSpace(operatorID) == "" {
		return domain.ResponseAction{}, ErrOperatorRequired
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a, ok, err := g.Repo.Get(ctx, actionID)
	if err != nil {
		return domain.ResponseAction{}, err
	}
	if !ok {
		return domain.ResponseAction{}, ErrNotFound
	}
	if a.ActionState == domain.ResponseActionDenied || a.RiskClass == domain.ActionRiskR3 {
		return a, ErrDenied
	}
	if a.ActionState == domain.ResponseActionAuthorized && a.AuthorizationRef == "operator:"+strings.TrimSpace(operatorID) {
		return a, nil
	}
	if a.ActionState == domain.ResponseActionAuthorized {
		return a, ErrDenied
	}
	if a.ActionState != domain.ResponseActionProposed && a.ActionState != domain.ResponseActionAwaitingApproval {
		return a, errors.New("response action is not awaiting authorization")
	}
	if a.ExpiresAt != nil && g.now().After(*a.ExpiresAt) {
		return a, ErrExpired
	}
	// R1 approval is only meaningful for the exact read-only preview that an
	// operator is approving. This guards the repository boundary as well as
	// the HTTP path: an internally inserted AUTHORIZABLE action cannot skip
	// the UID/resourceVersion snapshot and manufacture its own preconditions.
	if a.ActionType == domain.ActionAddReviewLabel && !hasR1Preview(a) {
		return a, ErrDenied
	}
	decision := policy.Evaluate(policy.Request{Action: a, OperatorID: strings.TrimSpace(operatorID), Now: g.now()}, g.Policy)
	if decision.Action.RiskClass != a.RiskClass {
		return a, ErrDenied
	}
	// R2 is intentionally preview/approval-only, so policy.Evaluate reports
	// Allowed=false with the explicit R2_PREVIEW_ONLY reason. It is still
	// approvable; all other denied decisions must fail closed at approval time.
	if a.ActionType != domain.ActionQuarantineWorkload && a.ActionType != domain.ActionRollbackQuarantine && !decision.Allowed {
		return a, ErrDenied
	}
	a.AuthorizationMode = domain.AuthorizationExplicit
	a.AuthorizationRef = "operator:" + operatorID
	a.ActionState = domain.ResponseActionAuthorized
	a.UpdatedAt = g.now()
	_, err = g.Repo.Save(ctx, a, AuditEntry{ActionID: a.ActionID, OperatorID: operatorID, Event: "AUTHORIZED", At: g.now()})
	return a, err
}

func hasR1Preview(a domain.ResponseAction) bool {
	if a.ActionType != domain.ActionAddReviewLabel || a.TargetRef.Kind != domain.SubjectKindWorkload || a.TargetRef.Workload == nil {
		return false
	}
	w := a.TargetRef.Workload
	if a.Preview == nil || a.Preview.Target != w.LogicalKey() || a.PreconditionBasis == nil {
		return false
	}
	p := a.PreconditionBasis
	return p.TargetUID == w.UID && strings.TrimSpace(p.TargetResourceVersion) != ""
}
