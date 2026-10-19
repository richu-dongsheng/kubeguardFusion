package response

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/response/policy"
)

type serviceRepo struct {
	mu     sync.Mutex
	action domain.ResponseAction
	audits []AuditEntry
}

func (r *serviceRepo) Save(_ context.Context, action domain.ResponseAction, audit AuditEntry) (domain.ResponseAction, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.action = action
	r.audits = append(r.audits, audit)
	return action, nil
}
func (r *serviceRepo) Get(_ context.Context, id string) (domain.ResponseAction, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.action, r.action.ActionID == id, nil
}
func (r *serviceRepo) ListAudit(context.Context, string) ([]AuditEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]AuditEntry(nil), r.audits...), nil
}

type serviceExecutor struct {
	mu    sync.Mutex
	calls int
}

func (e *serviceExecutor) Execute(_ context.Context, _ string, _ string) (domain.ResponseAction, error) {
	e.mu.Lock()
	e.calls++
	e.mu.Unlock()
	return domain.ResponseAction{ActionID: "act", ActionState: domain.ResponseActionVerified}, nil
}
func (e *serviceExecutor) Rollback(context.Context, string, string) (domain.ResponseAction, error) {
	return domain.ResponseAction{ActionID: "act", ActionState: domain.ResponseActionRolledBack}, nil
}
func (e *serviceExecutor) Verify(context.Context, string, string) (domain.ResponseAction, error) {
	return domain.ResponseAction{ActionID: "act", ActionState: domain.ResponseActionVerified}, nil
}
func (e *serviceExecutor) Preview(_ context.Context, a domain.ResponseAction) (domain.ResponseAction, error) {
	now := time.Unix(10, 0).UTC()
	a.PreconditionBasis = &domain.PreconditionBasis{TargetUID: "uid", TargetResourceVersion: "1", PreviewCreatedAt: now}
	return a, nil
}

func baseAction(id string, typ domain.ActionType) domain.ResponseAction {
	return domain.ResponseAction{
		SchemaVersion: domain.SchemaVersion,
		ActionID:      id,
		ActionType:    typ,
		TargetRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &domain.WorkloadRef{
			Cluster: "lab", Namespace: "kgf", Kind: "Deployment", Name: "demo", UID: "uid",
		}},
	}
}

func TestGatewayR3CannotBeApprovedOrExecuted(t *testing.T) {
	repo := &serviceRepo{}
	executor := &serviceExecutor{}
	gateway := &Gateway{Repo: repo, Executor: executor, Policy: policy.Options{WriteEnabled: true, DelegatedEnabled: true, LeaseDuration: time.Minute}, Now: func() time.Time { return time.Unix(10, 0).UTC() }}
	action := baseAction("r3", domain.ActionType("DELETE_CLUSTER"))
	action, err := gateway.Preview(context.Background(), action, domain.RequestedByAgent, "operator-api")
	if err != nil || action.RiskClass != domain.ActionRiskR3 || action.ActionState != domain.ResponseActionDenied {
		t.Fatalf("preview=%+v err=%v", action, err)
	}
	if _, err = gateway.Authorize(context.Background(), action.ActionID, "operator-api"); !errors.Is(err, ErrDenied) {
		t.Fatalf("authorize err=%v", err)
	}
	if _, err = gateway.Execute(context.Background(), action.ActionID, "operator-api"); !errors.Is(err, ErrDenied) {
		t.Fatalf("execute err=%v", err)
	}
	if executor.calls != 0 {
		t.Fatal("R3 reached the executor")
	}
}

func TestGatewayRechecksPolicyAndBindsOperator(t *testing.T) {
	repo := &serviceRepo{}
	executor := &serviceExecutor{}
	now := time.Unix(10, 0).UTC()
	gateway := &Gateway{Repo: repo, Executor: executor, Verifier: executor, Previewer: executor, Now: func() time.Time { return now }, Policy: policy.Options{
		WriteEnabled: true, DelegatedEnabled: true, AllowedCluster: "lab", AllowedNamespace: "kgf", AllowedName: "demo", AllowedUID: "uid", LeaseDuration: time.Minute,
	}}
	action, err := gateway.Preview(context.Background(), baseAction("r1", domain.ActionAddReviewLabel), domain.RequestedByUser, "operator-api")
	if err != nil || action.ActionState != domain.ResponseActionProposed {
		t.Fatalf("preview=%+v err=%v", action, err)
	}
	if _, err = gateway.Authorize(context.Background(), action.ActionID, "operator-api"); err != nil {
		t.Fatal(err)
	}
	if _, err = gateway.Execute(context.Background(), action.ActionID, "other-operator"); !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong operator err=%v", err)
	}
	gateway.Policy.AllowedUID = "different"
	if _, err = gateway.Execute(context.Background(), action.ActionID, "operator-api"); !errors.Is(err, ErrDenied) {
		t.Fatalf("policy drift err=%v", err)
	}
}

func TestGatewayR1AuthorizationRequiresPreviewSnapshot(t *testing.T) {
	repo := &serviceRepo{action: domain.ResponseAction{
		ActionID: "r1-no-preview", ActionType: domain.ActionAddReviewLabel,
		RiskClass: domain.ActionRiskR1, ActionState: domain.ResponseActionProposed,
		TargetRef: baseAction("r1-no-preview", domain.ActionAddReviewLabel).TargetRef,
	}}
	gateway := &Gateway{Repo: repo, Now: func() time.Time { return time.Unix(10, 0).UTC() }, Policy: policy.Options{
		WriteEnabled: true, DelegatedEnabled: true, AllowedCluster: "lab", AllowedNamespace: "kgf", AllowedName: "demo", AllowedUID: "uid", LeaseDuration: time.Minute,
	}}
	if _, err := gateway.Authorize(context.Background(), "r1-no-preview", "operator-api"); !errors.Is(err, ErrDenied) {
		t.Fatalf("authorization without preview err=%v", err)
	}
}

func TestGatewayR2CanBeApprovedButCannotExecute(t *testing.T) {
	repo := &serviceRepo{}
	executor := &serviceExecutor{}
	gateway := &Gateway{Repo: repo, Executor: executor, Previewer: executor, Policy: policy.Options{WriteEnabled: true, DelegatedEnabled: true, AllowedCluster: "lab", AllowedNamespace: "kgf", AllowedName: "demo", AllowedUID: "uid", LeaseDuration: time.Minute}}
	action, err := gateway.Preview(context.Background(), baseAction("r2", domain.ActionQuarantineWorkload), domain.RequestedByUser, "operator-api")
	if err != nil || action.ActionState != domain.ResponseActionAwaitingApproval {
		t.Fatalf("preview=%+v err=%v", action, err)
	}
	if _, err = gateway.Authorize(context.Background(), action.ActionID, "operator-api"); err != nil {
		t.Fatal(err)
	}
	if _, err = gateway.Execute(context.Background(), action.ActionID, "operator-api"); !errors.Is(err, ErrDenied) {
		t.Fatalf("R2 execute err=%v", err)
	}
	if executor.calls != 0 {
		t.Fatal("R2 reached the executor")
	}
}
