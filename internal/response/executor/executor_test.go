package executor

import (
	"context"
	"errors"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/response"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/response/policy"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"testing"
	"time"
)

type memRepo struct {
	a      domain.ResponseAction
	audits []response.AuditEntry
}

func (r *memRepo) Save(_ context.Context, a domain.ResponseAction, ad response.AuditEntry) (domain.ResponseAction, error) {
	r.a = a
	r.audits = append(r.audits, ad)
	return a, nil
}
func (r *memRepo) Get(_ context.Context, id string) (domain.ResponseAction, bool, error) {
	return r.a, r.a.ActionID == id, nil
}
func (r *memRepo) ListAudit(context.Context, string) ([]response.AuditEntry, error) {
	return r.audits, nil
}
func TestR1ExecuteVerifyRollback(t *testing.T) {
	ctx := context.Background()
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: "ns", UID: "uid", ResourceVersion: "1"}}
	w, _ := NewWithClientset(fake.NewSimpleClientset(d), "lab", time.Second)
	r := &memRepo{a: domain.ResponseAction{ActionID: "act", ActionType: domain.ActionAddReviewLabel, RiskClass: domain.ActionRiskR1, ActionState: domain.ResponseActionAuthorized, TargetRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &domain.WorkloadRef{Cluster: "lab", Namespace: "ns", Kind: "Deployment", Name: "demo", UID: "uid"}}, ExpiresAt: ptr(time.Now().Add(time.Minute))}}
	e := &Executor{Repo: r, Writer: w}
	a, err := e.Execute(ctx, "act", "operator")
	if err != nil || a.ActionState != domain.ResponseActionVerified {
		t.Fatalf("%v %+v", err, a)
	}
	a, err = e.Rollback(ctx, "act", "operator")
	if err != nil || a.ActionState != domain.ResponseActionRolledBack {
		t.Fatalf("%v %+v", err, a)
	}
}

func TestPreviewBindsResourceVersionBeforeExecute(t *testing.T) {
	ctx := context.Background()
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: "ns", UID: "uid", ResourceVersion: "1"}}
	w, _ := NewWithClientset(fake.NewSimpleClientset(d), "lab", time.Second)
	e := &Executor{Writer: w, Repo: &memRepo{}}
	a := domain.ResponseAction{ActionID: "preview-bind", ActionType: domain.ActionAddReviewLabel, RiskClass: domain.ActionRiskR1, TargetRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &domain.WorkloadRef{Cluster: "lab", Namespace: "ns", Kind: "Deployment", Name: "demo", UID: "uid"}}}
	a, err := e.Preview(ctx, a)
	if err != nil || a.PreconditionBasis == nil || a.PreconditionBasis.TargetResourceVersion != "1" {
		t.Fatalf("preview=%+v err=%v", a, err)
	}
	changed, err := w.Get(ctx, "ns", "demo")
	if err != nil {
		t.Fatal(err)
	}
	changed.ResourceVersion = "2"
	if _, err = w.client.AppsV1().Deployments("ns").Update(ctx, changed, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	a.ActionState = domain.ResponseActionAuthorized
	r := e.Repo.(*memRepo)
	r.a = a
	if _, err = e.Execute(ctx, a.ActionID, "operator"); !errors.Is(err, ErrDenied) {
		t.Fatalf("execute after preview drift err=%v", err)
	}
}

func TestRollbackRejectsExternalResourceVersionChange(t *testing.T) {
	ctx := context.Background()
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: "ns", UID: "uid", ResourceVersion: "1"}}
	w, _ := NewWithClientset(fake.NewSimpleClientset(d), "lab", time.Second)
	r := &memRepo{a: domain.ResponseAction{ActionID: "act", ActionType: domain.ActionAddReviewLabel, RiskClass: domain.ActionRiskR1, ActionState: domain.ResponseActionAuthorized, TargetRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &domain.WorkloadRef{Cluster: "lab", Namespace: "ns", Kind: "Deployment", Name: "demo", UID: "uid"}}, ExpiresAt: ptr(time.Now().Add(time.Minute))}}
	e := &Executor{Repo: r, Writer: w}
	if _, err := e.Execute(ctx, "act", "operator"); err != nil {
		t.Fatal(err)
	}
	changed, err := w.Get(ctx, "ns", "demo")
	if err != nil {
		t.Fatal(err)
	}
	changed.ResourceVersion = "2"
	changed.Labels["other"] = "changed"
	if _, err = w.client.AppsV1().Deployments("ns").Update(ctx, changed, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Rollback(ctx, "act", "operator"); !errors.Is(err, ErrDenied) {
		t.Fatalf("rollback error = %v", err)
	}
}

func TestExecutingActionIsReconciledReadOnly(t *testing.T) {
	ctx := context.Background()
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: "ns", UID: "uid", ResourceVersion: "1", Labels: map[string]string{ReviewLabelKey: "true"}}}
	w, _ := NewWithClientset(fake.NewSimpleClientset(d), "lab", time.Second)
	r := &memRepo{a: domain.ResponseAction{ActionID: "recover", ActionType: domain.ActionAddReviewLabel, RiskClass: domain.ActionRiskR1, ActionState: domain.ResponseActionExecuting, TargetRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &domain.WorkloadRef{Cluster: "lab", Namespace: "ns", Kind: "Deployment", Name: "demo", UID: "uid"}}}}
	e := &Executor{Repo: r, Writer: w}
	a, err := e.Execute(ctx, "recover", "operator")
	if err != nil || a.ActionState != domain.ResponseActionVerified {
		t.Fatalf("reconciled action=%+v err=%v", a, err)
	}
	if len(r.audits) != 2 || r.audits[0].Event != "SUCCEEDED" || r.audits[1].Event != "VERIFIED" {
		t.Fatalf("unexpected recovery audit: %+v", r.audits)
	}
}

func TestExecutingActionWithoutObservedLabelFailsWithoutPatch(t *testing.T) {
	ctx := context.Background()
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: "ns", UID: "uid", ResourceVersion: "1"}}
	w, _ := NewWithClientset(fake.NewSimpleClientset(d), "lab", time.Second)
	r := &memRepo{a: domain.ResponseAction{ActionID: "recover-missing", ActionType: domain.ActionAddReviewLabel, RiskClass: domain.ActionRiskR1, ActionState: domain.ResponseActionExecuting, TargetRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &domain.WorkloadRef{Cluster: "lab", Namespace: "ns", Kind: "Deployment", Name: "demo", UID: "uid"}}}}
	e := &Executor{Repo: r, Writer: w}
	a, err := e.Verify(ctx, "recover-missing", "operator")
	if !errors.Is(err, ErrUnknown) || a.ActionState != domain.ResponseActionFailed {
		t.Fatalf("missing-label action=%+v err=%v", a, err)
	}
	done, err := w.Get(ctx, "ns", "demo")
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := done.Labels[ReviewLabelKey]; exists {
		t.Fatal("reconciliation unexpectedly patched the deployment")
	}
}
func TestR3UnknownActionDenied(t *testing.T) {
	d := policy.Evaluate(policy.Request{Action: domain.ResponseAction{ActionID: "x", ActionType: domain.ActionType("DELETE_CLUSTER")}}, policy.Options{})
	if d.Allowed || d.Action.RiskClass != domain.ActionRiskR3 || d.Action.ActionState != domain.ResponseActionDenied {
		t.Fatalf("%+v", d)
	}
}
func ptr(t time.Time) *time.Time { return &t }
