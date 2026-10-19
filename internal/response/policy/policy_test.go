package policy

import (
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"testing"
	"time"
)

func action(t domain.ActionType) domain.ResponseAction {
	return domain.ResponseAction{SchemaVersion: domain.SchemaVersion, ActionID: "act_test", ActionType: t, TargetRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &domain.WorkloadRef{Cluster: "lab", Namespace: "kgf", Kind: "Deployment", Name: "demo", UID: "uid"}}}
}
func TestEvaluateFailsClosedAndClassifies(t *testing.T) {
	d := Evaluate(Request{Action: action(domain.ActionAddReviewLabel), Now: time.Unix(1, 0)}, Options{})
	if d.Allowed || d.Reason != "WRITE_PLANE_DISABLED" || d.Action.RiskClass != domain.ActionRiskR1 {
		t.Fatalf("%+v", d)
	}
}
func TestEvaluateR2Preview(t *testing.T) {
	d := Evaluate(Request{Action: action(domain.ActionQuarantineWorkload)}, Options{})
	if d.Allowed || d.Action.ActionState != domain.ResponseActionAwaitingApproval {
		t.Fatalf("%+v", d)
	}
}
func TestEvaluateR1WithLease(t *testing.T) {
	d := Evaluate(Request{Action: action(domain.ActionAddReviewLabel), OperatorID: "op", Now: time.Unix(1, 0)}, Options{WriteEnabled: true, DelegatedEnabled: true, AllowedCluster: "lab", AllowedNamespace: "kgf", AllowedName: "demo", AllowedUID: "uid", LeaseDuration: time.Minute})
	if !d.Allowed || d.Action.ExpiresAt == nil {
		t.Fatalf("%+v", d)
	}
}

func TestUnknownActionIsR3HardDenied(t *testing.T) {
	d := Evaluate(Request{Action: domain.ResponseAction{ActionID: "act_unknown", ActionType: domain.ActionType("DELETE_CLUSTER")}}, Options{WriteEnabled: true, DelegatedEnabled: true, LeaseDuration: time.Minute})
	if d.Allowed || d.Action.RiskClass != domain.ActionRiskR3 || d.Action.ActionState != domain.ResponseActionDenied {
		t.Fatalf("unexpected decision: %+v", d)
	}
}
