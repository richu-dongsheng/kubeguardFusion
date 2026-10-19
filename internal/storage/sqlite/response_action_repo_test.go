package sqlite_test

import (
	"context"
	"errors"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/response"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
	"path/filepath"
	"testing"
	"time"
)

func TestResponseActionAuditIsIdempotentAndLifecycleBound(t *testing.T) {
	ctx := context.Background()
	s, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "actions.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Unix(10, 0).UTC()
	a := domain.ResponseAction{SchemaVersion: domain.SchemaVersion, ActionID: "act_one", ActionType: domain.ActionAddReviewLabel, RiskClass: domain.ActionRiskR1, ActionState: domain.ResponseActionProposed, TargetRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &domain.WorkloadRef{Cluster: "lab", Namespace: "ns", Kind: "Deployment", Name: "d", UID: "u"}}, CreatedAt: now, UpdatedAt: now}
	if _, err := s.ResponseActions().Save(ctx, a, response.AuditEntry{ActionID: a.ActionID, Event: "PREVIEW", At: now}); err != nil {
		t.Fatal(err)
	}
	a.ActionState = domain.ResponseActionAuthorized
	a.UpdatedAt = now.Add(time.Second)
	if _, err := s.ResponseActions().Save(ctx, a, response.AuditEntry{ActionID: a.ActionID, Event: "AUTHORIZED", OperatorID: "op", At: a.UpdatedAt}); err != nil {
		t.Fatal(err)
	}
	loaded, ok, err := s.ResponseActions().Get(ctx, a.ActionID)
	if err != nil || !ok || loaded.ActionState != domain.ResponseActionAuthorized {
		t.Fatalf("loaded=%+v ok=%v err=%v", loaded, ok, err)
	}
	logs, err := s.ResponseActions().ListAudit(ctx, a.ActionID)
	if err != nil || len(logs) != 2 {
		t.Fatalf("audit=%+v err=%v", logs, err)
	}
	a.TargetRef.Workload.Name = "other"
	if _, err := s.ResponseActions().Save(ctx, a, response.AuditEntry{ActionID: a.ActionID, Event: "CONFLICT", At: now}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("err=%v", err)
	}
}

func TestResponseActionPayloadConflictIncludesUIDScopeAndSources(t *testing.T) {
	ctx := context.Background()
	s, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "actions.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Unix(20, 0).UTC()
	base := domain.ResponseAction{
		SchemaVersion: domain.SchemaVersion,
		ActionID:      "act_payload",
		ActionType:    domain.ActionAddReviewLabel,
		RiskClass:     domain.ActionRiskR1,
		ActionState:   domain.ResponseActionProposed,
		RequestedBy:   domain.RequestedByAgent,
		Scope:         "lab/kgf/Deployment/demo",
		TargetRef: domain.Subject{Kind: domain.SubjectKindWorkload, Workload: &domain.WorkloadRef{
			Cluster: "lab", Namespace: "kgf", Kind: "Deployment", Name: "demo", UID: "uid-1",
		}},
		SourceRefs: []domain.ObjectRef{{Type: domain.RefTypeFinding, ID: "fnd-1"}},
		CreatedAt:  now, UpdatedAt: now,
	}
	if _, err := s.ResponseActions().Save(ctx, base, response.AuditEntry{ActionID: base.ActionID, Event: "PREVIEW", At: now}); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*domain.ResponseAction){
		"uid":    func(a *domain.ResponseAction) { a.TargetRef.Workload.UID = "uid-2" },
		"scope":  func(a *domain.ResponseAction) { a.Scope = "lab/kgf/Deployment/other" },
		"source": func(a *domain.ResponseAction) { a.SourceRefs[0].ID = "fnd-2" },
	} {
		candidate := base
		candidate.UpdatedAt = now.Add(time.Second)
		mutate(&candidate)
		if _, err := s.ResponseActions().Save(ctx, candidate, response.AuditEntry{ActionID: candidate.ActionID, Event: "CONFLICT", At: now}); !errors.Is(err, storage.ErrConflict) {
			t.Errorf("%s conflict error = %v", name, err)
		}
	}
}
