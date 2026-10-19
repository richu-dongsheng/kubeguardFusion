package response

import (
	"context"
	"errors"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"time"
)

const PolicyVersion = "agent-policy-v1.0.0"

var (
	ErrUnavailable      = errors.New("response service unavailable")
	ErrNotFound         = errors.New("response action not found")
	ErrDenied           = errors.New("response action denied")
	ErrConflict         = errors.New("response action conflict")
	ErrExpired          = errors.New("response action authorization expired")
	ErrInvalidRequest   = errors.New("invalid response action request")
	ErrOperatorRequired = errors.New("operator authentication required")
)

type AuditEntry struct {
	ActionID   string    `json:"action_id"`
	OperatorID string    `json:"operator_id,omitempty"`
	Event      string    `json:"event"`
	Reason     string    `json:"reason,omitempty"`
	At         time.Time `json:"at"`
}

type Repository interface {
	Save(ctx context.Context, action domain.ResponseAction, audit AuditEntry) (domain.ResponseAction, error)
	Get(ctx context.Context, actionID string) (domain.ResponseAction, bool, error)
	ListAudit(ctx context.Context, actionID string) ([]AuditEntry, error)
}

// ActionExecutor is the narrow trusted execution port. Agent implementations
// never receive this interface; only the operator-controlled service may call it.
type ActionExecutor interface {
	Execute(context.Context, string, string) (domain.ResponseAction, error)
	Rollback(context.Context, string, string) (domain.ResponseAction, error)
}

// ActionVerifier is kept separate from execution so an interrupted external
// write can be reconciled by a read-only GET before any retry is considered.
type ActionVerifier interface {
	Verify(context.Context, string, string) (domain.ResponseAction, error)
}

// ActionPreviewer binds a proposed action to the current target object before
// approval. For R1 this captures the UID/resourceVersion and original fixed
// label state, so execution cannot silently accept a TOCTOU change.
type ActionPreviewer interface {
	Preview(context.Context, domain.ResponseAction) (domain.ResponseAction, error)
}
