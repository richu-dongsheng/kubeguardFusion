package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/response"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
	"strings"
)

type ResponseActionRepo struct{ db *sql.DB }

func (s *Store) ResponseActions() *ResponseActionRepo {
	if s == nil {
		return nil
	}
	return &ResponseActionRepo{db: s.db}
}

var _ response.Repository = (*ResponseActionRepo)(nil)

func (r *ResponseActionRepo) Save(ctx context.Context, a domain.ResponseAction, audit response.AuditEntry) (domain.ResponseAction, error) {
	if r == nil || r.db == nil {
		return domain.ResponseAction{}, errors.New("sqlite: response action repository is not open")
	}
	if a.ActionID == "" || !a.ActionType.IsValid() || !a.ActionState.IsValid() || audit.ActionID != a.ActionID || audit.Event == "" {
		return domain.ResponseAction{}, fmt.Errorf("%w: invalid response action", storage.ErrInvalidArgument)
	}
	doc, err := json.Marshal(a)
	if err != nil {
		return domain.ResponseAction{}, err
	}
	adoc, err := json.Marshal(audit)
	if err != nil {
		return domain.ResponseAction{}, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ResponseAction{}, fmt.Errorf("sqlite: begin response action: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `INSERT INTO response_actions (action_id, action_type, risk_class, action_state, target_key, policy_version, doc, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(action_id) DO NOTHING`, a.ActionID, string(a.ActionType), string(a.RiskClass), string(a.ActionState), a.TargetRef.LogicalKey(), response.PolicyVersion, string(doc), formatTime(a.CreatedAt), formatTime(a.UpdatedAt))
	if err != nil {
		return domain.ResponseAction{}, fmt.Errorf("sqlite: insert response action: %w", err)
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		var existing string
		if err := tx.QueryRowContext(ctx, `SELECT doc FROM response_actions WHERE action_id=?`, a.ActionID).Scan(&existing); err != nil {
			return domain.ResponseAction{}, err
		}
		var got domain.ResponseAction
		if json.Unmarshal([]byte(existing), &got) != nil {
			return domain.ResponseAction{}, errors.New("sqlite: stored response action invalid")
		}
		if !sameImmutablePayload(got, a) {
			return domain.ResponseAction{}, fmt.Errorf("%w: action payload conflict", storage.ErrConflict)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE response_actions SET action_state=?, policy_version=?, doc=?, updated_at=? WHERE action_id=?`, string(a.ActionState), response.PolicyVersion, string(doc), formatTime(a.UpdatedAt), a.ActionID); err != nil {
			return domain.ResponseAction{}, err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO response_action_audit (action_id,event,operator_id,reason,at,doc) VALUES (?,?,?,?,?,?)`, audit.ActionID, audit.Event, audit.OperatorID, audit.Reason, formatTime(audit.At), string(adoc)); err != nil {
		return domain.ResponseAction{}, fmt.Errorf("sqlite: insert response audit: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return domain.ResponseAction{}, fmt.Errorf("sqlite: commit response action: %w", err)
	}
	return a, nil
}

// sameImmutablePayload keeps lifecycle retries idempotent while rejecting a
// reused Action ID whose target, scope, provenance, or requested operation was
// changed. State, timestamps, preview, authorization, and executor results
// are intentionally mutable lifecycle fields.
func sameImmutablePayload(a, b domain.ResponseAction) bool {
	type immutable struct {
		SchemaVersion string                 `json:"schema_version"`
		ActionType    domain.ActionType      `json:"action_type"`
		RiskClass     domain.ActionRiskClass `json:"risk_class"`
		TargetRef     domain.Subject         `json:"target_ref"`
		SourceRefs    []domain.ObjectRef     `json:"source_refs"`
		Scope         string                 `json:"scope"`
		RequestedBy   domain.RequestedBy     `json:"requested_by"`
	}
	left, errLeft := json.Marshal(immutable{a.SchemaVersion, a.ActionType, a.RiskClass, a.TargetRef, a.SourceRefs, a.Scope, a.RequestedBy})
	right, errRight := json.Marshal(immutable{b.SchemaVersion, b.ActionType, b.RiskClass, b.TargetRef, b.SourceRefs, b.Scope, b.RequestedBy})
	return errLeft == nil && errRight == nil && bytes.Equal(left, right)
}
func (r *ResponseActionRepo) Get(ctx context.Context, id string) (domain.ResponseAction, bool, error) {
	if strings.TrimSpace(id) == "" {
		return domain.ResponseAction{}, false, storage.ErrInvalidArgument
	}
	var doc string
	err := r.db.QueryRowContext(ctx, `SELECT doc FROM response_actions WHERE action_id=?`, id).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ResponseAction{}, false, nil
	}
	if err != nil {
		return domain.ResponseAction{}, false, err
	}
	var a domain.ResponseAction
	if err = json.Unmarshal([]byte(doc), &a); err != nil {
		return domain.ResponseAction{}, false, err
	}
	return a, true, nil
}
func (r *ResponseActionRepo) ListAudit(ctx context.Context, id string) ([]response.AuditEntry, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT doc FROM response_action_audit WHERE action_id=? ORDER BY audit_id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []response.AuditEntry
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		var a response.AuditEntry
		if err := json.Unmarshal([]byte(d), &a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
