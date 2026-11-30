package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/agent"
)

type AgentRunRepo struct{ db *sql.DB }

func (r *AgentRunRepo) FindSuccessful(ctx context.Context, runID, fingerprint, provider, model string) (agent.Record, bool, error) {
	if err := validateAgentLookup(runID, fingerprint, provider, model); err != nil {
		return agent.Record{}, false, err
	}
	if r == nil || r.db == nil {
		return agent.Record{}, false, errors.New("sqlite: agent repository is not open")
	}
	var doc string
	err := r.db.QueryRowContext(ctx, `SELECT doc FROM agent_runs
		WHERE analysis_run_id=? AND input_fingerprint=? AND provider=? AND model=? AND policy_version=? AND status='SUCCEEDED'
		ORDER BY created_at ASC LIMIT 1`, runID, fingerprint, provider, model, agent.PolicyVersion).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return agent.Record{}, false, nil
	}
	if err != nil {
		return agent.Record{}, false, fmt.Errorf("sqlite: read agent result: %w", err)
	}
	record, err := decodeAgentRecord(doc)
	if err != nil {
		return agent.Record{}, false, err
	}
	if record.AnalysisRunID != runID || record.InputFingerprint != fingerprint || record.Provider != provider || record.Model != model || record.PolicyVersion != agent.PolicyVersion || record.Status != "SUCCEEDED" {
		return agent.Record{}, false, errors.New("sqlite: agent result binding mismatch")
	}
	return record, true, nil
}

func (r *AgentRunRepo) Save(ctx context.Context, record agent.Record) (agent.Record, error) {
	if r == nil || r.db == nil {
		return agent.Record{}, errors.New("sqlite: agent repository is not open")
	}
	if !validAgentRecord(record) || record.PolicyVersion != agent.PolicyVersion {
		return agent.Record{}, errors.New("sqlite: invalid agent audit record")
	}
	doc, err := json.Marshal(record)
	if err != nil {
		return agent.Record{}, fmt.Errorf("sqlite: encode agent audit record: %w", err)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return agent.Record{}, fmt.Errorf("sqlite: begin agent audit transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	query := `INSERT INTO agent_runs (request_id, analysis_run_id, workload_key, workload_uid, task,
		input_fingerprint, provider, model, policy_version, status, created_at, doc)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (analysis_run_id, input_fingerprint, provider, model, policy_version) WHERE status='SUCCEEDED' DO NOTHING`
	result, err := tx.ExecContext(ctx, query, record.RequestID, record.AnalysisRunID, workloadKeyParts(record.WorkloadRef.Cluster, record.WorkloadRef.Namespace, record.WorkloadRef.Kind, record.WorkloadRef.Name), record.WorkloadUID,
		string(record.Task), record.InputFingerprint, record.Provider, record.Model, record.PolicyVersion, record.Status, formatTime(record.CreatedAt), string(doc))
	if err != nil {
		return agent.Record{}, fmt.Errorf("sqlite: insert agent audit record: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return agent.Record{}, fmt.Errorf("sqlite: inspect agent audit insert: %w", err)
	}
	if rows == 0 && record.Status == "SUCCEEDED" {
		var existingDoc string
		err = tx.QueryRowContext(ctx, `SELECT doc FROM agent_runs WHERE analysis_run_id=? AND input_fingerprint=? AND provider=? AND model=? AND policy_version=? AND status='SUCCEEDED'`,
			record.AnalysisRunID, record.InputFingerprint, record.Provider, record.Model, record.PolicyVersion).Scan(&existingDoc)
		if err != nil {
			return agent.Record{}, fmt.Errorf("sqlite: read idempotent agent result: %w", err)
		}
		existing, err := decodeAgentRecord(existingDoc)
		if err != nil {
			return agent.Record{}, err
		}
		if err := tx.Commit(); err != nil {
			return agent.Record{}, fmt.Errorf("sqlite: commit idempotent agent read: %w", err)
		}
		return existing, nil
	}
	if err := tx.Commit(); err != nil {
		return agent.Record{}, fmt.Errorf("sqlite: commit agent audit record: %w", err)
	}
	return record, nil
}

func (r *AgentRunRepo) GetByRequestID(ctx context.Context, requestID string) (agent.Record, bool, error) {
	if strings.TrimSpace(requestID) == "" {
		return agent.Record{}, false, errors.New("sqlite: agent request ID is required")
	}
	if r == nil || r.db == nil {
		return agent.Record{}, false, errors.New("sqlite: agent repository is not open")
	}
	var doc string
	err := r.db.QueryRowContext(ctx, `SELECT doc FROM agent_runs WHERE request_id=?`, requestID).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return agent.Record{}, false, nil
	}
	if err != nil {
		return agent.Record{}, false, fmt.Errorf("sqlite: read agent audit record: %w", err)
	}
	record, err := decodeAgentRecord(doc)
	if err != nil {
		return agent.Record{}, false, err
	}
	if record.RequestID != requestID {
		return agent.Record{}, false, errors.New("sqlite: agent request binding mismatch")
	}
	return record, true, nil
}

func validateAgentLookup(runID, fingerprint, provider, model string) error {
	if strings.TrimSpace(runID) == "" || len(fingerprint) != 64 || strings.TrimSpace(provider) == "" || strings.TrimSpace(model) == "" {
		return errors.New("sqlite: invalid agent idempotency lookup")
	}
	return nil
}

func validAgentRecord(record agent.Record) bool {
	if record.RequestID == "" || record.Scope != "ANALYSIS_RUN_SNAPSHOT" || record.AnalysisRunID == "" || record.WorkloadUID == "" || record.WorkloadUID != record.WorkloadRef.UID ||
		record.WorkloadRef.Cluster == "" || record.WorkloadRef.Namespace == "" || record.WorkloadRef.Kind == "" || record.WorkloadRef.Name == "" ||
		len(record.InputFingerprint) != 64 || record.Provider == "" || record.Model == "" || !agent.PolicyVersionSupported(record.PolicyVersion) ||
		!record.Task.Valid() || record.CreatedAt.IsZero() || record.DurationMS < 0 || record.Usage.InputTokens < 0 || record.Usage.OutputTokens < 0 ||
		record.Usage.CostMicros < 0 || !record.AIGenerated || !record.NonAuthoritative {
		return false
	}
	switch record.Status {
	case "SUCCEEDED":
		if record.Result == nil || record.ErrorCode != "" {
			return false
		}
		if record.PolicyVersion == agent.PolicyVersion {
			if record.Task == agent.TaskExplainPosture || record.Task == agent.TaskChatAdvisory {
				advisory := record.Result.AIAdvisory
				if advisory == nil || (advisory.Status != agent.AIAdvisoryStatusUnverified && advisory.Status != agent.AIAdvisoryStatusIncomplete) || advisory.Language != agent.AIAdvisoryLanguageZhCN || strings.TrimSpace(advisory.Text) == "" || len(advisory.Text) > agent.MaxAIAdvisoryBytes {
					return false
				}
				if record.Task == agent.TaskExplainPosture && len(advisory.Citations) > 0 {
					return false
				}
				if record.Task == agent.TaskChatAdvisory && len(advisory.Citations) > 12 {
					return false
				}
			} else if record.Result.AIAdvisory != nil {
				return false
			}
		}
		return true
	case "FAILED":
		return record.Result == nil && record.ErrorCode != ""
	default:
		return false
	}
}

func decodeAgentRecord(doc string) (agent.Record, error) {
	var record agent.Record
	if err := json.Unmarshal([]byte(doc), &record); err != nil {
		return agent.Record{}, fmt.Errorf("sqlite: decode agent audit record: %w", err)
	}
	if !validAgentRecord(record) {
		return agent.Record{}, errors.New("sqlite: stored agent audit record is invalid")
	}
	return record, nil
}

func workloadKeyParts(cluster, namespace, kind, name string) string {
	return cluster + "/" + namespace + "/" + kind + "/" + name
}
