package sqlite_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/agent"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

func TestAgentAuditPersistsIdempotentlyAndSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "agent.db")
	store, err := sqlite.Open(ctx, sqlite.Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	runID := "run_agent_persist"
	saveRunFor(t, store, runID)
	record := agentRecord(runID, "agent_request_one")
	saved, err := store.AgentRuns().Save(ctx, record)
	if err != nil {
		t.Fatalf("save Agent audit: %v", err)
	}
	if saved.RequestID != record.RequestID || saved.Status != "SUCCEEDED" {
		t.Fatalf("unexpected saved result: %+v", saved)
	}
	second := agentRecord(runID, "agent_request_two")
	second.CreatedAt = record.CreatedAt.Add(time.Minute)
	second.Result.Summary = "different non-deterministic response"
	got, err := store.AgentRuns().Save(ctx, second)
	if err != nil {
		t.Fatalf("idempotent save: %v", err)
	}
	if got.RequestID != record.RequestID || got.Result.Summary != record.Result.Summary {
		t.Fatalf("duplicate did not reuse original result: %+v", got)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := sqlite.Open(ctx, sqlite.Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	loaded, found, err := reopened.AgentRuns().GetByRequestID(ctx, record.RequestID)
	if err != nil || !found {
		t.Fatalf("read after restart: found=%v err=%v", found, err)
	}
	if loaded.AnalysisRunID != runID || loaded.WorkloadUID != record.WorkloadUID || loaded.Result.SummaryRefs[0].ID != "evd_agent" || !loaded.NonAuthoritative || loaded.Result.AIAdvisory == nil || loaded.Result.AIAdvisory.Status != "UNVERIFIED" {
		t.Fatalf("persisted identity or citation relation changed: %+v", loaded)
	}
	if loaded.WorkloadRef.Cluster != "demo-cluster" || loaded.WorkloadRef.UID != record.WorkloadUID {
		t.Fatalf("workload identity changed: %+v", loaded.WorkloadRef)
	}
}

func TestAgentAuditFailureDoesNotLeavePartialRow(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	runID := "run_agent_rollback"
	saveRunFor(t, store, runID)
	if _, err := store.DB().ExecContext(ctx, `CREATE TRIGGER reject_agent_run BEFORE INSERT ON agent_runs BEGIN SELECT RAISE(ABORT, 'blocked'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AgentRuns().Save(ctx, agentRecord(runID, "agent_request_rollback")); err == nil {
		t.Fatal("expected database trigger to reject audit insert")
	}
	var count int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_runs WHERE analysis_run_id=?`, runID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("partial audit row was persisted: %d", count)
	}
}

func TestAgentAuditStoresIncompleteAdvisoryWithinOutputLimit(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	runID := "run_agent_incomplete"
	saveRunFor(t, store, runID)
	record := agentRecord(runID, "agent_request_incomplete")
	record.Result.AIAdvisory.Status = agent.AIAdvisoryStatusIncomplete
	record.Result.AIAdvisory.Text = strings.Repeat("中", 2000)
	if _, err := store.AgentRuns().Save(ctx, record); err != nil {
		t.Fatalf("save incomplete advisory: %v", err)
	}
	loaded, found, err := store.AgentRuns().GetByRequestID(ctx, record.RequestID)
	if err != nil || !found || loaded.Result.AIAdvisory.Status != agent.AIAdvisoryStatusIncomplete || loaded.Result.AIAdvisory.Text != record.Result.AIAdvisory.Text {
		t.Fatalf("incomplete advisory did not round-trip: found=%v err=%v loaded=%+v", found, err, loaded.Result)
	}
}

func TestAgentAuditPersistsChatTurnWithoutPersistingClientHistory(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	const runID = "run_agent_chat_audit"
	saveRunFor(t, store, runID)
	record := agentRecord(runID, "agent_request_chat")
	record.Task = agent.TaskChatAdvisory
	record.Result.Summary = "此回答仅依据当前快照；Q5 非权威，不能据此认定安全。"
	record.Result.AIAdvisory.Text = "建议人工复核已记录的 Finding。"
	record.Result.AIAdvisory.Citations = []agent.Citation{{Kind: "FINDING", ID: "fnd_agent"}}
	saved, err := store.AgentRuns().Save(ctx, record)
	if err != nil {
		t.Fatalf("save chat audit record: %v", err)
	}
	loaded, found, err := store.AgentRuns().GetByRequestID(ctx, record.RequestID)
	if err != nil || !found || saved.Task != agent.TaskChatAdvisory || loaded.Task != agent.TaskChatAdvisory ||
		len(loaded.Result.AIAdvisory.Citations) != 1 || loaded.Result.AIAdvisory.Citations[0].ID != "fnd_agent" {
		t.Fatalf("chat audit record did not round-trip: found=%t err=%v record=%+v", found, err, loaded)
	}
}

func agentRecord(runID, requestID string) agent.Record {
	ref := paymentWorkload()
	return agent.Record{
		RequestID: requestID, Scope: "ANALYSIS_RUN_SNAPSHOT", AnalysisRunID: runID,
		WorkloadRef: agent.WorkloadIdentity{Cluster: ref.Cluster, Namespace: ref.Namespace, Kind: ref.Kind, Name: ref.Name, UID: ref.UID},
		WorkloadUID: ref.UID, Task: agent.TaskExplainPosture, Provider: "mock", Model: "mock-model", PolicyVersion: agent.PolicyVersion,
		Status: "SUCCEEDED", InputFingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		CreatedAt: testTime, AIGenerated: true, NonAuthoritative: true,
		Result: &agent.Result{SchemaVersion: "1.0", Summary: "Evidence-backed explanation", SummaryRefs: []agent.Citation{{Kind: "EVIDENCE", ID: "evd_agent"}}, Claims: []agent.Claim{}, Recommendations: []agent.Recommendation{}, Caveats: []agent.Caveat{}, AIAdvisory: &agent.AIAdvisory{Status: "UNVERIFIED", Language: "zh-CN", Text: "请人工复核当前风险线索。"}},
	}
}
