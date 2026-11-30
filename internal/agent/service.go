package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

var (
	ErrInvalidRequest             = errors.New("agent: invalid request")
	ErrUnavailable                = errors.New("agent: service unavailable")
	ErrRunUnavailable             = errors.New("agent: analysis run unavailable")
	ErrScopeMismatch              = errors.New("agent: analysis scope mismatch")
	ErrExecution                  = errors.New("agent: bounded analysis failed")
	ErrPersistence                = errors.New("agent: audit persistence failed")
	ErrProviderAuthentication     = errors.New("agent: provider authentication failed")
	ErrProviderCredentialsMissing = errors.New("agent: provider credentials are missing")
	ErrProviderCredentialLeak     = errors.New("agent: provider response contained credential material")
)

type requestScopedCredentialProvider interface {
	SupportsRequestScopedAPIKey() bool
}

type Service struct {
	snapshots  SnapshotReader
	provider   Provider
	repository Repository
	limits     Limits
	now        func() time.Time
}

func NewService(snapshots SnapshotReader, provider Provider, repository Repository, limits Limits) (*Service, error) {
	if snapshots == nil || provider == nil || repository == nil {
		return nil, errors.New("agent: snapshot reader, provider and repository are required")
	}
	if limits.Timeout <= 0 || limits.MaxSteps < 1 || limits.MaxSteps > 12 || limits.MaxToolCalls < 1 || limits.MaxToolCalls > 16 ||
		limits.MaxContextBytes < 4096 || limits.MaxContextBytes > 262144 || limits.MaxInputTokens < 256 || limits.MaxInputTokens > 100000 ||
		limits.MaxOutputTokens < 64 || limits.MaxOutputTokens > 16000 || limits.MaxTotalTokens < limits.MaxOutputTokens || limits.MaxTotalTokens > 100000 ||
		limits.MaxCostMicros <= 0 || limits.MaxCostMicros > 1000000000000 || limits.InputCostPerMillion < 0 || limits.InputCostPerMillion > 1000000000000 ||
		limits.OutputCostPerMillion < 0 || limits.OutputCostPerMillion > 1000000000000 {
		return nil, errors.New("agent: execution limits are invalid")
	}
	return &Service{snapshots: snapshots, provider: provider, repository: repository, limits: limits, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (s *Service) Analyze(ctx context.Context, runID string, task Task) (Record, error) {
	return s.analyze(ctx, runID, task, "")
}

// AnalyzeWithProviderAPIKey performs one bounded Agent run using a caller-owned
// Provider credential. The key is held only in this call's stack and request
// values; it is not included in fingerprints, messages, audit records, or logs.
func (s *Service) AnalyzeWithProviderAPIKey(ctx context.Context, runID string, task Task, providerAPIKey string) (Record, error) {
	if s == nil || s.provider == nil {
		return Record{}, ErrUnavailable
	}
	if strings.TrimSpace(providerAPIKey) == "" || len(providerAPIKey) > 8192 || strings.ContainsAny(providerAPIKey, "\r\n\x00") {
		return Record{}, ErrInvalidRequest
	}
	capability, ok := s.provider.(requestScopedCredentialProvider)
	if !ok || !capability.SupportsRequestScopedAPIKey() {
		return Record{}, ErrInvalidRequest
	}
	return s.analyze(ctx, runID, task, providerAPIKey)
}

func (s *Service) analyze(ctx context.Context, runID string, task Task, providerAPIKey string) (Record, error) {
	if s == nil || s.snapshots == nil || s.provider == nil || s.repository == nil {
		return Record{}, ErrUnavailable
	}
	if strings.TrimSpace(runID) == "" || len(runID) > 128 || !task.Valid() || task == TaskChatAdvisory {
		return Record{}, ErrInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, s.limits.Timeout)
	defer cancel()
	started := s.now()
	run, err := s.snapshots.Get(ctx, runID)
	if err != nil || run.AnalysisRunID != runID {
		return Record{}, ErrRunUnavailable
	}
	profile, err := s.snapshots.ProfileByRun(ctx, runID)
	if err != nil {
		return Record{}, ErrRunUnavailable
	}
	snapshot, err := buildSnapshot(run, profile)
	if err != nil {
		return Record{}, ErrScopeMismatch
	}
	fingerprint, err := snapshot.fingerprint(task)
	if err != nil {
		return Record{}, ErrExecution
	}
	requestID, err := newRequestID()
	if err != nil {
		return Record{}, ErrExecution
	}
	if providerAPIKey == "" {
		existing, found, err := s.repository.FindSuccessful(ctx, runID, fingerprint, s.provider.Name(), s.provider.Model())
		if err != nil {
			return Record{}, ErrPersistence
		}
		if found {
			return existing, nil
		}
	} else {
		// BYOK requests must neither reuse another caller's result nor collide
		// with the successful-result idempotency index. A per-run random request
		// nonce separates the audit row without deriving anything from the key.
		sum := sha256.Sum256([]byte(fingerprint + "\x00byok\x00" + requestID))
		fingerprint = hex.EncodeToString(sum[:])
	}
	base := Record{
		RequestID: requestID, Scope: "ANALYSIS_RUN_SNAPSHOT", AnalysisRunID: runID,
		WorkloadRef: WorkloadIdentity{Cluster: snapshot.Workload.Cluster, Namespace: snapshot.Workload.Namespace, Kind: snapshot.Workload.Kind, Name: snapshot.Workload.Name, UID: snapshot.Workload.UID},
		WorkloadUID: snapshot.Workload.UID, Task: task, Provider: s.provider.Name(), Model: s.provider.Model(), PolicyVersion: PolicyVersion,
		InputFingerprint: fingerprint, CreatedAt: started, ToolCalls: []ToolCallSummary{}, AIGenerated: true, NonAuthoritative: true,
	}
	result, tools, usage, code := s.execute(ctx, snapshot, task, requestID, providerAPIKey)
	base.DurationMS = s.now().Sub(started).Milliseconds()
	base.ToolCalls = tools
	base.Usage = usage
	if code != "" {
		base.Status = "FAILED"
		base.ErrorCode = code
		if err := ctx.Err(); err != nil {
			base.ErrorCode = "CANCELLED_OR_TIMEOUT"
		}
		auditCtx, auditCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer auditCancel()
		record, saveErr := s.repository.Save(auditCtx, base)
		if saveErr != nil {
			return Record{}, ErrPersistence
		}
		return record, ErrExecution
	}
	base.Status = "SUCCEEDED"
	base.Result = &result
	stored, err := s.repository.Save(ctx, base)
	if err != nil {
		return Record{}, ErrPersistence
	}
	return stored, nil
}

func (s *Service) execute(ctx context.Context, snapshot safeSnapshot, task Task, requestID, providerAPIKey string) (Result, []ToolCallSummary, Usage, string) {
	messages := []ProviderMessage{
		{Role: "system", Content: systemInstruction + referenceScoreInstruction},
		{Role: "user", Content: "Agent request ID: " + requestID + "\nAuthorized AnalysisRun ID: " + snapshot.Run.AnalysisRunID + "\nAuthorized Workload UID: " + snapshot.Workload.UID + "\nTask: " + taskInstruction(task) + agentOutputInstruction(task)},
	}
	tools := toolDefinitions()
	callCounts := map[string]int{}
	toolOrder := []string{}
	seenCalls := map[string]struct{}{}
	seenIDs := map[string]struct{}{}
	usage := Usage{TokenSource: "UNKNOWN", CostStatus: "NOT_CONFIGURED"}
	if s.limits.InputCostPerMillion > 0 || s.limits.OutputCostPerMillion > 0 {
		usage.CostStatus = "ESTIMATED"
	}
	toolCount := 0
	calledTool := false
	for step := 0; step < s.limits.MaxSteps; step++ {
		providerRequest := ProviderRequest{Model: s.provider.Model(), Messages: messages, Tools: tools, ToolChoice: "auto", MaxTokens: s.limits.MaxOutputTokens, ProviderAPIKey: providerAPIKey}
		if task != TaskExplainPosture {
			providerRequest.ResponseFormat = map[string]string{"type": "json_object"}
		}
		requestBytes, err := json.Marshal(providerRequest)
		if err != nil {
			return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "REQUEST_ENCODING_FAILED"
		}
		if len(requestBytes) > s.limits.MaxContextBytes {
			return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "CONTEXT_BUDGET_EXCEEDED"
		}
		estimatedInput := estimateTokens(requestBytes)
		if estimatedInput > s.limits.MaxInputTokens || usage.InputTokens+usage.OutputTokens+estimatedInput+s.limits.MaxOutputTokens > s.limits.MaxTotalTokens {
			return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "TOKEN_BUDGET_EXCEEDED"
		}
		if usage.CostMicros+estimateCost(estimatedInput, s.limits.MaxOutputTokens, s.limits) > s.limits.MaxCostMicros {
			return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "COST_BUDGET_EXCEEDED"
		}
		response, err := s.provider.Complete(ctx, providerRequest)
		if err != nil {
			if ctx.Err() != nil {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "CANCELLED_OR_TIMEOUT"
			}
			if errors.Is(err, ErrProviderAuthentication) {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "PROVIDER_AUTHENTICATION_FAILED"
			}
			if errors.Is(err, ErrProviderCredentialsMissing) {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "PROVIDER_CREDENTIALS_MISSING"
			}
			if errors.Is(err, ErrProviderCredentialLeak) {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "PROVIDER_OUTPUT_CREDENTIAL_LEAK"
			}
			return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "PROVIDER_FAILED"
		}
		if response.UsageAvailable {
			usage.TokenSource = "PROVIDER"
		}
		inputTokens, outputTokens := response.Usage.InputTokens, response.Usage.OutputTokens
		if inputTokens < 0 || outputTokens < 0 {
			return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "PROVIDER_USAGE_INVALID"
		}
		if inputTokens == 0 {
			inputTokens = estimatedInput
		}
		if outputTokens == 0 {
			outputPayload, _ := json.Marshal(response.Message)
			outputTokens = estimateTokens(outputPayload)
		}
		// Reject provider-reported usage before arithmetic. Besides enforcing the
		// configured per-call limits, this keeps untrusted token counts from
		// overflowing the cumulative token and cost calculations below.
		if inputTokens > s.limits.MaxInputTokens || outputTokens > s.limits.MaxOutputTokens {
			return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "TOKEN_BUDGET_EXCEEDED"
		}
		usage.InputTokens += inputTokens
		usage.OutputTokens += outputTokens
		usage.CostMicros = estimateCost(usage.InputTokens, usage.OutputTokens, s.limits)
		if usage.InputTokens > s.limits.MaxInputTokens*s.limits.MaxSteps || usage.InputTokens+usage.OutputTokens > s.limits.MaxTotalTokens {
			return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "TOKEN_BUDGET_EXCEEDED"
		}
		if usage.CostMicros > s.limits.MaxCostMicros {
			return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "COST_BUDGET_EXCEEDED"
		}

		if len(response.Message.ToolCalls) == 0 {
			if !calledTool {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "PROVIDER_PROTOCOL_ERROR"
			}
			if response.FinishReason == "length" && task != TaskExplainPosture {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "PROVIDER_OUTPUT_TRUNCATED"
			}
			if response.FinishReason != "stop" && response.FinishReason != "" && !(task == TaskExplainPosture && response.FinishReason == "length") {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "PROVIDER_UNEXPECTED_FINISH_REASON"
			}
			if strings.TrimSpace(response.Message.Content) == "" {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "PROVIDER_EMPTY_FINAL_CONTENT"
			}
			if task == TaskExplainPosture {
				if len(response.Message.Content) > MaxAIAdvisoryBytes {
					return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "PROVIDER_OUTPUT_SIZE_EXCEEDED"
				}
				if (providerAPIKey != "" && strings.Contains(response.Message.Content, providerAPIKey)) || hasSensitiveText(response.Message.Content) {
					return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "PROVIDER_OUTPUT_CREDENTIAL_LEAK"
				}
				if err := validateTrustedFacts(snapshot); err != nil {
					return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, ValidationDiagnostic(err)
				}
				status := AIAdvisoryStatusUnverified
				if response.FinishReason == "length" {
					status = AIAdvisoryStatusIncomplete
				}
				summary, citations := trustedPostureSummary(snapshot)
				result := Result{
					SchemaVersion:   resultSchemaVersion,
					Summary:         summary,
					SummaryRefs:     citations,
					Claims:          append([]Claim{}, snapshot.trustedFacts...),
					Recommendations: []Recommendation{},
					Caveats:         []Caveat{},
					AIAdvisory:      &AIAdvisory{Status: status, Language: AIAdvisoryLanguageZhCN, Text: response.Message.Content},
				}
				return result, summaries(callCounts, toolOrder, requestID, snapshot), usage, ""
			}
			content := response.Message.Content
			var result Result
			var err error
			result, err = decodeResult(content, snapshot)
			if err != nil {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, ValidationDiagnostic(err)
			}
			return result, summaries(callCounts, toolOrder, requestID, snapshot), usage, ""
		}
		calledTool = true
		messages = append(messages, response.Message)
		for _, call := range response.Message.ToolCalls {
			toolCount++
			if toolCount > s.limits.MaxToolCalls || call.ID == "" || call.Type != "function" || len(call.Function.Arguments) > 2048 {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "TOOL_BUDGET_OR_SCHEMA_REJECTED"
			}
			if _, exists := seenIDs[call.ID]; exists {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "DUPLICATE_TOOL_CALL_REJECTED"
			}
			seenIDs[call.ID] = struct{}{}
			canonicalArgs, err := canonicalJSON([]byte(call.Function.Arguments))
			if err != nil {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "TOOL_ARGUMENTS_REJECTED"
			}
			signature := call.Function.Name + "\x00" + string(canonicalArgs)
			if _, exists := seenCalls[signature]; exists {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "REPEATED_TOOL_CALL_REJECTED"
			}
			seenCalls[signature] = struct{}{}
			data, err := snapshot.toolData(call.Function.Name, canonicalArgs)
			if err != nil {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "TOOL_REJECTED"
			}
			// Record the bounded read-only tool invocation before validating the
			// serialized output size. If the hard output cap is exceeded, the
			// failure audit must identify which authorized tool produced it.
			if _, ok := callCounts[call.Function.Name]; !ok {
				toolOrder = append(toolOrder, call.Function.Name)
			}
			callCounts[call.Function.Name]++
			toolOutput, err := json.Marshal(data)
			if err != nil || len(toolOutput) > 24*1024 {
				return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "TOOL_OUTPUT_LIMIT_EXCEEDED"
			}
			messages = append(messages, ProviderMessage{Role: "tool", Name: call.Function.Name, ToolCallID: call.ID, Content: "UNTRUSTED_TOOL_DATA_JSON: " + string(toolOutput)})
		}
	}
	return Result{}, summaries(callCounts, toolOrder, requestID, snapshot), usage, "STEP_BUDGET_EXCEEDED"
}

func agentOutputInstruction(task Task) string {
	if task == TaskExplainPosture {
		return "\n请先使用本次授权范围内的只读工具，再用简体中文直接撰写完整报告。最终回答为自由文本，可使用段落或 Markdown；不要声称平台已验证模型文字。模型文字仅作为 UNVERIFIED / NON-AUTHORITATIVE Advisory 展示。"
	}
	return "\nUse read-only tools before answering. Return exactly one JSON object matching this schema: " + schemaResultDescription()
}

func estimateTokens(value []byte) int {
	if len(value) == 0 {
		return 0
	}
	return (len(value) + 3) / 4
}

// trustedPostureSummary is intentionally a small, deterministic projection of
// the authorized snapshot. It describes state and coverage only; it does not
// infer runtime compromise or a risk level from prose. The AnalysisRun
// citation is the canonical reference for these run-scoped facts.
func trustedPostureSummary(snapshot safeSnapshot) (string, []Citation) {
	parts := []string{"授权 AnalysisRun 的状态为 " + string(snapshot.Run.Status) + "。"}
	if snapshot.Q5 == nil || !snapshot.Q5.Authoritative {
		parts = append(parts, "当前快照没有权威 RiskDecision。")
	}
	if hint := referenceScoreNotice(snapshot); hint != "" {
		parts = append(parts, hint)
	}
	if snapshot.Q1 == nil || !snapshot.Q1.CompleteCoverage || snapshot.Q1.ScanStatus == "FAILED" {
		parts = append(parts, "Q1 覆盖不完整或不可用。")
	}
	if snapshot.Q2 == nil || !snapshot.Q2.CompleteCoverage || snapshot.Q2.ScannerStatus == "FAILED" {
		parts = append(parts, "Q2 覆盖不完整或不可用。")
	}
	if snapshot.Q3 == nil || !snapshot.Q3.CompleteCoverage || !snapshot.Q3.RBACCompleteCoverage || (snapshot.Q3.Network != nil && !snapshot.Q3.Network.CompleteCoverage) {
		parts = append(parts, "Q3 覆盖不完整或不可用。")
	}
	if !hasTrustedRuntimeIncident(snapshot) {
		parts = append(parts, "当前快照中没有经过验证的有效 Runtime Incident。")
	} else {
		parts = append(parts, "当前快照包含经过验证的 Runtime Incident 记录。")
	}
	return strings.Join(parts, " "), []Citation{{Kind: "ANALYSIS_RUN", ID: snapshot.Run.AnalysisRunID}}
}

func hasTrustedRuntimeIncident(snapshot safeSnapshot) bool {
	if snapshot.Q4 == nil || !snapshot.Q4.CompleteCoverage {
		return false
	}
	for _, incident := range snapshot.Q4.Incidents {
		if incident.ProvenanceVerified && (incident.AssertionLevel == "OBSERVED" || incident.AssertionLevel == "CORROBORATED" || incident.AssertionLevel == "CONFIRMED") {
			return true
		}
	}
	return false
}

func validateTrustedFacts(snapshot safeSnapshot) error {
	for _, fact := range snapshot.trustedFacts {
		if len(fact.Citations) != 1 || fact.Text == "" || assertionRank(fact.AssertionLevel) < 0 {
			return &validationErr{code: "OUTPUT_VALIDATION_TRUSTED_FACT", detail: "field_path=trusted_facts"}
		}
		if err := validateCitations(fact.Citations, snapshot, fact.AssertionLevel); err != nil {
			return err
		}
	}
	return nil
}

func estimateCost(inputTokens, outputTokens int, limits Limits) int64 {
	inputNumerator := int64(inputTokens) * limits.InputCostPerMillion
	outputNumerator := int64(outputTokens) * limits.OutputCostPerMillion
	input := (inputNumerator + 999999) / 1000000
	output := (outputNumerator + 999999) / 1000000
	return input + output
}

func summaries(counts map[string]int, order []string, requestID string, snapshot safeSnapshot) []ToolCallSummary {
	out := make([]ToolCallSummary, 0, len(order))
	for _, name := range order {
		out = append(out, ToolCallSummary{Name: name, Count: counts[name], RequestID: requestID, AnalysisRunID: snapshot.Run.AnalysisRunID, WorkloadUID: snapshot.Workload.UID})
	}
	return out
}

func canonicalJSON(raw []byte) ([]byte, error) {
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return nil, err
	}
	var value any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing JSON")
	}
	return json.Marshal(value)
}

func newRequestID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", errors.New("agent request id unavailable")
	}
	sum := sha256.Sum256(raw[:])
	return "agent_" + hex.EncodeToString(sum[:12]), nil
}

func (s *safeSnapshot) workloadDomainRef() domain.WorkloadRef {
	return domain.WorkloadRef{Cluster: s.Workload.Cluster, Namespace: s.Workload.Namespace, Kind: s.Workload.Kind, Name: s.Workload.Name, UID: s.Workload.UID}
}
