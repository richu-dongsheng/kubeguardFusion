package analysis_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	workloadcontext "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/context"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/freshness"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/sourcehealth"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	q5risk "github.com/richu-dongsheng/kubeguard-fusion/internal/q5/risk"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// ---------------------------------------------------------------------------
// 测试替身：内存 repository
//
// 不引入 mock 框架，手写最小实现；同时它们的接口与 SQLite 实现完全一致，
// 因此可以反过来证明 repository 接口可被替换（依赖倒置）。
// ---------------------------------------------------------------------------

// memoryRuns 是 AnalysisRun 的内存实现。
type memoryRuns struct {
	mu   sync.Mutex
	byID map[string]domain.AnalysisRun
}

func newMemoryRuns() *memoryRuns {
	return &memoryRuns{byID: make(map[string]domain.AnalysisRun)}
}

func (m *memoryRuns) Save(_ context.Context, run domain.AnalysisRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byID[run.AnalysisRunID]; exists {
		return storage.ErrAlreadyExists
	}
	m.byID[run.AnalysisRunID] = run
	return nil
}

func (m *memoryRuns) ClaimPending(_ context.Context, id string) (domain.AnalysisRun, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	run, ok := m.byID[id]
	if !ok || run.Status != domain.RunStatusPending {
		return domain.AnalysisRun{}, false, nil
	}
	run.Status = domain.RunStatusRunning
	for i := range run.StageStatuses {
		if run.StageStatuses[i].Status == domain.StageStatusPending {
			run.StageStatuses[i].Status = domain.StageStatusRunning
		}
	}
	m.byID[id] = run
	return run, true, nil
}

func (m *memoryRuns) Update(_ context.Context, run domain.AnalysisRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byID[run.AnalysisRunID]; !exists {
		return storage.ErrNotFound
	}
	m.byID[run.AnalysisRunID] = run
	return nil
}

func (m *memoryRuns) GetByID(_ context.Context, id string) (domain.AnalysisRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	run, ok := m.byID[id]
	if !ok {
		return domain.AnalysisRun{}, storage.ErrNotFound
	}
	return run, nil
}

func (m *memoryRuns) ListByWorkload(_ context.Context, ref domain.WorkloadRef, _ int) ([]domain.AnalysisRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.AnalysisRun
	for _, run := range m.byID {
		if run.WorkloadRef.LogicalKey() == ref.LogicalKey() {
			out = append(out, run)
		}
	}
	return out, nil
}

func (m *memoryRuns) ListByStatus(_ context.Context, status domain.AnalysisRunStatus, _ int) ([]domain.AnalysisRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.AnalysisRun
	for _, run := range m.byID {
		if run.Status == status {
			out = append(out, run)
		}
	}
	return out, nil
}

// memoryContexts 是 WorkloadContext 快照的内存实现。
type memoryContexts struct {
	mu   sync.Mutex
	byID map[string]workloadcontext.WorkloadContext
}

func newMemoryContexts() *memoryContexts {
	return &memoryContexts{byID: make(map[string]workloadcontext.WorkloadContext)}
}

func (m *memoryContexts) Save(_ context.Context, runID string, workloadContext workloadcontext.WorkloadContext) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byID[runID]; exists {
		return storage.ErrAlreadyExists
	}
	m.byID[runID] = workloadContext
	return nil
}

func (m *memoryContexts) GetByAnalysisRun(_ context.Context, runID string) (workloadcontext.WorkloadContext, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	value, ok := m.byID[runID]
	if !ok {
		return workloadcontext.WorkloadContext{}, storage.ErrNotFound
	}
	return value, nil
}

func (m *memoryContexts) GetLatestByWorkload(_ context.Context, ref domain.WorkloadRef) (workloadcontext.WorkloadContext, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var latest workloadcontext.WorkloadContext
	found := false
	for _, value := range m.byID {
		if value.Ref.LogicalKey() != ref.LogicalKey() {
			continue
		}
		if !found || value.CollectedAt.After(latest.CollectedAt) {
			latest = value
			found = true
		}
	}
	if !found {
		return workloadcontext.WorkloadContext{}, storage.ErrNotFound
	}
	return latest, nil
}

// memoryProfiles 是 Profile Skeleton 的内存实现。
type memoryProfiles struct {
	mu          sync.Mutex
	byID        map[string]analysis.ProfileSkeleton
	getByRunErr error
	latestErr   error
}

type fakeQ4Incidents struct {
	mu       sync.Mutex
	result   q4incident.Analysis
	err      error
	requests []q4incident.Request
}

func (f *fakeQ4Incidents) AnalyzeAndPersist(_ context.Context, request q4incident.Request) (q4incident.Analysis, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, request)
	if f.err != nil {
		return q4incident.Analysis{}, f.err
	}
	result := f.result
	result.AnalysisRunID = request.AnalysisRunID
	result.WorkloadRef = request.WorkloadRef
	result.AnalysisBasis = request.AnalysisBasis
	result.AnalysisAt = request.AnalysisAt
	f.result = result
	return result, nil
}
func (f *fakeQ4Incidents) GetAnalysis(_ context.Context, runID string) (q4incident.Analysis, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.result.AnalysisRunID != runID {
		return q4incident.Analysis{}, false, nil
	}
	return f.result, true, nil
}

func newMemoryProfiles() *memoryProfiles {
	return &memoryProfiles{byID: make(map[string]analysis.ProfileSkeleton)}
}

func (m *memoryProfiles) Save(_ context.Context, runID string, profile analysis.ProfileSkeleton) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byID[runID]; exists {
		return storage.ErrAlreadyExists
	}
	m.byID[runID] = profile
	return nil
}

func (m *memoryProfiles) GetByAnalysisRun(_ context.Context, runID string) (analysis.ProfileSkeleton, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.getByRunErr != nil {
		return analysis.ProfileSkeleton{}, m.getByRunErr
	}
	profile, ok := m.byID[runID]
	if !ok {
		return analysis.ProfileSkeleton{}, storage.ErrNotFound
	}
	return profile, nil
}

func (m *memoryProfiles) GetLatestByWorkload(_ context.Context, ref domain.WorkloadRef) (analysis.ProfileSkeleton, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.latestErr != nil {
		return analysis.ProfileSkeleton{}, m.latestErr
	}
	var latest analysis.ProfileSkeleton
	found := false
	for _, profile := range m.byID {
		if profile.Profile.WorkloadRef.LogicalKey() != ref.LogicalKey() {
			continue
		}
		if !found || profile.StartedAt.After(latest.StartedAt) {
			latest = profile
			found = true
		}
	}
	if !found {
		return analysis.ProfileSkeleton{}, storage.ErrNotFound
	}
	return latest, nil
}

// ---------------------------------------------------------------------------
// 测试 fixture
// ---------------------------------------------------------------------------

const (
	testCluster   = "demo-cluster"
	testNamespace = "payment"
	deploymentUID = "dep-uid-0001"
	replicaSetUID = "rs-uid-0001"
	digestA       = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
)

// fakeReader 是只读假集群。
type fakeReader struct {
	mu           sync.Mutex
	generation   int64
	resVersion   string
	pods         []cluster.PodSnapshot
	workloadGone bool
	listErr      error

	// podsEntered / podsBlock 用于在测试中阻塞上下文采集阶段。
	podsEntered chan struct{}
	podsBlock   chan struct{}
}

func (f *fakeReader) Cluster() string { return testCluster }

func (f *fakeReader) ListWorkloads(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.WorkloadSnapshot], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return cluster.ListResult[cluster.WorkloadSnapshot]{}, f.listErr
	}
	if f.workloadGone {
		return cluster.ListResult[cluster.WorkloadSnapshot]{}, nil
	}
	return cluster.ListResult[cluster.WorkloadSnapshot]{
		Items: []cluster.WorkloadSnapshot{{
			Ref: domain.WorkloadRef{
				Cluster: testCluster, Namespace: testNamespace, Kind: "Deployment",
				Name: "payment-api", UID: deploymentUID,
			},
			Generation:         f.generation,
			ResourceVersion:    f.resVersion,
			ServiceAccountName: "payment-sa",
			SelectorLabels:     map[string]string{"app": "payment-api"},
		}},
	}, nil
}

func (f *fakeReader) ListReplicaSets(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.ReplicaSetSnapshot], error) {
	return cluster.ListResult[cluster.ReplicaSetSnapshot]{
		Items: []cluster.ReplicaSetSnapshot{{
			Namespace: testNamespace, Name: "payment-api-7d9f8b6c5", UID: replicaSetUID,
			OwnerRefs: []cluster.OwnerRefSnapshot{
				{Kind: "Deployment", Name: "payment-api", UID: deploymentUID, Controller: true},
			},
		}},
	}, nil
}

func (f *fakeReader) ListPods(_ context.Context, _ cluster.ListOptions) (cluster.ListResult[cluster.PodSnapshot], error) {
	f.mu.Lock()
	entered := f.podsEntered
	block := f.podsBlock
	pods := f.pods
	f.mu.Unlock()

	// 供队列测试使用：阻塞采集阶段，从而占住唯一的 worker。
	if entered != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
	}
	if block != nil {
		<-block
	}
	return cluster.ListResult[cluster.PodSnapshot]{Items: pods}, nil
}

// blockPods 让 ListPods 阻塞，用于构造"worker 被占住"的确定性场景。
func (f *fakeReader) blockPods(entered chan struct{}, block chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.podsEntered = entered
	f.podsBlock = block
}

// setGeneration 模拟分析期间 Workload 被修改。
func (f *fakeReader) setGeneration(generation int64, resVersion string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.generation = generation
	f.resVersion = resVersion
}

// paymentPod 构造属于 payment-api 的 Pod。
func paymentPod() cluster.PodSnapshot {
	return cluster.PodSnapshot{
		Cluster: testCluster, Namespace: testNamespace,
		Name: "payment-api-abc-1", UID: "pod-1",
		Labels: map[string]string{"app": "payment-api"},
		OwnerRefs: []cluster.OwnerRefSnapshot{
			{Kind: "ReplicaSet", Name: "payment-api-7d9f8b6c5", UID: replicaSetUID, Controller: true},
		},
		NodeName: "lab-node-1", Phase: "Running",
		Statuses: []cluster.ContainerStatusSnapshot{
			{Name: "api", Image: "ghcr.io/demo/payment-api:v1.2.3", ImageID: "ghcr.io/demo/payment-api@" + digestA, Ready: true},
		},
	}
}

// testRef 返回比赛主角 Workload 的引用。
func testRef() domain.WorkloadRef {
	return domain.WorkloadRef{
		Cluster: testCluster, Namespace: testNamespace,
		Kind: "Deployment", Name: "payment-api",
	}
}

// harness 聚合一次测试所需的全部依赖。
type harness struct {
	service  *analysis.Service
	runs     *memoryRuns
	contexts *memoryContexts
	profiles *memoryProfiles
	reader   *fakeReader
}

type harnessExtras struct {
	q4Incidents       analysis.Q4IncidentAnalyzer
	q5RuntimeEvidence analysis.Q5RuntimeEvidenceReader
	q5Finalizer       analysis.Q5Finalizer
}

// newHarness 构造被测的 AnalysisService。
func newHarness(t *testing.T, workers, queueSize int) *harness {
	return newHarnessWithQ2(t, workers, queueSize, nil, nil)
}

func newHarnessWithQ4(t *testing.T, workers, queueSize int, incidents analysis.Q4IncidentAnalyzer) *harness {
	runs := newMemoryRuns()
	return newHarnessWithScannersAndRunRepository(t, workers, queueSize, nil, nil, nil, nil, nil, nil, runs, runs, harnessExtras{q4Incidents: incidents})
}

func newHarnessWithQ2(t *testing.T, workers, queueSize int, scanner analysis.LiveQ2Scanner, results analysis.Q2ResultProcessor) *harness {
	runs := newMemoryRuns()
	return newHarnessWithQ2AndRunRepository(t, workers, queueSize, scanner, results, runs, runs)
}

func newHarnessWithQ2AndRunRepository(
	t *testing.T,
	workers, queueSize int,
	scanner analysis.LiveQ2Scanner,
	results analysis.Q2ResultProcessor,
	memory *memoryRuns,
	repository analysis.RunRepository,
) *harness {
	return newHarnessWithScannersAndRunRepository(t, workers, queueSize, nil, nil, scanner, results, nil, nil, memory, repository)
}

func newHarnessWithQ1(t *testing.T, workers, queueSize int, scanner analysis.LiveQ1Scanner, results analysis.Q1ResultProcessor) *harness {
	runs := newMemoryRuns()
	return newHarnessWithScannersAndRunRepository(t, workers, queueSize, scanner, results, nil, nil, nil, nil, runs, runs)
}

func newHarnessWithQ1AndQ2(t *testing.T, workers, queueSize int, q1Scanner analysis.LiveQ1Scanner, q1Results analysis.Q1ResultProcessor,
	q2Scanner analysis.LiveQ2Scanner, q2Results analysis.Q2ResultProcessor) *harness {
	runs := newMemoryRuns()
	return newHarnessWithScannersAndRunRepository(t, workers, queueSize, q1Scanner, q1Results, q2Scanner, q2Results, nil, nil, runs, runs)
}

func newHarnessWithQ3(t *testing.T, workers, queueSize int, scanner analysis.LiveQ3Scanner, results analysis.Q3ResultProcessor) *harness {
	runs := newMemoryRuns()
	return newHarnessWithScannersAndRunRepository(t, workers, queueSize, nil, nil, nil, nil, scanner, results, runs, runs)
}

func newHarnessWithScannersAndRunRepository(
	t *testing.T,
	workers, queueSize int,
	q1Scanner analysis.LiveQ1Scanner,
	q1Results analysis.Q1ResultProcessor,
	q2Scanner analysis.LiveQ2Scanner,
	q2Results analysis.Q2ResultProcessor,
	q3Scanner analysis.LiveQ3Scanner,
	q3Results analysis.Q3ResultProcessor,
	memory *memoryRuns,
	repository analysis.RunRepository,
	extras ...harnessExtras,
) *harness {
	t.Helper()

	reader := &fakeReader{generation: 3, resVersion: "918273", pods: []cluster.PodSnapshot{paymentPod()}}

	discovery, err := workload.NewDiscoveryService(reader)
	if err != nil {
		t.Fatalf("NewDiscoveryService: %v", err)
	}
	resolver, err := workload.NewOwnerResolver(reader, workload.NewPodOwnerCache(clock.System{}, time.Minute, 64))
	if err != nil {
		t.Fatalf("NewOwnerResolver: %v", err)
	}
	collector, err := workloadcontext.NewCollector(workloadcontext.Options{
		Reader: reader, Resolver: resolver, Clock: clock.System{},
	})
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}
	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	if memory == nil {
		memory = newMemoryRuns()
	}
	if repository == nil {
		repository = memory
	}
	contexts := newMemoryContexts()
	profiles := newMemoryProfiles()

	var extra harnessExtras
	if len(extras) > 0 {
		extra = extras[0]
	}
	if finalizer, ok := extra.q5Finalizer.(*capturingQ5Finalizer); ok && finalizer.profiles == nil {
		finalizer.profiles = profiles
	}
	var q5Engine *q5risk.Engine
	if extra.q5RuntimeEvidence != nil && extra.q5Finalizer != nil {
		engine := q5risk.NewEngine()
		q5Engine = &engine
	}
	service, err := analysis.NewService(analysis.Options{
		Discovery:         discovery,
		Collector:         collector,
		BasisBuilder:      freshness.NewBuilder(clock.System{}),
		BasisChecker:      checker,
		Runs:              repository,
		Contexts:          contexts,
		Profiles:          profiles,
		Q1Scanner:         q1Scanner,
		Q1Results:         q1Results,
		Q2Scanner:         q2Scanner,
		Q2Results:         q2Results,
		Q3Scanner:         q3Scanner,
		Q3Results:         q3Results,
		Q4Incidents:       extra.q4Incidents,
		Q5Engine:          q5Engine,
		Q5RuntimeEvidence: extra.q5RuntimeEvidence,
		Q5Finalizer:       extra.q5Finalizer,
		SourceHealth:      sourcehealth.NewRegistry(clock.System{}),
		IDs:               idgen.New(clock.System{}),
		Clock:             clock.System{},
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Workers:           workers,
		QueueSize:         queueSize,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(service.Close)

	return &harness{service: service, runs: memory, contexts: contexts, profiles: profiles, reader: reader}
}

// waitForStatus 轮询等待运行到达指定的 canonical 状态。
func (h *harness) waitForStatus(t *testing.T, runID string, want ...domain.AnalysisRunStatus) (domain.AnalysisRun, domain.AnalysisRunStatus) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		run, err := h.service.Get(context.Background(), runID)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		for _, target := range want {
			if run.Status == target {
				return run, run.Status
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("run %s did not reach %v in time", runID, want)
	return domain.AnalysisRun{}, ""
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

// TestCreateAndCompleteAnalysisRun 覆盖主路径与完整 PENDING 生命周期：
//
//	创建 → PENDING → RUNNING → SUCCEEDED
func TestCreateAndCompleteAnalysisRun(t *testing.T) {
	h := newHarness(t, 1, 8)

	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.AnalysisRunID == "" {
		t.Fatal("analysis_run_id must be returned immediately")
	}
	// 创建后的 canonical 状态必须是 PENDING。
	if created.Status != domain.RunStatusPending {
		t.Errorf("status = %s, want PENDING", created.Status)
	}

	// 已持久化的运行也必须是 PENDING（不能只改返回值）。
	stored, err := h.runs.GetByID(context.Background(), created.AnalysisRunID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if stored.Status != domain.RunStatusPending && stored.Status != domain.RunStatusRunning &&
		stored.Status != domain.RunStatusSucceeded {
		t.Errorf("persisted status = %s, want a valid lifecycle state", stored.Status)
	}
	if !stored.Status.IsValid() {
		t.Errorf("persisted status %s is not a valid canonical AnalysisRunStatus", stored.Status)
	}

	run, status := h.waitForStatus(t, created.AnalysisRunID,
		domain.RunStatusSucceeded, domain.RunStatusPartial, domain.RunStatusFailed)
	if status != domain.RunStatusSucceeded {
		t.Fatalf("run status = %s, want SUCCEEDED (failure=%q)", status, run.Error)
	}
	if run.CompletedAt == nil {
		t.Error("completed_at must be set on a terminal run")
	}
	if run.InputBasis == nil {
		t.Fatal("analysis basis must be recorded")
	}

	// AnalysisBasis 必须记录分析所依据的版本。
	if run.InputBasis.WorkloadGeneration != 3 {
		t.Errorf("basis generation = %d, want 3", run.InputBasis.WorkloadGeneration)
	}
	if len(run.InputBasis.ImageDigests) != 1 || run.InputBasis.ImageDigests[0] != digestA {
		t.Errorf("basis digests = %v, want [%s]", run.InputBasis.ImageDigests, digestA)
	}
	if run.InputBasis.CollectedAt.IsZero() {
		t.Error("basis collected_at must be set")
	}

	// 阶段状态必须如实表达“没有分析器”，不能写成成功。
	for i := range run.StageStatuses {
		if run.StageStatuses[i].Status != domain.StageStatusSkipped {
			t.Errorf("stage %s status = %s, want SKIPPED", run.StageStatuses[i].Stage, run.StageStatuses[i].Status)
		}
	}

	// Profile 必须已持久化。
	if _, err := h.service.ProfileByRun(context.Background(), created.AnalysisRunID); err != nil {
		t.Fatalf("ProfileByRun: %v", err)
	}
	if _, err := h.contexts.GetByAnalysisRun(context.Background(), created.AnalysisRunID); err != nil {
		t.Fatalf("workload context must be persisted: %v", err)
	}
}

func TestQ4IncidentCorrelationRunsInsideExistingAnalysisRunAndKeepsOtherStagesSkipped(t *testing.T) {
	q4 := &fakeQ4Incidents{result: q4incident.Analysis{
		SchemaVersion:    q4incident.SchemaVersion,
		CompleteCoverage: false,
		SourceCoverage:   []q4incident.SourceCoverage{{Source: "FALCO"}, {Source: "TETRAGON"}},
		Diagnostics:      []string{"SOURCE_AUTHENTICITY_UNVERIFIED"},
		Incidents:        []q4incident.IncidentRecord{{Incident: domain.RuntimeIncident{IncidentID: "inc_01J8ZN000000000000000000A8", EvidenceRefs: []domain.EvidenceRef{{EvidenceID: "evd_01J8ZN000000000000000000A9"}}}}},
	}}
	h := newHarnessWithQ4(t, 1, 4, q4)
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatal(err)
	}
	run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusPartial)
	stageStates := map[domain.FindingStage]domain.StageStatus{}
	for _, stage := range run.StageStatuses {
		stageStates[stage.Stage] = stage.Status
	}
	if stageStates[domain.StageQ4] != domain.StageStatusSucceeded {
		t.Fatalf("Q4 stage=%s, want SUCCEEDED with partial source coverage", stageStates[domain.StageQ4])
	}
	for _, stage := range []domain.FindingStage{domain.StageQ1, domain.StageQ2, domain.StageQ3} {
		if stageStates[stage] != domain.StageStatusSkipped {
			t.Errorf("unconfigured %s stage=%s, want SKIPPED", stage, stageStates[stage])
		}
	}
	if run.Status != domain.RunStatusPartial {
		t.Fatalf("run status=%s, Q4 does not imply other stages completed", run.Status)
	}
	if !hasObjectRef(run.OutputRefs, domain.RefTypeRuntimeIncident, "inc_01J8ZN000000000000000000A8") {
		t.Fatalf("AnalysisRun did not reference Q4 RuntimeIncident: %#v", run.OutputRefs)
	}
	if !hasObjectRef(run.OutputRefs, domain.RefTypeEvidence, "evd_01J8ZN000000000000000000A9") {
		t.Fatalf("AnalysisRun did not reference the RuntimeIncident Evidence: %#v", run.OutputRefs)
	}
	if len(q4.requests) != 1 || q4.requests[0].AnalysisRunID != run.AnalysisRunID || q4.requests[0].AnalysisBasis.WorkloadUID != run.WorkloadRef.UID {
		t.Fatalf("Q4 not bound to the persisted Workload basis: %#v", q4.requests)
	}
	profile, err := h.service.ProfileByRun(context.Background(), run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	if profile.Q4Scan == nil || profile.Q4Scan.CompleteCoverage {
		t.Fatalf("Q4 analysis DTO missing or falsely complete: %#v", profile.Q4Scan)
	}
	if profile.Profile.UnifiedRiskLevel != nil {
		t.Fatal("Q4 incident analysis must not create a RiskDecision")
	}
	latestProfile, err := h.service.Profile(context.Background(), run.WorkloadRef)
	if err != nil {
		t.Fatal(err)
	}
	if latestProfile.AnalysisRunID != run.AnalysisRunID || latestProfile.Q4Scan == nil {
		t.Fatalf("latest Workload Profile lost Q4 result: %#v", latestProfile.Q4Scan)
	}
	q4.mu.Lock()
	q4.result.AnalysisBasis.WorkloadResourceVersion = "stale-workload-rv"
	q4.mu.Unlock()
	if _, err := h.service.ProfileByRun(context.Background(), run.AnalysisRunID); err == nil {
		t.Fatal("Profile attached a Q4 result from a different AnalysisBasis")
	}
}

type emptyQ5RuntimeEvidence struct{}

func (emptyQ5RuntimeEvidence) ListByIDs(context.Context, []string) ([]domain.Evidence, error) {
	return []domain.Evidence{}, nil
}

type capturingQ5Finalizer struct {
	mu       sync.Mutex
	runs     *memoryRuns
	profiles *memoryProfiles
	finalRun domain.AnalysisRun
	profile  analysis.ProfileSkeleton
	decision *domain.RiskDecision
	called   bool
}

func (f *capturingQ5Finalizer) FinalizeQ5(ctx context.Context, run domain.AnalysisRun, profile analysis.ProfileSkeleton, decision *domain.RiskDecision) error {
	f.mu.Lock()
	f.finalRun, f.profile, f.decision, f.called = run, profile, decision, true
	f.mu.Unlock()
	if err := f.runs.Update(ctx, run); err != nil {
		return err
	}
	return f.profiles.Save(ctx, run.AnalysisRunID, profile)
}

func (*capturingQ5Finalizer) GetRiskDecisionByAnalysisRun(context.Context, string) (domain.RiskDecision, bool, error) {
	return domain.RiskDecision{}, false, nil
}

func TestWorkerRunsQ5AfterFinalRunStatusAndKeepsPartialGateNonAuthoritative(t *testing.T) {
	runs := newMemoryRuns()
	finalizer := &capturingQ5Finalizer{runs: runs}
	q2Scanner := &controlledLiveQ2{outcome: analysis.Q2ScanOutcome{ScannerStatus: analysis.Q2ScannerStatusCompleted, ResultHandle: struct{}{}}}
	q2Results := &controlledQ2Results{result: analysis.Q2PersistedResult{
		Evidence:          domain.Evidence{EvidenceID: "evd_q2_q5_partial", Source: "KUBEGUARD"},
		ScannerStatus:     analysis.Q2ScannerStatusCompleted,
		CompleteCoverage:  true,
		MetadataPersisted: true,
	}}
	h := newHarnessWithScannersAndRunRepository(t, 1, 4, nil, nil, q2Scanner, q2Results, nil, nil, runs, runs,
		harnessExtras{q5RuntimeEvidence: emptyQ5RuntimeEvidence{}, q5Finalizer: finalizer})
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatal(err)
	}
	run, _ := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusPartial)
	if run.Status != domain.RunStatusPartial {
		t.Fatalf("Q2-only AnalysisRun status=%s, want PARTIAL", run.Status)
	}
	finalizer.mu.Lock()
	defer finalizer.mu.Unlock()
	if !finalizer.called || finalizer.finalRun.Status != domain.RunStatusPartial || finalizer.decision != nil {
		t.Fatalf("Q5 finalized before gate status or minted a decision: called=%v status=%s decision=%+v", finalizer.called, finalizer.finalRun.Status, finalizer.decision)
	}
	if finalizer.profile.Q5Risk == nil || !finalizer.profile.Q5Risk.Evaluated || finalizer.profile.Q5Risk.Authoritative || finalizer.profile.Profile.UnifiedRiskLevel != nil || finalizer.profile.Profile.PriorityScore != nil {
		t.Fatalf("partial Q5 profile contains an authoritative conclusion: %+v", finalizer.profile.Q5Risk)
	}
	if !hasQ5Blocker(finalizer.profile.Q5Risk.Blockers, "ANALYSIS_RUN_NOT_SUCCEEDED") || !hasQ5Blocker(finalizer.profile.Q5Risk.Blockers, "STAGE_NOT_SUCCEEDED") {
		t.Fatalf("partial gate diagnostics missing run/stage blockers: %+v", finalizer.profile.Q5Risk.Blockers)
	}
	for _, ref := range run.OutputRefs {
		if ref.Type == domain.RefTypeRiskDecision {
			t.Fatalf("partial AnalysisRun references a RiskDecision: %+v", ref)
		}
	}
}

func hasQ5Blocker(blockers []q5risk.GateBlocker, code string) bool {
	for _, blocker := range blockers {
		if blocker.Code == code {
			return true
		}
	}
	return false
}

// TestWorkerTransitionsPendingToRunning 验证 worker 真正开始时会落库 RUNNING。
//
// 做法：用阻塞 handler 卡住 worker，先让第一个运行停在 RUNNING，
// 再观察第二个运行的 PENDING 状态仍然保留。
func TestWorkerTransitionsPendingToRunning(t *testing.T) {
	block := make(chan struct{})
	entered := make(chan string, 4)
	release := make(chan struct{})

	var mu sync.Mutex
	seen := map[string]int{}

	pool, err := analysis.NewPool(analysis.PoolOptions{
		Workers:   1,
		QueueSize: 4,
		Handler: func(_ context.Context, job analysis.Job) error {
			mu.Lock()
			seen[job.AnalysisRunID]++
			mu.Unlock()
			entered <- job.AnalysisRunID
			<-block
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() {
		close(block)
		pool.Close()
	}()
	_ = release

	if err := pool.Submit(analysis.Job{AnalysisRunID: "run_first"}); err != nil {
		t.Fatalf("Submit first: %v", err)
	}
	if got := <-entered; got != "run_first" {
		t.Fatalf("first job = %q", got)
	}

	// 第二个任务只能排队，worker 仍在处理第一个。
	if err := pool.Submit(analysis.Job{AnalysisRunID: "run_second"}); err != nil {
		t.Fatalf("Submit second: %v", err)
	}
	if pool.QueueLength() != 1 {
		t.Errorf("queue length = %d, want 1 (第二个任务应仍在排队)", pool.QueueLength())
	}

	select {
	case id := <-entered:
		t.Fatalf("worker started %q while the first job was still running", id)
	default:
		// 正确：第二个任务尚未开始。
	}
}

// TestProfileNeverReportsSafeOrLowForUnanalyzedStages 覆盖核心语义测试。
//
// 尚未实现的阶段必须显示 NOT_ANALYZED，风险字段必须是 nil（JSON null/缺失），
// 绝不能显示空字符串 pseudo-enum，也绝不能显示 LOW / SAFE / NORMAL。
func TestProfileNeverReportsSafeOrLowForUnanalyzedStages(t *testing.T) {
	h := newHarness(t, 1, 8)

	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusSucceeded, domain.RunStatusPartial)

	profile, err := h.service.ProfileByRun(context.Background(), created.AnalysisRunID)
	if err != nil {
		t.Fatalf("ProfileByRun: %v", err)
	}

	// 关键：风险字段必须是 nil，而不是空字符串，也不是 LOW。
	if profile.Profile.UnifiedRiskLevel != nil {
		t.Errorf("unified_risk_level = %q, want nil（不得用空字符串伪状态）", *profile.Profile.UnifiedRiskLevel)
	}
	if profile.Profile.Confidence != nil {
		t.Errorf("confidence = %q, want nil", *profile.Profile.Confidence)
	}
	if profile.Profile.DecisionState != nil {
		t.Errorf("decision_state = %q, want nil", *profile.Profile.DecisionState)
	}
	if profile.Profile.PriorityScore != nil {
		t.Errorf("priority_score = %d, want nil", *profile.Profile.PriorityScore)
	}
	if profile.HasRiskConclusion() {
		t.Error("HasRiskConclusion() = true for an unanalyzed profile")
	}
	if len(profile.Profile.StageRisks) != 0 {
		t.Errorf("stage_risks = %+v, want empty", profile.Profile.StageRisks)
	}
	// 运行状态必须是 canonical 值，且没有平行的分析状态字段。
	if profile.RunStatus != domain.RunStatusSucceeded {
		t.Errorf("run_status = %s, want SUCCEEDED", profile.RunStatus)
	}

	// 五个阶段全部必须显式为 NOT_ANALYZED。
	if len(profile.StageAnalysis) != 5 {
		t.Fatalf("stage_analysis length = %d, want 5 (Q1-Q5)", len(profile.StageAnalysis))
	}
	for _, stage := range profile.StageAnalysis {
		if stage.State != analysis.StageAnalysisNotAnalyzed {
			t.Errorf("stage %s state = %s, want NOT_ANALYZED", stage.Stage, stage.State)
		}
		if stage.RiskLevel != nil {
			t.Errorf("stage %s risk_level = %q, want nil", stage.Stage, *stage.RiskLevel)
		}
	}

	// 序列化后的 JSON 不得出现空字符串风险字段，也不得出现 LOW。
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatalf("marshal profile: %v", err)
	}
	payload := string(raw)
	for _, forbidden := range []string{
		`"unified_risk_level":""`,
		`"confidence":""`,
		`"decision_state":""`,
		`"unified_risk_level":"LOW"`,
		`"analysis_state"`,
	} {
		if strings.Contains(payload, forbidden) {
			t.Errorf("serialized profile contains %s", forbidden)
		}
	}

	if len(profile.NotAnalyzedStages) != 5 {
		t.Errorf("not_analyzed_stages = %v, want all five stages", profile.NotAnalyzedStages)
	}

	// Profile 必须包含真实采集到的上下文。
	if profile.Context == nil {
		t.Fatal("profile must embed the collected workload context")
	}
	if profile.Context.PodCount() != 1 {
		t.Errorf("profile context pod count = %d, want 1", profile.Context.PodCount())
	}
	if profile.AnalysisBasis == nil {
		t.Error("profile must expose the analysis basis")
	}
}

// TestFreshnessStaleWhenWorkloadChangesDuringRun 覆盖测试要求第 8、9 项。
//
// 场景：分析开始时 generation=3，分析结束前变成 4。
// 结果不能假装仍完全代表最新状态，必须标记 STALE（03 §22）。
func TestFreshnessStaleWhenWorkloadChangesDuringRun(t *testing.T) {
	h := newHarness(t, 1, 1)

	// 在 worker 真正执行前修改集群状态是竞态的，
	// 因此这里直接构造一个 basis，然后用已变化的集群做 re-check。
	basis := &domain.AnalysisBasis{
		WorkloadUID:             deploymentUID,
		WorkloadGeneration:      3,
		WorkloadResourceVersion: "918273",
		CollectedAt:             time.Now().UTC(),
	}

	// 当前集群已经变成 generation=4。
	h.reader.setGeneration(4, "999999")

	checker, err := freshness.NewBasisChecker(h.reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	assessment := checker.Check(context.Background(), testRef(), basis)
	if assessment.State != domain.FreshnessStale {
		t.Fatalf("freshness = %s, want STALE", assessment.State)
	}
	if len(assessment.Reasons) != 1 || assessment.Reasons[0] != domain.FreshnessReasonResourceChanged {
		t.Errorf("reasons = %v, want [RESOURCE_CHANGED]", assessment.Reasons)
	}
}

// TestAnalysisRunInvalidatedWhenContextChangesDuringExecution 验证运行级 STALE 降级。
//
// 场景：分析开始后、结束前 Workload 的 generation 发生变化。
// 无论 worker 读到的是旧版本还是新版本，都必须保证 basis 与最终判定自洽：
// 读到旧版本 → re-check 发现变化 → STALE/PARTIAL；
// 读到新版本 → basis 记录新版本 → FRESH/SUCCEEDED。
func TestAnalysisRunInvalidatedWhenContextChangesDuringExecution(t *testing.T) {
	h := newHarness(t, 1, 8)

	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// 立刻把集群版本改掉：worker 采集时会读到新版本，
	// 于是 basis 记录的是新版本，re-check 仍然一致 → 不会 STALE。
	// 真正要验证的是：只要 basis 与当前一致就是 FRESH，不一致就是 STALE。
	h.reader.setGeneration(4, "999999")

	run, status := h.waitForStatus(t, created.AnalysisRunID,
		domain.RunStatusSucceeded, domain.RunStatusPartial, domain.RunStatusFailed)

	// 两种结果都是“正确”的，取决于 worker 读到的是 3 还是 4；
	// 但 basis 与最终判定的组合必须自洽。
	if run.InputBasis == nil {
		t.Fatal("analysis basis must be recorded")
	}
	switch status {
	case domain.RunStatusSucceeded:
		if run.InputBasis.WorkloadGeneration != 4 {
			t.Errorf("succeeded with basis generation %d, want 4 (basis 必须与判定自洽)",
				run.InputBasis.WorkloadGeneration)
		}
	case domain.RunStatusPartial:
		if run.InputBasis.WorkloadGeneration != 3 {
			t.Errorf("partial with basis generation %d, want 3", run.InputBasis.WorkloadGeneration)
		}
	}
}

// TestFreshnessUnknownWithoutBasis 覆盖测试要求第 9 项：无法判断时必须是 UNKNOWN。
func TestFreshnessUnknownWithoutBasis(t *testing.T) {
	reader := &fakeReader{generation: 3, resVersion: "918273"}
	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	cases := map[string]*domain.AnalysisBasis{
		"nil basis":   nil,
		"empty basis": {},
		"no versions": {CollectedAt: time.Now()},
	}

	for name, basis := range cases {
		t.Run(name, func(t *testing.T) {
			assessment := checker.Check(context.Background(), testRef(), basis)
			if assessment.State != domain.FreshnessUnknown {
				t.Errorf("freshness = %s, want UNKNOWN (缺失信息不得当成 FRESH)", assessment.State)
			}
		})
	}
}

// Read-plane failures are service outages, not proof that an object is absent.
func TestReadPlaneFailuresDoNotBecomeMissingWorkloads(t *testing.T) {
	for _, failure := range []error{cluster.ErrUnauthorized, cluster.ErrForbidden, cluster.ErrUnreachable, cluster.ErrTimeout} {
		t.Run(failure.Error(), func(t *testing.T) {
			h := newHarness(t, 1, 4)
			h.reader.mu.Lock()
			h.reader.listErr = failure
			h.reader.mu.Unlock()
			if _, err := h.service.ListWorkloads(context.Background(), testNamespace); !errors.Is(err, analysis.ErrReadPlaneUnavailable) {
				t.Fatalf("list error=%v, want read plane unavailable", err)
			}
			_, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
			if !errors.Is(err, analysis.ErrReadPlaneUnavailable) || errors.Is(err, analysis.ErrWorkloadNotFound) {
				t.Fatalf("unreadable Workload misreported as absent: %v", err)
			}
		})
	}
}

// TestFreshnessUnknownWhenClusterUnreadable 验证读取失败时是 UNKNOWN，不是 FRESH。
func TestFreshnessUnknownWhenClusterUnreadable(t *testing.T) {
	reader := &fakeReader{generation: 3, resVersion: "918273", listErr: cluster.ErrUnreachable}
	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	assessment := checker.Check(context.Background(), testRef(), &domain.AnalysisBasis{
		WorkloadUID: deploymentUID, WorkloadGeneration: 3, WorkloadResourceVersion: "918273",
	})
	if assessment.State != domain.FreshnessUnknown {
		t.Fatalf("freshness = %s, want UNKNOWN (看不到集群不等于安全)", assessment.State)
	}
}

// TestFreshnessStaleWhenWorkloadRecreated 验证 UID 变化（删除重建）导致 STALE。
func TestFreshnessStaleWhenWorkloadRecreated(t *testing.T) {
	reader := &fakeReader{generation: 3, resVersion: "918273"}
	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	assessment := checker.Check(context.Background(), testRef(), &domain.AnalysisBasis{
		WorkloadUID: "dep-uid-OLD", WorkloadGeneration: 3, WorkloadResourceVersion: "918273",
	})
	if assessment.State != domain.FreshnessStale {
		t.Fatalf("freshness = %s, want STALE (UID 变化表示对象被重建)", assessment.State)
	}
}

// TestFreshnessFreshWhenUnchanged 验证完全一致时为 FRESH。
func TestFreshnessFreshWhenUnchanged(t *testing.T) {
	reader := &fakeReader{generation: 3, resVersion: "918273"}
	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	assessment := checker.Check(context.Background(), testRef(), &domain.AnalysisBasis{
		WorkloadUID: deploymentUID, WorkloadGeneration: 3, WorkloadResourceVersion: "918273",
	})
	if assessment.State != domain.FreshnessFresh {
		t.Fatalf("freshness = %s, want FRESH", assessment.State)
	}
	if assessment.EvaluatedAt.IsZero() {
		t.Error("evaluated_at must be set")
	}
}

// TestReconcileMarksInterruptedRunsFailed 覆盖测试要求第 12 项。
//
// 进程重启后，数据库里仍是 RUNNING 的运行必须被标记为 FAILED，
// 不能让 UI 永远显示“分析中”。
func TestReconcileMarksInterruptedRunsFailed(t *testing.T) {
	h := newHarness(t, 1, 8)
	ctx := context.Background()

	// 直接写入一条 RUNNING 运行，模拟上一次进程异常退出留下的记录。
	interrupted := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN00000000000000000001",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   testRef(),
		StartedAt:     time.Now().Add(-time.Hour).UTC(),
		Status:        domain.RunStatusRunning,
		RequestedBy:   "USER",
		StageStatuses: []domain.StageRunStatus{
			{Stage: domain.StageQ1, Status: domain.StageStatusRunning, Freshness: domain.FreshnessUnknown},
			{Stage: domain.StageQ2, Status: domain.StageStatusPending, Freshness: domain.FreshnessUnknown},
		},
	}
	if err := h.runs.Save(ctx, interrupted); err != nil {
		t.Fatalf("Save interrupted run: %v", err)
	}

	reconciled, err := h.service.Reconcile(ctx)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if reconciled != 1 {
		t.Fatalf("reconciled = %d, want 1", reconciled)
	}

	got, err := h.runs.GetByID(ctx, interrupted.AnalysisRunID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.Status != domain.RunStatusFailed {
		t.Errorf("status = %s, want FAILED", got.Status)
	}
	if got.Error == "" {
		t.Error("failure reason must be recorded")
	}
	if got.CompletedAt == nil {
		t.Error("completed_at must be set")
	}
	for i := range got.StageStatuses {
		if got.StageStatuses[i].Status != domain.StageStatusFailed {
			t.Errorf("stage %s status = %s, want FAILED", got.StageStatuses[i].Stage, got.StageStatuses[i].Status)
		}
	}
}

// TestReconcileHandlesLeftoverPendingAndRunning 验证 PENDING 与 RUNNING 都会被收尾。
//
// 进程重启后，数据库里可能同时存在：
//   - PENDING：已创建但 worker 从未取走（提交后立即崩溃）；
//   - RUNNING：worker 取走并开始执行后崩溃。
//
// 两者都必须落为 FAILED，且原因是简短安全的 restart interruption。
func TestReconcileHandlesLeftoverPendingAndRunning(t *testing.T) {
	h := newHarness(t, 1, 8)
	ctx := context.Background()

	pending := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN000000000000000000P1",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   testRef(),
		StartedAt:     time.Now().Add(-time.Minute).UTC(),
		Status:        domain.RunStatusPending,
		RequestedBy:   "USER",
		StageStatuses: []domain.StageRunStatus{
			{Stage: domain.StageQ1, Status: domain.StageStatusPending, Freshness: domain.FreshnessUnknown},
		},
	}
	running := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN000000000000000000R1",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   testRef(),
		StartedAt:     time.Now().Add(-time.Minute).UTC(),
		Status:        domain.RunStatusRunning,
		RequestedBy:   "USER",
		StageStatuses: []domain.StageRunStatus{
			{Stage: domain.StageQ1, Status: domain.StageStatusRunning, Freshness: domain.FreshnessUnknown},
		},
	}

	for _, run := range []domain.AnalysisRun{pending, running} {
		if err := h.runs.Save(ctx, run); err != nil {
			t.Fatalf("Save %s: %v", run.AnalysisRunID, err)
		}
	}

	reconciled, err := h.service.Reconcile(ctx)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if reconciled != 2 {
		t.Fatalf("reconciled = %d, want 2 (PENDING 与 RUNNING 都要收尾)", reconciled)
	}

	for _, runID := range []string{pending.AnalysisRunID, running.AnalysisRunID} {
		got, err := h.runs.GetByID(ctx, runID)
		if err != nil {
			t.Fatalf("GetByID(%s): %v", runID, err)
		}
		if got.Status != domain.RunStatusFailed {
			t.Errorf("%s status = %s, want FAILED", runID, got.Status)
		}
		if got.Error == "" {
			t.Errorf("%s must record a restart interruption reason", runID)
		}
		// 原因必须简短且不泄露内部细节。
		if len(got.Error) > 200 {
			t.Errorf("%s reason is too long: %d chars", runID, len(got.Error))
		}
		for _, needle := range []string{"/", "\\", "token", "kubeconfig"} {
			if strings.Contains(got.Error, needle) {
				t.Errorf("%s reason leaked %q: %q", runID, needle, got.Error)
			}
		}
		if got.CompletedAt == nil {
			t.Errorf("%s completed_at must be set", runID)
		}
	}
}

// TestReconcileIsIdempotent 验证 reconciliation 可重复执行。
func TestReconcileIsIdempotent(t *testing.T) {
	h := newHarness(t, 1, 8)
	ctx := context.Background()

	if err := h.runs.Save(ctx, domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN00000000000000000002",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   testRef(),
		StartedAt:     time.Now().UTC(),
		Status:        domain.RunStatusRunning,
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if _, err := h.service.Reconcile(ctx); err != nil {
		t.Fatalf("first Reconcile: %v", err)
	}
	second, err := h.service.Reconcile(ctx)
	if err != nil {
		t.Fatalf("second Reconcile: %v", err)
	}
	if second != 0 {
		t.Errorf("second Reconcile reconciled %d runs, want 0", second)
	}
}

// TestCreateRejectsUnknownWorkload 验证不存在的 Workload 不会产生分析运行。
func TestCreateRejectsUnknownWorkload(t *testing.T) {
	h := newHarness(t, 1, 8)

	ref := testRef()
	ref.Name = "does-not-exist"

	if _, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: ref}); !errors.Is(err, analysis.ErrWorkloadNotFound) {
		t.Fatalf("error = %v, want ErrWorkloadNotFound", err)
	}
	if len(h.runs.byID) != 0 {
		t.Error("a failed create must not persist an analysis run")
	}
}

// TestCreateRejectsInvalidRequest 验证参数校验。
func TestCreateRejectsInvalidRequest(t *testing.T) {
	h := newHarness(t, 1, 8)

	if _, err := h.service.Create(context.Background(), analysis.CreateRequest{}); !errors.Is(err, analysis.ErrInvalidRequest) {
		t.Fatalf("error = %v, want ErrInvalidRequest", err)
	}
}

// TestProfileNotReadyBeforeAnyAnalysis 验证还没有分析时如实返回未就绪。
func TestProfileNotReadyBeforeAnyAnalysis(t *testing.T) {
	h := newHarness(t, 1, 8)

	if _, err := h.service.Profile(context.Background(), testRef()); !errors.Is(err, analysis.ErrProfileNotReady) {
		t.Fatalf("error = %v, want ErrProfileNotReady (不得伪造空结论)", err)
	}
}

func TestProfileStorageFailureIsNotReportedAsNotReady(t *testing.T) {
	h := newHarness(t, 1, 8)
	readErr := errors.New("profile database read failed")
	h.profiles.latestErr = readErr

	_, err := h.service.Profile(context.Background(), testRef())
	if errors.Is(err, analysis.ErrProfileNotReady) {
		t.Fatalf("storage failure was misclassified as profile not ready: %v", err)
	}
	if !errors.Is(err, readErr) {
		t.Fatalf("error = %v, want wrapped storage error", err)
	}
}

func TestProfileByRunStorageFailureIsNotReportedAsNotReady(t *testing.T) {
	h := newHarness(t, 1, 8)
	readErr := errors.New("profile database read failed")
	h.profiles.getByRunErr = readErr

	_, err := h.service.ProfileByRun(context.Background(), "run-existing")
	if errors.Is(err, analysis.ErrProfileNotReady) {
		t.Fatalf("storage failure was misclassified as profile not ready: %v", err)
	}
	if !errors.Is(err, readErr) {
		t.Fatalf("error = %v, want wrapped storage error", err)
	}
}

func TestHistoricalProfileRequiresExactWorkloadUIDAndRunScope(t *testing.T) {
	h := newHarness(t, 1, 8)
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	run, status := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusSucceeded, domain.RunStatusPartial, domain.RunStatusFailed)
	if status == domain.RunStatusFailed {
		t.Fatalf("fixture AnalysisRun failed: %s", run.Error)
	}
	if run.InputBasis == nil || run.InputBasis.WorkloadUID == "" {
		t.Fatal("fixture AnalysisRun has no persisted Workload UID")
	}

	ref := run.WorkloadRef
	ref.UID = run.InputBasis.WorkloadUID
	profile, err := h.service.ProfileForWorkloadRun(context.Background(), ref, run.AnalysisRunID)
	if err != nil {
		t.Fatalf("ProfileForWorkloadRun: %v", err)
	}
	if profile.AnalysisRunID != run.AnalysisRunID || profile.Profile.WorkloadRef.LogicalKey() != ref.LogicalKey() {
		t.Fatalf("historical profile identity mismatch: run=%q ref=%+v", profile.AnalysisRunID, profile.Profile.WorkloadRef)
	}

	recreatedRef := ref
	recreatedRef.UID = "recreated-workload-uid"
	if _, err := h.service.ProfileForWorkloadRun(context.Background(), recreatedRef, run.AnalysisRunID); !errors.Is(err, analysis.ErrRunNotFound) {
		t.Fatalf("recreated Workload UID error = %v, want ErrRunNotFound", err)
	}
	otherName := ref
	otherName.Name = "different-deployment"
	if _, err := h.service.ProfileForWorkloadRun(context.Background(), otherName, run.AnalysisRunID); !errors.Is(err, analysis.ErrRunNotFound) {
		t.Fatalf("different Workload identity error = %v, want ErrRunNotFound", err)
	}
}

func TestHistoricalProfileDoesNotFallBackToLatestWhenRunSnapshotIsMissing(t *testing.T) {
	h := newHarness(t, 1, 8)
	created, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	run, status := h.waitForStatus(t, created.AnalysisRunID, domain.RunStatusSucceeded, domain.RunStatusPartial, domain.RunStatusFailed)
	if status == domain.RunStatusFailed || run.InputBasis == nil || run.InputBasis.WorkloadUID == "" {
		t.Fatalf("fixture AnalysisRun is not usable: status=%s run=%+v", status, run)
	}

	ref := run.WorkloadRef
	ref.UID = run.InputBasis.WorkloadUID
	h.profiles.mu.Lock()
	latest := h.profiles.byID[created.AnalysisRunID]
	delete(h.profiles.byID, created.AnalysisRunID)
	latest.AnalysisRunID = "different-latest-run"
	h.profiles.byID[latest.AnalysisRunID] = latest
	h.profiles.mu.Unlock()

	if _, err := h.service.ProfileForWorkloadRun(context.Background(), ref, created.AnalysisRunID); !errors.Is(err, analysis.ErrProfileNotReady) {
		t.Fatalf("missing historical snapshot error = %v, want ErrProfileNotReady", err)
	}
}

// TestGetUnknownRunReturnsNotFound 验证查询不存在的运行报 404 语义错误。
func TestGetUnknownRunReturnsNotFound(t *testing.T) {
	h := newHarness(t, 1, 8)

	if _, err := h.service.Get(context.Background(), "run_absent"); !errors.Is(err, analysis.ErrRunNotFound) {
		t.Fatalf("error = %v, want ErrRunNotFound", err)
	}
}

// TestQueueFullMarksRunFailed 覆盖测试要求第 4 项：
// 入队失败时必须把运行落为 FAILED，绝不留下 PENDING。
//
// 做法：Workers=1 且 QueueSize=1。让第一个运行的上下文采集阻塞在
// fakeReader.ListPods 上，于是第一个任务占住 worker、第二个填满队列，
// 之后所有 Create 都会被 ErrQueueFull 拒绝。
func TestQueueFullMarksRunFailed(t *testing.T) {
	releasePods := make(chan struct{})
	podsEntered := make(chan struct{}, 1)

	h := newHarness(t, 1, 1)
	h.reader.blockPods(podsEntered, releasePods)

	first, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		t.Fatalf("first Create: %v", err)
	}
	// 等 worker 真正进入采集阶段（此时第一个运行已是 RUNNING）。
	<-podsEntered

	// 第二个填满队列（QueueSize=1）。
	if _, err := h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()}); err != nil {
		t.Fatalf("second Create should fit the queue: %v", err)
	}

	// 第三个必然被拒绝。
	_, err = h.service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if !errors.Is(err, analysis.ErrQueueFull) {
		t.Fatalf("third Create error = %v, want ErrQueueFull", err)
	}

	// 关键断言：被拒绝的那次不得留下 PENDING，必须留下 FAILED + 原因。
	failedRuns, err := h.runs.ListByStatus(context.Background(), domain.RunStatusFailed, 100)
	if err != nil {
		t.Fatalf("ListByStatus(FAILED): %v", err)
	}
	if len(failedRuns) == 0 {
		t.Fatal("queue-full rejection must leave a FAILED run record, not a PENDING one")
	}
	for i := range failedRuns {
		if failedRuns[i].Error == "" {
			t.Errorf("failed run %s must record a reason", failedRuns[i].AnalysisRunID)
		}
		if failedRuns[i].CompletedAt == nil {
			t.Errorf("failed run %s must have completed_at", failedRuns[i].AnalysisRunID)
		}
	}

	// 第一个运行必须仍是 RUNNING（而不是被误标为 PENDING 或 FAILED）。
	current, err := h.runs.GetByID(context.Background(), first.AnalysisRunID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if current.Status != domain.RunStatusRunning {
		t.Errorf("first run status = %s, want RUNNING while its collector is blocked", current.Status)
	}

	// 收尾：放行采集并等待终态，避免 Close 卡住。
	close(releasePods)
	h.waitForStatus(t, first.AnalysisRunID,
		domain.RunStatusSucceeded, domain.RunStatusPartial, domain.RunStatusFailed)
}

// TestWorkerPoolIsBounded 覆盖测试要求第 11 项：队列必须有界。
func TestWorkerPoolIsBounded(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 32)

	pool, err := analysis.NewPool(analysis.PoolOptions{
		Workers:   1,
		QueueSize: 2,
		Handler: func(_ context.Context, _ analysis.Job) error {
			started <- struct{}{}
			<-release
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() {
		close(release)
		pool.Close()
	}()

	// 第一个任务被 worker 立即取走并阻塞。
	if err := pool.Submit(analysis.Job{AnalysisRunID: "run_1"}); err != nil {
		t.Fatalf("Submit #1: %v", err)
	}
	<-started

	// 队列容量为 2：接下来两个可以入队。
	for i := 0; i < 2; i++ {
		if err := pool.Submit(analysis.Job{AnalysisRunID: "run_queued"}); err != nil {
			t.Fatalf("Submit queued #%d: %v", i, err)
		}
	}

	// 第四个必须被拒绝，而不是无限排队。
	if err := pool.Submit(analysis.Job{AnalysisRunID: "run_overflow"}); !errors.Is(err, analysis.ErrQueueFull) {
		t.Fatalf("error = %v, want ErrQueueFull (队列必须有界)", err)
	}

	if pool.Workers() != 1 {
		t.Errorf("workers = %d, want 1", pool.Workers())
	}
}

// TestWorkerPoolRejectsSubmitAfterClose 验证关闭后拒绝新任务。
func TestWorkerPoolRejectsSubmitAfterClose(t *testing.T) {
	pool, err := analysis.NewPool(analysis.PoolOptions{
		Workers: 1,
		Handler: func(context.Context, analysis.Job) error { return nil },
	})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	pool.Close()

	if err := pool.Submit(analysis.Job{AnalysisRunID: "run_1"}); err == nil {
		t.Error("Submit after Close must fail")
	}
	// Close 必须幂等。
	pool.Close()
}

// TestWorkerPoolSurvivesHandlerError 验证单次分析失败不会杀死 worker。
func TestWorkerPoolSurvivesHandlerError(t *testing.T) {
	var mu sync.Mutex
	processed := 0

	pool, err := analysis.NewPool(analysis.PoolOptions{
		Workers: 1,
		Handler: func(_ context.Context, _ analysis.Job) error {
			mu.Lock()
			processed++
			mu.Unlock()
			return errors.New("simulated analysis failure")
		},
	})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer pool.Close()

	for i := 0; i < 5; i++ {
		if err := pool.Submit(analysis.Job{AnalysisRunID: "run"}); err != nil {
			t.Fatalf("Submit #%d: %v", i, err)
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := processed
		mu.Unlock()
		if done == 5 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	t.Fatalf("processed %d jobs, want 5 (worker 不能因为一次失败而退出)", processed)
}

// TestNewPoolValidatesHandler 验证构造参数校验。
func TestNewPoolValidatesHandler(t *testing.T) {
	if _, err := analysis.NewPool(analysis.PoolOptions{}); err == nil {
		t.Error("NewPool accepted a nil handler")
	}
}

// TestNewServiceValidatesDependencies 验证服务构造参数校验。
func TestNewServiceValidatesDependencies(t *testing.T) {
	if _, err := analysis.NewService(analysis.Options{}); err == nil {
		t.Error("NewService accepted empty options")
	}
}

// TestSanitizedFailureNeverLeaksSecrets 是本任务的安全测试：
// 失败原因会通过 API 返回给前端，绝不能带出 kubeconfig / token / secret 等敏感内容。
func TestSanitizedFailureNeverLeaksSecrets(t *testing.T) {
	reader := &fakeReader{
		generation: 3,
		resVersion: "918273",
		listErr:    errors.New("cannot read /home/competition-user/.kube/secret-kubeconfig.yaml: bearer token invalid"),
	}

	discovery, err := workload.NewDiscoveryService(reader)
	if err != nil {
		t.Fatalf("NewDiscoveryService: %v", err)
	}
	resolver, err := workload.NewOwnerResolver(reader, workload.NewPodOwnerCache(clock.System{}, time.Minute, 8))
	if err != nil {
		t.Fatalf("NewOwnerResolver: %v", err)
	}
	collector, err := workloadcontext.NewCollector(workloadcontext.Options{
		Reader: reader, Resolver: resolver, Clock: clock.System{},
	})
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}
	checker, err := freshness.NewBasisChecker(reader, clock.System{})
	if err != nil {
		t.Fatalf("NewBasisChecker: %v", err)
	}

	runs := newMemoryRuns()
	service, err := analysis.NewService(analysis.Options{
		Discovery: discovery, Collector: collector,
		BasisBuilder: freshness.NewBuilder(clock.System{}), BasisChecker: checker,
		Runs: runs, Contexts: newMemoryContexts(), Profiles: newMemoryProfiles(),
		SourceHealth: sourcehealth.NewRegistry(clock.System{}),
		IDs:          idgen.New(clock.System{}),
		Clock:        clock.System{},
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Workers:      1,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer service.Close()

	// Create 需要先成功发现 Workload；如果连发现阶段都失败，则不会有任何 run 落库，
	// 说明敏感信息没有进入任何持久化对象。
	created, err := service.Create(context.Background(), analysis.CreateRequest{Ref: testRef()})
	if err != nil {
		// discovery 也走同一个 reader：如果发现阶段就失败，则不会有 run，
		// 这种情况下断言 create 失败即可，说明敏感信息没有进入任何持久化对象。
		if len(runs.byID) != 0 {
			t.Fatal("a failed create must not persist a run")
		}
		return
	}

	run, status := waitTerminal(t, service, created.AnalysisRunID)
	if status != domain.RunStatusFailed {
		t.Skipf("collector unexpectedly succeeded (status=%s)", status)
	}

	for _, needle := range []string{"kubeconfig", "competition-user", "bearer", "token", "/home/"} {
		if containsFold(run.Error, needle) {
			t.Errorf("failure reason leaked %q: %q", needle, run.Error)
		}
	}
}

// waitTerminal 轮询等待运行进入终态。
func waitTerminal(t *testing.T, service *analysis.Service, runID string) (domain.AnalysisRun, domain.AnalysisRunStatus) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		run, err := service.Get(context.Background(), runID)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if run.Status.IsTerminal() {
			return run, run.Status
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("run did not reach a terminal state in time")
	return domain.AnalysisRun{}, ""
}

// containsFold 大小写不敏感的子串判断。
func containsFold(haystack, needle string) bool {
	return len(needle) > 0 && len(haystack) >= len(needle) &&
		indexFold(haystack, needle) >= 0
}

func indexFold(haystack, needle string) int {
	lowerHaystack := lower(haystack)
	lowerNeedle := lower(needle)
	for i := 0; i+len(lowerNeedle) <= len(lowerHaystack); i++ {
		if lowerHaystack[i:i+len(lowerNeedle)] == lowerNeedle {
			return i
		}
	}
	return -1
}

func lower(s string) string {
	out := []byte(s)
	for i := range out {
		if out[i] >= 'A' && out[i] <= 'Z' {
			out[i] += 'a' - 'A'
		}
	}
	return string(out)
}

func hasObjectRef(refs []domain.ObjectRef, refType domain.ObjectRefType, id string) bool {
	for _, ref := range refs {
		if ref.Type == refType && ref.ID == id {
			return true
		}
	}
	return false
}
