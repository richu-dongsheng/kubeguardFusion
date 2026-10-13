package q3

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

func TestQ3ResultPersistsEvidenceFindingsAndRejectsDuplicate(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "q3.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ref := domain.WorkloadRef{SchemaVersion: domain.SchemaVersion, Cluster: "demo", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "workload-uid", APIVersion: "apps/v1"}
	sa := domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: "demo", Namespace: "payments", Kind: "ServiceAccount", Name: "runtime", UID: "sa-uid", APIVersion: "v1"}, UID: "sa-uid", ResourceVersion: "sa-rv"}
	rbac := domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: "demo", Namespace: "payments", Kind: "RoleBinding", Name: "read-secrets", UID: "binding-uid", APIVersion: "rbac.authorization.k8s.io/v1"}, UID: "binding-uid", ResourceVersion: "binding-rv"}
	basis := domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 4, WorkloadResourceVersion: "workload-rv", ImageDigests: []string{"sha256:private-image-digest"}, ServiceAccount: &sa, RBACResources: []domain.ResourceVersion{rbac}, CollectedAt: time.Now().UTC()}
	run := domain.AnalysisRun{SchemaVersion: domain.SchemaVersion, AnalysisRunID: "run_q3_test", RunType: domain.RunTypeFullAnalysis, WorkloadRef: ref, StartedAt: time.Now().UTC(), Status: domain.RunStatusRunning, RequestedBy: "TEST", StageStatuses: []domain.StageRunStatus{{Stage: domain.StageQ3, Status: domain.StageStatusRunning, Freshness: domain.FreshnessFresh}}, InputBasis: &basis, OutputRefs: []domain.ObjectRef{}}
	if err := db.Repositories().AnalysisRuns.Save(ctx, run); err != nil {
		t.Fatalf("save run: %v", err)
	}
	fs, err := evidence.New(evidence.Options{Root: filepath.Join(t.TempDir(), "evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.System{}
	svc := ResultService{Mapper: ResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: fs, Writer: db}
	permission := Permission{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: []string{"runtime"}, BindingKind: "RoleBinding", Binding: "read-secrets", Role: "Role/read-secrets", Namespace: "payments"}
	outcome := Outcome{Workload: ref, ServiceAccount: clusterSAForTest("runtime", "payments", "sa-uid", "sa-rv"), ServiceAccountVersion: sa, RBACVersions: []domain.ResourceVersion{rbac}, Permissions: []Permission{permission}, Risks: risksFor(permission), Complete: true}
	persisted, err := svc.Process(ctx, run, outcome)
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if !persisted.MetadataPersisted || len(persisted.Findings) != 1 {
		t.Fatalf("unexpected persisted result: %+v", persisted)
	}
	gotEvidence, err := db.Repositories().Evidence.GetByID(ctx, persisted.Evidence.EvidenceID)
	if err != nil {
		t.Fatal(err)
	}
	gotFindings, err := db.Repositories().Findings.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotFindings) != 1 || gotFindings[0].EvidenceRefs[0].EvidenceID != gotEvidence.EvidenceID || gotFindings[0].SubjectRef.Workload.UID != ref.UID {
		t.Fatalf("persisted relation/identity incorrect: evidence=%+v findings=%+v", gotEvidence, gotFindings)
	}
	artifact, err := fs.Get(gotEvidence.RawRef)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyArtifact(gotEvidence, artifact); err != nil {
		t.Fatalf("artifact integrity: %v", err)
	}
	text := string(artifact)
	if strings.Contains(text, "private-image-digest") || strings.Contains(text, "token-value") || strings.Contains(text, "environment-secret") {
		t.Fatalf("Q3 evidence leaked unrelated or sensitive data: %s", text)
	}
	_, err = svc.Process(ctx, run, outcome)
	if !errors.Is(err, ErrDuplicateResult) {
		t.Fatalf("duplicate error=%v, want conflict", err)
	}
	allEvidence, err := db.Repositories().Evidence.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	if len(allEvidence) != 1 {
		t.Fatalf("duplicate metadata persisted: %d", len(allEvidence))
	}
	files := 0
	_ = filepath.Walk(fs.Root(), func(path string, info os.FileInfo, walkErr error) error {
		if walkErr == nil && !info.IsDir() {
			files++
		}
		return nil
	})
	if files != 1 {
		t.Fatalf("duplicate left orphan artifact count=%d", files)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close before restart read: %v", err)
	}
	reopened, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(filepath.Dir(db.Path()), "q3.db")})
	if err != nil {
		t.Fatalf("reopen SQLite: %v", err)
	}
	defer reopened.Close()
	restartedEvidence, err := reopened.Repositories().Evidence.GetByID(ctx, persisted.Evidence.EvidenceID)
	if err != nil {
		t.Fatalf("read Evidence after restart: %v", err)
	}
	restartedFindings, err := reopened.Repositories().Findings.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatalf("read Findings after restart: %v", err)
	}
	if len(restartedFindings) != 1 || restartedFindings[0].EvidenceRefs[0].EvidenceID != restartedEvidence.EvidenceID || restartedFindings[0].SubjectRef.Workload.UID != ref.UID {
		t.Fatalf("restarted Evidence/Finding relation changed: evidence=%+v findings=%+v", restartedEvidence, restartedFindings)
	}
}

func TestQ3ZeroRiskResultStillPersistsEvidence(t *testing.T) {
	ctx := context.Background()
	db := openQ3Store(t, ctx)
	ref, run, serviceAccountBasis, rbacBasis := q3PersistenceFixture(t, db)
	fs, err := evidence.New(evidence.Options{Root: filepath.Join(t.TempDir(), "evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.System{}
	svc := ResultService{Mapper: ResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: fs, Writer: db}
	outcome := Outcome{Workload: ref, ServiceAccount: clusterSAForTest("runtime", "payments", "sa-uid", "sa-rv"), ServiceAccountVersion: serviceAccountBasis, RBACVersions: rbacBasis, Complete: true, Permissions: []Permission{}, Risks: []Risk{}, Diagnostics: []string{"NO_BINDINGS"}}
	persisted, err := svc.Process(ctx, run, outcome)
	if err != nil {
		t.Fatalf("persist zero-risk result: %v", err)
	}
	findings, err := db.Repositories().Findings.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	evidenceRows, err := db.Repositories().Evidence.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 || len(evidenceRows) != 1 || !persisted.MetadataPersisted {
		t.Fatalf("zero-risk scan must retain one Evidence and no Findings: evidence=%d findings=%d", len(evidenceRows), len(findings))
	}
}

func TestQ3SQLiteFailureRollsBackMetadataAndCleansNewArtifact(t *testing.T) {
	ctx := context.Background()
	db := openQ3Store(t, ctx)
	ref, run, serviceAccountBasis, rbacBasis := q3PersistenceFixture(t, db)
	if _, err := db.DB().ExecContext(ctx, `CREATE TRIGGER fail_q3_finding BEFORE INSERT ON findings WHEN NEW.stage='Q3' BEGIN SELECT RAISE(ABORT, 'injected Q3 failure'); END`); err != nil {
		t.Fatalf("install test trigger: %v", err)
	}
	fs, err := evidence.New(evidence.Options{Root: filepath.Join(t.TempDir(), "evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.System{}
	svc := ResultService{Mapper: ResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: fs, Writer: db}
	p := Permission{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, BindingKind: "RoleBinding", Binding: "read-secrets", Role: "Role/read-secrets", Namespace: "payments"}
	outcome := Outcome{Workload: ref, ServiceAccount: clusterSAForTest("runtime", "payments", "sa-uid", "sa-rv"), ServiceAccountVersion: serviceAccountBasis, RBACVersions: rbacBasis, Permissions: []Permission{p}, Risks: risksFor(p), Complete: true}
	if _, err := svc.Process(ctx, run, outcome); !errors.Is(err, ErrPersistence) {
		t.Fatalf("Process error=%v, want persistence failure", err)
	}
	findings, err := db.Repositories().Findings.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	evidenceRows, err := db.Repositories().Evidence.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	_ = filepath.Walk(fs.Root(), func(path string, info os.FileInfo, walkErr error) error {
		if walkErr == nil && !info.IsDir() {
			files++
		}
		return nil
	})
	if len(findings) != 0 || len(evidenceRows) != 0 || files != 0 {
		t.Fatalf("failed metadata transaction left partial result: evidence=%d findings=%d files=%d", len(evidenceRows), len(findings), files)
	}
}

type failingQ3RawStore struct{}

func (failingQ3RawStore) Put(string, []byte) (string, error) {
	return "", errors.New("sensitive filesystem detail")
}
func (failingQ3RawStore) Delete(string) error { return nil }

func TestQ3EvidenceFSFailureDoesNotCreateMetadata(t *testing.T) {
	ctx := context.Background()
	db := openQ3Store(t, ctx)
	ref, run, serviceAccountBasis, rbacBasis := q3PersistenceFixture(t, db)
	clk := clock.System{}
	svc := ResultService{Mapper: ResultMapper{IDs: idgen.New(clk), Clock: clk}, Raw: failingQ3RawStore{}, Writer: db}
	outcome := Outcome{Workload: ref, ServiceAccount: clusterSAForTest("runtime", "payments", "sa-uid", "sa-rv"), ServiceAccountVersion: serviceAccountBasis, RBACVersions: rbacBasis, Complete: true, Permissions: []Permission{}, Risks: []Risk{}}
	if _, err := svc.Process(ctx, run, outcome); !errors.Is(err, ErrPersistence) {
		t.Fatalf("Process error=%v, want generic persistence failure", err)
	}
	evidenceRows, err := db.Repositories().Evidence.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := db.Repositories().Findings.ListByAnalysisRun(ctx, run.AnalysisRunID)
	if err != nil {
		t.Fatal(err)
	}
	if len(evidenceRows) != 0 || len(findings) != 0 {
		t.Fatalf("EvidenceFS failure created metadata: evidence=%d findings=%d", len(evidenceRows), len(findings))
	}
}

func openQ3Store(t *testing.T, ctx context.Context) *sqlite.Store {
	t.Helper()
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "q3.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func q3PersistenceFixture(t *testing.T, db *sqlite.Store) (domain.WorkloadRef, domain.AnalysisRun, domain.ResourceVersion, []domain.ResourceVersion) {
	t.Helper()
	ref := domain.WorkloadRef{SchemaVersion: domain.SchemaVersion, Cluster: "demo", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "workload-uid", APIVersion: "apps/v1"}
	sa := domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: "demo", Namespace: "payments", Kind: "ServiceAccount", Name: "runtime", UID: "sa-uid", APIVersion: "v1"}, UID: "sa-uid", ResourceVersion: "sa-rv"}
	rbac := domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: "demo", Namespace: "payments", Kind: "RoleBinding", Name: "read-secrets", UID: "binding-uid", APIVersion: "rbac.authorization.k8s.io/v1"}, UID: "binding-uid", ResourceVersion: "binding-rv"}
	basis := domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 4, WorkloadResourceVersion: "workload-rv", ServiceAccount: &sa, RBACResources: []domain.ResourceVersion{rbac}, CollectedAt: time.Now().UTC()}
	run := domain.AnalysisRun{SchemaVersion: domain.SchemaVersion, AnalysisRunID: "run_q3_fixture", RunType: domain.RunTypeFullAnalysis, WorkloadRef: ref, StartedAt: time.Now().UTC(), Status: domain.RunStatusRunning, RequestedBy: "TEST", StageStatuses: []domain.StageRunStatus{{Stage: domain.StageQ3, Status: domain.StageStatusRunning, Freshness: domain.FreshnessFresh}}, InputBasis: &basis, OutputRefs: []domain.ObjectRef{}}
	if err := db.Repositories().AnalysisRuns.Save(context.Background(), run); err != nil {
		t.Fatalf("save fixture run: %v", err)
	}
	return ref, run, sa, []domain.ResourceVersion{rbac}
}

func TestQ3MapperRejectsWorkloadAndBasisMismatch(t *testing.T) {
	ref := domain.WorkloadRef{Cluster: "c", Namespace: "n", Kind: "Deployment", Name: "x", UID: "uid", APIVersion: "apps/v1"}
	sa := domain.ResourceVersion{Ref: &domain.K8sResourceRef{Cluster: "c", Namespace: "n", Kind: "ServiceAccount", Name: "default", UID: "sa", APIVersion: "v1"}, UID: "sa", ResourceVersion: "sa-rv"}
	basis := domain.AnalysisBasis{WorkloadUID: "uid", WorkloadGeneration: 2, WorkloadResourceVersion: "rv", ServiceAccount: &sa}
	run := domain.AnalysisRun{AnalysisRunID: "run", WorkloadRef: ref, InputBasis: &basis}
	clk := clock.System{}
	mapper := ResultMapper{IDs: idgen.New(clk), Clock: clk}
	out := Outcome{Workload: ref, ServiceAccount: clusterSAForTest("default", "n", "sa", "sa-rv"), ServiceAccountVersion: sa, Complete: true}
	if _, err := mapper.Map(run, out); err != nil {
		t.Fatalf("valid zero-finding result rejected: %v", err)
	}
	out.Workload.UID = "recreated"
	if _, err := mapper.Map(run, out); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("UID mismatch error=%v", err)
	}
}

func clusterSAForTest(name, namespace, uid, rv string) cluster.ServiceAccountSnapshot {
	return cluster.ServiceAccountSnapshot{Name: name, Namespace: namespace, UID: uid, ResourceVersion: rv}
}

var _ storage.Q3ResultWriter = (*sqlite.Store)(nil)
