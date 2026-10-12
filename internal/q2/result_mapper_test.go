package q2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	rawEvidence "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
	corev1 "k8s.io/api/core/v1"
)

var q2TestNow = time.Date(2026, 10, 11, 2, 0, 0, 123000000, time.UTC)

func TestResultServiceCompletedZeroAndMultipleFindings(t *testing.T) {
	t.Run("completed zero findings persists evidence only", func(t *testing.T) {
		h := newQ2PersistenceHarness(t, 1<<20)
		result := scannerResult(kubeguard.StatusCompleted)
		persisted, err := h.service.Process(context.Background(), h.run, h.outcome(result))
		if err != nil {
			t.Fatalf("Process() error = %v", err)
		}
		if !persisted.MetadataPersisted || !persisted.CompleteCoverage || persisted.ScannerStatus != kubeguard.StatusCompleted {
			t.Fatalf("unexpected result status: %#v", persisted)
		}
		if len(persisted.Findings) != 0 || len(listQ2Findings(t, h.store, h.run.AnalysisRunID)) != 0 {
			t.Fatalf("zero-Finding scan created canonical Findings: %#v", persisted.Findings)
		}
		assertPersistedEvidence(t, h, persisted.Evidence)
	})

	t.Run("completed multiple findings preserve source fields and evidence links", func(t *testing.T) {
		h := newQ2PersistenceHarness(t, 1<<20)
		result := scannerResult(kubeguard.StatusCompleted)
		path := "spec.template.spec.securityContext.runAsNonRoot"
		result = withFindings(result,
			testKGLFinding("KGL-SEC-010", "HIGH", path, "app", "container", 0),
			testKGLFinding("KGL-SEC-010", "MEDIUM", path, "sidecar", "container", 1),
		)
		persisted, err := h.service.Process(context.Background(), h.run, h.outcome(result))
		if err != nil {
			t.Fatalf("Process() error = %v", err)
		}
		if !persisted.CompleteCoverage || len(persisted.Findings) != 2 {
			t.Fatalf("unexpected mapped result: %#v", persisted)
		}
		for i, finding := range persisted.Findings {
			if finding.SourceRuleID != "KGL-SEC-010" || finding.AnalysisRunID != h.run.AnalysisRunID ||
				finding.SubjectRef.Workload.UID != h.run.InputBasis.WorkloadUID ||
				finding.EvidenceRefs[0].EvidenceID != persisted.Evidence.EvidenceID {
				t.Fatalf("finding %d lost rule/run/workload/evidence identity: %#v", i, finding)
			}
			container, ok := finding.Attributes["source_container"].(*kubeguard.ContainerLocator)
			if !ok || container.Name == nil {
				t.Fatalf("finding %d lost source container locator: %#v", i, finding.Attributes["source_container"])
			}
		}
		if persisted.Findings[0].CanonicalKey == persisted.Findings[1].CanonicalKey {
			t.Fatal("same Pod-level YAML path collapsed distinct containers into one canonical identity")
		}
		if len(listQ2Findings(t, h.store, h.run.AnalysisRunID)) != 2 {
			t.Fatal("expected both container Findings to persist")
		}
	})
}

func TestResultServicePartialAndFailedSemantics(t *testing.T) {
	t.Run("partial with findings remains partial", func(t *testing.T) {
		h := newQ2PersistenceHarness(t, 1<<20)
		result := withFindings(scannerResult(kubeguard.StatusPartial), testKGLFinding(
			"KGL-SEC-001", "HIGH", "spec.template.spec.containers[0].securityContext.privileged", "app", "container", 0,
		))
		persisted, err := h.service.Process(context.Background(), h.run, h.outcome(result))
		if err != nil {
			t.Fatalf("Process() error = %v", err)
		}
		if persisted.ScannerStatus != kubeguard.StatusPartial || persisted.CompleteCoverage || len(persisted.Findings) != 1 {
			t.Fatalf("partial result was misrepresented: %#v", persisted)
		}
		artifact := readArtifact(t, h.raw, persisted.Evidence)
		if !strings.Contains(string(artifact), "UNSUPPORTED_KIND") || !strings.Contains(string(artifact), "PARTIAL_COVERAGE") {
			t.Fatalf("partial coverage diagnostics were not preserved: %s", artifact)
		}
	})

	t.Run("partial with zero findings is not complete", func(t *testing.T) {
		h := newQ2PersistenceHarness(t, 1<<20)
		persisted, err := h.service.Process(context.Background(), h.run, h.outcome(scannerResult(kubeguard.StatusPartial)))
		if err != nil {
			t.Fatalf("Process() error = %v", err)
		}
		if persisted.ScannerStatus != kubeguard.StatusPartial || persisted.CompleteCoverage || len(persisted.Findings) != 0 {
			t.Fatalf("partial empty result was misrepresented: %#v", persisted)
		}
	})

	t.Run("structured KGL failed diagnostics persist without Findings", func(t *testing.T) {
		h := newQ2PersistenceHarness(t, 1<<20)
		outcome := h.outcome(failedScannerResult())
		outcome.Failure = &ScanFailure{Stage: FailureStageScannerResult, Code: "SCANNER_REPORTED_FAILED"}
		persisted, err := h.service.Process(context.Background(), h.run, outcome)
		if !errors.Is(err, ErrScannerReportedFailed) {
			t.Fatalf("Process() error = %v, want ErrScannerReportedFailed", err)
		}
		if persisted.ScannerStatus != kubeguard.StatusFailed || persisted.CompleteCoverage || !persisted.MetadataPersisted || len(persisted.Findings) != 0 {
			t.Fatalf("KGL FAILED was overwritten or treated as complete: %#v", persisted)
		}
		artifact := readArtifact(t, h.raw, persisted.Evidence)
		if !strings.Contains(string(artifact), "INPUT_INVALID") || !strings.Contains(string(artifact), "SCANNER_REPORTED_FAILED") {
			t.Fatalf("KGL and live scan failure diagnostics were not preserved: %s", artifact)
		}
	})
}

func TestUnknownSeverityFailsWholeBatchButPersistsDiagnosticEvidence(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		name := "unknown-only"
		if mixed {
			name = "known-and-unknown-mixed"
		}
		t.Run(name, func(t *testing.T) {
			h := newQ2PersistenceHarness(t, 1<<20)
			findings := []kubeguard.Finding{}
			if mixed {
				findings = append(findings, testKGLFinding("KGL-SEC-001", "HIGH", "spec.hostNetwork", "app", "container", 0))
			}
			findings = append(findings, testKGLFinding("KGL-SEC-999", "UNKNOWN", "spec.securityContext.runAsUser", "app", "container", 0))
			outcome := h.outcome(withFindings(scannerResult(kubeguard.StatusCompleted), findings...))
			persisted, err := h.service.Process(context.Background(), h.run, outcome)
			if !errors.Is(err, ErrUnknownSeverity) {
				t.Fatalf("Process() error = %v, want ErrUnknownSeverity", err)
			}
			if persisted.ScannerStatus != kubeguard.StatusCompleted || persisted.CompleteCoverage || !persisted.MetadataPersisted || len(persisted.Findings) != 0 {
				t.Fatalf("UNKNOWN mapping failure changed scanner status or kept part of the batch: %#v", persisted)
			}
			if len(persisted.MapperDiagnostics) != 1 || persisted.MapperDiagnostics[0].Code != q2UnknownSeverityCode {
				t.Fatalf("mapper diagnostic missing: %#v", persisted.MapperDiagnostics)
			}
			if got := listQ2Findings(t, h.store, h.run.AnalysisRunID); len(got) != 0 {
				t.Fatalf("partially normalized Findings were persisted: %#v", got)
			}
			artifact := readArtifact(t, h.raw, persisted.Evidence)
			if !strings.Contains(string(artifact), `"status":"COMPLETED"`) || !strings.Contains(string(artifact), q2UnknownSeverityCode) ||
				!strings.Contains(string(artifact), `"severity":"UNKNOWN"`) {
				t.Fatalf("scanner status/source severity/mapper diagnostic not jointly preserved: %s", artifact)
			}
		})
	}
}

func TestResultMapperRejectsBasisAndFindingIdentityMismatches(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*domain.AnalysisRun, *LiveScanOutcome)
	}{
		{name: "UID mismatch", mutate: func(_ *domain.AnalysisRun, o *LiveScanOutcome) { o.Source.UID = "recreated-uid" }},
		{name: "generation mismatch", mutate: func(r *domain.AnalysisRun, _ *LiveScanOutcome) { r.InputBasis.WorkloadGeneration++ }},
		{name: "resource version mismatch", mutate: func(_ *domain.AnalysisRun, o *LiveScanOutcome) { o.Source.ResourceVersion = "new-rv" }},
		{name: "unrelated resource finding", mutate: func(_ *domain.AnalysisRun, o *LiveScanOutcome) {
			name := "other"
			o.Result.Findings[0].Resource.Name = &name
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := newQ2PersistenceHarness(t, 1<<20)
			result := withFindings(scannerResult(kubeguard.StatusCompleted), testKGLFinding(
				"KGL-SEC-001", "HIGH", "spec.hostNetwork", "app", "container", 0,
			))
			outcome := h.outcome(result)
			test.mutate(&h.run, &outcome)
			_, err := h.service.Process(context.Background(), h.run, outcome)
			if !errors.Is(err, ErrInvalidScanOutcome) {
				t.Fatalf("Process() error = %v, want ErrInvalidScanOutcome", err)
			}
			if len(listQ2Evidence(t, h.store, h.run.AnalysisRunID)) != 0 || len(listQ2Findings(t, h.store, h.run.AnalysisRunID)) != 0 {
				t.Fatal("identity mismatch wrote Evidence or Findings")
			}
		})
	}
}

func TestResultEvidenceIsMinimizedAndIntegrityChecked(t *testing.T) {
	h := newQ2PersistenceHarness(t, 1<<20)
	h.run.WorkloadRef.Labels = map[string]string{"opaque": "SECRET_LABEL_VALUE"}
	deployment := validDeployment()
	deployment.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "API_TOKEN", Value: "PLAINTEXT_TOKEN_MUST_NOT_PERSIST"}}
	deployment.Annotations = map[string]string{"sensitive": "ANNOTATION_MUST_NOT_PERSIST"}
	manifest, err := NewManifestNormalizer().Normalize(DeploymentInput{Ref: h.run.WorkloadRef, Deployment: deployment})
	if err != nil {
		t.Fatalf("Normalize() error = %v", err)
	}
	outcome := h.outcome(scannerResult(kubeguard.StatusCompleted))
	outcome.Source = &manifest.Source
	persisted, err := h.service.Process(context.Background(), h.run, outcome)
	if err != nil {
		t.Fatalf("Process() error = %v", err)
	}
	artifact := readArtifact(t, h.raw, persisted.Evidence)
	for _, forbidden := range []string{"PLAINTEXT_TOKEN_MUST_NOT_PERSIST", "ANNOTATION_MUST_NOT_PERSIST", "SECRET_LABEL_VALUE", "API_TOKEN", "envFrom", "managedFields", "kubeconfig"} {
		if strings.Contains(string(artifact), forbidden) {
			t.Errorf("artifact contains forbidden value/field %q", forbidden)
		}
	}
	if manifestContains := strings.Contains(string(manifest.YAML), "PLAINTEXT_TOKEN_MUST_NOT_PERSIST"); manifestContains {
		t.Fatal("normalizer test input leaked the environment variable into its scanner manifest")
	}
	if err := VerifyEvidenceArtifact(persisted.Evidence, artifact); err != nil {
		t.Fatalf("VerifyEvidenceArtifact() error = %v", err)
	}
	artifact[0] ^= 1
	if err := VerifyEvidenceArtifact(persisted.Evidence, artifact); !errors.Is(err, ErrArtifactIntegrity) {
		t.Fatalf("tampered artifact verification error = %v", err)
	}
}

func TestQ2ResultPersistenceConflictAndRestartRoundTrip(t *testing.T) {
	h := newQ2PersistenceHarness(t, 1<<20)
	result := withFindings(scannerResult(kubeguard.StatusCompleted), testKGLFinding(
		"KGL-SEC-001", "HIGH", "spec.hostNetwork", "app", "container", 0,
	))
	first, err := h.service.Process(context.Background(), h.run, h.outcome(result))
	if err != nil {
		t.Fatalf("first Process() error = %v", err)
	}
	if _, err := h.service.Process(context.Background(), h.run, h.outcome(result)); !errors.Is(err, ErrDuplicateQ2Result) {
		t.Fatalf("duplicate Process() error = %v, want ErrDuplicateQ2Result", err)
	}
	if len(listQ2Evidence(t, h.store, h.run.AnalysisRunID)) != 1 || len(listQ2Findings(t, h.store, h.run.AnalysisRunID)) != 1 {
		t.Fatal("duplicate call created duplicate metadata")
	}

	dbPath := h.store.Path()
	if err := h.store.Close(); err != nil {
		t.Fatalf("close first store: %v", err)
	}
	reopened, err := sqlite.Open(context.Background(), sqlite.Options{Path: dbPath})
	if err != nil {
		t.Fatalf("reopen SQLite: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	evidenceRows, err := reopened.Repositories().Evidence.ListByAnalysisRun(context.Background(), h.run.AnalysisRunID)
	if err != nil {
		t.Fatalf("read Evidence after restart: %v", err)
	}
	findingRows, err := reopened.Repositories().Findings.ListByAnalysisRun(context.Background(), h.run.AnalysisRunID)
	if err != nil {
		t.Fatalf("read Findings after restart: %v", err)
	}
	if len(evidenceRows) != 1 || len(findingRows) != 1 || findingRows[0].EvidenceRefs[0].EvidenceID != evidenceRows[0].EvidenceID {
		t.Fatalf("persisted relation changed after restart: evidence=%#v findings=%#v", evidenceRows, findingRows)
	}
	artifact := readArtifact(t, h.raw, evidenceRows[0])
	if err := VerifyEvidenceArtifact(evidenceRows[0], artifact); err != nil {
		t.Fatalf("restart artifact integrity check: %v", err)
	}
	run, err := reopened.Repositories().AnalysisRuns.GetByID(context.Background(), h.run.AnalysisRunID)
	if err != nil {
		t.Fatalf("read AnalysisRun after persistence: %v", err)
	}
	if run.Status != domain.RunStatusRunning {
		t.Fatalf("Q2 result persistence changed AnalysisRun status to %q", run.Status)
	}
	if !first.MetadataPersisted {
		t.Fatal("first transaction was not reported persisted")
	}
}

func TestQ2ResultFailurePathsLeaveNoPartialMetadata(t *testing.T) {
	t.Run("unknown AnalysisRun identity cannot bind Evidence", func(t *testing.T) {
		h := newQ2PersistenceHarness(t, 1<<20)
		run := h.run
		run.AnalysisRunID = "run_01J8ZN00000000000000000999"
		persisted, err := h.service.Process(context.Background(), run, h.outcome(scannerResult(kubeguard.StatusCompleted)))
		if !errors.Is(err, ErrMetadataWrite) || persisted.MetadataPersisted {
			t.Fatalf("Process() result=%#v error=%v, want persisted-run binding failure", persisted, err)
		}
		if len(listQ2Evidence(t, h.store, run.AnalysisRunID)) != 0 || len(listQ2Findings(t, h.store, run.AnalysisRunID)) != 0 {
			t.Fatal("Evidence or Findings were associated with a missing AnalysisRun")
		}
		if countFiles(t, h.raw.Root()) != 0 {
			t.Fatal("failed AnalysisRun binding left an unreferenced EvidenceFS artifact")
		}
	})

	t.Run("SQLite finding insert failure rolls back batch and removes own artifact", func(t *testing.T) {
		h := newQ2PersistenceHarness(t, 1<<20)
		trigger := fmt.Sprintf(`CREATE TRIGGER fail_q2_finding BEFORE INSERT ON findings
			WHEN NEW.analysis_run_id = '%s'
			BEGIN SELECT RAISE(ABORT, 'test transaction failure'); END`, h.run.AnalysisRunID)
		if _, err := h.store.DB().Exec(trigger); err != nil {
			t.Fatalf("create failure trigger: %v", err)
		}
		result := withFindings(scannerResult(kubeguard.StatusCompleted), testKGLFinding(
			"KGL-SEC-001", "HIGH", "spec.hostNetwork", "app", "container", 0,
		))
		persisted, err := h.service.Process(context.Background(), h.run, h.outcome(result))
		if !errors.Is(err, ErrMetadataWrite) || persisted.MetadataPersisted {
			t.Fatalf("Process() result=%#v error=%v, want metadata rollback", persisted, err)
		}
		if len(listQ2Evidence(t, h.store, h.run.AnalysisRunID)) != 0 || len(listQ2Findings(t, h.store, h.run.AnalysisRunID)) != 0 {
			t.Fatal("SQLite transaction left partial Evidence/Finding rows")
		}
		if countFiles(t, h.raw.Root()) != 0 {
			t.Fatal("failed metadata transaction left its unreferenced artifact")
		}
	})

	t.Run("EvidenceFS size failure writes no metadata", func(t *testing.T) {
		h := newQ2PersistenceHarness(t, 1)
		persisted, err := h.service.Process(context.Background(), h.run, h.outcome(scannerResult(kubeguard.StatusCompleted)))
		if !errors.Is(err, ErrEvidenceWrite) || persisted.MetadataPersisted {
			t.Fatalf("Process() result=%#v error=%v, want evidence write failure", persisted, err)
		}
		if len(listQ2Evidence(t, h.store, h.run.AnalysisRunID)) != 0 || len(listQ2Findings(t, h.store, h.run.AnalysisRunID)) != 0 {
			t.Fatal("EvidenceFS failure created SQLite metadata")
		}
	})
}

type q2PersistenceHarness struct {
	service *ResultService
	store   *sqlite.Store
	raw     *rawEvidence.Store
	run     domain.AnalysisRun
}

func newQ2PersistenceHarness(t *testing.T, evidenceMaxBytes int64) *q2PersistenceHarness {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "q2.db")
	store, err := sqlite.Open(context.Background(), sqlite.Options{Path: dbPath})
	if err != nil {
		t.Fatalf("open SQLite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	root := filepath.Join(t.TempDir(), "evidence")
	fs, err := rawEvidence.New(rawEvidence.Options{Root: root, MaxBytes: evidenceMaxBytes})
	if err != nil {
		t.Fatalf("open EvidenceFS: %v", err)
	}
	fixedClock := clock.Fixed{T: q2TestNow}
	ids := idgen.New(fixedClock)
	mapper, err := NewResultMapper(ids, fixedClock)
	if err != nil {
		t.Fatalf("NewResultMapper(): %v", err)
	}
	service, err := NewResultService(mapper, fs, store)
	if err != nil {
		t.Fatalf("NewResultService(): %v", err)
	}
	deployment := validDeployment()
	ref := requestFor(deployment).Ref
	ref.Labels = map[string]string{"opaque": "SECRET_LABEL_VALUE"}
	basis := requestFor(deployment).Basis
	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion,
		AnalysisRunID: "run_01J8ZN00000000000000000001",
		RunType:       domain.RunTypeFullAnalysis,
		WorkloadRef:   ref,
		StartedAt:     q2TestNow.Add(-time.Minute),
		Status:        domain.RunStatusRunning,
		RequestedBy:   "TEST",
		InputBasis:    &basis,
		OutputRefs:    []domain.ObjectRef{},
	}
	if err := store.Repositories().AnalysisRuns.Save(context.Background(), run); err != nil {
		t.Fatalf("save AnalysisRun: %v", err)
	}
	return &q2PersistenceHarness{service: service, store: store, raw: fs, run: run}
}

func (h *q2PersistenceHarness) outcome(result kubeguard.Result) LiveScanOutcome {
	ref := h.run.WorkloadRef
	return LiveScanOutcome{
		Result: &result,
		Source: &SourceMetadata{
			Ref: ref, UID: h.run.InputBasis.WorkloadUID,
			Generation:      h.run.InputBasis.WorkloadGeneration,
			ResourceVersion: h.run.InputBasis.WorkloadResourceVersion,
		},
	}
}

func testKGLFinding(ruleID, severity, path, containerName, containerType string, index int64) kubeguard.Finding {
	kind, namespace, name := "Deployment", "payment", "api"
	containerIndex := index
	container := &kubeguard.ContainerLocator{Name: &containerName, Type: &containerType, Index: &containerIndex}
	return kubeguard.Finding{
		RuleID: ruleID, Severity: severity, Category: "Workload",
		Message: "security property is enabled", Reason: "the live Deployment requests a risky property",
		Suggestion: "review the pod security context", Resource: kubeguard.ResourceIdentity{Kind: &kind, Namespace: &namespace, Name: &name},
		Path: &path, Container: container, AutoFixable: boolPointer(true),
	}
}

func withFindings(result kubeguard.Result, findings ...kubeguard.Finding) kubeguard.Result {
	result.Findings = append([]kubeguard.Finding{}, findings...)
	result.FindingCounts = kubeguard.FindingCounts{Total: int64(len(findings))}
	for _, finding := range findings {
		switch finding.Severity {
		case "CRITICAL":
			result.FindingCounts.Critical++
		case "HIGH":
			result.FindingCounts.High++
		case "MEDIUM":
			result.FindingCounts.Medium++
		case "LOW":
			result.FindingCounts.Low++
		case "UNKNOWN":
			result.FindingCounts.Unknown++
		}
	}
	return result
}

func listQ2Evidence(t *testing.T, store *sqlite.Store, runID string) []domain.Evidence {
	t.Helper()
	rows, err := store.Repositories().Evidence.ListByAnalysisRun(context.Background(), runID)
	if err != nil {
		t.Fatalf("ListByAnalysisRun Evidence: %v", err)
	}
	return rows
}

func listQ2Findings(t *testing.T, store *sqlite.Store, runID string) []domain.Finding {
	t.Helper()
	rows, err := store.Repositories().Findings.ListByAnalysisRun(context.Background(), runID)
	if err != nil {
		t.Fatalf("ListByAnalysisRun Findings: %v", err)
	}
	return rows
}

func assertPersistedEvidence(t *testing.T, h *q2PersistenceHarness, evidence domain.Evidence) {
	t.Helper()
	if evidence.AnalysisRunID != h.run.AnalysisRunID || evidence.Source != "KUBEGUARD" ||
		evidence.SubjectRef.Workload == nil || evidence.SubjectRef.Workload.UID != h.run.InputBasis.WorkloadUID ||
		evidence.RawRef == "" || evidence.Attributes["scanner_schema_version"] != kubeguard.ContractSchemaVersion ||
		evidence.Attributes["scanner_version"] != kubeguard.ScannerVersion {
		t.Fatalf("Evidence lost source/version/run/workload metadata: %#v", evidence)
	}
	rows := listQ2Evidence(t, h.store, h.run.AnalysisRunID)
	if len(rows) != 1 || rows[0].EvidenceID != evidence.EvidenceID {
		t.Fatalf("expected one persisted Evidence row, got %#v", rows)
	}
	_ = readArtifact(t, h.raw, evidence)
}

func readArtifact(t *testing.T, fs *rawEvidence.Store, evidence domain.Evidence) []byte {
	t.Helper()
	artifact, err := fs.Get(evidence.RawRef)
	if err != nil {
		t.Fatalf("EvidenceFS.Get(%q) error = %v", evidence.RawRef, err)
	}
	if err := VerifyEvidenceArtifact(evidence, artifact); err != nil {
		t.Fatalf("VerifyEvidenceArtifact() error = %v", err)
	}
	return artifact
}

func countFiles(t *testing.T, root string) int {
	t.Helper()
	count := 0
	if err := filepath.WalkDir(root, func(_ string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			count++
		}
		return nil
	}); err != nil {
		t.Fatalf("walk EvidenceFS root: %v", err)
	}
	return count
}

func TestResultMapperArtifactWhitelistAndFindingAutoFixMetadata(t *testing.T) {
	h := newQ2PersistenceHarness(t, 1<<20)
	result := withFindings(scannerResult(kubeguard.StatusCompleted), testKGLFinding(
		"KGL-SEC-001", "CRITICAL", "spec.template.spec.containers[0].securityContext.privileged", "app", "container", 0,
	))
	mapped, err := h.service.mapper.Map(h.run, h.outcome(result))
	if err != nil {
		t.Fatalf("Map() error = %v", err)
	}
	if len(mapped.Findings) != 1 || mapped.Findings[0].Severity != domain.RiskLevelCritical || mapped.Findings[0].Fixable {
		t.Fatalf("CRITICAL mapping or fixability policy incorrect: %#v", mapped.Findings)
	}
	if got := mapped.Findings[0].Attributes["source_auto_fixable"].(*bool); got == nil || !*got {
		t.Fatalf("KGL auto_fixable provenance was not retained: %#v", mapped.Findings[0].Attributes)
	}
	var artifact map[string]any
	if err := json.Unmarshal(mapped.Artifact, &artifact); err != nil {
		t.Fatalf("unmarshal sanitized artifact: %v", err)
	}
	if _, exists := artifact["score"]; exists {
		t.Fatal("KGL custom score entered the evidence artifact")
	}
}
