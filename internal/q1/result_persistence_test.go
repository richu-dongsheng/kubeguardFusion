package q1_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	rawEvidence "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	q1module "github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

type persistenceFixture struct {
	store   *sqlite.Store
	fs      *rawEvidence.Store
	service *q1module.ResultService
	run     domain.AnalysisRun
	outcome q1module.Outcome
	dbPath  string
	fsRoot  string
}

func newPersistenceFixture(t *testing.T, maxEvidenceBytes int64) *persistenceFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "fusion.db")
	store, err := sqlite.Open(ctx, sqlite.Options{Path: dbPath})
	if err != nil {
		t.Fatalf("open SQLite: %v", err)
	}
	fsRoot := filepath.Join(dir, "evidence")
	fs, err := rawEvidence.New(rawEvidence.Options{Root: fsRoot, MaxBytes: maxEvidenceBytes})
	if err != nil {
		_ = store.Close()
		t.Fatalf("open EvidenceFS: %v", err)
	}
	ids := idgen.New(clock.System{})
	runID, err := ids.NewID(domain.PrefixAnalysisRun)
	if err != nil {
		_ = store.Close()
		t.Fatalf("generate AnalysisRun ID: %v", err)
	}
	run, outcome := persistenceInputs(runID)
	run.AnalysisRunID = runID
	outcome.AnalysisRunID = runID
	run.StartedAt = time.Now().UTC()
	run.Status = domain.RunStatusRunning
	run.RunType = domain.RunTypeFullAnalysis
	run.RequestedBy = "TEST"
	if err := store.Repositories().AnalysisRuns.Save(ctx, run); err != nil {
		_ = store.Close()
		t.Fatalf("save AnalysisRun: %v", err)
	}
	mapper, err := q1module.NewResultMapper(ids)
	if err != nil {
		_ = store.Close()
		t.Fatalf("construct mapper: %v", err)
	}
	service, err := q1module.NewResultService(mapper, fs, store)
	if err != nil {
		_ = store.Close()
		t.Fatalf("construct result service: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return &persistenceFixture{store: store, fs: fs, service: service, run: run, outcome: outcome, dbPath: dbPath, fsRoot: fsRoot}
}

func persistenceInputs(runID string) (domain.AnalysisRun, q1module.Outcome) {
	ref := domain.WorkloadRef{Cluster: "demo", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "uid-1", APIVersion: "apps/v1"}
	basis := domain.AnalysisBasis{WorkloadUID: "uid-1", WorkloadGeneration: 2, WorkloadResourceVersion: "17", ImageDigests: []string{"sha256:1111111111111111111111111111111111111111111111111111111111111111"}}
	image := domain.ImageRef{Registry: "ghcr.io", Repository: "example/api", Digest: basis.ImageDigests[0]}
	report := &q1module.ImageScanReport{SchemaVersion: 2, ArtifactName: image.Registry + "/" + image.Repository + "@" + image.Digest,
		RepoDigests: []string{image.Registry + "/" + image.Repository + "@" + image.Digest}, ResultCount: 1, VulnerabilityTargetCount: 1, Vulnerabilities: []q1module.Vulnerability{{
			ID: "CVE-2026-1234", Severity: "HIGH", Package: "liba", InstalledVersion: "1.0", FixedVersion: "1.1",
		}}}
	run := domain.AnalysisRun{AnalysisRunID: runID, WorkloadRef: ref, InputBasis: &basis}
	outcome := q1module.Outcome{AnalysisRunID: runID, WorkloadRef: ref, Basis: basis, Status: q1module.ScanStatusCompleted,
		CompleteCoverage: true, Scanner: q1module.ScannerMetadata{Version: "0.75.0", DatabaseVersion: "2", DatabaseUpdatedAt: time.Now().UTC().Format(time.RFC3339Nano)},
		Images: []q1module.ImageAssessment{{Image: image, RuntimeConfirmed: true, ScanStatus: q1module.ImageScanCompleted,
			Signature: q1module.SignatureResult{Status: q1module.SignatureVerified, PolicyType: "PUBLIC_KEY"}, Report: report,
			Occurrences: []q1module.ImageOccurrence{{PodName: "api-0", ContainerName: "api", IdentitySource: "RUNTIME_IMAGE_ID"}}}},
		VulnerabilityCount: 1, Diagnostics: []q1module.Diagnostic{}, CompletedAt: time.Now().UTC()}
	return run, outcome
}

func TestResultServicePersistsEvidenceAndFindingAtomicallyAndRejectsDuplicates(t *testing.T) {
	f := newPersistenceFixture(t, 1<<20)
	ctx := context.Background()
	persisted, err := f.service.Process(ctx, f.run, f.outcome)
	if err != nil || !persisted.MetadataPersisted || len(persisted.Findings) != 1 {
		t.Fatalf("Process() = %+v, %v", persisted, err)
	}
	artifact, err := f.fs.Get(persisted.Evidence.RawRef)
	if err != nil || q1module.VerifyArtifact(persisted.Evidence, artifact) != nil {
		t.Fatalf("EvidenceFS artifact failed integrity check: %v", err)
	}

	if _, err := f.service.Process(ctx, f.run, f.outcome); !errors.Is(err, q1module.ErrDuplicate) {
		t.Fatalf("duplicate Process() error = %v, want ErrDuplicate", err)
	}
	evidenceRows, err := f.store.Repositories().Evidence.ListByAnalysisRun(ctx, f.run.AnalysisRunID)
	if err != nil || len(evidenceRows) != 1 {
		t.Fatalf("Evidence rows after duplicate = %d, %v", len(evidenceRows), err)
	}
	findingRows, err := f.store.Repositories().Findings.ListByAnalysisRun(ctx, f.run.AnalysisRunID)
	if err != nil || len(findingRows) != 1 || len(findingRows[0].EvidenceRefs) != 1 || findingRows[0].EvidenceRefs[0].EvidenceID != evidenceRows[0].EvidenceID {
		t.Fatalf("Finding/Evidence relation after duplicate = %+v / %+v, %v", findingRows, evidenceRows, err)
	}
}

func TestResultServicePersistsKnownAndUnknownSeverityTogetherAsPartial(t *testing.T) {
	cases := []struct {
		name            string
		vulnerabilities []q1module.Vulnerability
		wantFindings    int
	}{
		{
			name: "mixed known and unknown",
			vulnerabilities: []q1module.Vulnerability{
				{ID: "CVE-2026-1234", Severity: "HIGH", Package: "known", InstalledVersion: "1.0"},
				{ID: "CVE-2026-2345", Severity: "UNKNOWN", Package: "unrated", InstalledVersion: "2.0"},
			},
			wantFindings: 1,
		},
		{
			name: "all unknown",
			vulnerabilities: []q1module.Vulnerability{
				{ID: "CVE-2026-2345", Severity: "UNKNOWN", Package: "unrated-a", InstalledVersion: "2.0"},
				{ID: "CVE-2026-3456", Severity: "UNKNOWN", Package: "unrated-b", InstalledVersion: "3.0"},
			},
			wantFindings: 0,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			f := newPersistenceFixture(t, 1<<20)
			outcome := f.outcome
			outcome.Images = append([]q1module.ImageAssessment(nil), outcome.Images...)
			assessment := outcome.Images[0]
			report := *assessment.Report
			report.Vulnerabilities = append([]q1module.Vulnerability(nil), test.vulnerabilities...)
			assessment.Report = &report
			outcome.Images[0] = assessment
			outcome.Status = q1module.ScanStatusPartial
			outcome.CompleteCoverage = false
			outcome.VulnerabilityCount = len(test.vulnerabilities)
			outcome.UnknownSeverityCount = 0
			for _, vulnerability := range test.vulnerabilities {
				if strings.EqualFold(vulnerability.Severity, "UNKNOWN") {
					outcome.UnknownSeverityCount++
				}
			}
			outcome.Diagnostics = []q1module.Diagnostic{{Code: q1module.DiagnosticUnknownSeverity, Count: outcome.UnknownSeverityCount}}

			persisted, err := f.service.Process(context.Background(), f.run, outcome)
			if err != nil || !persisted.MetadataPersisted || persisted.CompleteCoverage || len(persisted.Findings) != test.wantFindings {
				t.Fatalf("Process() = persisted=%+v err=%v", persisted, err)
			}
			if persisted.Evidence.Attributes["coverage_complete"] != false || persisted.Evidence.Attributes["unknown_severity_count"] != outcome.UnknownSeverityCount {
				t.Fatalf("Evidence coverage/UNKNOWN count = %+v", persisted.Evidence.Attributes)
			}
			findingRows, err := f.store.Repositories().Findings.ListByAnalysisRun(context.Background(), f.run.AnalysisRunID)
			if err != nil || len(findingRows) != test.wantFindings {
				t.Fatalf("persisted Finding count = %d, want %d (err=%v)", len(findingRows), test.wantFindings, err)
			}
			for _, finding := range findingRows {
				if finding.SourceRuleID != "CVE-2026-1234" || len(finding.EvidenceRefs) != 1 || finding.EvidenceRefs[0].EvidenceID != persisted.Evidence.EvidenceID {
					t.Fatalf("known Finding was not linked to this Evidence: %+v", finding)
				}
			}
			artifact, err := f.fs.Get(persisted.Evidence.RawRef)
			if err != nil || q1module.VerifyArtifact(persisted.Evidence, artifact) != nil {
				t.Fatalf("UNKNOWN Evidence artifact integrity failed: %v", err)
			}
			for _, vulnerability := range test.vulnerabilities {
				for _, sourceValue := range []string{vulnerability.ID, vulnerability.Package, vulnerability.InstalledVersion, vulnerability.Severity} {
					if !strings.Contains(string(artifact), sourceValue) {
						t.Errorf("sanitized Evidence omitted source field %q", sourceValue)
					}
				}
			}
			for _, forbidden := range []string{"Bearer secret", "kubeconfig", "private-token-value"} {
				if strings.Contains(string(artifact), forbidden) {
					t.Errorf("Evidence contains sensitive marker %q", forbidden)
				}
			}
		})
	}
}

func TestResultServiceRollsBackSQLiteFailureAndCleansNewArtifact(t *testing.T) {
	f := newPersistenceFixture(t, 1<<20)
	if _, err := f.store.DB().Exec(`CREATE TRIGGER fail_q1_finding BEFORE INSERT ON findings BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatalf("create failure trigger: %v", err)
	}
	_, err := f.service.Process(context.Background(), f.run, f.outcome)
	if !errors.Is(err, q1module.ErrPersistence) {
		t.Fatalf("Process() error = %v, want ErrPersistence", err)
	}
	evidenceRows, queryErr := f.store.Repositories().Evidence.ListByAnalysisRun(context.Background(), f.run.AnalysisRunID)
	if queryErr != nil || len(evidenceRows) != 0 {
		t.Fatalf("SQLite rollback left Evidence rows: %d, %v", len(evidenceRows), queryErr)
	}
	findingRows, queryErr := f.store.Repositories().Findings.ListByAnalysisRun(context.Background(), f.run.AnalysisRunID)
	if queryErr != nil || len(findingRows) != 0 {
		t.Fatalf("SQLite rollback left Finding rows: %d, %v", len(findingRows), queryErr)
	}
	if got := artifactFileCount(t, f.fsRoot); got != 0 {
		t.Fatalf("SQLite failure left %d unreferenced artifact files", got)
	}
}

func TestUnknownSeverityBatchRollsBackWithKnownFindingsAtomically(t *testing.T) {
	f := newPersistenceFixture(t, 1<<20)
	if _, err := f.store.DB().Exec(`CREATE TRIGGER fail_q1_finding BEFORE INSERT ON findings BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatalf("create failure trigger: %v", err)
	}
	outcome := f.outcome
	assessment := outcome.Images[0]
	report := *assessment.Report
	report.Vulnerabilities = append(report.Vulnerabilities,
		q1module.Vulnerability{ID: "CVE-2026-2345", Severity: "UNKNOWN", Package: "unrated", InstalledVersion: "2.0"},
	)
	assessment.Report = &report
	outcome.Images = []q1module.ImageAssessment{assessment}
	outcome.Status = q1module.ScanStatusPartial
	outcome.CompleteCoverage = false
	outcome.VulnerabilityCount = 2
	outcome.UnknownSeverityCount = 1
	outcome.Diagnostics = []q1module.Diagnostic{{Code: q1module.DiagnosticUnknownSeverity, Count: 1}}
	_, err := f.service.Process(context.Background(), f.run, outcome)
	if !errors.Is(err, q1module.ErrPersistence) {
		t.Fatalf("Process() error = %v, want ErrPersistence", err)
	}
	evidenceRows, queryErr := f.store.Repositories().Evidence.ListByAnalysisRun(context.Background(), f.run.AnalysisRunID)
	if queryErr != nil || len(evidenceRows) != 0 {
		t.Fatalf("SQLite rollback left Evidence rows: %d, %v", len(evidenceRows), queryErr)
	}
	findingRows, queryErr := f.store.Repositories().Findings.ListByAnalysisRun(context.Background(), f.run.AnalysisRunID)
	if queryErr != nil || len(findingRows) != 0 {
		t.Fatalf("SQLite rollback left known Finding from mixed severity batch: %d, %v", len(findingRows), queryErr)
	}
	if got := artifactFileCount(t, f.fsRoot); got != 0 {
		t.Fatalf("SQLite failure left %d unreferenced Q1 Evidence artifacts", got)
	}
}

func TestResultServiceEvidenceFSFailureCreatesNoSQLiteMetadata(t *testing.T) {
	f := newPersistenceFixture(t, 1)
	_, err := f.service.Process(context.Background(), f.run, f.outcome)
	if err == nil {
		t.Fatal("Process() succeeded despite an EvidenceFS size limit")
	}
	evidenceRows, queryErr := f.store.Repositories().Evidence.ListByAnalysisRun(context.Background(), f.run.AnalysisRunID)
	if queryErr != nil || len(evidenceRows) != 0 {
		t.Fatalf("EvidenceFS failure created SQLite metadata: %d rows, %v", len(evidenceRows), queryErr)
	}
	if got := artifactFileCount(t, f.fsRoot); got != 0 {
		t.Fatalf("EvidenceFS size failure left %d files", got)
	}
}

func TestPersistedQ1RelationsSurviveSQLiteReopen(t *testing.T) {
	f := newPersistenceFixture(t, 1<<20)
	ctx := context.Background()
	persisted, err := f.service.Process(ctx, f.run, f.outcome)
	if err != nil {
		t.Fatalf("Process(): %v", err)
	}
	if err := f.store.Close(); err != nil {
		t.Fatalf("close SQLite: %v", err)
	}
	store, err := sqlite.Open(ctx, sqlite.Options{Path: f.dbPath})
	if err != nil {
		t.Fatalf("reopen SQLite: %v", err)
	}
	defer func() { _ = store.Close() }()
	evidenceRows, err := store.Repositories().Evidence.ListByAnalysisRun(ctx, f.run.AnalysisRunID)
	if err != nil || len(evidenceRows) != 1 || evidenceRows[0].EvidenceID != persisted.Evidence.EvidenceID {
		t.Fatalf("Evidence after restart = %+v, %v", evidenceRows, err)
	}
	findingRows, err := store.Repositories().Findings.ListByAnalysisRun(ctx, f.run.AnalysisRunID)
	if err != nil || len(findingRows) != 1 || findingRows[0].EvidenceRefs[0].EvidenceID != evidenceRows[0].EvidenceID {
		t.Fatalf("Finding relation after restart = %+v, %v", findingRows, err)
	}
	artifact, err := f.fs.Get(evidenceRows[0].RawRef)
	if err != nil || q1module.VerifyArtifact(evidenceRows[0], artifact) != nil {
		t.Fatalf("EvidenceFS artifact after restart failed integrity check: %v", err)
	}
}

func artifactFileCount(t *testing.T, root string) int {
	t.Helper()
	count := 0
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if !entry.IsDir() {
			count++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk EvidenceFS root: %v", err)
	}
	return count
}
