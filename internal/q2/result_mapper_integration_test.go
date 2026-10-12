package q2

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	rawEvidence "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

// This contract test crosses the real Go Adapter and the pinned Python scanner.
// It uses only fake Deployment objects and temporary SQLite/EvidenceFS paths;
// it never loads kubeconfig or contacts a Kubernetes API.
func TestResultServiceWithRealKubeGuardContract(t *testing.T) {
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate repository root")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(testFile), "../.."))
	python, reason := integrationPython(repoRoot)
	if reason != "" {
		t.Skip("real Q2 result mapping test skipped: " + reason)
	}
	if reason = scannerReady(python); reason != "" {
		t.Skip("real Q2 result mapping test skipped: " + reason)
	}

	allowedRoot := t.TempDir()
	adapter, err := kubeguard.New(kubeguard.Config{
		PythonExecutable: python,
		EngineDir:        filepath.Join(repoRoot, "engines", "kubeguard-lite"),
		AllowedRoot:      allowedRoot,
		Timeout:          30 * time.Second,
	})
	if err != nil {
		t.Fatalf("construct KubeGuard Adapter: %v", err)
	}
	store, err := sqlite.Open(context.Background(), sqlite.Options{Path: filepath.Join(t.TempDir(), "q2.db")})
	if err != nil {
		t.Fatalf("open SQLite: %v", err)
	}
	defer func() { _ = store.Close() }()
	fs, err := rawEvidence.New(rawEvidence.Options{Root: filepath.Join(t.TempDir(), "evidence"), MaxBytes: 8 << 20})
	if err != nil {
		t.Fatalf("open EvidenceFS: %v", err)
	}
	platformClock := clock.System{}
	mapper, err := NewResultMapper(idgen.New(platformClock), platformClock)
	if err != nil {
		t.Fatalf("construct result mapper: %v", err)
	}
	service, err := NewResultService(mapper, fs, store)
	if err != nil {
		t.Fatalf("construct result service: %v", err)
	}

	for index, test := range []struct {
		name           string
		risky          bool
		wantAnyFinding bool
	}{
		{name: "real safe Deployment"},
		{name: "real privileged and hostNetwork Deployment", risky: true, wantAnyFinding: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			deployment := integrationDeployment(test.risky)
			request := requestFor(deployment)
			runID := "run_01J8ZN0000000000000000000" + string(rune('1'+index))
			basis := request.Basis
			run := domain.AnalysisRun{
				SchemaVersion: domain.SchemaVersion,
				AnalysisRunID: runID,
				RunType:       domain.RunTypeFullAnalysis,
				WorkloadRef:   request.Ref,
				StartedAt:     platformClock.Now(),
				Status:        domain.RunStatusRunning,
				RequestedBy:   "TEST",
				InputBasis:    &basis,
				OutputRefs:    []domain.ObjectRef{},
			}
			if err := store.Repositories().AnalysisRuns.Save(context.Background(), run); err != nil {
				t.Fatalf("save AnalysisRun: %v", err)
			}
			reader := &liveReaderFake{clusterName: "demo", deployment: deployment}
			liveScanner, err := NewLiveScanService(reader, NewManifestNormalizer(), adapter, allowedRoot)
			if err != nil {
				t.Fatalf("construct live scanner: %v", err)
			}
			outcome := liveScanner.Scan(context.Background(), request)
			if outcome.Failure != nil || outcome.Result == nil {
				t.Fatalf("real LiveScanOutcome failed: %#v", outcome.Failure)
			}
			if outcome.Result.SchemaVersion != kubeguard.ContractSchemaVersion || outcome.Result.ScannerVersion != kubeguard.ScannerVersion ||
				outcome.Result.Status != kubeguard.StatusCompleted {
				t.Fatalf("unexpected real scanner contract: schema=%s scanner=%s status=%s",
					outcome.Result.SchemaVersion, outcome.Result.ScannerVersion, outcome.Result.Status)
			}
			persisted, err := service.Process(context.Background(), run, outcome)
			if err != nil {
				t.Fatalf("persist real KGL result: %v", err)
			}
			if !persisted.MetadataPersisted || persisted.ScannerStatus != kubeguard.StatusCompleted ||
				!persisted.CompleteCoverage || (test.wantAnyFinding && len(persisted.Findings) == 0) ||
				(!test.wantAnyFinding && len(persisted.Findings) != 0) {
				t.Fatalf("real result was not mapped as expected: status=%s complete=%v findings=%d",
					persisted.ScannerStatus, persisted.CompleteCoverage, len(persisted.Findings))
			}
			var artifact struct {
				Scanner struct {
					SchemaVersion string           `json:"schema_version"`
					Version       string           `json:"version"`
					Status        kubeguard.Status `json:"status"`
				} `json:"scanner"`
				Findings []json.RawMessage `json:"findings"`
			}
			payload, err := fs.Get(persisted.Evidence.RawRef)
			if err != nil {
				t.Fatalf("read real KGL artifact: %v", err)
			}
			if err := VerifyEvidenceArtifact(persisted.Evidence, payload); err != nil {
				t.Fatalf("verify real KGL artifact: %v", err)
			}
			if err := json.Unmarshal(payload, &artifact); err != nil {
				t.Fatalf("decode sanitized KGL artifact: %v", err)
			}
			if artifact.Scanner.SchemaVersion != kubeguard.ContractSchemaVersion || artifact.Scanner.Version != kubeguard.ScannerVersion ||
				artifact.Scanner.Status != kubeguard.StatusCompleted || len(artifact.Findings) != len(outcome.Result.Findings) {
				t.Fatalf("sanitized artifact does not match actual scanner output: %#v", artifact)
			}
		})
	}

	t.Run("real PARTIAL with Finding remains incomplete", func(t *testing.T) {
		deployment := integrationDeployment(false)
		request := requestFor(deployment)
		basis := request.Basis
		run := domain.AnalysisRun{
			SchemaVersion: domain.SchemaVersion,
			AnalysisRunID: "run_01J8ZN00000000000000000003",
			RunType:       domain.RunTypeFullAnalysis,
			WorkloadRef:   request.Ref,
			StartedAt:     platformClock.Now(),
			Status:        domain.RunStatusRunning,
			RequestedBy:   "TEST",
			InputBasis:    &basis,
			OutputRefs:    []domain.ObjectRef{},
		}
		if err := store.Repositories().AnalysisRuns.Save(context.Background(), run); err != nil {
			t.Fatalf("save AnalysisRun: %v", err)
		}
		input := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: q2-integration
  namespace: test
spec:
  selector:
    matchLabels:
      app: q2-integration
  template:
    metadata:
      labels:
        app: q2-integration
    spec:
      containers:
        - name: app
          image: nginx:1.27
          securityContext:
            privileged: true
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: unsupported-agent
  namespace: test
spec: {}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: test
data:
  mode: safe
`
		target := filepath.Join(allowedRoot, "partial-deployment.yaml")
		if err := os.WriteFile(target, []byte(input), 0o600); err != nil {
			t.Fatalf("write temporary scanner input: %v", err)
		}
		result, scanErr := adapter.Scan(context.Background(), target)
		if scanErr != nil || result.Status != kubeguard.StatusPartial || len(result.Findings) == 0 {
			t.Fatalf("real KGL result status=%s findings=%d error=%v", result.Status, len(result.Findings), scanErr)
		}
		source := SourceMetadata{Ref: request.Ref, UID: basis.WorkloadUID, Generation: basis.WorkloadGeneration, ResourceVersion: basis.WorkloadResourceVersion}
		persisted, err := service.Process(context.Background(), run, LiveScanOutcome{Result: &result, Source: &source})
		if err != nil {
			t.Fatalf("persist real PARTIAL KGL result: %v", err)
		}
		if persisted.ScannerStatus != kubeguard.StatusPartial || persisted.CompleteCoverage || !persisted.MetadataPersisted || len(persisted.Findings) == 0 {
			t.Fatalf("real PARTIAL result was treated as complete or lost Findings: %#v", persisted)
		}
	})

	t.Run("real structured FAILED persists without echoing invalid input", func(t *testing.T) {
		deployment := integrationDeployment(false)
		request := requestFor(deployment)
		basis := request.Basis
		run := domain.AnalysisRun{
			SchemaVersion: domain.SchemaVersion,
			AnalysisRunID: "run_01J8ZN00000000000000000004",
			RunType:       domain.RunTypeFullAnalysis,
			WorkloadRef:   request.Ref,
			StartedAt:     platformClock.Now(),
			Status:        domain.RunStatusRunning,
			RequestedBy:   "TEST",
			InputBasis:    &basis,
			OutputRefs:    []domain.ObjectRef{},
		}
		if err := store.Repositories().AnalysisRuns.Save(context.Background(), run); err != nil {
			t.Fatalf("save AnalysisRun: %v", err)
		}
		fixture := filepath.Join(repoRoot, "engines", "kubeguard-lite", "tests", "fixtures", "json-contract", "invalid.yaml")
		invalidInput, err := os.ReadFile(fixture)
		if err != nil {
			t.Fatalf("read pinned invalid-input fixture: %v", err)
		}
		target := filepath.Join(allowedRoot, "invalid-input.yaml")
		if err := os.WriteFile(target, invalidInput, 0o600); err != nil {
			t.Fatalf("write temporary scanner input: %v", err)
		}
		result, scanErr := adapter.Scan(context.Background(), target)
		if result.Status != kubeguard.StatusFailed || !errors.Is(scanErr, kubeguard.ErrScannerFailed) || len(result.Diagnostics) == 0 {
			t.Fatalf("real KGL failed result status=%s diagnostics=%d error=%v", result.Status, len(result.Diagnostics), scanErr)
		}
		source := SourceMetadata{Ref: request.Ref, UID: basis.WorkloadUID, Generation: basis.WorkloadGeneration, ResourceVersion: basis.WorkloadResourceVersion}
		outcome := LiveScanOutcome{
			Result:  &result,
			Source:  &source,
			Failure: &ScanFailure{Stage: FailureStageScannerResult, Code: "SCANNER_REPORTED_FAILED"},
		}
		persisted, err := service.Process(context.Background(), run, outcome)
		if !errors.Is(err, ErrScannerReportedFailed) || persisted.ScannerStatus != kubeguard.StatusFailed ||
			persisted.CompleteCoverage || !persisted.MetadataPersisted || len(persisted.Findings) != 0 {
			t.Fatalf("real FAILED result was reinterpreted: result=%#v error=%v", persisted, err)
		}
		artifact, err := fs.Get(persisted.Evidence.RawRef)
		if err != nil {
			t.Fatalf("read persisted FAILED evidence: %v", err)
		}
		if !strings.Contains(string(artifact), "INPUT_INVALID") || strings.Contains(string(artifact), "bearer-token-DO-NOT-EMIT") {
			t.Fatalf("safe diagnostic missing or invalid input leaked into Evidence: %s", artifact)
		}
	})
}
