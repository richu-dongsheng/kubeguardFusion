package q2

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type liveReaderFake struct {
	cluster.Reader
	clusterName string
	deployment  *appsv1.Deployment
	err         error
	calls       int
	wait        bool
	started     chan struct{}
}

func (r *liveReaderFake) Cluster() string { return r.clusterName }

func (r *liveReaderFake) GetDeployment(ctx context.Context, _, _ string) (*appsv1.Deployment, error) {
	r.calls++
	if r.wait {
		close(r.started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return r.deployment, r.err
}

type liveScannerFake struct {
	result kubeguard.Result
	err    error
	input  []byte
	calls  int
	wait   bool
}

func (s *liveScannerFake) Scan(ctx context.Context, target string) (kubeguard.Result, error) {
	s.calls++
	if s.wait {
		<-ctx.Done()
		return kubeguard.Result{}, ctx.Err()
	}
	s.input, _ = os.ReadFile(target)
	return s.result, s.err
}

type normalizerFake struct {
	normalizer ManifestNormalizer
	err        error
}

func (n normalizerFake) Normalize(input DeploymentInput) (NormalizedManifest, error) {
	if n.err != nil {
		return NormalizedManifest{}, n.err
	}
	return n.normalizer.Normalize(input)
}

func TestLiveScanPreservesScannerCoverageAndFailureSemantics(t *testing.T) {
	tests := []struct {
		name       string
		result     kubeguard.Result
		scanErr    error
		wantStatus kubeguard.Status
		wantCode   string
	}{
		{name: "completed zero findings remains completed", result: scannerResult(kubeguard.StatusCompleted), wantStatus: kubeguard.StatusCompleted},
		{name: "partial remains partial", result: scannerResult(kubeguard.StatusPartial), wantStatus: kubeguard.StatusPartial},
		{name: "structured failed diagnostics are retained", result: failedScannerResult(), scanErr: &kubeguard.ScannerFailureError{Diagnostics: []kubeguard.Diagnostic{{Code: "INPUT_INVALID"}}}, wantStatus: kubeguard.StatusFailed, wantCode: "SCANNER_REPORTED_FAILED"},
		{name: "adapter timeout is execution failure", scanErr: kubeguard.ErrTimeout, wantCode: "SCANNER_TIMEOUT"},
		{name: "scanner unavailable remains distinct", scanErr: kubeguard.ErrScannerUnavailable, wantCode: "SCANNER_UNAVAILABLE"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := &liveReaderFake{clusterName: "demo", deployment: validDeployment()}
			scanner := &liveScannerFake{result: test.result, err: test.scanErr}
			service := newLiveScanService(t, reader, NewManifestNormalizer(), scanner)
			outcome := service.Scan(context.Background(), requestFor(reader.deployment))
			if test.wantCode == "" {
				if outcome.Failure != nil || outcome.Result == nil || outcome.Result.Status != test.wantStatus {
					t.Fatalf("unexpected completed outcome: %#v", outcome)
				}
				if outcome.HasCompleteCoverage() != (test.wantStatus == kubeguard.StatusCompleted) {
					t.Fatalf("coverage helper disagrees with KGL status %q", test.wantStatus)
				}
				if len(outcome.Result.Findings) != 0 {
					t.Fatalf("unexpected findings: %#v", outcome.Result.Findings)
				}
			} else {
				if outcome.Failure == nil || outcome.Failure.Code != test.wantCode {
					t.Fatalf("failure = %#v, want code %q", outcome.Failure, test.wantCode)
				}
				if test.wantStatus != "" {
					if outcome.Result == nil || outcome.Result.Status != test.wantStatus || len(outcome.Result.Diagnostics) == 0 {
						t.Fatalf("structured FAILED result/diagnostics were lost: %#v", outcome)
					}
				} else if outcome.Result != nil {
					t.Fatalf("execution error must not look like scanner result: %#v", outcome.Result)
				}
			}
			if scanner.calls != 1 || outcome.Source == nil || outcome.Source.UID != string(reader.deployment.UID) {
				t.Fatalf("scan/source not recorded: calls=%d source=%#v", scanner.calls, outcome.Source)
			}
		})
	}
}

func TestLiveScanRejectsUnsupportedKindAndSnapshotIdentityMismatch(t *testing.T) {
	tests := []struct {
		name      string
		mutateRef func(*LiveScanRequest)
		mutateObj func(*appsv1.Deployment)
		wantCode  string
	}{
		{name: "unsupported kind", mutateRef: func(r *LiveScanRequest) { r.Ref.Kind = "StatefulSet" }, wantCode: "UNSUPPORTED_WORKLOAD_KIND"},
		{name: "request uid mismatch", mutateRef: func(r *LiveScanRequest) { r.Ref.UID = "old-uid" }, wantCode: "WORKLOAD_UID_MISMATCH"},
		{name: "basis uid mismatch", mutateRef: func(r *LiveScanRequest) { r.Basis.WorkloadUID = "recreated-uid" }, wantCode: "WORKLOAD_UID_MISMATCH"},
		{name: "generation mismatch", mutateRef: func(r *LiveScanRequest) { r.Basis.WorkloadGeneration++ }, wantCode: "WORKLOAD_GENERATION_MISMATCH"},
		{name: "resource version mismatch", mutateRef: func(r *LiveScanRequest) { r.Basis.WorkloadResourceVersion = "opaque-old-token" }, wantCode: "WORKLOAD_RESOURCE_VERSION_MISMATCH"},
		{name: "object logical identity mismatch", mutateObj: func(d *appsv1.Deployment) { d.Name = "other" }, wantCode: "WORKLOAD_REF_MISMATCH"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			deployment := validDeployment()
			if test.mutateObj != nil {
				test.mutateObj(deployment)
			}
			reader := &liveReaderFake{clusterName: "demo", deployment: deployment}
			scanner := &liveScannerFake{result: scannerResult(kubeguard.StatusCompleted)}
			service := newLiveScanService(t, reader, NewManifestNormalizer(), scanner)
			request := requestFor(validDeployment())
			if test.mutateRef != nil {
				test.mutateRef(&request)
			}
			outcome := service.Scan(context.Background(), request)
			if outcome.Failure == nil || outcome.Failure.Code != test.wantCode {
				t.Fatalf("failure = %#v, want code %q", outcome.Failure, test.wantCode)
			}
			if outcome.Result != nil || scanner.calls != 0 {
				t.Fatalf("mismatched workload was scanned/bound: outcome=%#v calls=%d", outcome, scanner.calls)
			}
		})
	}
}

func TestLiveScanClassifiesReadFailuresAndDoesNotScan(t *testing.T) {
	tests := []struct {
		name string
		err  error
		code string
	}{
		{name: "missing object", err: cluster.ErrNotFound, code: "KUBERNETES_OBJECT_NOT_FOUND"},
		{name: "read denied", err: cluster.ErrForbidden, code: "KUBERNETES_READ_FORBIDDEN"},
		{name: "unavailable", err: cluster.ErrUnreachable, code: "KUBERNETES_READ_UNAVAILABLE"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := &liveReaderFake{clusterName: "demo", err: test.err}
			scanner := &liveScannerFake{result: scannerResult(kubeguard.StatusCompleted)}
			service := newLiveScanService(t, reader, NewManifestNormalizer(), scanner)
			outcome := service.Scan(context.Background(), requestFor(validDeployment()))
			if outcome.Failure == nil || outcome.Failure.Stage != FailureStageRead || outcome.Failure.Code != test.code {
				t.Fatalf("failure = %#v, want read failure %q", outcome.Failure, test.code)
			}
			if scanner.calls != 0 || outcome.Result != nil {
				t.Fatalf("failed Kubernetes read reached scanner: %#v", outcome)
			}
		})
	}
}

func TestLiveScanNormalizationFailureDoesNotReachScanner(t *testing.T) {
	reader := &liveReaderFake{clusterName: "demo", deployment: validDeployment()}
	scanner := &liveScannerFake{result: scannerResult(kubeguard.StatusCompleted)}
	service := newLiveScanService(t, reader, normalizerFake{normalizer: NewManifestNormalizer(), err: errors.New("private manifest detail")}, scanner)
	outcome := service.Scan(context.Background(), requestFor(reader.deployment))
	if outcome.Failure == nil || outcome.Failure.Stage != FailureStageNormalize || outcome.Failure.Code != "MANIFEST_NORMALIZATION_FAILED" {
		t.Fatalf("normalization failure = %#v", outcome.Failure)
	}
	if scanner.calls != 0 || outcome.Result != nil {
		t.Fatalf("normalization failure reached scanner: %#v", outcome)
	}
}

func TestLiveScanHonorsContextAndCleansTemporaryInput(t *testing.T) {
	reader := &liveReaderFake{clusterName: "demo", deployment: validDeployment()}
	scanner := &liveScannerFake{result: scannerResult(kubeguard.StatusCompleted), err: kubeguard.ErrTimeout}
	service := newLiveScanService(t, reader, NewManifestNormalizer(), scanner)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	outcome := service.Scan(ctx, requestFor(reader.deployment))
	if outcome.Failure == nil || outcome.Failure.Code != "CONTEXT_CANCELLED" || scanner.calls != 0 {
		t.Fatalf("cancelled request was not stopped before scan: outcome=%#v calls=%d", outcome, scanner.calls)
	}

	blockingReader := &liveReaderFake{clusterName: "demo", deployment: reader.deployment, wait: true, started: make(chan struct{})}
	service = newLiveScanService(t, blockingReader, NewManifestNormalizer(), scanner)
	ctx, cancel = context.WithCancel(context.Background())
	type scanResponse struct{ outcome LiveScanOutcome }
	done := make(chan scanResponse, 1)
	go func() { done <- scanResponse{outcome: service.Scan(ctx, requestFor(reader.deployment))} }()
	<-blockingReader.started
	cancel()
	readOutcome := <-done
	if readOutcome.outcome.Failure == nil || readOutcome.outcome.Failure.Stage != FailureStageRead || readOutcome.outcome.Failure.Code != "CONTEXT_CANCELLED" || scanner.calls != 0 {
		t.Fatalf("in-flight Kubernetes read did not honor cancellation: %#v", readOutcome.outcome)
	}

	ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Millisecond))
	t.Cleanup(cancel)
	outcome = service.Scan(ctx, requestFor(reader.deployment))
	if outcome.Failure == nil || outcome.Failure.Code != "CONTEXT_TIMEOUT" || scanner.calls != 0 {
		t.Fatalf("timed out request was not stopped before scan: outcome=%#v calls=%d", outcome, scanner.calls)
	}

	blockingScanner := &liveScannerFake{wait: true}
	service = newLiveScanService(t, reader, NewManifestNormalizer(), blockingScanner)
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	outcome = service.Scan(ctx, requestFor(reader.deployment))
	if outcome.Failure == nil || outcome.Failure.Stage != FailureStageScanner || outcome.Failure.Code != "CONTEXT_TIMEOUT" {
		t.Fatalf("in-flight scan did not honor context deadline: %#v", outcome)
	}
	entries, err := os.ReadDir(service.snapshotRoot)
	if err != nil || len(entries) != 0 {
		t.Fatalf("timed out scan snapshot not cleaned: entries=%d err=%v", len(entries), err)
	}
}

func TestLiveScanPassesOnlyNormalizedManifestAndCleansSnapshot(t *testing.T) {
	deployment := validDeployment()
	deployment.Annotations = map[string]string{"secret": "annotation-secret-marker"}
	deployment.Spec.Template.Annotations = map[string]string{"secret": "pod-annotation-secret-marker"}
	deployment.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "TOKEN", Value: "env-secret-marker"}}
	deployment.Spec.Template.Spec.Containers[0].Command = []string{"command-secret-marker"}
	deployment.Spec.Template.Spec.Containers[0].Args = []string{"args-secret-marker"}
	reader := &liveReaderFake{clusterName: "demo", deployment: deployment}
	scanner := &liveScannerFake{result: scannerResult(kubeguard.StatusCompleted)}
	service := newLiveScanService(t, reader, NewManifestNormalizer(), scanner)
	outcome := service.Scan(context.Background(), requestFor(deployment))
	if outcome.Failure != nil {
		t.Fatalf("Scan() failed: %#v", outcome.Failure)
	}
	for _, secret := range []string{"annotation-secret-marker", "pod-annotation-secret-marker", "env-secret-marker", "command-secret-marker", "args-secret-marker"} {
		if strings.Contains(string(scanner.input), secret) {
			t.Fatalf("sensitive source value reached scanner: %q", secret)
		}
	}
	entries, err := os.ReadDir(service.snapshotRoot)
	if err != nil {
		t.Fatal("cannot inspect snapshot root")
	}
	if len(entries) != 0 {
		t.Fatalf("temporary scan snapshot was not cleaned: %#v", entries)
	}
}

func TestNewLiveScanServiceRequiresExistingRootAndDependencies(t *testing.T) {
	root := t.TempDir()
	if _, err := NewLiveScanService(nil, NewManifestNormalizer(), &liveScannerFake{}, root); !errors.Is(err, ErrInvalidLiveScanConfiguration) {
		t.Fatalf("nil reader error = %v", err)
	}
	if _, err := NewLiveScanService(&liveReaderFake{}, NewManifestNormalizer(), &liveScannerFake{}, filepath.Join(root, "missing")); !errors.Is(err, ErrInvalidLiveScanConfiguration) {
		t.Fatalf("missing root error = %v", err)
	}
}

func newLiveScanService(t *testing.T, reader DeploymentReader, normalizer ManifestNormalizer, scanner kubeguard.Scanner) *LiveScanService {
	t.Helper()
	service, err := NewLiveScanService(reader, normalizer, scanner, t.TempDir())
	if err != nil {
		t.Fatalf("NewLiveScanService() error = %v", err)
	}
	return service
}

func validDeployment() *appsv1.Deployment {
	return &appsv1.Deployment{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "payment", UID: "deployment-uid-1", Generation: 7, ResourceVersion: "opaque-rv-42"},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "example/api:v1"}},
		}}},
	}
}

func requestFor(deployment *appsv1.Deployment) LiveScanRequest {
	return LiveScanRequest{
		Ref: domain.WorkloadRef{
			Cluster: "demo", Namespace: deployment.Namespace, Kind: "Deployment", Name: deployment.Name,
			UID: string(deployment.UID), APIVersion: "apps/v1",
		},
		Basis: domain.AnalysisBasis{
			WorkloadUID: string(deployment.UID), WorkloadGeneration: deployment.Generation,
			WorkloadResourceVersion: deployment.ResourceVersion,
		},
	}
}

func scannerResult(status kubeguard.Status) kubeguard.Result {
	result := kubeguard.Result{
		SchemaVersion: kubeguard.ContractSchemaVersion, ScannerVersion: kubeguard.ScannerVersion,
		Status:           status,
		ResourceCounts:   kubeguard.ResourceCounts{Total: 1, Scanned: 1},
		FindingCounts:    kubeguard.FindingCounts{Total: 0},
		Findings:         []kubeguard.Finding{},
		SkippedResources: []kubeguard.SkippedResource{}, Diagnostics: []kubeguard.Diagnostic{},
	}
	if status == kubeguard.StatusPartial {
		result.ResourceCounts = kubeguard.ResourceCounts{Total: 2, Scanned: 1, Skipped: 1}
		result.SkippedResources = []kubeguard.SkippedResource{{Reason: "UNSUPPORTED_KIND"}}
		result.Diagnostics = []kubeguard.Diagnostic{{Code: "PARTIAL_COVERAGE", Message: "some resources were not analyzed"}}
	}
	return result
}

func failedScannerResult() kubeguard.Result {
	result := scannerResult(kubeguard.StatusFailed)
	result.ResourceCounts = kubeguard.ResourceCounts{Total: 1, Skipped: 1}
	result.SkippedResources = []kubeguard.SkippedResource{{Reason: "SCAN_FAILED"}}
	result.Diagnostics = []kubeguard.Diagnostic{{Code: "INPUT_INVALID", Message: "input could not be parsed"}}
	return result
}
