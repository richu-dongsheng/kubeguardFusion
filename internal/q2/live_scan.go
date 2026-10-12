package q2

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	appsv1 "k8s.io/api/apps/v1"
)

// DeploymentReader is the additional, read-only capability needed to normalize
// a live Deployment. The injected implementation is the existing Kubernetes
// Read Plane adapter; Q2 does not construct a client or gain write access.
type DeploymentReader interface {
	cluster.Reader
	GetDeployment(ctx context.Context, namespace, name string) (*appsv1.Deployment, error)
}

// ManifestNormalizer is the existing deterministic Q2 projection boundary.
type ManifestNormalizer interface {
	Normalize(input DeploymentInput) (NormalizedManifest, error)
}

// ScanFailureStage is local orchestration metadata, not a Fusion domain status.
type ScanFailureStage string

const (
	FailureStageRequest       ScanFailureStage = "REQUEST"
	FailureStageRead          ScanFailureStage = "KUBERNETES_READ"
	FailureStageIdentity      ScanFailureStage = "IDENTITY_VALIDATION"
	FailureStageNormalize     ScanFailureStage = "MANIFEST_NORMALIZATION"
	FailureStageSnapshot      ScanFailureStage = "TEMPORARY_SNAPSHOT"
	FailureStageScanner       ScanFailureStage = "SCANNER_EXECUTION"
	FailureStageScannerResult ScanFailureStage = "SCANNER_RESULT"
)

// ScanFailure contains safe, stable failure metadata. Raw Kubernetes, OS,
// process, and input errors are deliberately not returned or logged here.
type ScanFailure struct {
	Stage ScanFailureStage
	Code  string
}

// LiveScanOutcome preserves KubeGuard-Lite's own status and exact source
// revision. A nil Result means the scanner did not produce a usable result.
// A FAILED scanner result remains present alongside Failure and diagnostics.
type LiveScanOutcome struct {
	Result  *kubeguard.Result
	Source  *SourceMetadata
	Failure *ScanFailure
}

// HasCompleteCoverage 仅表示 KGL 无错误完成了其规则覆盖范围；零 Findings 不代表
// Fusion SAFE/LOW，且 PARTIAL 即使零 Findings 也不能算完整覆盖。
func (o LiveScanOutcome) HasCompleteCoverage() bool {
	return o.Failure == nil && o.Result != nil && o.Result.Status == kubeguard.StatusCompleted
}

// LiveScanRequest 将扫描绑定到调用方已知的 Workload 身份和可选 AnalysisBasis。
// 非空快照字段按相等性校验；resourceVersion 只作为不透明令牌比较。
type LiveScanRequest struct {
	Ref   domain.WorkloadRef
	Basis domain.AnalysisBasis
}

// LiveScanService composes the existing Read Plane, Manifest Normalizer, and
// KubeGuard Adapter. SnapshotRoot must be the same authorized root configured
// on the Adapter.
type LiveScanService struct {
	reader       DeploymentReader
	normalizer   ManifestNormalizer
	scanner      kubeguard.Scanner
	snapshotRoot string
}

var ErrInvalidLiveScanConfiguration = errors.New("q2 live scan: invalid configuration")

func NewLiveScanService(reader DeploymentReader, normalizer ManifestNormalizer, scanner kubeguard.Scanner, snapshotRoot string) (*LiveScanService, error) {
	if reader == nil || normalizer == nil || scanner == nil || strings.TrimSpace(snapshotRoot) == "" {
		return nil, ErrInvalidLiveScanConfiguration
	}
	root, err := filepath.Abs(snapshotRoot)
	if err != nil {
		return nil, ErrInvalidLiveScanConfiguration
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return nil, ErrInvalidLiveScanConfiguration
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return nil, ErrInvalidLiveScanConfiguration
	}
	return &LiveScanService{reader: reader, normalizer: normalizer, scanner: scanner, snapshotRoot: root}, nil
}

// Scan 读取当前 Deployment，对照请求身份和 AnalysisBasis 校验后生成最小临时 YAML，
// 再调用已有受限 KubeGuard Adapter。此流程不执行 Kubernetes 写操作。
func (s *LiveScanService) Scan(ctx context.Context, request LiveScanRequest) LiveScanOutcome {
	if s == nil || ctx == nil || s.reader == nil || s.normalizer == nil || s.scanner == nil {
		return failed(FailureStageRequest, "INVALID_REQUEST")
	}
	if err := ctx.Err(); err != nil {
		return contextFailure(FailureStageRead, err)
	}
	if err := validateRequestedRef(request.Ref); err != nil {
		return failed(FailureStageIdentity, err.Error())
	}
	if request.Ref.Cluster != s.reader.Cluster() {
		return failed(FailureStageIdentity, "CLUSTER_MISMATCH")
	}

	deployment, err := s.reader.GetDeployment(ctx, request.Ref.Namespace, request.Ref.Name)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return contextFailure(FailureStageRead, ctxErr)
		}
		return failed(FailureStageRead, classifyReadFailure(err))
	}
	if deployment == nil {
		return failed(FailureStageIdentity, "DEPLOYMENT_MISSING")
	}
	if code := validateDeploymentIdentity(request, s.reader.Cluster(), deployment); code != "" {
		return failed(FailureStageIdentity, code)
	}

	manifest, err := s.normalizer.Normalize(DeploymentInput{Ref: request.Ref, Deployment: deployment})
	if err != nil {
		return failed(FailureStageNormalize, "MANIFEST_NORMALIZATION_FAILED")
	}
	if err := ctx.Err(); err != nil {
		return contextFailure(FailureStageSnapshot, err)
	}

	return s.scanManifest(ctx, manifest)
}

func (s *LiveScanService) scanManifest(ctx context.Context, manifest NormalizedManifest) (outcome LiveScanOutcome) {
	snapshotDir, err := os.MkdirTemp(s.snapshotRoot, "q2-live-scan-")
	if err != nil {
		return failed(FailureStageSnapshot, "SNAPSHOT_CREATE_FAILED")
	}
	defer func() {
		if err := os.RemoveAll(snapshotDir); err != nil {
			outcome = failed(FailureStageSnapshot, "SNAPSHOT_CLEANUP_FAILED")
		}
	}()

	target := filepath.Join(snapshotDir, "deployment.yaml")
	if err := os.WriteFile(target, manifest.YAML, 0600); err != nil {
		return failed(FailureStageSnapshot, "SNAPSHOT_WRITE_FAILED")
	}
	if err := ctx.Err(); err != nil {
		return contextFailure(FailureStageSnapshot, err)
	}

	result, scanErr := s.scanner.Scan(ctx, target)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return contextFailure(FailureStageScanner, ctxErr)
	}

	source := manifest.Source
	if errors.Is(scanErr, kubeguard.ErrScannerFailed) && result.Status == kubeguard.StatusFailed {
		return LiveScanOutcome{Result: &result, Source: &source, Failure: &ScanFailure{Stage: FailureStageScannerResult, Code: "SCANNER_REPORTED_FAILED"}}
	}
	if scanErr != nil {
		return LiveScanOutcome{Source: &source, Failure: &ScanFailure{Stage: FailureStageScanner, Code: classifyScannerFailure(scanErr)}}
	}
	if result.Status != kubeguard.StatusCompleted && result.Status != kubeguard.StatusPartial {
		return LiveScanOutcome{Result: &result, Source: &source, Failure: &ScanFailure{Stage: FailureStageScannerResult, Code: "INVALID_SCANNER_STATUS"}}
	}
	return LiveScanOutcome{Result: &result, Source: &source}
}

func validateRequestedRef(ref domain.WorkloadRef) error {
	if strings.TrimSpace(ref.Cluster) == "" || strings.TrimSpace(ref.Namespace) == "" || strings.TrimSpace(ref.Name) == "" {
		return errors.New("WORKLOAD_REF_INCOMPLETE")
	}
	if ref.Kind != "Deployment" {
		return errors.New("UNSUPPORTED_WORKLOAD_KIND")
	}
	if ref.APIVersion != "" && ref.APIVersion != "apps/v1" {
		return errors.New("UNSUPPORTED_API_VERSION")
	}
	return nil
}

func validateDeploymentIdentity(request LiveScanRequest, readerCluster string, deployment *appsv1.Deployment) string {
	if (deployment.APIVersion != "" && deployment.APIVersion != "apps/v1") ||
		(deployment.Kind != "" && deployment.Kind != "Deployment") {
		return "UNSUPPORTED_DEPLOYMENT_TYPE"
	}
	if deployment.Namespace != request.Ref.Namespace || deployment.Name != request.Ref.Name || readerCluster != request.Ref.Cluster {
		return "WORKLOAD_REF_MISMATCH"
	}
	uid := string(deployment.UID)
	if (request.Ref.UID != "" && request.Ref.UID != uid) ||
		(request.Basis.WorkloadUID != "" && request.Basis.WorkloadUID != uid) {
		return "WORKLOAD_UID_MISMATCH"
	}
	if request.Basis.WorkloadGeneration != 0 && request.Basis.WorkloadGeneration != deployment.Generation {
		return "WORKLOAD_GENERATION_MISMATCH"
	}
	if request.Basis.WorkloadResourceVersion != "" && request.Basis.WorkloadResourceVersion != deployment.ResourceVersion {
		return "WORKLOAD_RESOURCE_VERSION_MISMATCH"
	}
	return ""
}

func classifyReadFailure(err error) string {
	switch {
	case errors.Is(err, cluster.ErrNotFound):
		return "KUBERNETES_OBJECT_NOT_FOUND"
	case errors.Is(err, cluster.ErrForbidden):
		return "KUBERNETES_READ_FORBIDDEN"
	case errors.Is(err, cluster.ErrNotConfigured):
		return "KUBERNETES_READ_NOT_CONFIGURED"
	case errors.Is(err, cluster.ErrUnreachable):
		return "KUBERNETES_READ_UNAVAILABLE"
	default:
		return "KUBERNETES_READ_FAILED"
	}
}

func classifyScannerFailure(err error) string {
	switch {
	case errors.Is(err, kubeguard.ErrTimeout):
		return "SCANNER_TIMEOUT"
	case errors.Is(err, kubeguard.ErrCancelled):
		return "SCANNER_CANCELLED"
	case errors.Is(err, kubeguard.ErrScannerUnavailable):
		return "SCANNER_UNAVAILABLE"
	case errors.Is(err, kubeguard.ErrInputLimit), errors.Is(err, kubeguard.ErrOutputLimit):
		return "SCANNER_LIMIT_EXCEEDED"
	case errors.Is(err, kubeguard.ErrInvalidJSON), errors.Is(err, kubeguard.ErrInvalidContract), errors.Is(err, kubeguard.ErrExitStatus):
		return "SCANNER_PROTOCOL_ERROR"
	default:
		return "SCANNER_EXECUTION_FAILED"
	}
}

func contextFailure(stage ScanFailureStage, err error) LiveScanOutcome {
	if errors.Is(err, context.DeadlineExceeded) {
		return failed(stage, "CONTEXT_TIMEOUT")
	}
	return failed(stage, "CONTEXT_CANCELLED")
}

func failed(stage ScanFailureStage, code string) LiveScanOutcome {
	return LiveScanOutcome{Failure: &ScanFailure{Stage: stage, Code: code}}
}
