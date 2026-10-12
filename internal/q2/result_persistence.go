package q2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	rawEvidence "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

var (
	ErrInvalidResultPersistence = errors.New("q2 result persistence: invalid configuration or result")
	ErrEvidenceWrite            = errors.New("q2 result persistence: evidence write failed")
	ErrMetadataWrite            = errors.New("q2 result persistence: metadata transaction failed")
	ErrDuplicateQ2Result        = errors.New("q2 result persistence: AnalysisRun already has a KubeGuard scan result")
	ErrScannerReportedFailed    = errors.New("q2 result: KubeGuard reported FAILED")
	ErrArtifactIntegrity        = errors.New("q2 result: evidence artifact integrity check failed")
)

// RawEvidenceWriter is the existing immutable, size-limited EvidenceFS write
// boundary. Q2 owns only the caller-chosen logical key and sanitized bytes.
type RawEvidenceWriter interface {
	Put(key string, data []byte) (string, error)
	Delete(key string) error
}

// ResultPersistenceError exposes only a stable failure class. Underlying OS
// and SQL messages may contain local paths and are never copied into this error.
type ResultPersistenceError struct {
	Code          string
	CleanupFailed bool
	cause         error
}

func (e *ResultPersistenceError) Error() string {
	if e == nil || e.Code == "" {
		return "q2 result persistence failed"
	}
	if e.CleanupFailed {
		return "q2 result persistence failed: " + e.Code + " (artifact cleanup also failed)"
	}
	return "q2 result persistence failed: " + e.Code
}

func (e *ResultPersistenceError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// PersistedQ2Result reports the real KGL status independently from mapper
// diagnostics and persistence success. CompleteCoverage means only KGL
// COMPLETED with successful normalization; it is not a SAFE/LOW conclusion.
type PersistedQ2Result struct {
	Evidence          domain.Evidence
	Findings          []domain.Finding
	ScannerStatus     kubeguard.Status
	CompleteCoverage  bool
	MetadataPersisted bool
	MapperDiagnostics []MapperDiagnostic
}

// ResultService maps and persists one Q2 result. It does not update AnalysisRun
// or Q2 Stage status and does not create a RiskDecision.
type ResultService struct {
	mapper *ResultMapper
	raw    RawEvidenceWriter
	writer storage.Q2ResultWriter
}

func NewResultService(mapper *ResultMapper, raw RawEvidenceWriter, writer storage.Q2ResultWriter) (*ResultService, error) {
	if mapper == nil || raw == nil || writer == nil {
		return nil, ErrInvalidResultPersistence
	}
	return &ResultService{mapper: mapper, raw: raw, writer: writer}, nil
}

// Process persists scan evidence even when the known KGL result contains an
// unmappable UNKNOWN severity, then returns the independent mapper error. It
// never turns mapper failure into KGL FAILED or reports complete coverage.
func (s *ResultService) Process(ctx context.Context, run domain.AnalysisRun, outcome LiveScanOutcome) (PersistedQ2Result, error) {
	if s == nil || s.mapper == nil || s.raw == nil || s.writer == nil || ctx == nil {
		return PersistedQ2Result{}, ErrInvalidResultPersistence
	}
	mapped, mapErr := s.mapper.Map(run, outcome)
	if mapped.Evidence.EvidenceID == "" || len(mapped.Artifact) == 0 {
		return PersistedQ2Result{}, mapErr
	}
	persisted, persistErr := s.persist(ctx, mapped)
	if persistErr != nil {
		failed := PersistedQ2Result{
			ScannerStatus:     mapped.ScannerStatus,
			CompleteCoverage:  false,
			MetadataPersisted: false,
			MapperDiagnostics: append([]MapperDiagnostic{}, mapped.MapperDiagnostics...),
		}
		errs := []error{persistErr, mapErr}
		if mapped.ScannerStatus == kubeguard.StatusFailed {
			errs = append(errs, ErrScannerReportedFailed)
		}
		return failed, errors.Join(errs...)
	}
	if mapErr != nil {
		return persisted, mapErr
	}
	if mapped.ScannerStatus == kubeguard.StatusFailed {
		return persisted, ErrScannerReportedFailed
	}
	return persisted, nil
}

func (s *ResultService) persist(ctx context.Context, mapped MappedQ2Result) (PersistedQ2Result, error) {
	if err := ctx.Err(); err != nil {
		return PersistedQ2Result{}, &ResultPersistenceError{Code: "CONTEXT_CANCELLED", cause: ErrMetadataWrite}
	}
	if mapped.Evidence.AnalysisRunID == "" || mapped.Evidence.EvidenceID == "" || mapped.Evidence.RawRef != "" ||
		mapped.Evidence.Source != "KUBEGUARD" || mapped.Evidence.EvidenceType != "SCAN_RESULT" ||
		!errorsIsMappingEvidence(mapped) {
		return PersistedQ2Result{}, ErrInvalidResultPersistence
	}
	if err := VerifyEvidenceArtifact(mapped.Evidence, mapped.Artifact); err != nil {
		return PersistedQ2Result{}, ErrInvalidResultPersistence
	}

	key := "kubeguard/" + mapped.Evidence.AnalysisRunID + "/" + mapped.Evidence.EvidenceID + ".json"
	// 先写受 EvidenceFS 大小限制的脱敏文件；逻辑键包含新 EvidenceID，清理只会触及本次文件。
	rawRef, err := s.raw.Put(key, mapped.Artifact)
	if err != nil {
		if errors.Is(err, rawEvidence.ErrAlreadyExists) {
			return PersistedQ2Result{}, &ResultPersistenceError{Code: "DUPLICATE_ARTIFACT", cause: ErrDuplicateQ2Result}
		}
		return PersistedQ2Result{}, &ResultPersistenceError{Code: "EVIDENCE_WRITE_FAILED", cause: ErrEvidenceWrite}
	}
	evidence := mapped.Evidence
	evidence.RawRef = rawRef
	if err := s.writer.SaveQ2Result(ctx, evidence, mapped.Findings); err != nil {
		// SQLite 未提交时尽力删除本次唯一文件；数据库没有元数据记录时孤立文件不构成 Evidence。
		cleanupErr := s.raw.Delete(rawRef)
		cause := ErrMetadataWrite
		code := "SQLITE_TRANSACTION_FAILED"
		if errors.Is(err, storage.ErrAlreadyExists) {
			cause = ErrDuplicateQ2Result
			code = "ANALYSIS_RUN_RESULT_CONFLICT"
		}
		return PersistedQ2Result{}, &ResultPersistenceError{
			Code: code, CleanupFailed: cleanupErr != nil, cause: cause,
		}
	}
	evidence.RawRef = rawRef
	return PersistedQ2Result{
		Evidence:          evidence,
		Findings:          append([]domain.Finding{}, mapped.Findings...),
		ScannerStatus:     mapped.ScannerStatus,
		CompleteCoverage:  mapped.CompleteCoverage,
		MetadataPersisted: true,
		MapperDiagnostics: append([]MapperDiagnostic{}, mapped.MapperDiagnostics...),
	}, nil
}

func errorsIsMappingEvidence(mapped MappedQ2Result) bool {
	if mapped.Evidence.AnalysisRunID == "" || mapped.Evidence.SubjectRef.Kind != domain.SubjectKindWorkload ||
		mapped.Evidence.SubjectRef.Workload == nil {
		return false
	}
	if mapped.ScannerStatus != kubeguard.StatusCompleted && mapped.ScannerStatus != kubeguard.StatusPartial &&
		mapped.ScannerStatus != kubeguard.StatusFailed {
		return false
	}
	return mapped.Evidence.ProducerVersion != "" && len(mapped.Artifact) > 0
}

// VerifyEvidenceArtifact checks the SHA-256 recorded in canonical Evidence
// against bytes loaded from EvidenceFS after a restart.
func VerifyEvidenceArtifact(evidence domain.Evidence, artifact []byte) error {
	expected, ok := evidence.Attributes["artifact_sha256"].(string)
	if !ok || len(expected) != sha256.Size*2 {
		return ErrArtifactIntegrity
	}
	if _, err := hex.DecodeString(expected); err != nil {
		return ErrArtifactIntegrity
	}
	digest := sha256.Sum256(artifact)
	if !strings.EqualFold(expected, hex.EncodeToString(digest[:])) {
		return ErrArtifactIntegrity
	}
	return nil
}
