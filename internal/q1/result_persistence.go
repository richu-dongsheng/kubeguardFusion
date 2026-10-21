package q1

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

var (
	ErrPersistence = errors.New("q1 result persistence failed")
	ErrDuplicate   = errors.New("q1 result already persisted for AnalysisRun")
)

type ArtifactWriter interface {
	Put(string, []byte) (string, error)
	Delete(string) error
}

type ResultPersistenceError struct {
	Code          string
	CleanupFailed bool
}

func (e *ResultPersistenceError) Error() string {
	if e == nil {
		return "q1 result persistence failed"
	}
	if e.CleanupFailed {
		return "q1 result persistence failed: " + e.Code + " (artifact cleanup failed)"
	}
	return "q1 result persistence failed: " + e.Code
}

type PersistedResult struct {
	Evidence          domain.Evidence
	Findings          []domain.Finding
	Artifact          []byte
	Outcome           Outcome
	MetadataPersisted bool
	CompleteCoverage  bool
}

type ResultService struct {
	mapper *ResultMapper
	raw    ArtifactWriter
	writer storage.Q1ResultWriter
}

func NewResultService(mapper *ResultMapper, raw ArtifactWriter, writer storage.Q1ResultWriter) (*ResultService, error) {
	if mapper == nil || raw == nil || writer == nil {
		return nil, errors.New("q1 result service: invalid configuration")
	}
	return &ResultService{mapper: mapper, raw: raw, writer: writer}, nil
}

func (s *ResultService) Process(ctx context.Context, run domain.AnalysisRun, outcome Outcome) (PersistedResult, error) {
	if s == nil || ctx == nil {
		return PersistedResult{}, errors.New("q1 result service: invalid configuration")
	}
	mapped, mapErr := s.mapper.Map(run, outcome)
	if mapped.Evidence.EvidenceID == "" || len(mapped.Artifact) == 0 {
		return PersistedResult{}, mapErr
	}
	key := "trivy/" + run.AnalysisRunID + "/" + mapped.Evidence.EvidenceID + ".json"
	rawRef, err := s.raw.Put(key, mapped.Artifact)
	if err != nil {
		code := "EVIDENCE_WRITE_FAILED"
		if errors.Is(err, evidence.ErrAlreadyExists) {
			code = "DUPLICATE_ARTIFACT"
		}
		return PersistedResult{}, errors.Join(&ResultPersistenceError{Code: code}, mapErr)
	}
	mapped.Evidence.RawRef = rawRef
	if err = s.writer.SaveQ1Result(ctx, mapped.Evidence, mapped.Findings); err != nil {
		cleanupErr := s.raw.Delete(rawRef)
		code := "SQLITE_TRANSACTION_FAILED"
		cause := ErrPersistence
		if errors.Is(err, storage.ErrAlreadyExists) {
			code = "ANALYSIS_RUN_RESULT_CONFLICT"
			cause = ErrDuplicate
		}
		return PersistedResult{}, errors.Join(&ResultPersistenceError{Code: code, CleanupFailed: cleanupErr != nil}, cause, mapErr)
	}
	result := PersistedResult{Evidence: mapped.Evidence, Findings: mapped.Findings, Artifact: append([]byte(nil), mapped.Artifact...), Outcome: outcome, MetadataPersisted: true, CompleteCoverage: outcome.CompleteCoverage && mapErr == nil}
	return result, mapErr
}

func VerifyArtifact(e domain.Evidence, artifact []byte) error {
	expected, _ := e.Attributes["artifact_sha256"].(string)
	if len(expected) != sha256.Size*2 {
		return errors.New("q1 evidence integrity mismatch")
	}
	digest := sha256.Sum256(artifact)
	if !strings.EqualFold(expected, hex.EncodeToString(digest[:])) {
		return errors.New("q1 evidence integrity mismatch")
	}
	return nil
}

func ResultErrorCode(err error) string {
	var p *ResultPersistenceError
	if errors.As(err, &p) {
		return p.Code
	}
	if errors.Is(err, ErrInvalidSeverity) {
		return "INVALID_SEVERITY"
	}
	if err != nil {
		return fmt.Sprintf("Q1_PROCESSING_FAILED")
	}
	return ""
}
