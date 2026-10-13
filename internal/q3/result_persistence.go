package q3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	rawEvidence "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

var (
	ErrPersistence     = errors.New("q3: result persistence failed")
	ErrDuplicateResult = errors.New("q3: AnalysisRun already has an RBAC result")
)

type RawWriter interface {
	Put(key string, data []byte) (string, error)
	Delete(key string) error
}
type ResultWriter interface {
	SaveQ3Result(context.Context, domain.Evidence, []domain.Finding) error
}
type PersistedResult struct {
	Evidence          domain.Evidence
	Findings          []domain.Finding
	CompleteCoverage  bool
	MetadataPersisted bool
}
type ResultService struct {
	Mapper ResultMapper
	Raw    RawWriter
	Writer ResultWriter
}

func (s ResultService) Process(ctx context.Context, run domain.AnalysisRun, outcome Outcome) (PersistedResult, error) {
	if ctx == nil || s.Raw == nil || s.Writer == nil {
		return PersistedResult{}, ErrPersistence
	}
	if err := ctx.Err(); err != nil {
		return PersistedResult{}, ErrPersistence
	}
	mapped, err := s.Mapper.Map(run, outcome)
	if err != nil {
		return PersistedResult{}, err
	}
	if mapped.Evidence.Source != "RBAC_ANALYZER" || mapped.Evidence.RawRef != "" || len(mapped.Artifact) == 0 {
		return PersistedResult{}, ErrInvalidResult
	}
	digest := sha256.Sum256(mapped.Artifact)
	want, ok := mapped.Evidence.Attributes["artifact_sha256"].(string)
	if !ok || !equalHex(want, digest[:]) {
		return PersistedResult{}, ErrInvalidResult
	}
	key := "q3/" + run.AnalysisRunID + "/" + mapped.Evidence.EvidenceID + ".json"
	rawRef, err := s.Raw.Put(key, mapped.Artifact)
	if err != nil {
		if errors.Is(err, rawEvidence.ErrAlreadyExists) {
			return PersistedResult{}, ErrDuplicateResult
		}
		return PersistedResult{}, ErrPersistence
	}
	e := mapped.Evidence
	e.RawRef = rawRef
	if err := s.Writer.SaveQ3Result(ctx, e, mapped.Findings); err != nil {
		cleanupErr := s.Raw.Delete(rawRef)
		if errors.Is(err, storage.ErrAlreadyExists) {
			if cleanupErr != nil {
				return PersistedResult{}, fmt.Errorf("%w (orphan artifact cleanup failed)", ErrDuplicateResult)
			}
			return PersistedResult{}, ErrDuplicateResult
		}
		if cleanupErr != nil {
			return PersistedResult{}, fmt.Errorf("%w (orphan artifact cleanup failed)", ErrPersistence)
		}
		return PersistedResult{}, ErrPersistence
	}
	return PersistedResult{Evidence: e, Findings: append([]domain.Finding(nil), mapped.Findings...), CompleteCoverage: mapped.CompleteCoverage, MetadataPersisted: true}, nil
}

func VerifyArtifact(e domain.Evidence, artifact []byte) error {
	want, ok := e.Attributes["artifact_sha256"].(string)
	if !ok || len(want) != sha256.Size*2 {
		return ErrInvalidResult
	}
	sum := sha256.Sum256(artifact)
	if !equalHex(want, sum[:]) {
		return ErrInvalidResult
	}
	return nil
}
func equalHex(want string, sum []byte) bool {
	return len(want) == len(sum)*2 && want == hex.EncodeToString(sum)
}
