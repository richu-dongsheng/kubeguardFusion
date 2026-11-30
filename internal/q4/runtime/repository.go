package runtime

import (
	"context"
	"errors"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

var (
	ErrImportExists        = errors.New("q4: source file already imported")
	ErrPersistence         = errors.New("q4: evidence persistence failed")
	ErrEventNotFound       = errors.New("q4: runtime event not found")
	ErrAttributionConflict = errors.New("q4: runtime event attribution changed concurrently")
)

// Repository is Q4-owned persistence behavior. Implementations must commit the
// import record, event rows, import links, and canonical Evidence atomically.
type Repository interface {
	FindImport(ctx context.Context, source, sourceFileSHA256 string) (ImportRecord, bool, error)
	GetEvent(ctx context.Context, source, eventKey string) (RuntimeEvent, error)
	SaveImport(ctx context.Context, record ImportRecord, events []RuntimeEvent) (ImportRecord, error)
	ListImports(ctx context.Context, source string, limit int) ([]ImportRecord, error)
	ListEvents(ctx context.Context, filter ImportFilter) ([]RuntimeEvent, error)
}

// RawWriter is the existing immutable, bounded EvidenceFS boundary.
type RawWriter interface {
	Put(key string, data []byte) (string, error)
	Delete(key string) error
}

// EvidenceReader is used by query callers to verify artifacts after restart.
type EvidenceReader interface {
	Get(key string) ([]byte, error)
}

// AttributionRepository updates only the mutable current attribution
// projection and appends an audit attempt in one SQLite transaction. It must
// never rewrite the original source artifact or canonical event Evidence.
type AttributionRepository interface {
	GetEvent(ctx context.Context, source, eventKey string) (RuntimeEvent, error)
	RecordAttribution(ctx context.Context, attempt AttributionAttempt) (RuntimeEvent, error)
	ListAttributionAttempts(ctx context.Context, source, eventKey string) ([]AttributionAttempt, error)
}

var _ = domain.SchemaVersion
