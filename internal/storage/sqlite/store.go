// Package sqlite implements the platform's SQLite metadata persistence.
//
// Design notes (05 §28, §29, §48):
//
//   - one SQLiteStore can implement several small repository interfaces, while
//     business code depends only on the small interfaces in internal/storage;
//   - canonical metadata and state live in SQLite; raw tool artifacts live in
//     the filesystem evidence store and are linked by raw_ref;
//   - the driver is a pure-Go SQLite implementation (modernc.org/sqlite), chosen
//     to avoid CGO on the Windows development host (05 §28.3);
//   - every row keeps the full canonical JSON document alongside the columns
//     used for querying. Column values are derived from the same doc, so a
//     round trip is exact and schema-version tolerant.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	// Registers the pure-Go "sqlite" database/sql driver.
	_ "modernc.org/sqlite"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/agent"
	q4incident "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/incident"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// DriverName is the database/sql driver registered by modernc.org/sqlite.
const DriverName = "sqlite"

// Options configures a Store.
type Options struct {
	// Path is the SQLite database file. Required. Parent directories are created
	// if missing.
	Path string
	// MaxOpenConns bounds the pool. SQLite serialises writers, and the
	// competition platform runs a tiny in-process worker pool, so a small number
	// is both sufficient and safer than an unbounded pool.
	MaxOpenConns int
	// BusyTimeout is how long a writer waits for a locked database before
	// failing. It absorbs short contention without surfacing SQLITE_BUSY.
	BusyTimeout time.Duration
}

// Store is a SQLite-backed metadata store.
type Store struct {
	db   *sql.DB
	path string
}

// Open opens (creating if needed) the SQLite database and applies migrations.
func Open(ctx context.Context, opts Options) (*Store, error) {
	if strings.TrimSpace(opts.Path) == "" {
		return nil, errors.New("sqlite: database path must not be empty")
	}

	path, err := filepath.Abs(opts.Path)
	if err != nil {
		return nil, fmt.Errorf("sqlite: resolve database path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("sqlite: create database directory: %w", err)
	}

	maxOpen := opts.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 4
	}
	busy := opts.BusyTimeout
	if busy <= 0 {
		busy = 5 * time.Second
	}

	db, err := sql.Open(DriverName, buildDSN(path, busy))
	if err != nil {
		return nil, fmt.Errorf("sqlite: open database: %w", err)
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxOpen)
	db.SetConnMaxLifetime(0)

	store := &Store{db: db, path: path}

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: ping database: %w", err)
	}
	if err := store.Migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

// OpenArchive reads a self-contained, checkpointed replay database without
// running migrations or writing SQLite sidecar files.
func OpenArchive(ctx context.Context, path string) (*Store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("sqlite: replay archive is missing")
	}
	uri := sqliteFileURI(path, "mode=ro&immutable=1&_pragma=query_only(1)")
	db, err := sql.Open(DriverName, uri)
	if err != nil {
		return nil, err
	}
	var version int
	if err := db.QueryRowContext(ctx, "SELECT max(version) FROM schema_migrations").Scan(&version); err != nil || version <= 0 {
		_ = db.Close()
		return nil, errors.New("sqlite: invalid replay schema")
	}
	return &Store{db: db, path: path}, nil
}

// buildDSN assembles the connection string with the pragmas the platform needs.
//
// journal_mode=WAL keeps readers from blocking the writer; foreign_keys=ON keeps
// the reference guards honest; busy_timeout absorbs short write contention.
func buildDSN(path string, busy time.Duration) string {
	params := url.Values{}
	params.Add("_pragma", "busy_timeout("+fmt.Sprintf("%d", busy.Milliseconds())+")")
	params.Add("_pragma", "journal_mode(WAL)")
	params.Add("_pragma", "foreign_keys(ON)")
	params.Add("_pragma", "synchronous(NORMAL)")

	return sqliteFileURI(path, params.Encode())
}

func sqliteFileURI(path, query string) string {
	name := filepath.ToSlash(path)
	if !strings.HasPrefix(name, "/") {
		name = "/" + name
	}
	return (&url.URL{Scheme: "file", Path: name, RawQuery: query}).String()
}

// Path returns the absolute database file path.
func (s *Store) Path() string { return s.path }

// DB exposes the underlying handle for advanced callers such as migrations and
// tests. Application modules must use the repository interfaces instead.
func (s *Store) DB() *sql.DB { return s.db }

// Ping verifies the database is reachable.
func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("sqlite: store is not open")
	}
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("sqlite: ping: %w", err)
	}
	return nil
}

// Close releases the database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Repositories returns the repository set this store implements.
func (s *Store) Repositories() storage.Repositories {
	return storage.Repositories{
		AnalysisRuns: &AnalysisRunRepo{db: s.db},
		Evidence:     &EvidenceRepo{db: s.db},
		Findings:     &FindingRepo{db: s.db},
	}
}

// RuntimeEvents returns the Q4 runtime event repository implemented by this
// existing SQLite store. It does not create a second database or connection.
func (s *Store) RuntimeEvents() *RuntimeEventRepo {
	return &RuntimeEventRepo{db: s.db}
}

// RuntimeIncidents exposes Q4's transactional incident repository over the
// existing SQLite connection.
func (s *Store) RuntimeIncidents() *RuntimeIncidentRepo {
	return &RuntimeIncidentRepo{db: s.db}
}

// AgentRuns exposes the read-only Agent audit repository on the existing
// SQLite database. It is independent from RiskDecision persistence.
func (s *Store) AgentRuns() *AgentRunRepo { return &AgentRunRepo{db: s.db} }

var _ q4runtime.Repository = (*RuntimeEventRepo)(nil)
var _ q4runtime.AttributionRepository = (*RuntimeEventRepo)(nil)
var _ q4incident.Repository = (*RuntimeIncidentRepo)(nil)
var _ agent.Repository = (*AgentRunRepo)(nil)

// WorkloadContexts returns the WorkloadContext snapshot repository.
//
// It is constructed separately from Repositories because its interface is owned
// by the consumer (internal/app/analysis), keeping the dependency direction
// Transport → App → Foundation/Domain intact.
func (s *Store) WorkloadContexts() *WorkloadContextRepo {
	return &WorkloadContextRepo{db: s.db}
}

// WorkloadProfiles returns the Profile skeleton repository.
func (s *Store) WorkloadProfiles() *WorkloadProfileRepo {
	return &WorkloadProfileRepo{db: s.db}
}
