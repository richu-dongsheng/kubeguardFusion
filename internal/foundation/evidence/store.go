// Package evidence implements the filesystem Raw Evidence Store.
//
// Responsibilities (05 §15, §28):
//
//	EvidenceRepository -> canonical Evidence metadata and refs   (SQLite, see internal/storage/sqlite)
//	RawEvidenceStore   -> raw tool artifacts (JSON/JSONL/SBOM/report) on disk
//
// Raw tool output is stored here and linked from canonical Evidence by raw_ref.
// Raw evidence is treated as immutable: Put never overwrites an existing key.
//
// This package intentionally contains ZERO tool-specific logic. It knows nothing
// about Trivy, KubeGuard, Falco, Tetragon, Hubble or SBOM formats; it only stores
// opaque bytes under a logical, caller-chosen key.
//
// Security rules enforced here:
//
//   - callers pass LOGICAL keys, never absolute paths;
//   - every key segment is sanitized and traversal ("..", absolute paths,
//     volume names, control characters) is rejected, not silently normalized;
//   - writes go to a temporary file in the same directory and are then renamed,
//     so a reader never observes a half-written artifact.
package evidence

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// MaxKeySegments bounds the depth of a logical key.
const MaxKeySegments = 8

// MaxSegmentLength bounds a single key segment, which also keeps well inside
// filesystem name limits once a suffix is appended.
const MaxSegmentLength = 96

// segmentPattern is the allowed shape of one logical key segment: a conservative
// allow-list. Anything else is rejected rather than sanitized, so a caller can
// never reach an unexpected path by accident.
var segmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Errors returned by the store. They are sentinel values so callers can branch
// with errors.Is instead of matching strings.
var (
	// ErrInvalidKey means the logical key is empty or malformed.
	ErrInvalidKey = errors.New("evidence: invalid key")
	// ErrPathTraversal means the key attempted to escape the store root.
	ErrPathTraversal = errors.New("evidence: key must not escape the evidence root")
	// ErrAlreadyExists means a raw artifact already exists for that key.
	ErrAlreadyExists = errors.New("evidence: raw artifact already exists")
	// ErrTooLarge means the payload exceeds the configured maximum size.
	ErrTooLarge = errors.New("evidence: payload exceeds maximum size")
	// ErrNotFound means no raw artifact exists for that key.
	ErrNotFound = errors.New("evidence: raw artifact not found")
)

// Store is a filesystem-backed raw evidence store rooted at a single directory.
type Store struct {
	root     string
	maxBytes int64
}

// Options configures a Store.
type Options struct {
	// Root is the directory raw evidence is written under. It is created if
	// missing. Required.
	Root string
	// MaxBytes bounds a single artifact. Zero or negative disables the limit,
	// which should only be done deliberately.
	MaxBytes int64
}

// New creates a Store, creating the root directory when needed.
func New(opts Options) (*Store, error) {
	if strings.TrimSpace(opts.Root) == "" {
		return nil, errors.New("evidence: root directory must not be empty")
	}
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return nil, fmt.Errorf("evidence: resolve root directory: %w", err)
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, fmt.Errorf("evidence: create root directory: %w", err)
	}

	// Resolve symlinks once so traversal checks compare against the real root.
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}

	return &Store{root: root, maxBytes: opts.MaxBytes}, nil
}

// Root returns the absolute root directory of the store.
func (s *Store) Root() string { return s.root }

// Put stores raw bytes under a logical key and returns the logical raw_ref that
// canonical Evidence records should carry.
//
// The key is a slash-separated logical path, for example
// "trivy/2026-10-04/deployment-payment-api" or
// "kubeguard/run_01J8ZN..../report.json". Callers must not pass absolute paths.
//
// Returns ErrAlreadyExists if an artifact with that key is already present:
// raw evidence is immutable, so a caller that wants a new revision must choose a
// new key (for example by including the analysis run ID).
func (s *Store) Put(key string, data []byte) (string, error) {
	if s == nil {
		return "", errors.New("evidence: nil store")
	}
	if s.maxBytes > 0 && int64(len(data)) > s.maxBytes {
		return "", fmt.Errorf("%w: %d bytes exceeds limit of %d", ErrTooLarge, len(data), s.maxBytes)
	}

	relative, err := NormalizeKey(key)
	if err != nil {
		return "", err
	}

	absolute, err := s.resolve(relative)
	if err != nil {
		return "", err
	}

	if _, err := os.Stat(absolute); err == nil {
		return "", fmt.Errorf("%w: %s", ErrAlreadyExists, relative)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("evidence: inspect existing artifact: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(absolute), 0o750); err != nil {
		return "", fmt.Errorf("evidence: create key directory: %w", err)
	}
	if err := writeFileAtomic(absolute, data); err != nil {
		return "", err
	}
	return relative, nil
}

// PutReader streams raw bytes from r under a logical key.
//
// It is a convenience wrapper for adapters that hold a stream rather than a
// slice. The payload is buffered in memory because Put works on bytes; the size
// limit is enforced while reading, so an unbounded stream cannot exhaust memory.
func (s *Store) PutReader(key string, r io.Reader) (string, error) {
	if s == nil {
		return "", errors.New("evidence: nil store")
	}
	if r == nil {
		return "", errors.New("evidence: reader must not be nil")
	}

	limit := s.maxBytes
	reader := r
	if limit > 0 {
		// Read one extra byte so an over-limit payload is detectable.
		reader = io.LimitReader(r, limit+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return "", fmt.Errorf("evidence: read payload: %w", err)
	}
	if limit > 0 && int64(len(data)) > limit {
		return "", fmt.Errorf("%w: exceeds limit of %d", ErrTooLarge, limit)
	}
	return s.Put(key, data)
}

// Get returns the raw bytes stored under a logical key.
func (s *Store) Get(key string) ([]byte, error) {
	if s == nil {
		return nil, errors.New("evidence: nil store")
	}
	relative, err := NormalizeKey(key)
	if err != nil {
		return nil, err
	}
	absolute, err := s.resolve(relative)
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(absolute)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, relative)
		}
		return nil, fmt.Errorf("evidence: read artifact: %w", err)
	}
	return data, nil
}

// Exists reports whether a raw artifact exists for the logical key.
func (s *Store) Exists(key string) (bool, error) {
	if s == nil {
		return false, errors.New("evidence: nil store")
	}
	relative, err := NormalizeKey(key)
	if err != nil {
		return false, err
	}
	absolute, err := s.resolve(relative)
	if err != nil {
		return false, err
	}

	info, err := os.Stat(absolute)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("evidence: stat artifact: %w", err)
	}
	return !info.IsDir(), nil
}

// Delete removes a raw artifact. It exists for lab reset tooling; the response
// path must never delete evidence that an audit trail points at.
func (s *Store) Delete(key string) error {
	if s == nil {
		return errors.New("evidence: nil store")
	}
	relative, err := NormalizeKey(key)
	if err != nil {
		return err
	}
	absolute, err := s.resolve(relative)
	if err != nil {
		return err
	}
	if err := os.Remove(absolute); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrNotFound, relative)
		}
		return fmt.Errorf("evidence: delete artifact: %w", err)
	}
	return nil
}

// resolve maps a normalized logical key to an absolute path and verifies that
// the result is still inside the store root.
//
// NormalizeKey already rejects traversal, so this is defence in depth: it also
// catches a root that itself contains a symlink pointing outside.
func (s *Store) resolve(relative string) (string, error) {
	absolute := filepath.Join(s.root, filepath.FromSlash(relative))

	// Only inspect the existing prefix of the path; the leaf may not exist yet.
	existing := absolute
	for {
		if _, err := os.Lstat(existing); err == nil {
			break
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			break
		}
		existing = parent
	}
	real, err := filepath.EvalSymlinks(existing)
	if err != nil {
		// The root always exists, so an error here means an unreadable path.
		return "", fmt.Errorf("evidence: resolve artifact path: %w", err)
	}
	rootReal, err := filepath.EvalSymlinks(s.root)
	if err != nil {
		return "", fmt.Errorf("evidence: resolve root: %w", err)
	}
	if real != rootReal && !strings.HasPrefix(real, rootReal+string(os.PathSeparator)) {
		return "", ErrPathTraversal
	}
	return absolute, nil
}

// NormalizeKey validates a logical key and returns it in canonical slash form.
//
// A valid key is 1..MaxKeySegments segments separated by "/", where each segment
// matches a conservative allow-list. Rejected outright, never normalized:
//
//	""                       empty key
//	"/abs/path"              absolute path
//	"../etc/passwd"          parent traversal
//	"C:\\Windows\\system32"  Windows volume / absolute path
//	"a//b", "a/", "/a"       empty segments
//	".", ".."                current / parent directory
//	"a\x00b"                 control characters
func NormalizeKey(key string) (string, error) {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return "", fmt.Errorf("%w: key must not be empty", ErrInvalidKey)
	}

	// Reject any control character before splitting, so a NUL byte cannot be
	// used to truncate a path inside a syscall.
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: key must not contain control characters", ErrInvalidKey)
		}
	}

	// Reject absolute paths and Windows volume-relative forms explicitly, so the
	// error is a clear traversal rejection rather than a confusing segment error.
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") {
		return "", fmt.Errorf("%w: absolute paths are not accepted", ErrPathTraversal)
	}
	if len(trimmed) >= 2 && trimmed[1] == ':' {
		return "", fmt.Errorf("%w: absolute paths are not accepted", ErrPathTraversal)
	}

	// Accept either separator so callers cannot smuggle a traversal through a
	// backslash on one platform and a slash on another.
	unified := strings.ReplaceAll(trimmed, "\\", "/")
	segments := strings.Split(unified, "/")

	if len(segments) > MaxKeySegments {
		return "", fmt.Errorf("%w: key must not exceed %d segments", ErrInvalidKey, MaxKeySegments)
	}

	for _, seg := range segments {
		switch {
		case seg == "":
			return "", fmt.Errorf("%w: key must not contain empty segments", ErrInvalidKey)
		case seg == "." || seg == "..":
			return "", fmt.Errorf("%w: key must not contain %q", ErrPathTraversal, seg)
		case len(seg) > MaxSegmentLength:
			return "", fmt.Errorf("%w: segment exceeds %d characters", ErrInvalidKey, MaxSegmentLength)
		case !segmentPattern.MatchString(seg):
			return "", fmt.Errorf("%w: segment %q is not an allowed name", ErrInvalidKey, seg)
		}
	}

	return strings.Join(segments, "/"), nil
}

// writeFileAtomic writes data to a temporary file in the destination directory
// and renames it into place.
//
// Rename on the same filesystem is atomic on both Windows and Linux, which is
// strong enough for the competition platform: a reader either sees the previous
// state (nothing) or the complete artifact, never a partial write.
func writeFileAtomic(destination string, data []byte) error {
	dir := filepath.Dir(destination)

	tmp, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(destination)+"-*")
	if err != nil {
		return fmt.Errorf("evidence: create temporary file: %w", err)
	}
	tmpName := tmp.Name()

	// Best-effort cleanup: a successful rename makes this a no-op.
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("evidence: write temporary file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("evidence: sync temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("evidence: close temporary file: %w", err)
	}
	if err := os.Rename(tmpName, destination); err != nil {
		return fmt.Errorf("evidence: commit artifact: %w", err)
	}
	return nil
}

// DefaultKey builds a conventional logical key for a tool artifact.
//
// It is a naming convention helper, not tool-specific logic: adapters may always
// choose their own key. The convention is
//
//	<source>/<subject>/<timestamp>-<name>
//
// with every component sanitized into an allowed segment. It never produces a
// path that escapes the store.
func DefaultKey(source, subject string, at time.Time, name string) string {
	segments := []string{
		sanitizeSegment(source, "unknown-source"),
		sanitizeSegment(subject, "unknown-subject"),
		at.UTC().Format("20060102T150405Z"),
		sanitizeSegment(name, "artifact"),
	}
	return strings.Join(segments, "/")
}

// sanitizeSegment coerces an arbitrary label into one allowed segment.
//
// Dots are dropped rather than kept: a sanitized segment must never contain ".."
// anywhere, not merely avoid being exactly "..", so a label cannot leave a
// traversal-looking string in a logical key or on disk.
func sanitizeSegment(value, fallback string) string {
	var b strings.Builder
	lastWasDash := false

	for _, r := range value {
		if b.Len() >= MaxSegmentLength {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastWasDash = false
		case r == '_':
			if b.Len() > 0 {
				b.WriteRune(r)
				lastWasDash = false
			}
		case r == '-':
			// A leading or doubled separator would look sloppy; collapse it.
			if b.Len() > 0 && !lastWasDash {
				b.WriteRune(r)
				lastWasDash = true
			}
		default:
			// Collapse runs of disallowed characters (including '.', '/', '\')
			// into a single dash.
			if b.Len() > 0 && !lastWasDash {
				b.WriteByte('-')
				lastWasDash = true
			}
		}
	}

	out := strings.Trim(b.String(), "-_")
	if out == "" || !segmentPattern.MatchString(out) || strings.Contains(out, "..") {
		return fallback
	}
	return out
}
