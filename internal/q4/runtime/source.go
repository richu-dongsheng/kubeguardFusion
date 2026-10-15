package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultMaxFileBytes = int64(32 << 20)
	DefaultMaxLineBytes = 256 << 10
	DefaultMaxEvents    = 10000
)

var (
	ErrInvalidSourcePath = errors.New("q4: invalid import path")
	ErrSourceTooLarge    = errors.New("q4: import file exceeds size limit")
	ErrLineTooLarge      = errors.New("q4: event line exceeds size limit")
	ErrTooManyEvents     = errors.New("q4: event count exceeds limit")
)

// SourceFile is a bounded snapshot read from a configured import root. The
// caller never receives or persists its absolute path.
type SourceFile struct {
	Content []byte
	SHA256  string
	Size    int64
}

// RuntimeEventSource is deliberately narrow so a later stream source can be
// added without teaching the normalizer about transport details.
type RuntimeEventSource interface {
	ReadFile(ctx context.Context, relativePath string) (SourceFile, error)
}

// JSONLFileSource reads only regular files below one configured root.
type JSONLFileSource struct {
	root        string
	maxFileSize int64
}

func NewJSONLFileSource(root string, maxFileBytes int64) (*JSONLFileSource, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("q4: import root is required")
	}
	if maxFileBytes <= 0 {
		maxFileBytes = DefaultMaxFileBytes
	}
	if maxFileBytes > DefaultMaxFileBytes {
		maxFileBytes = DefaultMaxFileBytes
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, errors.New("q4: import root is invalid")
	}
	if err := os.MkdirAll(absolute, 0o750); err != nil {
		return nil, errors.New("q4: import root is unavailable")
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return nil, errors.New("q4: import root is unavailable")
	}
	return &JSONLFileSource{root: resolved, maxFileSize: maxFileBytes}, nil
}

func (s *JSONLFileSource) ReadFile(ctx context.Context, relativePath string) (SourceFile, error) {
	if s == nil || strings.TrimSpace(relativePath) == "" || filepath.IsAbs(relativePath) || filepath.VolumeName(relativePath) != "" || strings.ContainsRune(relativePath, '\x00') {
		return SourceFile{}, ErrInvalidSourcePath
	}
	clean := filepath.Clean(relativePath)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return SourceFile{}, ErrInvalidSourcePath
	}
	path := filepath.Join(s.root, clean)
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return SourceFile{}, errors.New("q4: import file is unavailable")
	}
	rel, err := filepath.Rel(s.root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return SourceFile{}, ErrInvalidSourcePath
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return SourceFile{}, errors.New("q4: import file is unavailable")
	}
	if info.Size() <= 0 || info.Size() > s.maxFileSize {
		return SourceFile{}, ErrSourceTooLarge
	}
	if err := ctx.Err(); err != nil {
		return SourceFile{}, err
	}
	f, err := os.Open(resolved)
	if err != nil {
		return SourceFile{}, errors.New("q4: import file is unavailable")
	}
	defer f.Close()
	content, err := io.ReadAll(io.LimitReader(f, s.maxFileSize+1))
	if err != nil {
		return SourceFile{}, errors.New("q4: import file could not be read")
	}
	if int64(len(content)) > s.maxFileSize {
		return SourceFile{}, ErrSourceTooLarge
	}
	if err := ctx.Err(); err != nil {
		return SourceFile{}, err
	}
	sum := sha256.Sum256(content)
	return SourceFile{Content: content, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(content))}, nil
}

func validateParserLimits(maxLine, maxEvents int) (int, int, error) {
	if maxLine <= 0 {
		maxLine = DefaultMaxLineBytes
	}
	if maxEvents <= 0 {
		maxEvents = DefaultMaxEvents
	}
	if maxLine > 1<<20 || maxEvents > 100000 {
		return 0, 0, fmt.Errorf("q4: parser limits exceed the hard safety ceiling")
	}
	return maxLine, maxEvents, nil
}
