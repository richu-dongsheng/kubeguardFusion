package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

// timeLayout is how timestamps are persisted.
//
// RFC3339Nano in UTC is used rather than a Unix integer so that a stored row is
// readable during debugging and matches the JSON contract (01 §2.4). Fixed
// 9-digit nanoseconds keep lexicographic ordering equal to chronological
// ordering, so ORDER BY created_at is correct without extra columns.
const timeLayout = "2006-01-02T15:04:05.000000000Z07:00"

// nowUTC returns the current time in UTC. It is only used for storage-level
// bookkeeping such as the migration log; domain timestamps come from the
// platform Clock so they stay injectable and testable.
func nowUTC() time.Time { return time.Now().UTC() }

// nullText maps an empty string onto SQL NULL.
//
// It exists for genuinely optional foreign keys such as analysis_run_id on a
// Finding or Evidence: several canonical objects may exist outside any analysis
// run, and an empty string must not be stored as if it were a real reference.
func nullText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// nullInt64 maps a zero value onto SQL NULL for optional numeric columns.
func nullInt64(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// formatTime renders a timestamp for storage.
func formatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

// formatTimePtr renders a nullable timestamp for storage.
func formatTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return formatTime(*t)
}

// parseTime reads a stored timestamp.
func parseTime(s string) (time.Time, error) {
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		// Tolerate any RFC3339 variant rather than failing a read on a value
		// written by an older build.
		t2, err2 := time.Parse(time.RFC3339Nano, s)
		if err2 != nil {
			return time.Time{}, fmt.Errorf("sqlite: parse timestamp %q: %w", s, err)
		}
		return t2.UTC(), nil
	}
	return t.UTC(), nil
}

// parseTimePtr reads a nullable stored timestamp.
func parseTimePtr(ns sql.NullString) (*time.Time, error) {
	if !ns.Valid || ns.String == "" {
		return nil, nil
	}
	t, err := parseTime(ns.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// wrapNotFound maps sql.ErrNoRows onto the storage sentinel error.
func wrapNotFound(err error, what string) error {
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %s", storage.ErrNotFound, what)
	}
	return err
}

// isUniqueViolation reports whether an error is a SQLite UNIQUE constraint
// failure. It matches the driver's message rather than depending on a
// driver-specific error type, keeping the repository free of driver coupling.
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return contains(msg, "UNIQUE constraint failed") || contains(msg, "constraint failed: UNIQUE")
}

// isForeignKeyViolation reports whether an error is a SQLite FOREIGN KEY
// constraint failure.
func isForeignKeyViolation(err error) bool {
	if err == nil {
		return false
	}
	return contains(err.Error(), "FOREIGN KEY constraint failed")
}

// contains is a small case-insensitive substring check.
func contains(haystack, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	if len(needle) > len(haystack) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if equalFold(haystack[i:i+len(needle)], needle) {
			return true
		}
	}
	return false
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// requireContext rejects an unusable context early so failures are clear.
func requireContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("sqlite: context must not be nil")
	}
	return nil
}

// normalizeLimit clamps a caller-supplied row limit.
func normalizeLimit(limit int) int {
	switch {
	case limit <= 0:
		return 100
	case limit > 1000:
		return 1000
	default:
		return limit
	}
}

// requireNonEmpty rejects an empty identifier with a clear message.
func requireNonEmpty(field, value string) error {
	if value == "" {
		return fmt.Errorf("%w: %s must not be empty", storage.ErrInvalidArgument, field)
	}
	return nil
}

// workloadKey is the stable workload identity used for joins and lookups. It
// matches domain.WorkloadRef.LogicalKey: cluster + namespace + kind + name.
func workloadKey(ref domain.WorkloadRef) string { return ref.LogicalKey() }
