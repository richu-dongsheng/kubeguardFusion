package clock_test

import (
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

// TestSystemClockReturnsUTC verifies every timestamp the platform records is UTC,
// matching the RFC3339/UTC rule in 01 §2.4.
func TestSystemClockReturnsUTC(t *testing.T) {
	now := clock.System{}.Now()

	if now.IsZero() {
		t.Fatal("system clock returned the zero time")
	}
	if now.Location() != time.UTC {
		t.Errorf("system clock location = %v, want UTC", now.Location())
	}
}

// TestSystemClockIsMonotonic verifies successive reads do not go backwards.
func TestSystemClockIsMonotonic(t *testing.T) {
	c := clock.System{}

	first := c.Now()
	time.Sleep(time.Millisecond)
	second := c.Now()

	if second.Before(first) {
		t.Errorf("system clock went backwards: %v then %v", first, second)
	}
}

// TestFixedClockIsDeterministic verifies the test clock.
func TestFixedClockIsDeterministic(t *testing.T) {
	c := clock.NewFixed("2026-10-04T10:00:00Z")

	first := c.Now()
	second := c.Now()

	if !first.Equal(second) {
		t.Errorf("fixed clock drifted: %v then %v", first, second)
	}
	if !first.Equal(time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("fixed clock = %v", first)
	}
	if first.Location() != time.UTC {
		t.Errorf("fixed clock location = %v, want UTC", first.Location())
	}
}

// TestFixedParsesOffsetTimestamps verifies an offset timestamp is normalized to
// UTC rather than preserved as a local time.
func TestFixedParsesOffsetTimestamps(t *testing.T) {
	c := clock.NewFixed("2026-10-04T18:00:00+08:00")

	if got := c.Now(); !got.Equal(time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("offset timestamp = %v, want 2026-10-04T10:00:00Z", got)
	}
}

// TestFixedRejectsMalformedTimestamp documents that a bad fixture fails loudly
// instead of silently producing the zero time.
func TestFixedRejectsMalformedTimestamp(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("NewFixed accepted a malformed timestamp")
		}
	}()

	_ = clock.NewFixed("not-a-timestamp")
}

// TestBothImplementationsSatisfyClock is a compile-time contract check.
func TestBothImplementationsSatisfyClock(t *testing.T) {
	var _ clock.Clock = clock.System{}
	var _ clock.Clock = clock.Fixed{}
	var _ clock.Clock = clock.NewFixed("2026-10-04T10:00:00Z")
}
