package idgen_test

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
)

// countingEntropy is a deterministic Entropy source for tests.
//
// It increments a counter and writes it big-endian, so successive IDs never draw
// identical random components. It is NOT cryptographically random and must only
// ever be used in tests.
type countingEntropy struct {
	mu      sync.Mutex
	counter byte
}

func (e *countingEntropy) Read(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range p {
		e.counter++
		p[i] = e.counter
	}
	return len(p), nil
}

// fixedClock returns a constant instant.
func fixedClock(t *testing.T, rfc3339 string) clock.Clock {
	t.Helper()
	return clock.NewFixed(rfc3339)
}

// TestNewIDFormat verifies the prefix plus 26-character ULID body shape frozen by
// 01 §2.1 and centralizes generation (TASK-M1-001 Part B).
func TestNewIDFormat(t *testing.T) {
	gen, err := idgen.NewWithEntropy(fixedClock(t, "2026-10-04T10:00:00Z"), &countingEntropy{})
	if err != nil {
		t.Fatalf("NewWithEntropy: %v", err)
	}

	id, err := gen.NewID(domain.PrefixEvidence)
	if err != nil {
		t.Fatalf("NewID: %v", err)
	}

	if !strings.HasPrefix(id, domain.PrefixEvidence) {
		t.Errorf("id %q does not carry the evidence prefix", id)
	}
	body := strings.TrimPrefix(id, domain.PrefixEvidence)
	if len(body) != idgen.EncodedLength {
		t.Errorf("body length = %d, want %d (id %q)", len(body), idgen.EncodedLength, id)
	}
	if !idgen.IsValidID(id) {
		t.Errorf("generated id %q is not valid", id)
	}
	if !idgen.IsValidULID(body) {
		t.Errorf("generated body %q is not a valid ULID", body)
	}
}

// TestAllDomainPrefixesAreAccepted verifies the generator and the domain package
// agree on the frozen prefix table, since idgen deliberately keeps its own copy
// to avoid a dependency inversion.
func TestAllDomainPrefixesAreAccepted(t *testing.T) {
	gen, err := idgen.NewWithEntropy(fixedClock(t, "2026-10-04T10:00:00Z"), &countingEntropy{})
	if err != nil {
		t.Fatalf("NewWithEntropy: %v", err)
	}

	domainPrefixes := map[string]bool{}
	for _, p := range domain.KnownIDPrefixes {
		domainPrefixes[p] = true
	}

	generatorPrefixes := map[string]bool{}
	for _, p := range idgen.KnownPrefixes() {
		generatorPrefixes[p] = true

		if !domain.IsKnownIDPrefix(p) {
			t.Errorf("idgen issues prefix %q which domain does not know", p)
		}
		if _, err := gen.NewID(p); err != nil {
			t.Errorf("NewID(%q) failed: %v", p, err)
		}
	}

	for p := range domainPrefixes {
		if !generatorPrefixes[p] {
			t.Errorf("domain knows prefix %q which idgen cannot issue", p)
		}
	}
}

// TestUnknownPrefixIsRejected verifies modules cannot invent their own ID format.
func TestUnknownPrefixIsRejected(t *testing.T) {
	gen, err := idgen.NewWithEntropy(fixedClock(t, "2026-10-04T10:00:00Z"), &countingEntropy{})
	if err != nil {
		t.Fatalf("NewWithEntropy: %v", err)
	}

	for _, bad := range []string{"", "xyz_", "EVD_", "fnd", "fnd-"} {
		if _, err := gen.NewID(bad); err == nil {
			t.Errorf("NewID(%q) succeeded; unknown prefixes must be rejected", bad)
		}
	}
}

// TestIDsAreUniqueWithinSameMillisecond verifies the monotonic random-component
// increment, which is what makes generated IDs collision-free in one process.
func TestIDsAreUniqueWithinSameMillisecond(t *testing.T) {
	gen, err := idgen.NewWithEntropy(fixedClock(t, "2026-10-04T10:00:00Z"), &countingEntropy{})
	if err != nil {
		t.Fatalf("NewWithEntropy: %v", err)
	}

	const count = 5000
	seen := make(map[string]struct{}, count)
	for i := 0; i < count; i++ {
		id, err := gen.NewID(domain.PrefixFinding)
		if err != nil {
			t.Fatalf("NewID #%d: %v", i, err)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate id generated: %s", id)
		}
		seen[id] = struct{}{}
	}
}

// TestIDsAreLexicographicallySortable verifies ULID ordering, which lets the
// platform sort by ID without a database sequence.
func TestIDsAreLexicographicallySortable(t *testing.T) {
	realClock := clock.System{}
	gen := idgen.New(realClock)

	first, err := gen.NewIDAt(domain.PrefixAnalysisRun, time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewIDAt: %v", err)
	}
	second, err := gen.NewIDAt(domain.PrefixAnalysisRun, time.Date(2026, 10, 4, 10, 0, 1, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewIDAt: %v", err)
	}

	if !(first < second) {
		t.Errorf("expected %s < %s for a later timestamp", first, second)
	}
	if !idgen.Newer(second, first) {
		t.Errorf("Newer(%s, %s) = false, want true", second, first)
	}
	if idgen.Newer(first, second) {
		t.Errorf("Newer(%s, %s) = true, want false", first, second)
	}
}

// TestClockGoingBackwardsStaysMonotonic verifies an NTP-style correction cannot
// produce an ID that sorts before one already issued.
func TestClockGoingBackwardsStaysMonotonic(t *testing.T) {
	gen, err := idgen.NewWithEntropy(clock.System{}, &countingEntropy{})
	if err != nil {
		t.Fatalf("NewWithEntropy: %v", err)
	}

	later := time.Date(2026, 10, 4, 10, 0, 10, 0, time.UTC)
	earlier := time.Date(2026, 10, 4, 10, 0, 9, 0, time.UTC)

	first, err := gen.NewIDAt(domain.PrefixSnapshot, later)
	if err != nil {
		t.Fatalf("NewIDAt: %v", err)
	}
	second, err := gen.NewIDAt(domain.PrefixSnapshot, earlier)
	if err != nil {
		t.Fatalf("NewIDAt: %v", err)
	}

	if !(first < second) {
		t.Errorf("clock regression broke monotonicity: %s !< %s", first, second)
	}
}

// TestIDsAreUniqueConcurrently verifies the generator is safe for concurrent use,
// which matters because a bounded worker pool will issue IDs in parallel.
func TestIDsAreUniqueConcurrently(t *testing.T) {
	gen, err := idgen.NewWithEntropy(clock.System{}, &countingEntropy{})
	if err != nil {
		t.Fatalf("NewWithEntropy: %v", err)
	}

	const goroutines = 16
	const perGoroutine = 200

	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		all = make(map[string]struct{}, goroutines*perGoroutine)
	)

	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func() {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				id, err := gen.NewID(domain.PrefixIncident)
				if err != nil {
					t.Errorf("NewID: %v", err)
					return
				}
				mu.Lock()
				if _, dup := all[id]; dup {
					t.Errorf("duplicate id under concurrency: %s", id)
				}
				all[id] = struct{}{}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if len(all) != goroutines*perGoroutine {
		t.Errorf("generated %d unique ids, want %d", len(all), goroutines*perGoroutine)
	}
}

// TestValidateRejectsMalformedIDs covers the ID validation helper.
func TestValidateRejectsMalformedIDs(t *testing.T) {
	valid, err := idgen.New(clock.System{}).NewID(domain.PrefixControl)
	if err != nil {
		t.Fatalf("NewID: %v", err)
	}
	if !idgen.IsValidID(valid) {
		t.Errorf("generated id %q rejected by IsValidID", valid)
	}

	invalid := []string{
		"",
		"fnd_",
		"fnd_short",
		"fnd_" + strings.Repeat("A", idgen.EncodedLength+1),
		"unknownprefix_" + strings.Repeat("A", idgen.EncodedLength),
		// Crockford base32 excludes I, L, O and U.
		"fnd_" + strings.Repeat("I", idgen.EncodedLength),
		"fnd_" + strings.Repeat("L", idgen.EncodedLength),
		"fnd_" + strings.Repeat("O", idgen.EncodedLength),
		"fnd_" + strings.Repeat("U", idgen.EncodedLength),
		"fnd_" + strings.Repeat("a", idgen.EncodedLength),
	}

	for _, id := range invalid {
		if idgen.IsValidID(id) {
			t.Errorf("IsValidID(%q) = true, want false", id)
		}
	}
}

// TestEntropyFailureIsReported verifies a broken entropy source surfaces an error
// instead of silently producing a weak ID.
func TestEntropyFailureIsReported(t *testing.T) {
	gen, err := idgen.NewWithEntropy(clock.System{}, failingEntropy{})
	if err != nil {
		t.Fatalf("NewWithEntropy: %v", err)
	}

	if _, err := gen.NewID(domain.PrefixRisk); err == nil {
		t.Fatal("NewID succeeded despite a failing entropy source")
	}
}

// TestNewWithEntropyRejectsNil verifies construction validation.
func TestNewWithEntropyRejectsNil(t *testing.T) {
	if _, err := idgen.NewWithEntropy(clock.System{}, nil); err == nil {
		t.Error("NewWithEntropy accepted a nil entropy source")
	}
}

// TestNilGeneratorIsSafe verifies a nil generator returns an error instead of
// panicking, which keeps bootstrap failures diagnosable.
func TestNilGeneratorIsSafe(t *testing.T) {
	var gen *idgen.Generator

	if _, err := gen.NewID(domain.PrefixEvidence); err == nil {
		t.Error("nil generator NewID succeeded")
	}
}

// failingEntropy always fails.
type failingEntropy struct{}

func (failingEntropy) Read(p []byte) (int, error) {
	return 0, errEntropyUnavailable
}

// errEntropyUnavailable simulates an exhausted entropy source.
var errEntropyUnavailable = errors.New("entropy unavailable")
