// Package idgen centralizes platform ID generation.
//
// Design constraints from TASK-M1-001 Part B:
//
//   - globally unique enough for a single-node competition platform;
//   - easy to serialize and debug;
//   - no distributed ID service;
//   - one well-established lightweight approach, centralized here.
//
// The chosen approach is a ULID: a 48-bit millisecond timestamp followed by
// 80 bits of randomness, rendered as 26 Crockford base32 characters. ULIDs are
// lexicographically sortable by creation time, which makes debugging and
// "latest first" queries trivial without a database sequence.
//
// Dependency note: this package lives in the platform foundation layer
// (05 §49) and therefore must NOT import the domain package. It keeps its own
// copy of the frozen ID prefix table from 01 §2.1, and a test asserts that the
// copy stays identical to domain.KnownIDPrefixes.
package idgen

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

// Prefix constants, mirroring the frozen 01 §2.1 table.
const (
	PrefixWorkload    = "wl_"
	PrefixEvidence    = "evd_"
	PrefixFinding     = "fnd_"
	PrefixControl     = "ctl_"
	PrefixAttackPath  = "path_"
	PrefixIncident    = "inc_"
	PrefixRisk        = "risk_"
	PrefixAction      = "act_"
	PrefixSnapshot    = "snap_"
	PrefixAnalysisRun = "run_"
)

// knownPrefixes is the complete set of prefixes the platform may issue.
var knownPrefixes = []string{
	PrefixWorkload,
	PrefixEvidence,
	PrefixFinding,
	PrefixControl,
	PrefixAttackPath,
	PrefixIncident,
	PrefixRisk,
	PrefixAction,
	PrefixSnapshot,
	PrefixAnalysisRun,
}

// KnownPrefixes returns a copy of the prefix table, used by tests to assert it
// stays in sync with the domain package.
func KnownPrefixes() []string {
	out := make([]string, len(knownPrefixes))
	copy(out, knownPrefixes)
	return out
}

// IsKnownPrefix reports whether prefix is issued by the platform.
func IsKnownPrefix(prefix string) bool {
	for _, p := range knownPrefixes {
		if p == prefix {
			return true
		}
	}
	return false
}

// ulidAlphabet is Crockford base32, excluding I, L, O and U.
const ulidAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// alphabetIndex maps an ASCII byte to its position in ulidAlphabet, or 0xFF when
// the byte is not part of the alphabet. It keeps validation allocation-free.
var alphabetIndex = func() [256]byte {
	var idx [256]byte
	for i := range idx {
		idx[i] = 0xFF
	}
	for i := 0; i < len(ulidAlphabet); i++ {
		idx[ulidAlphabet[i]] = byte(i)
	}
	return idx
}()

const (
	// EncodedLength is the fixed length of a ULID body.
	EncodedLength = 26
	// timeChars is how many characters encode the 48-bit timestamp.
	timeChars = 10
	// randomBytes is the number of entropy bytes consumed per ID.
	randomBytes = 10
)

// Entropy produces random bytes. crypto/rand.Reader is the production source;
// tests substitute a deterministic reader.
type Entropy interface {
	Read(p []byte) (int, error)
}

// Generator creates prefixed platform IDs.
//
// A Generator is safe for concurrent use. Within the same millisecond it
// increments the random component instead of drawing new entropy, which keeps
// IDs monotonic and collision-free inside one process.
type Generator struct {
	clk clock.Clock

	mu       sync.Mutex
	entropy  Entropy
	lastTime uint64
	lastRand [randomBytes]byte
}

// New builds a Generator using crypto/rand and the supplied clock. A nil clock
// falls back to the system clock so callers cannot accidentally lose ordering.
func New(clk clock.Clock) *Generator {
	if clk == nil {
		clk = clock.System{}
	}
	return &Generator{clk: clk, entropy: rand.Reader}
}

// NewWithEntropy builds a Generator with an explicit entropy source. It is
// intended for tests and fixtures; passing a nil source is an error.
func NewWithEntropy(clk clock.Clock, e Entropy) (*Generator, error) {
	if e == nil {
		return nil, errors.New("idgen: entropy source must not be nil")
	}
	if clk == nil {
		clk = clock.System{}
	}
	return &Generator{clk: clk, entropy: e}, nil
}

// NewID returns a fresh prefixed ID such as "evd_01J8ZN...".
//
// The prefix must be one of the frozen prefixes; modules must not invent their
// own ID format.
func (g *Generator) NewID(prefix string) (string, error) {
	if g == nil {
		return "", errors.New("idgen: nil generator")
	}
	return g.NewIDAt(prefix, g.clk.Now())
}

// NewIDAt returns a fresh prefixed ID for an explicit timestamp. Supplying the
// timestamp keeps generation consistent with the platform Clock.
func (g *Generator) NewIDAt(prefix string, t time.Time) (string, error) {
	if g == nil {
		return "", errors.New("idgen: nil generator")
	}
	if !IsKnownPrefix(prefix) {
		return "", fmt.Errorf("idgen: unknown ID prefix %q", prefix)
	}

	body, err := g.newBody(t)
	if err != nil {
		return "", err
	}
	return prefix + body, nil
}

// newBody produces the 26-character ULID body.
func (g *Generator) newBody(t time.Time) (string, error) {
	ms := uint64(t.UTC().UnixMilli())

	g.mu.Lock()
	defer g.mu.Unlock()

	switch {
	case ms > g.lastTime:
		if _, err := io.ReadFull(g.entropy, g.lastRand[:]); err != nil {
			return "", fmt.Errorf("idgen: read entropy: %w", err)
		}
		g.lastTime = ms

	case ms == g.lastTime:
		if err := incrementRandom(&g.lastRand); err != nil {
			// Entropy exhausted inside one millisecond. Borrow the next
			// millisecond rather than emitting a duplicate ID.
			g.lastTime++
			if _, err := io.ReadFull(g.entropy, g.lastRand[:]); err != nil {
				return "", fmt.Errorf("idgen: read entropy: %w", err)
			}
		}

	default:
		// Clock moved backwards (for example an NTP correction). Stay monotonic
		// by keeping the last timestamp, so an ID is never ordered before an ID
		// that was already issued.
		if err := incrementRandom(&g.lastRand); err != nil {
			g.lastTime++
			if _, err := io.ReadFull(g.entropy, g.lastRand[:]); err != nil {
				return "", fmt.Errorf("idgen: read entropy: %w", err)
			}
		}
		ms = g.lastTime
	}

	return encode(ms, g.lastRand), nil
}

// incrementRandom treats the random component as a big-endian integer and adds
// one. It returns an error on overflow.
func incrementRandom(b *[randomBytes]byte) error {
	for i := len(b) - 1; i >= 0; i-- {
		b[i]++
		if b[i] != 0 {
			return nil
		}
	}
	return errors.New("idgen: random component overflow")
}

// encode renders the timestamp and random component as 26 Crockford base32
// characters. The timestamp occupies the leading 10 characters so that IDs sort
// lexicographically by creation time.
func encode(ms uint64, rnd [randomBytes]byte) string {
	var out [EncodedLength]byte

	// Encode the 80-bit random component from least significant character to
	// most significant character.
	for i := EncodedLength - 1; i >= timeChars; i-- {
		out[i] = ulidAlphabet[rnd[randomBytes-1]&0x1F]
		shiftRandomRight(&rnd)
	}

	// Encode the 48-bit timestamp. The 10-character field is wider than 48 bits,
	// so the leading character only ever uses its low 3 bits.
	for i := timeChars - 1; i >= 0; i-- {
		out[i] = ulidAlphabet[ms&0x1F]
		ms >>= 5
	}

	return string(out[:])
}

// shiftRandomRight shifts the big-endian 80-bit value right by 5 bits.
func shiftRandomRight(b *[randomBytes]byte) {
	var carry byte
	for i := 0; i < len(b); i++ {
		nextCarry := b[i] & 0x1F
		b[i] = (b[i] >> 5) | (carry << 3)
		carry = nextCarry
	}
}

// IsValidID reports whether s is a platform ID: a known prefix followed by a
// syntactically valid ULID body.
func IsValidID(s string) bool {
	for _, prefix := range knownPrefixes {
		if len(s) == len(prefix)+EncodedLength && s[:len(prefix)] == prefix {
			return IsValidULID(s[len(prefix):])
		}
	}
	return false
}

// IsValidULID reports whether s is a syntactically valid ULID body: exactly 26
// Crockford base32 characters.
func IsValidULID(s string) bool {
	if len(s) != EncodedLength {
		return false
	}
	for i := 0; i < len(s); i++ {
		if alphabetIndex[s[i]] == 0xFF {
			return false
		}
	}
	return true
}

// Newer reports whether ID a was issued after ID b, using ULID lexicographic
// ordering. It returns false when either ID is malformed.
func Newer(a, b string) bool {
	if !IsValidID(a) || !IsValidID(b) {
		return false
	}
	return a > b
}
