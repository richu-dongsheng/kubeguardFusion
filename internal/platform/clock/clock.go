// Package clock provides the platform's single time source.
//
// Every timestamp that ends up in a canonical domain object must come from a
// Clock so tests can be deterministic and so the codebase never scatters
// time.Now() calls.
package clock

import "time"

// Clock supplies the current time.
type Clock interface {
	Now() time.Time
}

// System is the production Clock backed by the operating system clock. It
// always returns UTC, matching the RFC3339/UTC rule in 01 §2.4.
type System struct{}

// Now returns the current UTC time.
func (System) Now() time.Time { return time.Now().UTC() }

// Fixed is a test Clock that always returns the same instant.
type Fixed struct {
	T time.Time
}

// Now returns the fixed instant.
func (f Fixed) Now() time.Time { return f.T }

// NewFixed builds a Fixed clock from an RFC3339 string. It panics on a malformed
// value because it exists only for tests and fixtures.
func NewFixed(rfc3339 string) Fixed {
	t, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		panic("clock.NewFixed: invalid RFC3339 timestamp: " + rfc3339)
	}
	return Fixed{T: t.UTC()}
}
