// Package sourcehealth maintains data-source health for the platform.
//
// This is a deliberately small model, not an observability platform (03 §3).
// It exists to protect one security semantic:
//
//	No Alert + Sensor UNAVAILABLE != No Risk
//
// A sensor that is unavailable must never be reported as "runtime clean", and a
// source whose health is unknown must never be treated as fresh or as safe.
package sourcehealth

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

// Well-known source names. They are plain strings because tool coverage grows,
// but these are the sources 03 §3 lists as platform-relevant.
const (
	SourceKubernetesAPI = "KUBERNETES_API"
	SourceTrivy         = "TRIVY"
	SourceCosign        = "COSIGN"
	SourceKubeGuard     = "KUBEGUARD"
	SourceKubeBench     = "KUBE_BENCH"
	SourceHubble        = "HUBBLE"
	SourceAudit         = "AUDIT"
	SourceFalco         = "FALCO"
	SourceTetragon      = "TETRAGON"
	SourceLLMProvider   = "LLM_PROVIDER"
)

// ErrUnknownSource is returned when a caller references a source that was never
// registered.
var ErrUnknownSource = errors.New("sourcehealth: unknown source")

// Registry tracks the health of every registered data source.
type Registry struct {
	clk clock.Clock

	mu      sync.RWMutex
	sources map[string]domain.SourceHealth
}

// NewRegistry creates an empty registry.
func NewRegistry(clk clock.Clock) *Registry {
	if clk == nil {
		clk = clock.System{}
	}
	return &Registry{clk: clk, sources: make(map[string]domain.SourceHealth)}
}

// Register adds a source in the UNKNOWN state.
//
// UNKNOWN is the only honest initial state: nothing has been probed yet, and a
// source that has never succeeded is not evidence of a clean result. Registering
// an existing source is a no-op so that repeated startup wiring is safe.
func (r *Registry) Register(source string) error {
	if r == nil {
		return errors.New("sourcehealth: nil registry")
	}
	normalized, err := normalizeSource(source)
	if err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.sources[normalized]; exists {
		return nil
	}
	r.sources[normalized] = domain.SourceHealth{
		Source:    normalized,
		Health:    domain.SourceHealthUnknown,
		UpdatedAt: r.clk.Now(),
	}
	return nil
}

// RecordSuccess records a successful collection from a source, which moves it to
// HEALTHY and clears the last error.
func (r *Registry) RecordSuccess(source string) error {
	now := r.clk.Now()
	return r.update(source, func(h *domain.SourceHealth) {
		h.Health = domain.SourceHealthHealthy
		h.LastSuccessAt = &now
		h.LastError = ""
		h.UpdatedAt = now
	})
}

// RecordFailure records a failed collection attempt.
//
// The source becomes DEGRADED when it had previously succeeded (partial
// visibility, possibly stale data) and UNAVAILABLE when it has never succeeded.
// This distinction matters: DEGRADED means "results may be stale", UNAVAILABLE
// means "we are blind here and must not claim this area is clean".
func (r *Registry) RecordFailure(source string, cause error) error {
	now := r.clk.Now()
	return r.update(source, func(h *domain.SourceHealth) {
		if h.LastSuccessAt != nil {
			h.Health = domain.SourceHealthDegraded
		} else {
			h.Health = domain.SourceHealthUnavailable
		}
		if cause != nil {
			// Store only a short, sanitized summary. The cause may originate in
			// a client that embeds credential material; keep one line, no more.
			h.LastError = sanitizeError(cause)
		}
		h.UpdatedAt = now
	})
}

// MarkUnavailable forces a source to UNAVAILABLE, for example when its sensor is
// known to be down without a failed call to record.
func (r *Registry) MarkUnavailable(source string, cause error) error {
	now := r.clk.Now()
	return r.update(source, func(h *domain.SourceHealth) {
		h.Health = domain.SourceHealthUnavailable
		if cause != nil {
			h.LastError = sanitizeError(cause)
		}
		h.UpdatedAt = now
	})
}

// Get returns the health record for one source.
func (r *Registry) Get(source string) (domain.SourceHealth, error) {
	if r == nil {
		return domain.SourceHealth{}, errors.New("sourcehealth: nil registry")
	}
	normalized, err := normalizeSource(source)
	if err != nil {
		return domain.SourceHealth{}, err
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	h, ok := r.sources[normalized]
	if !ok {
		return domain.SourceHealth{}, fmt.Errorf("%w: %s", ErrUnknownSource, normalized)
	}
	return h, nil
}

// List returns all source health records sorted by source name, so output is
// stable for dashboards, logs and tests.
func (r *Registry) List() []domain.SourceHealth {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]domain.SourceHealth, 0, len(r.sources))
	for _, h := range r.sources {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

// Snapshot returns the health of every registered source keyed by source name.
// It is the shape WorkloadSecurityProfile.ClusterContextSummary consumes.
func (r *Registry) Snapshot() map[string]domain.SourceHealthState {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make(map[string]domain.SourceHealthState, len(r.sources))
	for name, h := range r.sources {
		out[name] = h.Health
	}
	return out
}

// IsUsable reports whether the source is healthy enough to support a "no
// findings" conclusion for its area.
//
// Only HEALTHY qualifies. DEGRADED, UNAVAILABLE and UNKNOWN all mean the absence
// of a signal is not evidence of the absence of risk.
func IsUsable(h domain.SourceHealth) bool {
	return h.Health == domain.SourceHealthHealthy
}

// AnyUnusable returns the sources that cannot currently support a clean
// conclusion, sorted by name. Callers use it to mark a profile as degraded
// rather than reporting it as safe.
func AnyUnusable(sources []domain.SourceHealth) []domain.SourceHealth {
	var out []domain.SourceHealth
	for _, h := range sources {
		if !IsUsable(h) {
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

// update applies a mutation to a registered source under the write lock.
func (r *Registry) update(source string, mutate func(*domain.SourceHealth)) error {
	if r == nil {
		return errors.New("sourcehealth: nil registry")
	}
	normalized, err := normalizeSource(source)
	if err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	h, ok := r.sources[normalized]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownSource, normalized)
	}
	mutate(&h)
	r.sources[normalized] = h
	return nil
}

// normalizeSource validates and canonicalizes a source name.
func normalizeSource(source string) (string, error) {
	normalized := strings.ToUpper(strings.TrimSpace(source))
	if normalized == "" {
		return "", errors.New("sourcehealth: source name must not be empty")
	}
	if len(normalized) > 64 {
		return "", errors.New("sourcehealth: source name must not exceed 64 characters")
	}
	for _, r := range normalized {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' && r != '.' {
			return "", fmt.Errorf("sourcehealth: source name %q contains unsupported characters", normalized)
		}
	}
	return normalized, nil
}

// sanitizeError reduces an error to a single short line.
//
// It exists so that a verbose client-go error, which may include request URLs or
// header fragments, cannot dump credential material into SourceHealth and from
// there into logs or the UI.
func sanitizeError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if idx := strings.IndexAny(msg, "\r\n"); idx >= 0 {
		msg = msg[:idx]
	}
	const maxLen = 200
	if len(msg) > maxLen {
		msg = msg[:maxLen] + "..."
	}
	return msg
}
