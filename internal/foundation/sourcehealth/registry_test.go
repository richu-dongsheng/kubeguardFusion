package sourcehealth_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/sourcehealth"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

func newRegistry(t *testing.T) *sourcehealth.Registry {
	t.Helper()
	return sourcehealth.NewRegistry(clock.NewFixed("2026-10-04T10:00:00Z"))
}

// TestRegisteredSourceStartsUnknown verifies the honest initial state: a source
// that has never been probed is UNKNOWN, not HEALTHY (03 §3).
func TestRegisteredSourceStartsUnknown(t *testing.T) {
	registry := newRegistry(t)

	if err := registry.Register(sourcehealth.SourceFalco); err != nil {
		t.Fatalf("Register: %v", err)
	}

	got, err := registry.Get(sourcehealth.SourceFalco)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Health != domain.SourceHealthUnknown {
		t.Errorf("health = %s, want UNKNOWN", got.Health)
	}
	if got.LastSuccessAt != nil {
		t.Error("a never-probed source must have no last_success_at")
	}
	if got.UpdatedAt.IsZero() {
		t.Error("updated_at must be set")
	}
	if sourcehealth.IsUsable(got) {
		t.Error("an UNKNOWN source must not be usable for a clean conclusion")
	}
}

// TestRegisterIsIdempotent verifies repeated startup wiring is safe.
func TestRegisterIsIdempotent(t *testing.T) {
	registry := newRegistry(t)

	if err := registry.Register(sourcehealth.SourceTrivy); err != nil {
		t.Fatalf("first Register: %v", err)
	}
	if err := registry.Register(sourcehealth.SourceTrivy); err != nil {
		t.Fatalf("second Register: %v", err)
	}
	if err := registry.RecordSuccess(sourcehealth.SourceTrivy); err != nil {
		t.Fatalf("RecordSuccess: %v", err)
	}
	if err := registry.Register(sourcehealth.SourceTrivy); err != nil {
		t.Fatalf("Register after success: %v", err)
	}

	got, err := registry.Get(sourcehealth.SourceTrivy)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	// Re-registering must not reset recorded health.
	if got.Health != domain.SourceHealthHealthy {
		t.Errorf("health = %s, want HEALTHY (re-registration must not reset)", got.Health)
	}
}

// TestRecordSuccessSetsHealthy verifies the success path.
func TestRecordSuccessSetsHealthy(t *testing.T) {
	registry := newRegistry(t)
	mustRegister(t, registry, sourcehealth.SourceKubernetesAPI)

	if err := registry.RecordSuccess(sourcehealth.SourceKubernetesAPI); err != nil {
		t.Fatalf("RecordSuccess: %v", err)
	}

	got, err := registry.Get(sourcehealth.SourceKubernetesAPI)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Health != domain.SourceHealthHealthy {
		t.Errorf("health = %s, want HEALTHY", got.Health)
	}
	if got.LastSuccessAt == nil {
		t.Fatal("last_success_at must be set")
	}
	if got.LastError != "" {
		t.Errorf("last_error = %q, want empty after success", got.LastError)
	}
	if !sourcehealth.IsUsable(got) {
		t.Error("a HEALTHY source must be usable")
	}
}

// TestFailureAfterSuccessIsDegraded verifies partial visibility is reported as
// DEGRADED, meaning "results may be stale".
func TestFailureAfterSuccessIsDegraded(t *testing.T) {
	registry := newRegistry(t)
	mustRegister(t, registry, sourcehealth.SourceTetragon)

	if err := registry.RecordSuccess(sourcehealth.SourceTetragon); err != nil {
		t.Fatalf("RecordSuccess: %v", err)
	}
	if err := registry.RecordFailure(sourcehealth.SourceTetragon, errors.New("sensor stream closed")); err != nil {
		t.Fatalf("RecordFailure: %v", err)
	}

	got, err := registry.Get(sourcehealth.SourceTetragon)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Health != domain.SourceHealthDegraded {
		t.Errorf("health = %s, want DEGRADED", got.Health)
	}
	if got.LastSuccessAt == nil {
		t.Error("last_success_at must be preserved so the staleness window is visible")
	}
	if got.LastError != "sensor stream closed" {
		t.Errorf("last_error = %q", got.LastError)
	}
}

// TestFailureWithoutPriorSuccessIsUnavailable verifies a source that never worked
// is UNAVAILABLE, which is the state that must never be reported as "clean".
func TestFailureWithoutPriorSuccessIsUnavailable(t *testing.T) {
	registry := newRegistry(t)
	mustRegister(t, registry, sourcehealth.SourceFalco)

	if err := registry.RecordFailure(sourcehealth.SourceFalco, errors.New("connection refused")); err != nil {
		t.Fatalf("RecordFailure: %v", err)
	}

	got, err := registry.Get(sourcehealth.SourceFalco)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Health != domain.SourceHealthUnavailable {
		t.Errorf("health = %s, want UNAVAILABLE", got.Health)
	}
	if sourcehealth.IsUsable(got) {
		t.Error("an UNAVAILABLE source must not be usable: no alert != no risk (03 §3)")
	}
}

// TestMarkUnavailableIsExplicit verifies the forced-unavailable path used when a
// sensor is known to be down without a failed call to record.
func TestMarkUnavailableIsExplicit(t *testing.T) {
	registry := newRegistry(t)
	mustRegister(t, registry, sourcehealth.SourceHubble)

	if err := registry.RecordSuccess(sourcehealth.SourceHubble); err != nil {
		t.Fatalf("RecordSuccess: %v", err)
	}
	if err := registry.MarkUnavailable(sourcehealth.SourceHubble, errors.New("agent not reported")); err != nil {
		t.Fatalf("MarkUnavailable: %v", err)
	}

	got, err := registry.Get(sourcehealth.SourceHubble)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Health != domain.SourceHealthUnavailable {
		t.Errorf("health = %s, want UNAVAILABLE", got.Health)
	}
}

// TestUnknownSourceIsRejected verifies a caller cannot silently record health for
// a source that was never registered.
func TestUnknownSourceIsRejected(t *testing.T) {
	registry := newRegistry(t)

	if _, err := registry.Get("UNREGISTERED"); !errors.Is(err, sourcehealth.ErrUnknownSource) {
		t.Errorf("Get error = %v, want ErrUnknownSource", err)
	}
	if err := registry.RecordSuccess("UNREGISTERED"); !errors.Is(err, sourcehealth.ErrUnknownSource) {
		t.Errorf("RecordSuccess error = %v, want ErrUnknownSource", err)
	}
	if err := registry.RecordFailure("UNREGISTERED", nil); !errors.Is(err, sourcehealth.ErrUnknownSource) {
		t.Errorf("RecordFailure error = %v, want ErrUnknownSource", err)
	}
}

// TestSourceNameValidation verifies normalization and rejection.
func TestSourceNameValidation(t *testing.T) {
	registry := newRegistry(t)

	// Names are upper-cased so "falco" and "FALCO" are the same source.
	if err := registry.Register("  falco  "); err != nil {
		t.Fatalf("Register with lowercase/padded name: %v", err)
	}
	if _, err := registry.Get("FALCO"); err != nil {
		t.Fatalf("Get by canonical name: %v", err)
	}

	for _, bad := range []string{"", "   ", "bad name", "semi;colon", "unicode-Ω"} {
		if err := registry.Register(bad); err == nil {
			t.Errorf("Register(%q) succeeded; invalid names must be rejected", bad)
		}
	}

	if err := registry.Register(strings.Repeat("A", 100)); err == nil {
		t.Error("Register accepted an over-long source name")
	}
}

// TestListIsSortedAndSnapshotIsComplete verifies stable output for dashboards.
func TestListIsSortedAndSnapshotIsComplete(t *testing.T) {
	registry := newRegistry(t)
	for _, source := range []string{
		sourcehealth.SourceTetragon, sourcehealth.SourceFalco, sourcehealth.SourceKubernetesAPI,
	} {
		mustRegister(t, registry, source)
	}

	list := registry.List()
	if len(list) != 3 {
		t.Fatalf("List returned %d sources, want 3", len(list))
	}
	for i := 1; i < len(list); i++ {
		if list[i-1].Source >= list[i].Source {
			t.Errorf("List is not sorted: %q before %q", list[i-1].Source, list[i].Source)
		}
	}

	snapshot := registry.Snapshot()
	if len(snapshot) != 3 {
		t.Fatalf("Snapshot returned %d entries, want 3", len(snapshot))
	}
	for _, source := range []string{
		sourcehealth.SourceTetragon, sourcehealth.SourceFalco, sourcehealth.SourceKubernetesAPI,
	} {
		if _, ok := snapshot[source]; !ok {
			t.Errorf("Snapshot is missing %s", source)
		}
	}
}

// TestAnyUnusableReportsBlindSpots is the security-semantics test for 03 §3.
//
// When runtime sensors are unavailable the platform must be able to say "we are
// blind here" instead of reporting a clean runtime.
func TestAnyUnusableReportsBlindSpots(t *testing.T) {
	registry := newRegistry(t)
	for _, source := range []string{
		sourcehealth.SourceFalco, sourcehealth.SourceTetragon, sourcehealth.SourceTrivy,
	} {
		mustRegister(t, registry, source)
	}

	if err := registry.RecordSuccess(sourcehealth.SourceTrivy); err != nil {
		t.Fatalf("RecordSuccess: %v", err)
	}
	if err := registry.MarkUnavailable(sourcehealth.SourceFalco, errors.New("falco down")); err != nil {
		t.Fatalf("MarkUnavailable: %v", err)
	}
	if err := registry.MarkUnavailable(sourcehealth.SourceTetragon, errors.New("tetragon down")); err != nil {
		t.Fatalf("MarkUnavailable: %v", err)
	}

	unusable := sourcehealth.AnyUnusable(registry.List())
	if len(unusable) != 2 {
		t.Fatalf("AnyUnusable returned %d sources, want 2", len(unusable))
	}
	for _, source := range unusable {
		if source.Source == sourcehealth.SourceTrivy {
			t.Error("a HEALTHY source must not be reported as unusable")
		}
	}
}

// TestSanitizeErrorKeepsOneShortLine verifies a verbose error cannot dump
// multi-line detail into SourceHealth and from there into logs or the UI.
func TestSanitizeErrorKeepsOneShortLine(t *testing.T) {
	registry := newRegistry(t)
	mustRegister(t, registry, sourcehealth.SourceAudit)

	verbose := errors.New("request failed\nAuthorization: Bearer super-secret-token\n" + strings.Repeat("x", 500))
	if err := registry.RecordFailure(sourcehealth.SourceAudit, verbose); err != nil {
		t.Fatalf("RecordFailure: %v", err)
	}

	got, err := registry.Get(sourcehealth.SourceAudit)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if strings.Contains(got.LastError, "\n") {
		t.Errorf("last_error contains a newline: %q", got.LastError)
	}
	if len(got.LastError) > 210 {
		t.Errorf("last_error is not truncated: %d characters", len(got.LastError))
	}
	if got.LastError == "" {
		t.Error("last_error should carry the first line of the failure")
	}
}

// TestNilRegistryIsSafe verifies the zero value degrades instead of panicking.
func TestNilRegistryIsSafe(t *testing.T) {
	var registry *sourcehealth.Registry

	if err := registry.Register("X"); err == nil {
		t.Error("nil registry Register succeeded")
	}
	if _, err := registry.Get("X"); err == nil {
		t.Error("nil registry Get succeeded")
	}
	if list := registry.List(); list != nil {
		t.Errorf("nil registry List = %v, want nil", list)
	}
	if snapshot := registry.Snapshot(); snapshot != nil {
		t.Errorf("nil registry Snapshot = %v, want nil", snapshot)
	}
}

func mustRegister(t *testing.T, registry *sourcehealth.Registry, source string) {
	t.Helper()
	if err := registry.Register(source); err != nil {
		t.Fatalf("Register(%s): %v", source, err)
	}
}
