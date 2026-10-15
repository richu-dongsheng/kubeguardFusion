package runtime

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
)

var ErrInvalidAttributionRequest = errors.New("q4: invalid reattribution request")

// AttributionService retries workload resolution for an already imported
// unresolved event. It leaves the immutable source artifact and original
// canonical Evidence untouched while the repository atomically appends audit
// history and updates the current assignment projection.
type AttributionService struct {
	repository AttributionRepository
	attributor EventAttributor
	clock      clock.Clock
}

func NewAttributionService(repository AttributionRepository, attributor EventAttributor, clk clock.Clock) (*AttributionService, error) {
	if repository == nil {
		return nil, errors.New("q4: attribution repository is required")
	}
	if clk == nil {
		clk = clock.System{}
	}
	return &AttributionService{repository: repository, attributor: attributor, clock: clk}, nil
}

// Reattribute explicitly retries only unresolved events. Repeated calls after a
// successful attribution are idempotent and do not add duplicate audit rows.
func (s *AttributionService) Reattribute(ctx context.Context, source, eventKey string) (RuntimeEvent, error) {
	if s == nil || ctx == nil || !validSource(source) || !validEventKey(eventKey) {
		return RuntimeEvent{}, ErrInvalidAttributionRequest
	}
	if err := ctx.Err(); err != nil {
		return RuntimeEvent{}, err
	}
	event, err := s.repository.GetEvent(ctx, source, strings.ToLower(eventKey))
	if err != nil {
		return RuntimeEvent{}, err
	}
	if event.Assignment == AssignmentResolved {
		return event, nil
	}
	if event.Assignment != AssignmentUnresolved {
		return RuntimeEvent{}, ErrAttributionConflict
	}

	attemptedAt := s.clock.Now().UTC()
	var ref *domain.WorkloadRef
	var method, diagnostic string
	if s.attributor == nil {
		diagnostic = "READ_PLANE_UNAVAILABLE"
	} else {
		ref, method, diagnostic = s.attributor.Attribute(ctx, &event)
	}
	if err := ctx.Err(); err != nil {
		return RuntimeEvent{}, err
	}

	diagnostics := make([]string, 0, 2)
	if diagnostic != "" {
		diagnostics = appendDiagnostic(diagnostics, diagnostic)
	}
	assignment := AssignmentUnresolved
	if ref != nil {
		if validResolvedWorkload(*ref, &event) {
			assignment = AssignmentResolved
		} else {
			diagnostics = appendDiagnostic(diagnostics, "WORKLOAD_IDENTITY_MISMATCH")
			ref = nil
		}
	}
	if assignment == AssignmentUnresolved && len(diagnostics) == 0 {
		diagnostics = append(diagnostics, "OWNER_CHAIN_UNRESOLVED")
	}
	if assignment == AssignmentUnresolved {
		method = ""
	}
	attempt := AttributionAttempt{
		Source: source, EventKey: strings.ToLower(eventKey), AttemptedAt: attemptedAt,
		Cluster: event.Cluster, Namespace: event.Namespace, PodUID: event.PodUID,
		PreviousAssignment: AssignmentUnresolved, Assignment: assignment,
		Resolution: method, DiagnosticCodes: diagnostics, WorkloadRef: ref,
	}
	return s.repository.RecordAttribution(ctx, attempt)
}

func validEventKey(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
