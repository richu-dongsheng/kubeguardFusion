package q3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
)

// HubbleStatus describes collection, not network policy effectiveness.
type HubbleStatus string

const (
	HubbleStatusDisabled     HubbleStatus = "DISABLED"
	HubbleStatusNotRequested HubbleStatus = "NOT_REQUESTED"
	HubbleStatusObserved     HubbleStatus = "OBSERVED"
	HubbleStatusEmpty        HubbleStatus = "EMPTY"
	HubbleStatusUnavailable  HubbleStatus = "UNAVAILABLE"
	HubbleStatusTimeout      HubbleStatus = "TIMEOUT"
	HubbleStatusPartial      HubbleStatus = "PARTIAL"
)

type HubbleVerdict string

const (
	HubbleVerdictForwarded HubbleVerdict = "FORWARDED"
	HubbleVerdictDropped   HubbleVerdict = "DROPPED"
	HubbleVerdictUnknown   HubbleVerdict = "UNKNOWN"
)

type HubbleAssignment string

const (
	HubbleAssignmentResolved   HubbleAssignment = "RESOLVED"
	HubbleAssignmentUnresolved HubbleAssignment = "UNRESOLVED"
	HubbleAssignmentOutOfScope HubbleAssignment = "OUTSIDE_ANALYSIS_SCOPE"
)

// HubbleEndpoint is a bounded projection of a Hubble flow endpoint. WorkloadUID
// is set only after a current Pod UID and its OwnerReference chain were checked.
type HubbleEndpoint struct {
	IP          string           `json:"ip,omitempty"`
	Namespace   string           `json:"namespace,omitempty"`
	PodName     string           `json:"pod_name,omitempty"`
	NodeName    string           `json:"node_name,omitempty"`
	Port        *uint32          `json:"port,omitempty"`
	WorkloadUID string           `json:"workload_uid,omitempty"`
	Assignment  HubbleAssignment `json:"assignment"`
}

// HubbleFlow is the internal normalized shape used before the official gRPC
// adapter is installed. UUID retains the upstream identifier when available;
// FlowID is either that UUID or a deterministic composite-key digest.
type HubbleFlow struct {
	FlowID        string         `json:"flow_id"`
	UUID          string         `json:"uuid,omitempty"`
	ObservedAt    time.Time      `json:"observed_at,omitempty,omitzero"`
	NodeName      string         `json:"node_name,omitempty"`
	Source        HubbleEndpoint `json:"source"`
	Destination   HubbleEndpoint `json:"destination"`
	Protocol      string         `json:"protocol,omitempty"`
	Verdict       HubbleVerdict  `json:"verdict"`
	DropReason    string         `json:"drop_reason,omitempty"`
	TargetPodUIDs []string       `json:"target_pod_uids,omitempty"`
}

type HubbleNodeStatus struct {
	NodeName string `json:"node_name"`
	Status   string `json:"status"`         // AVAILABLE / UNAVAILABLE / UNKNOWN
	Code     string `json:"code,omitempty"` // fixed, non-sensitive diagnostic code
}

// HubbleCapture is persisted inside the existing Q3 network artifact. It does
// not affect static network coverage or risk calculations.
type HubbleCapture struct {
	Status            HubbleStatus       `json:"status"`
	WindowStart       time.Time          `json:"window_start,omitempty,omitzero"`
	WindowEnd         time.Time          `json:"window_end,omitempty,omitzero"`
	CollectedAt       time.Time          `json:"collected_at,omitempty,omitzero"`
	RequestedLimit    int                `json:"requested_limit,omitempty"`
	ReceivedCount     int                `json:"received_count"`
	FlowCount         int                `json:"flow_count"`
	DeduplicatedCount int                `json:"deduplicated_count"`
	OutOfScopeCount   int                `json:"out_of_scope_count"`
	LostEvents        uint64             `json:"lost_events"`
	Truncated         bool               `json:"truncated"`
	Nodes             []HubbleNodeStatus `json:"nodes"`
	TargetPods        []HubblePodFilter  `json:"target_pods"`
	Flows             []HubbleFlow       `json:"flows"`
	DiagnosticCodes   []string           `json:"diagnostic_codes"`
	EvidenceID        string             `json:"evidence_id,omitempty"`
}

type HubblePodFilter struct {
	Namespace string    `json:"namespace"`
	PodName   string    `json:"pod_name"`
	PodUID    string    `json:"pod_uid"`
	PodIP     string    `json:"pod_ip"`
	CreatedAt time.Time `json:"created_at"`
}

// HubbleQuery is an explicit historical query. Follow must be false. MaxFlows
// is enforced again by Q3 even if a source ignores the limit.
type HubbleQuery struct {
	Since      time.Time         `json:"since"`
	Until      time.Time         `json:"until"`
	Follow     bool              `json:"follow"`
	MaxFlows   int               `json:"max_flows"`
	TargetPods []HubblePodFilter `json:"target_pods"`
}

// HubbleCollection contains normalized source data plus transport completeness
// signals. Source errors are returned as errors and are mapped to fixed codes.
type HubbleCollection struct {
	Flows      []HubbleFlow       `json:"flows"`
	Nodes      []HubbleNodeStatus `json:"nodes"`
	LostEvents uint64             `json:"lost_events"`
	Partial    bool               `json:"partial"`
	Truncated  bool               `json:"truncated"`
}

type HubbleSource interface {
	CollectFlows(context.Context, HubbleQuery) (HubbleCollection, error)
}

// HubbleWorkloadResolver is implemented by the existing foundation
// OwnerResolver. It is deliberately an interface so Q3 does not own a second
// workload identity system.
type HubbleWorkloadResolver interface {
	Refresh(context.Context, string) error
	Resolve(context.Context, cluster.PodSnapshot) (domain.WorkloadRef, error)
}

type HubbleOptions struct {
	Enabled  bool
	Window   time.Duration
	Timeout  time.Duration
	MaxFlows int
	Clock    ResultClock
}

const (
	defaultHubbleWindow   = 5 * time.Minute
	defaultHubbleTimeout  = 10 * time.Second
	defaultHubbleMaxFlows = 500
	maxHubbleFlows        = 5000
	maxHubbleNodes        = 256
)

var errHubbleSourceUnavailable = errors.New("q3: Hubble source is unavailable")

func (o HubbleOptions) normalized() HubbleOptions {
	if o.Window <= 0 {
		o.Window = defaultHubbleWindow
	}
	if o.Timeout <= 0 {
		o.Timeout = defaultHubbleTimeout
	}
	if o.MaxFlows <= 0 {
		o.MaxFlows = defaultHubbleMaxFlows
	}
	if o.MaxFlows > maxHubbleFlows {
		o.MaxFlows = maxHubbleFlows
	}
	return o
}

func newHubbleCapture(status HubbleStatus) HubbleCapture {
	return HubbleCapture{Status: status, Nodes: []HubbleNodeStatus{}, TargetPods: []HubblePodFilter{}, Flows: []HubbleFlow{}, DiagnosticCodes: []string{}}
}

func (a NetworkAnalyzer) collectHubble(ctx context.Context, request NetworkRequest, snapshot cluster.NetworkSnapshot, targetPods []cluster.NetworkPodSnapshot) (HubbleCapture, bool, []string) {
	options := a.Hubble.normalized()
	if !request.CollectHubble {
		if !options.Enabled {
			return newHubbleCapture(HubbleStatusDisabled), false, []string{"HUBBLE_FLOW_EVIDENCE_UNAVAILABLE"}
		}
		return newHubbleCapture(HubbleStatusNotRequested), false, nil
	}
	if !options.Enabled {
		return newHubbleCapture(HubbleStatusDisabled), false, []string{"HUBBLE_FLOW_EVIDENCE_UNAVAILABLE"}
	}
	if a.HubbleSource == nil {
		capture := newHubbleCapture(HubbleStatusUnavailable)
		capture.DiagnosticCodes = []string{"HUBBLE_SOURCE_UNAVAILABLE"}
		return capture, false, capture.DiagnosticCodes
	}
	if a.HubbleOwners == nil {
		capture := newHubbleCapture(HubbleStatusPartial)
		capture.DiagnosticCodes = []string{"HUBBLE_WORKLOAD_RESOLVER_UNAVAILABLE"}
		return capture, false, capture.DiagnosticCodes
	}
	if ctx == nil || ctx.Err() != nil {
		capture := newHubbleCapture(HubbleStatusTimeout)
		capture.DiagnosticCodes = []string{"HUBBLE_QUERY_TIMEOUT"}
		return capture, false, capture.DiagnosticCodes
	}
	now := time.Now().UTC()
	if options.Clock != nil {
		now = options.Clock.Now().UTC()
	}
	if now.IsZero() {
		capture := newHubbleCapture(HubbleStatusUnavailable)
		capture.DiagnosticCodes = []string{"HUBBLE_QUERY_WINDOW_INVALID"}
		return capture, false, capture.DiagnosticCodes
	}
	query := HubbleQuery{Since: now.Add(-options.Window), Until: now, Follow: false, MaxFlows: options.MaxFlows}
	if query.Since.IsZero() || !query.Since.Before(query.Until) {
		capture := newHubbleCapture(HubbleStatusUnavailable)
		capture.DiagnosticCodes = []string{"HUBBLE_QUERY_WINDOW_INVALID"}
		return capture, false, capture.DiagnosticCodes
	}
	filterPods, resolvedUIDs, refreshFailed := resolveHubbleTargetPods(ctx, request.Ref, snapshot, targetPods, a.HubbleOwners)
	if len(filterPods) == 0 {
		capture := newHubbleCapture(HubbleStatusPartial)
		capture.WindowStart, capture.WindowEnd, capture.CollectedAt = query.Since, query.Until, now
		capture.DiagnosticCodes = []string{"HUBBLE_TARGET_PODS_UNRESOLVED"}
		return capture, false, capture.DiagnosticCodes
	}
	query.TargetPods = filterPods
	queryCtx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	collection, err := a.HubbleSource.CollectFlows(queryCtx, query)
	if err != nil {
		status, code := HubbleStatusUnavailable, "HUBBLE_CONNECTION_FAILED"
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(queryCtx.Err(), context.DeadlineExceeded) {
			status, code = HubbleStatusTimeout, "HUBBLE_QUERY_TIMEOUT"
		}
		capture := newHubbleCapture(status)
		capture.WindowStart, capture.WindowEnd, capture.CollectedAt = query.Since, query.Until, now
		capture.RequestedLimit = query.MaxFlows
		capture.DiagnosticCodes = []string{code}
		return capture, false, capture.DiagnosticCodes
	}
	capture := newHubbleCapture(HubbleStatusEmpty)
	capture.WindowStart, capture.WindowEnd, capture.CollectedAt = query.Since, query.Until, now
	capture.RequestedLimit = query.MaxFlows
	capture.TargetPods = append([]HubblePodFilter(nil), filterPods...)
	capture.ReceivedCount = len(collection.Flows)
	capture.LostEvents = collection.LostEvents
	capture.Truncated = collection.Truncated
	nodesValid := true
	capture.Nodes, nodesValid = normalizeHubbleNodes(collection.Nodes)
	diagnostics := make([]string, 0, 5)
	partial := collection.Partial || collection.LostEvents > 0 || collection.Truncated || refreshFailed
	if collection.Partial {
		diagnostics = append(diagnostics, "HUBBLE_SOURCE_PARTIAL")
	}
	if !nodesValid {
		partial = true
		diagnostics = append(diagnostics, "HUBBLE_NODE_STATUS_INVALID")
	}
	if len(capture.Nodes) == 0 {
		partial = true
		diagnostics = append(diagnostics, "HUBBLE_NODE_STATUS_MISSING")
	}
	if refreshFailed {
		diagnostics = append(diagnostics, "HUBBLE_WORKLOAD_RESOLUTION_INCOMPLETE")
	}
	if collection.LostEvents > 0 {
		diagnostics = append(diagnostics, "HUBBLE_EVENTS_LOST")
	}
	if collection.Truncated {
		diagnostics = append(diagnostics, "HUBBLE_FLOW_LIMIT_REACHED")
	}
	if len(capture.Nodes) != len(collection.Nodes) {
		partial = true
		diagnostics = append(diagnostics, "HUBBLE_NODE_STATUS_INVALID")
	}
	for _, node := range capture.Nodes {
		if node.Status != "AVAILABLE" {
			partial = true
			diagnostics = append(diagnostics, "HUBBLE_NODE_UNAVAILABLE")
		}
	}
	flowBatch := collection.Flows
	if len(flowBatch) > query.MaxFlows {
		flowBatch = flowBatch[:query.MaxFlows]
		capture.Truncated = true
		partial = true
		diagnostics = append(diagnostics, "HUBBLE_FLOW_LIMIT_REACHED")
	}
	flows := make([]HubbleFlow, 0, len(flowBatch))
	seen := make(map[string]HubbleFlow, len(flowBatch))
	for _, flow := range flowBatch {
		normalized, ok := normalizeHubbleFlow(flow)
		if !ok {
			partial = true
			diagnostics = append(diagnostics, "HUBBLE_FLOW_INVALID")
			continue
		}
		if !normalized.ObservedAt.IsZero() && (normalized.ObservedAt.Before(query.Since) || normalized.ObservedAt.After(query.Until)) {
			partial = true
			diagnostics = append(diagnostics, "HUBBLE_FLOW_OUTSIDE_WINDOW")
			continue
		}
		relevant, targetUIDs, assignmentIncomplete := assignHubbleTarget(normalized, request.Ref, filterPods, resolvedUIDs, snapshot.Pods)
		if !relevant {
			capture.OutOfScopeCount++
			partial = true
			diagnostics = append(diagnostics, "HUBBLE_SCOPE_FILTER_MISMATCH")
			continue
		}
		normalized.TargetPodUIDs = targetUIDs
		if len(targetUIDs) > 0 {
			assignTargetEndpoint(&normalized.Source, request.Ref.UID, targetUIDs, normalized.Source.Namespace, normalized.Source.PodName, filterPods)
			assignTargetEndpoint(&normalized.Destination, request.Ref.UID, targetUIDs, normalized.Destination.Namespace, normalized.Destination.PodName, filterPods)
			if assignmentIncomplete {
				markPotentialTargetEndpointUnresolved(&normalized.Source, filterPods)
				markPotentialTargetEndpointUnresolved(&normalized.Destination, filterPods)
			}
		} else {
			markPotentialTargetEndpointUnresolved(&normalized.Source, filterPods)
			markPotentialTargetEndpointUnresolved(&normalized.Destination, filterPods)
			partial = true
			diagnostics = append(diagnostics, "HUBBLE_FLOW_ATTRIBUTION_UNRESOLVED")
		}
		if assignmentIncomplete {
			partial = true
			diagnostics = append(diagnostics, "HUBBLE_FLOW_ATTRIBUTION_UNRESOLVED")
		}
		if normalized.ObservedAt.IsZero() {
			partial = true
			diagnostics = append(diagnostics, "HUBBLE_FLOW_TIME_MISSING")
		}
		if !flowEndpointsComplete(normalized) {
			partial = true
			diagnostics = append(diagnostics, "HUBBLE_FLOW_ENDPOINT_INCOMPLETE")
		}
		if existing, duplicate := seen[normalized.FlowID]; duplicate {
			if !sameHubbleFlow(existing, normalized) {
				partial = true
				diagnostics = append(diagnostics, "HUBBLE_DUPLICATE_FLOW_CONFLICT")
			}
			capture.DeduplicatedCount++
			continue
		}
		seen[normalized.FlowID] = normalized
		flows = append(flows, normalized)
	}
	sort.Slice(flows, func(i, j int) bool {
		if !flows[i].ObservedAt.Equal(flows[j].ObservedAt) {
			if flows[i].ObservedAt.IsZero() {
				return false
			}
			if flows[j].ObservedAt.IsZero() {
				return true
			}
			return flows[i].ObservedAt.Before(flows[j].ObservedAt)
		}
		return flows[i].FlowID < flows[j].FlowID
	})
	capture.Flows = flows
	capture.FlowCount = len(flows)
	if len(flows) > 0 {
		capture.Status = HubbleStatusObserved
	}
	observedForTarget := false
	for _, flow := range flows {
		if len(flow.TargetPodUIDs) > 0 && !flow.ObservedAt.IsZero() && flowEndpointsComplete(flow) &&
			(flow.Verdict == HubbleVerdictForwarded || flow.Verdict == HubbleVerdictDropped) {
			observedForTarget = true
			break
		}
	}
	if refreshFailed || partial {
		capture.Status = HubbleStatusPartial
	}
	if capture.FlowCount == 0 && (collection.Partial || collection.LostEvents > 0 || collection.Truncated || refreshFailed) {
		capture.Status = HubbleStatusPartial
	}
	capture.DiagnosticCodes = uniqueSorted(diagnostics)
	return capture, observedForTarget, capture.DiagnosticCodes
}

func resolveHubbleTargetPods(ctx context.Context, ref domain.WorkloadRef, snapshot cluster.NetworkSnapshot, pods []cluster.NetworkPodSnapshot, resolver HubbleWorkloadResolver) ([]HubblePodFilter, map[string]bool, bool) {
	filterPods := make([]HubblePodFilter, 0, len(pods))
	resolvedUIDs := make(map[string]bool, len(pods))
	if err := resolver.Refresh(ctx, ref.Namespace); err != nil {
		return filterPods, resolvedUIDs, true
	}
	byUID := make(map[string]cluster.NetworkPodSnapshot, len(snapshot.Pods))
	for _, pod := range snapshot.Pods {
		if pod.UID != "" {
			byUID[pod.UID] = pod
		}
	}
	refreshFailed := false
	for _, pod := range pods {
		if pod.UID == "" || pod.Namespace != ref.Namespace || pod.Name == "" || pod.PodIP == "" || pod.CreatedAt.IsZero() {
			refreshFailed = true
			continue
		}
		current, exists := byUID[pod.UID]
		if !exists || current.Namespace != pod.Namespace || current.Name != pod.Name || current.PodIP != pod.PodIP {
			refreshFailed = true
			continue
		}
		resolved, err := resolver.Resolve(ctx, cluster.PodSnapshot{Cluster: current.Cluster, Namespace: current.Namespace, Name: current.Name, UID: current.UID, OwnerRefs: append([]cluster.OwnerRefSnapshot(nil), current.OwnerRefs...), NodeName: current.NodeName, Labels: current.Labels, ResourceVersion: current.ResourceVersion, CreatedAt: current.CreatedAt})
		if err != nil || !sameWorkloadIdentity(resolved, ref) {
			refreshFailed = true
			continue
		}
		resolvedUIDs[current.UID] = true
		filterPods = append(filterPods, HubblePodFilter{Namespace: current.Namespace, PodName: current.Name, PodUID: current.UID, PodIP: current.PodIP, CreatedAt: current.CreatedAt.UTC()})
	}
	sort.Slice(filterPods, func(i, j int) bool { return filterPods[i].PodName < filterPods[j].PodName })
	return filterPods, resolvedUIDs, refreshFailed
}

func assignHubbleTarget(flow HubbleFlow, ref domain.WorkloadRef, filters []HubblePodFilter, resolvedUIDs map[string]bool, pods []cluster.NetworkPodSnapshot) (bool, []string, bool) {
	matchedUIDs := map[string]bool{}
	relevant, incomplete := false, false
	for _, endpoint := range []HubbleEndpoint{flow.Source, flow.Destination} {
		for _, filter := range filters {
			if endpoint.Namespace != filter.Namespace || (endpoint.PodName != filter.PodName && !sameIP(endpoint.IP, filter.PodIP)) {
				continue
			}
			relevant = true
			pod, found := findPodByUID(pods, filter.PodUID)
			if !found || endpoint.PodName != filter.PodName || !sameIP(endpoint.IP, filter.PodIP) || flow.ObservedAt.IsZero() || flow.ObservedAt.Before(filter.CreatedAt) || !resolvedUIDs[filter.PodUID] {
				incomplete = true
				continue
			}
			if pod.UID != filter.PodUID || pod.Namespace != ref.Namespace || pod.Name != filter.PodName {
				incomplete = true
				continue
			}
			matchedUIDs[pod.UID] = true
		}
	}
	if !relevant {
		return false, nil, false
	}
	if len(matchedUIDs) == 0 {
		return true, nil, true
	}
	uids := make([]string, 0, len(matchedUIDs))
	for uid := range matchedUIDs {
		uids = append(uids, uid)
	}
	sort.Strings(uids)
	return true, uids, incomplete
}

func assignTargetEndpoint(endpoint *HubbleEndpoint, workloadUID string, targetUIDs []string, namespace, podName string, filters []HubblePodFilter) {
	if endpoint == nil {
		return
	}
	for _, uid := range targetUIDs {
		for _, filter := range filters {
			if filter.PodUID == uid && endpoint.Namespace == namespace && endpoint.PodName == podName && sameIP(endpoint.IP, filter.PodIP) {
				endpoint.WorkloadUID = workloadUID
				endpoint.Assignment = HubbleAssignmentResolved
				return
			}
		}
	}
	if endpoint.Assignment == "" {
		endpoint.Assignment = HubbleAssignmentOutOfScope
	}
}

func markPotentialTargetEndpointUnresolved(endpoint *HubbleEndpoint, filters []HubblePodFilter) {
	if endpoint == nil || endpoint.Assignment == HubbleAssignmentResolved {
		return
	}
	for _, filter := range filters {
		if endpoint.Namespace == filter.Namespace && ((endpoint.PodName != "" && endpoint.PodName == filter.PodName) || sameIP(endpoint.IP, filter.PodIP)) {
			endpoint.Assignment = HubbleAssignmentUnresolved
			return
		}
	}
}

func normalizeHubbleNodes(nodes []HubbleNodeStatus) ([]HubbleNodeStatus, bool) {
	if len(nodes) > maxHubbleNodes {
		nodes = nodes[:maxHubbleNodes]
	}
	out := make([]HubbleNodeStatus, 0, len(nodes))
	seen := map[string]bool{}
	valid := true
	for _, node := range nodes {
		name := safeHubbleText(node.NodeName, 253)
		status := strings.ToUpper(strings.TrimSpace(node.Status))
		if name == "" || seen[name] || (status != "AVAILABLE" && status != "UNAVAILABLE" && status != "UNKNOWN") {
			valid = false
			continue
		}
		seen[name] = true
		code := strings.ToUpper(strings.TrimSpace(node.Code))
		if code != "" && !validHubbleNodeCode(code) {
			valid = false
			code = "NODE_STATUS_UNCLASSIFIED"
		}
		out = append(out, HubbleNodeStatus{NodeName: name, Status: status, Code: code})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeName < out[j].NodeName })
	return out, valid
}

func validHubbleDiagnostic(value string) bool {
	switch value {
	case "HUBBLE_FLOW_EVIDENCE_UNAVAILABLE", "HUBBLE_SOURCE_UNAVAILABLE", "HUBBLE_WORKLOAD_RESOLVER_UNAVAILABLE",
		"HUBBLE_QUERY_TIMEOUT", "HUBBLE_QUERY_WINDOW_INVALID", "HUBBLE_TARGET_PODS_UNRESOLVED", "HUBBLE_CONNECTION_FAILED",
		"HUBBLE_SOURCE_PARTIAL",
		"HUBBLE_NETWORK_SNAPSHOT_UNAVAILABLE", "HUBBLE_NODE_STATUS_INVALID", "HUBBLE_NODE_STATUS_MISSING",
		"HUBBLE_WORKLOAD_RESOLUTION_INCOMPLETE", "HUBBLE_EVENTS_LOST", "HUBBLE_FLOW_LIMIT_REACHED",
		"HUBBLE_NODE_UNAVAILABLE", "HUBBLE_FLOW_INVALID", "HUBBLE_FLOW_OUTSIDE_WINDOW", "HUBBLE_SCOPE_FILTER_MISMATCH",
		"HUBBLE_FLOW_ATTRIBUTION_UNRESOLVED", "HUBBLE_FLOW_TIME_MISSING", "HUBBLE_FLOW_ENDPOINT_INCOMPLETE",
		"HUBBLE_DUPLICATE_FLOW_CONFLICT":
		return true
	default:
		return false
	}
}

func validHubbleNodeCode(value string) bool {
	switch value {
	case "NODE_UNREACHABLE", "NODE_CONNECTION_FAILED", "NODE_STATUS_UNKNOWN", "NODE_STATUS_UNCLASSIFIED":
		return true
	default:
		return false
	}
}

func validHubbleDropReason(value string) bool {
	switch value {
	case "POLICY_DENIED", "POLICY_DENIED_BY_L3_L4", "POLICY_DENIED_BY_L7", "INVALID_SOURCE_IP",
		"INVALID_DESTINATION_IP", "CT_UNKNOWN", "TTL_EXCEEDED", "NO_TUNNEL_ENDPOINT", "UNROUTABLE", "DROP_REASON_UNCLASSIFIED":
		return true
	default:
		return false
	}
}

func normalizeHubbleFlow(in HubbleFlow) (HubbleFlow, bool) {
	flow := in
	flow.UUID = safeHubbleText(flow.UUID, 128)
	flow.NodeName = safeHubbleText(flow.NodeName, 253)
	flow.Protocol = strings.ToUpper(safeHubbleText(flow.Protocol, 32))
	flow.DropReason = strings.ToUpper(safeHubbleText(flow.DropReason, 96))
	if flow.UUID != "" && !safeOpaqueID(flow.UUID) {
		return HubbleFlow{}, false
	}
	if flow.NodeName != "" && !validKubernetesName(flow.NodeName) {
		return HubbleFlow{}, false
	}
	if flow.Protocol != "" && !validHubbleProtocol(flow.Protocol) {
		return HubbleFlow{}, false
	}
	if flow.DropReason != "" && !validHubbleDropReason(flow.DropReason) {
		flow.DropReason = "DROP_REASON_UNCLASSIFIED"
	}
	if flow.ObservedAt.IsZero() {
		flow.ObservedAt = time.Time{}
	} else {
		flow.ObservedAt = flow.ObservedAt.UTC()
	}
	if flow.Verdict != HubbleVerdictForwarded && flow.Verdict != HubbleVerdictDropped && flow.Verdict != HubbleVerdictUnknown {
		return HubbleFlow{}, false
	}
	var sourceOK, destinationOK bool
	flow.Source, sourceOK = normalizeHubbleEndpoint(flow.Source)
	flow.Destination, destinationOK = normalizeHubbleEndpoint(flow.Destination)
	if !sourceOK || !destinationOK {
		return HubbleFlow{}, false
	}
	if flow.UUID != "" {
		flow.FlowID = "uuid:" + flow.UUID
	} else {
		flow.FlowID = compositeHubbleFlowID(flow)
	}
	if len(flow.FlowID) > 140 || strings.ContainsAny(flow.FlowID, "\x00\r\n") {
		return HubbleFlow{}, false
	}
	flow.TargetPodUIDs = nil
	return flow, true
}

func normalizeHubbleEndpoint(endpoint HubbleEndpoint) (HubbleEndpoint, bool) {
	endpoint.IP = safeHubbleText(endpoint.IP, 64)
	endpoint.Namespace = safeHubbleText(endpoint.Namespace, 63)
	endpoint.PodName = safeHubbleText(endpoint.PodName, 253)
	endpoint.NodeName = safeHubbleText(endpoint.NodeName, 253)
	endpoint.WorkloadUID = ""
	endpoint.Assignment = HubbleAssignmentOutOfScope
	if (endpoint.Namespace != "" && !validKubernetesName(endpoint.Namespace)) || (endpoint.PodName != "" && !validKubernetesName(endpoint.PodName)) || (endpoint.NodeName != "" && !validKubernetesName(endpoint.NodeName)) {
		return HubbleEndpoint{}, false
	}
	if endpoint.IP != "" {
		parsed, err := netip.ParseAddr(endpoint.IP)
		if err != nil {
			return HubbleEndpoint{}, false
		}
		endpoint.IP = parsed.Unmap().String()
	}
	if endpoint.Port != nil {
		port := *endpoint.Port
		if port == 0 || port > 65535 {
			return HubbleEndpoint{}, false
		}
		endpoint.Port = &port
	}
	return endpoint, true
}

func compositeHubbleFlowID(flow HubbleFlow) string {
	value := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d|%s|%s|%s|%s|%d|%s|%s|%s", flow.ObservedAt.UTC().Format(time.RFC3339Nano), flow.NodeName,
		flow.Source.IP, flow.Source.Namespace, flow.Source.PodName, flow.Source.NodeName, portValue(flow.Source.Port),
		flow.Destination.IP, flow.Destination.Namespace, flow.Destination.PodName, flow.Destination.NodeName, portValue(flow.Destination.Port),
		flow.Protocol, string(flow.Verdict), flow.DropReason)
	sum := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func portValue(port *uint32) uint32 {
	if port == nil {
		return 0
	}
	return *port
}

func sameHubbleFlow(a, b HubbleFlow) bool {
	return a.UUID == b.UUID && a.ObservedAt.Equal(b.ObservedAt) && a.NodeName == b.NodeName &&
		a.Source.IP == b.Source.IP && a.Source.Namespace == b.Source.Namespace && a.Source.PodName == b.Source.PodName && a.Source.NodeName == b.Source.NodeName && portValue(a.Source.Port) == portValue(b.Source.Port) &&
		a.Destination.IP == b.Destination.IP && a.Destination.Namespace == b.Destination.Namespace && a.Destination.PodName == b.Destination.PodName && a.Destination.NodeName == b.Destination.NodeName && portValue(a.Destination.Port) == portValue(b.Destination.Port) &&
		a.Protocol == b.Protocol && a.Verdict == b.Verdict && a.DropReason == b.DropReason
}

func flowEndpointsComplete(flow HubbleFlow) bool {
	return flow.Source.IP != "" && flow.Destination.IP != "" && flow.Protocol != ""
}

func sameIP(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	aa, errA := netip.ParseAddr(a)
	bb, errB := netip.ParseAddr(b)
	return errA == nil && errB == nil && aa.Unmap() == bb.Unmap()
}

func findPodByUID(pods []cluster.NetworkPodSnapshot, uid string) (cluster.NetworkPodSnapshot, bool) {
	for _, pod := range pods {
		if pod.UID == uid {
			return pod, true
		}
	}
	return cluster.NetworkPodSnapshot{}, false
}

func safeHubbleText(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) > max || strings.ContainsAny(value, "\x00\r\n") {
		return ""
	}
	return value
}

func safeOpaqueID(value string) bool {
	if value == "" {
		return false
	}
	for _, c := range value {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune("-_.:", c)) {
			return false
		}
	}
	return true
}

func validKubernetesName(value string) bool {
	if value == "" || len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func validHubbleProtocol(value string) bool {
	switch value {
	case "TCP", "UDP", "SCTP", "ICMP", "ICMPV6", "ANY":
		return true
	default:
		return false
	}
}

func uniqueSorted(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

func hasResolvedHubbleFlow(capture HubbleCapture) bool {
	for _, flow := range capture.Flows {
		if len(flow.TargetPodUIDs) > 0 {
			return true
		}
	}
	return false
}
