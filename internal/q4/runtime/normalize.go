package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInvalidJSON       = errors.New("q4: invalid JSON event")
	ErrInvalidTimestamp  = errors.New("q4: invalid event timestamp")
	ErrUnsupportedEvent  = errors.New("q4: unsupported runtime event")
	credentialAssignment = regexp.MustCompile(`(?i)(authorization|bearer|token|password|passwd|secret|api[_-]?key|client[_-]?secret|access[_-]?key|private[_-]?key|credential|cookie)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;]+)`)
	bearerCredential     = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*`)
	containerIDHex       = regexp.MustCompile(`^[0-9a-fA-F]{12,64}$`)
)

// DiagnosticContainerIDConflict marks an event with contradictory container identity.
const DiagnosticContainerIDConflict = "CONTAINER_ID_CONFLICT"

type parsedEvent struct {
	SourceEventID  string
	EventType      string
	ObservedAt     time.Time
	EventTimeExact bool
	Cluster        string
	Namespace      string
	PodName        string
	PodUID         string
	ContainerID    string
	Node           string
	Hostname       string
	RuleName       string
	Priority       string
	Tags           []string
	Process        ProcessSummary
	Diagnostics    []string
}

type eventParser interface {
	Parse(context.Context, []byte, time.Time) (parsedEvent, error)
}

func parseJSONL(ctx context.Context, content []byte, maxLine, maxEvents int, ingestedAt time.Time, parser eventParser) ([]parsedEvent, error) {
	lineLimit, eventLimit, err := validateParserLimits(maxLine, maxEvents)
	if err != nil {
		return nil, err
	}
	if len(content) == 0 {
		return nil, ErrInvalidJSON
	}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 4096), lineLimit)
	var out []parsedEvent
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if len(line) > lineLimit {
			return nil, ErrLineTooLarge
		}
		if len(out) >= eventLimit {
			return nil, ErrTooManyEvents
		}
		event, parseErr := parser.Parse(ctx, line, ingestedAt)
		if parseErr != nil {
			// Never echo the event body or parser input; line number is sufficient
			// to let an operator locate a malformed record in the controlled file.
			return nil, fmt.Errorf("q4: event line %d rejected: %w", lineNo, parseErr)
		}
		out = append(out, event)
	}
	if err := scanner.Err(); err != nil {
		if strings.Contains(err.Error(), "token too long") {
			return nil, ErrLineTooLarge
		}
		return nil, ErrInvalidJSON
	}
	if len(out) == 0 {
		return nil, ErrInvalidJSON
	}
	return out, nil
}

func decodeObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, ErrInvalidJSON
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidJSON
	}
	obj, ok := value.(map[string]any)
	if !ok || obj == nil {
		return nil, ErrInvalidJSON
	}
	return obj, nil
}

type FalcoParser struct{}

func (FalcoParser) Parse(ctx context.Context, raw []byte, ingestedAt time.Time) (parsedEvent, error) {
	if err := ctx.Err(); err != nil {
		return parsedEvent{}, err
	}
	obj, err := decodeObject(raw)
	if err != nil {
		return parsedEvent{}, err
	}
	out := parsedEvent{EventType: "FALCO_ALERT"}
	out.ObservedAt, out.EventTimeExact, err = eventTime(first(obj, "time", "timestamp", "event_time"), ingestedAt)
	if err != nil {
		return parsedEvent{}, err
	}
	if !out.EventTimeExact {
		out.Diagnostics = append(out.Diagnostics, "EVENT_TIME_MISSING_INGEST_TIME_USED")
	}
	fields, _ := obj["output_fields"].(map[string]any)
	out.RuleName = safeText(first(obj, "rule"), 256)
	out.Priority = safeText(first(obj, "priority"), 64) // preserve Falco's source value
	out.Tags = safeTags(obj["tags"])
	out.Hostname = safeText(first(obj, "hostname"), 128)
	out.Node = fieldText(fields, "k8s.pod.node", "k8s.node.name", "container.host")
	out.Cluster = fieldText(fields, "k8s.cluster.name", "cluster.name")
	out.Namespace = fieldText(fields, "k8s.ns.name", "k8s.namespace.name")
	out.PodName = fieldText(fields, "k8s.pod.name")
	out.PodUID = fieldText(fields, "k8s.pod.uid")
	containerID, diagnostic := falcoContainerID(fields)
	out.ContainerID = containerID
	if diagnostic != "" {
		out.Diagnostics = append(out.Diagnostics, diagnostic)
	}
	out.SourceEventID = safeEventID(fieldValue(fields, "evt.num", "evt.rawtime"))
	out.Process = ProcessSummary{
		Name:          safeText(fieldValue(fields, "proc.name"), 128),
		Binary:        safeBaseName(fieldValue(fields, "proc.exepath", "proc.exe")),
		ParentBinary:  safeBaseName(fieldValue(fields, "proc.pname")),
		ArgumentCount: argumentCount(fieldValue(fields, "proc.cmdline", "proc.args")),
		PID:           intValue(fieldValue(fields, "proc.pid")),
	}
	return out, nil
}

func falcoContainerID(fields map[string]any) (id, diagnostic string) {
	short, invalidShort := falcoContainerIDField(fields["container.id"], false)
	full, invalidFull := falcoContainerIDField(fields["container.full_id"], true)
	if full != "" && short != "" && !strings.HasPrefix(full, short) {
		return "", DiagnosticContainerIDConflict
	}
	if full != "" {
		id = full
	} else {
		id = short
	}
	if invalidShort || invalidFull {
		diagnostic = "CONTAINER_ID_INVALID"
	}
	return id, diagnostic
}

func falcoContainerIDField(raw any, full bool) (id string, invalid bool) {
	if raw == nil {
		return "", false
	}
	value, ok := raw.(string)
	if !ok {
		return "", true
	}
	value = strings.TrimSpace(value)
	if value == "" || value == "<NA>" {
		return "", false
	}
	if !full && value == "host" {
		return value, false
	}
	value = strings.TrimPrefix(value, "containerd://")
	if (full && len(value) != 64) || !containerIDHex.MatchString(value) {
		return "", true
	}
	return strings.ToLower(value), false
}

type TetragonParser struct{}

func (TetragonParser) Parse(ctx context.Context, raw []byte, ingestedAt time.Time) (parsedEvent, error) {
	if err := ctx.Err(); err != nil {
		return parsedEvent{}, err
	}
	obj, err := decodeObject(raw)
	if err != nil {
		return parsedEvent{}, err
	}
	var eventType string
	var event map[string]any
	for _, candidate := range []string{"process_exec", "process_exit"} {
		if nested, ok := obj[candidate].(map[string]any); ok {
			eventType, event = "TETRAGON_"+strings.ToUpper(candidate), nested
			break
		}
	}
	if event == nil {
		return parsedEvent{}, ErrUnsupportedEvent
	}
	process, _ := event["process"].(map[string]any)
	parent, _ := process["parent"].(map[string]any)
	if parent == nil {
		parent, _ = event["parent"].(map[string]any)
	}
	pod, _ := process["pod"].(map[string]any)
	container, _ := process["container"].(map[string]any)
	if nested, ok := pod["container"].(map[string]any); ok {
		container = nested
	}
	out := parsedEvent{EventType: eventType}
	timestamp := first(obj, "time", "timestamp", "event_time")
	if timestamp == nil {
		timestamp = first(event, "time", "timestamp", "event_time")
	}
	out.ObservedAt, out.EventTimeExact, err = eventTime(timestamp, ingestedAt)
	if err != nil {
		return parsedEvent{}, err
	}
	if !out.EventTimeExact {
		out.Diagnostics = append(out.Diagnostics, "EVENT_TIME_MISSING_INGEST_TIME_USED")
	}
	out.SourceEventID = safeEventID(first(process, "exec_id", "id"))
	out.Cluster = safeText(first(obj, "cluster", "cluster_name"), 128)
	out.Node = safeText(first(obj, "node_name", "node"), 128)
	out.Hostname = safeText(first(obj, "hostname"), 128)
	out.Namespace = safeText(first(pod, "namespace"), 128)
	out.PodName = safeText(first(pod, "name"), 253)
	out.PodUID = safeText(first(pod, "uid", "pod_uid"), 128)
	out.ContainerID = safeText(first(container, "id", "container_id"), 256)
	binary := safeBaseName(first(process, "binary", "executable"))
	name := safeText(first(process, "name"), 128)
	if name == "" {
		name = binary
	}
	out.Process = ProcessSummary{
		Name:          name,
		Binary:        binary,
		ParentBinary:  safeBaseName(first(parent, "binary", "executable")),
		ArgumentCount: argumentCount(first(process, "arguments", "args")),
		PID:           intValue(process["pid"]),
		ExecID:        safeEventID(first(process, "exec_id", "id")),
		ExitCode:      intValue(first(event, "exit_code", "status")),
		ExitCodeKnown: first(event, "exit_code", "status") != nil,
		Signal:        intValue(event["signal"]),
	}
	return out, nil
}

func eventTime(raw any, fallback time.Time) (time.Time, bool, error) {
	if raw == nil || safeText(raw, 128) == "" {
		return fallback.UTC(), false, nil
	}
	text := safeText(raw, 128)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z07:00", "2006-01-02 15:04:05.999999999 -0700 MST"} {
		if parsed, err := time.Parse(layout, text); err == nil {
			return parsed.UTC(), true, nil
		}
	}
	if number, ok := raw.(json.Number); ok {
		if n, err := number.Int64(); err == nil {
			return unixIntegerTime(n)
		}
		f, err := number.Float64()
		if err == nil {
			return unixNumberTime(f)
		}
	}
	if n, err := strconv.ParseInt(text, 10, 64); err == nil {
		return unixIntegerTime(n)
	}
	return time.Time{}, false, ErrInvalidTimestamp
}

func unixNumberTime(value float64) (time.Time, bool, error) {
	magnitude := math.Abs(value)
	if math.IsInf(value, 0) || math.IsNaN(value) || magnitude > 9e18 {
		return time.Time{}, false, ErrInvalidTimestamp
	}
	switch {
	case magnitude >= 1e17: // Unix nanoseconds
		seconds := math.Trunc(value / 1e9)
		return time.Unix(int64(seconds), int64(value-seconds*1e9)).UTC(), true, nil
	case magnitude >= 1e14: // Unix microseconds
		seconds := math.Trunc(value / 1e6)
		return time.Unix(int64(seconds), int64((value-seconds*1e6)*1e3)).UTC(), true, nil
	case magnitude >= 1e11: // Unix milliseconds
		seconds := math.Trunc(value / 1e3)
		return time.Unix(int64(seconds), int64((value-seconds*1e3)*1e6)).UTC(), true, nil
	default: // Unix seconds, including fractional seconds
		sec := int64(value)
		return time.Unix(sec, int64((value-float64(sec))*float64(time.Second))).UTC(), true, nil
	}
}

func unixIntegerTime(value int64) (time.Time, bool, error) {
	magnitude := math.Abs(float64(value))
	switch {
	case magnitude >= 1e17: // Unix nanoseconds
		return time.Unix(0, value).UTC(), true, nil
	case magnitude >= 1e14: // Unix microseconds
		return time.Unix(value/1e6, (value%1e6)*1e3).UTC(), true, nil
	case magnitude >= 1e11: // Unix milliseconds
		return time.Unix(value/1e3, (value%1e3)*1e6).UTC(), true, nil
	default: // Unix seconds
		return time.Unix(value, 0).UTC(), true, nil
	}
}

func first(m map[string]any, keys ...string) any {
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			return v
		}
	}
	return nil
}

func fieldValue(m map[string]any, keys ...string) any   { return first(m, keys...) }
func fieldText(m map[string]any, keys ...string) string { return safeText(first(m, keys...), 256) }

func safeText(value any, max int) string {
	s, ok := value.(string)
	if !ok {
		if n, ok := value.(json.Number); ok {
			s = n.String()
		} else {
			return ""
		}
	}
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s))
	s = credentialAssignment.ReplaceAllString(s, "$1$2[REDACTED]")
	s = bearerCredential.ReplaceAllString(s, "Bearer [REDACTED]")
	if max > 0 && len(s) > max {
		s = s[:max]
	}
	return s
}

// safeEventID preserves deterministic cross-import correlation without
// persisting an arbitrary opaque source value that could itself be sensitive.
func safeEventID(value any) string {
	text := safeText(value, 512)
	if text == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(text))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func safeBaseName(value any) string {
	s := safeText(value, 512)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, "/")
	return safeText(path.Base(s), 128)
}

func safeTags(value any) []string {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, min(len(items), 32))
	for _, item := range items {
		if text := safeText(item, 64); text != "" && len(out) < 32 {
			out = append(out, text)
		}
	}
	return out
}

func argumentCount(value any) int {
	s := safeText(value, 4096)
	if s == "" {
		return 0
	}
	return len(strings.Fields(s))
}

func intValue(value any) int64 {
	s := safeText(value, 32)
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}
