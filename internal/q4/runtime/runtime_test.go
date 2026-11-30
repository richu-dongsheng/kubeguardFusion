package runtime_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

var ingested = time.Date(2026, 10, 14, 10, 0, 0, 0, time.UTC)

func TestFalcoParserRetainsPriorityAndSanitizesProcess(t *testing.T) {
	raw := []byte(`{"time":"2026-10-14T09:59:58.123456789Z","rule":"Terminal shell in container","priority":"Warning","tags":["container","mitre_execution"],"hostname":"node-a","output":"ignored raw output with token=secret","output_fields":{"k8s.ns.name":"payments","k8s.pod.name":"api-0","k8s.pod.uid":"pod-uid","k8s.pod.node":"node-a","container.id":"cri://abc","proc.name":"bash","proc.exepath":"/usr/bin/bash","proc.pname":"/usr/bin/containerd-shim","proc.cmdline":"bash -c 'token=super-secret'"}}`)
	event, err := (q4runtime.FalcoParser{}).Parse(context.Background(), raw, ingested)
	if err != nil {
		t.Fatal(err)
	}
	if event.EventType != "FALCO_ALERT" || event.Priority != "Warning" || event.PodUID != "pod-uid" || event.Process.Binary != "bash" || event.Process.ArgumentCount == 0 {
		t.Fatalf("unexpected normalized event: %+v", event)
	}
	encoded := string(raw)
	if strings.Contains(encoded, event.Process.Binary) == false {
		t.Fatal("fixture sanity check failed")
	}
	if event.Process.Binary == "/usr/bin/bash" {
		t.Fatal("binary path was not reduced")
	}
	if strings.Contains(event.Process.Name, "secret") || strings.Contains(event.Process.ParentBinary, "secret") {
		t.Fatalf("sensitive argument leaked into process summary: %+v", event.Process)
	}
}

func TestFalcoParserContainerID(t *testing.T) {
	fullID := strings.Repeat("abcdef0123456789", 4)
	shortID := fullID[:12]
	for _, tt := range []struct {
		name      string
		short     any
		full      any
		wantID    string
		wantCodes []string
	}{
		{name: "short only", short: shortID, wantID: shortID},
		{name: "full only", full: fullID, wantID: fullID},
		{name: "matching prefix", short: strings.ToUpper(shortID), full: fullID, wantID: fullID},
		{name: "conflicting IDs", short: "112233445566", full: fullID, wantCodes: []string{q4runtime.DiagnosticContainerIDConflict}},
		{name: "containerd prefixes", short: "containerd://" + shortID, full: "containerd://" + fullID, wantID: fullID},
		{name: "unavailable IDs", short: " ", full: "<NA>"},
		{name: "invalid full falls back to short", short: shortID, full: shortID, wantID: shortID, wantCodes: []string{"CONTAINER_ID_INVALID"}},
		{name: "malformed short cannot supply identity", short: "not-hex", full: fullID, wantID: fullID, wantCodes: []string{"CONTAINER_ID_INVALID"}},
		{name: "invalid IDs", short: 123456789012, full: strings.Repeat("g", 64), wantCodes: []string{"CONTAINER_ID_INVALID"}},
		{name: "host sentinel", short: "host", wantID: "host"},
		{name: "host conflicts with container", short: "host", full: fullID, wantCodes: []string{q4runtime.DiagnosticContainerIDConflict}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"time":          ingested,
				"output_fields": map[string]any{"container.id": tt.short, "container.full_id": tt.full},
			})
			if err != nil {
				t.Fatal(err)
			}
			event, err := (q4runtime.FalcoParser{}).Parse(context.Background(), raw, ingested)
			if err != nil {
				t.Fatal(err)
			}
			if event.ContainerID != tt.wantID || !slices.Equal(event.Diagnostics, tt.wantCodes) {
				t.Fatalf("container ID and diagnostics = %q %v, want %q %v", event.ContainerID, event.Diagnostics, tt.wantID, tt.wantCodes)
			}
		})
	}
}

func TestTetragonProcessExecAndExit(t *testing.T) {
	for _, kind := range []string{"process_exec", "process_exit"} {
		raw := []byte(`{"time":"2026-10-14T09:59:58Z","node_name":"node-1","` + kind + `":{"process":{"exec_id":"exec-42","pid":55,"binary":"/usr/bin/curl","arguments":"-H Authorization: Bearer secret","pod":{"namespace":"payments","name":"api-0","uid":"pod-uid","container":{"id":"container-1"}}},"parent":{"binary":"/bin/sh"}}}`)
		event, err := (q4runtime.TetragonParser{}).Parse(context.Background(), raw, ingested)
		if err != nil {
			t.Fatal(err)
		}
		if event.EventType != "TETRAGON_"+strings.ToUpper(kind) || !strings.HasPrefix(event.Process.ExecID, "sha256:") || event.Process.ExecID == "exec-42" || event.PodUID != "pod-uid" || event.Process.Binary != "curl" {
			t.Fatalf("%s was not normalized: %+v", kind, event)
		}
	}
}

func TestNormalizerRedactsCredentialLikeFieldsAndHashesOpaqueEventIDs(t *testing.T) {
	raw := []byte(`{"time":"2026-10-14T09:59:58Z","rule":"credential read token=rule-secret","priority":"Warning","tags":["api_key=tag-secret"],"output_fields":{"evt.num":"private-token-value","proc.name":"password=process-secret","proc.cmdline":"tool --token actual-secret"}}`)
	event, err := (q4runtime.FalcoParser{}).Parse(context.Background(), raw, ingested)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"rule-secret", "tag-secret", "private-token-value", "process-secret", "actual-secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("normalized event leaked %q: %s", secret, encoded)
		}
	}
	if !strings.HasPrefix(event.SourceEventID, "sha256:") {
		t.Fatalf("opaque source ID was not fingerprinted: %q", event.SourceEventID)
	}
}

func TestParserTimestampAndJSONFailuresAreExplicit(t *testing.T) {
	parser := q4runtime.FalcoParser{}
	if _, err := parser.Parse(context.Background(), []byte(`{"time":"yesterday","rule":"r"}`), ingested); !errors.Is(err, q4runtime.ErrInvalidTimestamp) {
		t.Fatalf("timestamp error = %v", err)
	}
	if _, err := parser.Parse(context.Background(), []byte(`not json`), ingested); !errors.Is(err, q4runtime.ErrInvalidJSON) {
		t.Fatalf("json error = %v", err)
	}
	missing, err := parser.Parse(context.Background(), []byte(`{"rule":"r"}`), ingested)
	if err != nil || missing.EventTimeExact || !missing.ObservedAt.Equal(ingested) {
		t.Fatalf("missing timestamp fallback = %+v, %v", missing, err)
	}
	millis, err := parser.Parse(context.Background(), []byte(`{"time":1735689600000,"rule":"millisecond timestamp"}`), ingested)
	wantMillis := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	if err != nil || !millis.EventTimeExact || !millis.ObservedAt.Equal(wantMillis) {
		t.Fatalf("Unix millisecond timestamp = %+v, %v", millis, err)
	}
}

func TestParserRejectsLineEventAndFileLimits(t *testing.T) {
	valid := `{"time":"2026-10-14T09:59:58Z","rule":"x"}`
	if _, err := parseForTest(t, []byte(valid+"\n"+strings.Repeat("x", 100)), 64, 10); !errors.Is(err, q4runtime.ErrLineTooLarge) {
		t.Fatalf("line limit error = %v", err)
	}
	if _, err := parseForTest(t, []byte(valid+"\n"+valid), 1024, 1); !errors.Is(err, q4runtime.ErrTooManyEvents) {
		t.Fatalf("event limit error = %v", err)
	}
}

func parseForTest(t *testing.T, raw []byte, maxLine, maxEvents int) ([]q4runtime.RuntimeEvent, error) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "events.jsonl"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := q4runtime.NewJSONLFileSource(root, int64(len(raw)+1))
	if err != nil {
		t.Fatal(err)
	}
	file, err := source.ReadFile(context.Background(), "events.jsonl")
	if err != nil {
		return nil, err
	}
	_ = file
	rawStore, err := evidence.New(evidence.Options{Root: filepath.Join(t.TempDir(), "ev"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	importer, err := q4runtime.NewImporter(q4runtime.ImporterOptions{Source: source, Repository: cancelRepo{}, Raw: rawStore, IDs: idgen.New(clock.Fixed{T: ingested}), Clock: clock.Fixed{T: ingested}, MaxLineBytes: maxLine, MaxEvents: maxEvents})
	if err != nil {
		t.Fatal(err)
	}
	_, err = importer.Import(context.Background(), q4runtime.ImportRequest{Source: q4runtime.SourceFalco, RelativePath: "events.jsonl", ProvenanceKind: q4runtime.ProvenanceManual})
	return nil, err
}

type fakeAttributor struct {
	ref                *domain.WorkloadRef
	method, diagnostic string
	calls              *int
}

func (f fakeAttributor) Attribute(context.Context, *q4runtime.RuntimeEvent) (*domain.WorkloadRef, string, string) {
	if f.calls != nil {
		*f.calls++
	}
	return f.ref, f.method, f.diagnostic
}

func TestControlledImportPersistsEventsEvidenceAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	inputRoot := filepath.Join(root, "input")
	if err := os.MkdirAll(inputRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	input := strings.Join([]string{
		`{"time":"2026-10-14T09:59:58Z","rule":"shell in container","priority":"Warning","tags":["execution"],"hostname":"node-a","output_fields":{"k8s.cluster.name":"lab","k8s.ns.name":"payments","k8s.pod.name":"api-0","k8s.pod.uid":"uid-1","proc.name":"bash","proc.exepath":"/usr/bin/bash","proc.cmdline":"bash -c 'TOKEN=supersecret'"}}`,
		`{"time":"2026-10-14T09:59:58Z","rule":"file access","priority":"Notice","output_fields":{"k8s.cluster.name":"lab","k8s.ns.name":"payments","k8s.pod.name":"api-0","k8s.pod.uid":"uid-1","proc.name":"cat","proc.cmdline":"cat /var/run/secrets/token"}}`,
	}, "\n")
	if err := os.WriteFile(filepath.Join(inputRoot, "falco.jsonl"), []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := q4runtime.NewJSONLFileSource(inputRoot, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := evidence.New(evidence.Options{Root: filepath.Join(root, "evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(root, "metadata.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ref := &domain.WorkloadRef{Cluster: "lab", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "deploy-uid", APIVersion: "apps/v1"}
	ids := idgen.New(clock.Fixed{T: ingested})
	attributionCalls := 0
	importer, err := q4runtime.NewImporter(q4runtime.ImporterOptions{Source: source, Attributor: fakeAttributor{ref: ref, method: "POD_UID_CURRENT_OWNER_CHAIN", calls: &attributionCalls}, Repository: store.RuntimeEvents(), Raw: raw, IDs: ids, Clock: clock.Fixed{T: ingested}})
	if err != nil {
		t.Fatal(err)
	}
	window := &q4runtime.CollectionWindow{Start: ingested.Add(-time.Minute), End: ingested.Add(time.Minute)}
	collectedAt := ingested
	request := q4runtime.ImportRequest{Source: q4runtime.SourceFalco, RelativePath: "falco.jsonl", ProvenanceKind: q4runtime.ProvenanceManual, DeclaredCollector: "falco-json-export", DeclaredCluster: "lab", CollectedAt: &collectedAt, CollectionWindow: window}
	record, err := importer.Import(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if record.EventCount != 2 || record.NewEventCount != 2 || record.ResolvedCount != 2 || record.UnresolvedCount != 0 || record.Provenance.AuthenticityVerified {
		t.Fatalf("unexpected import record: %+v", record)
	}
	if attributionCalls != 1 {
		t.Fatalf("same Pod UID was resolved %d times in one import, want once", attributionCalls)
	}
	events, err := store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{WorkloadKey: ref.LogicalKey(), Limit: 10})
	if err != nil || len(events) != 2 {
		t.Fatalf("ListEvents = %d, %v", len(events), err)
	}
	byImport, err := store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{ImportKey: record.ImportKey, Limit: 10})
	if err != nil || len(byImport) != 2 {
		t.Fatalf("import-scoped event query = %d, %v", len(byImport), err)
	}
	for _, event := range events {
		if event.WorkloadRef == nil || event.WorkloadRef.UID != ref.UID || event.Evidence == nil || event.Evidence.SubjectRef.Workload.UID != ref.UID {
			t.Fatalf("event identity/evidence mismatch: %+v", event)
		}
		if event.Priority == "" {
			t.Fatalf("Falco priority was lost: %+v", event)
		}
		if !event.ObservedAt.Equal(ingested.Add(-2 * time.Second)) {
			t.Fatalf("observed_at used import time: %s", event.ObservedAt)
		}
	}
	artifact, err := raw.Get(record.RawRef)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"supersecret", "Authorization", "output_fields", "/usr/bin/bash", "bash -c"} {
		if strings.Contains(string(artifact), secret) {
			t.Fatalf("normalized artifact leaked %q", secret)
		}
	}
	if strings.Contains(string(artifact), "source_file_sha256") == false {
		t.Fatal("provenance/hash absent")
	}
	second, err := importer.Import(ctx, request)
	if err != nil || second.ImportKey != record.ImportKey {
		t.Fatalf("duplicate import was not idempotent: %+v %v", second, err)
	}
	events, err = store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{Limit: 10})
	if err != nil || len(events) != 2 {
		t.Fatalf("duplicate import created more records: %d, %v", len(events), err)
	}
	imports, err := store.RuntimeEvents().ListImports(ctx, q4runtime.SourceFalco, 10)
	if err != nil || len(imports) != 1 {
		t.Fatalf("ListImports after duplicate = %d, %v", len(imports), err)
	}
	reloaded, err := store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{Unresolved: true, Limit: 10})
	if err != nil || len(reloaded) != 0 {
		t.Fatalf("resolved event query mismatch: %d, %v", len(reloaded), err)
	}
	dbPath := store.Path()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = sqlite.Open(ctx, sqlite.Options{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	restarted, err := store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{WorkloadKey: ref.LogicalKey(), Limit: 10})
	if err != nil || len(restarted) != 2 {
		t.Fatalf("Q4 query after restart = %d, %v", len(restarted), err)
	}
	if err := q4runtime.VerifyArtifact(record, artifact); err != nil {
		t.Fatalf("artifact integrity failed after restart: %v", err)
	}
}

func TestDifferentSourcesSameTimestampRemainSeparate(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	inputRoot := filepath.Join(root, "in")
	_ = os.MkdirAll(inputRoot, 0o700)
	falco := `{"time":"2026-10-14T09:59:58Z","rule":"same-second","priority":"Warning","output_fields":{"k8s.ns.name":"payments","k8s.pod.name":"api-0","k8s.pod.uid":"pod-1"}}`
	tetragon := `{"time":"2026-10-14T09:59:58Z","process_exec":{"process":{"exec_id":"exec-1","binary":"/bin/sh","pod":{"namespace":"payments","name":"api-0","uid":"pod-1"}}}}`
	_ = os.WriteFile(filepath.Join(inputRoot, "falco.jsonl"), []byte(falco), 0o600)
	_ = os.WriteFile(filepath.Join(inputRoot, "tetragon.jsonl"), []byte(tetragon), 0o600)
	source, _ := q4runtime.NewJSONLFileSource(inputRoot, 1<<20)
	raw, _ := evidence.New(evidence.Options{Root: filepath.Join(root, "ev"), MaxBytes: 1 << 20})
	store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(root, "db.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ref := &domain.WorkloadRef{Cluster: "lab", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "d-1", APIVersion: "apps/v1"}
	repository := &saveErrorCapture{Repository: store.RuntimeEvents()}
	importer, _ := q4runtime.NewImporter(q4runtime.ImporterOptions{Source: source, Attributor: fakeAttributor{ref: ref, method: "POD_UID_CURRENT_OWNER_CHAIN"}, Repository: repository, Raw: raw, IDs: idgen.New(clock.Fixed{T: ingested}), Clock: clock.Fixed{T: ingested}})
	for _, item := range []struct{ source, file string }{{q4runtime.SourceFalco, "falco.jsonl"}, {q4runtime.SourceTetragon, "tetragon.jsonl"}} {
		if _, err := importer.Import(ctx, q4runtime.ImportRequest{Source: item.source, RelativePath: item.file, ProvenanceKind: q4runtime.ProvenanceManual, DeclaredCluster: "lab"}); err != nil {
			t.Fatalf("import %s: %v (repository cause: %v)", item.source, err, repository.saveErr)
		}
	}
	events, err := store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{Limit: 10})
	if err != nil || len(events) != 2 {
		t.Fatalf("cross-source same-time events collapsed: %d %v", len(events), err)
	}
}

type saveErrorCapture struct {
	q4runtime.Repository
	saveErr error
}

func (r *saveErrorCapture) SaveImport(ctx context.Context, record q4runtime.ImportRecord, events []q4runtime.RuntimeEvent) (q4runtime.ImportRecord, error) {
	saved, err := r.Repository.SaveImport(ctx, record, events)
	r.saveErr = err
	return saved, err
}

func TestSourceEventIDDeduplicatesAcrossDifferentFiles(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	inputRoot := filepath.Join(root, "in")
	_ = os.MkdirAll(inputRoot, 0o700)
	line := `{"time":"2026-10-14T09:59:58Z","hostname":"node-a","rule":"same","priority":"Warning","output_fields":{"evt.num":42,"k8s.ns.name":"payments","k8s.pod.name":"api-0","k8s.pod.uid":"pod-1"}}`
	_ = os.WriteFile(filepath.Join(inputRoot, "one.jsonl"), []byte(line), 0o600)
	_ = os.WriteFile(filepath.Join(inputRoot, "two.jsonl"), []byte("  "+line+"\n"), 0o600)
	source, _ := q4runtime.NewJSONLFileSource(inputRoot, 1<<20)
	raw, _ := evidence.New(evidence.Options{Root: filepath.Join(root, "ev"), MaxBytes: 1 << 20})
	store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(root, "db.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	importer, _ := q4runtime.NewImporter(q4runtime.ImporterOptions{Source: source, Repository: store.RuntimeEvents(), Raw: raw, IDs: idgen.New(clock.Fixed{T: ingested}), Clock: clock.Fixed{T: ingested}})
	first, err := importer.Import(ctx, q4runtime.ImportRequest{Source: q4runtime.SourceFalco, RelativePath: "one.jsonl", ProvenanceKind: q4runtime.ProvenanceManual, DeclaredCluster: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := importer.Import(ctx, q4runtime.ImportRequest{Source: q4runtime.SourceFalco, RelativePath: "two.jsonl", ProvenanceKind: q4runtime.ProvenanceManual, DeclaredCluster: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	if first.NewEventCount != 1 || second.NewEventCount != 0 {
		t.Fatalf("duplicate event counts = %d/%d", first.NewEventCount, second.NewEventCount)
	}
	events, err := store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{Limit: 10})
	if err != nil || len(events) != 1 {
		t.Fatalf("deduped event count = %d, %v", len(events), err)
	}
}

func TestSQLiteFailureRollsBackAndCleansNewEvidenceArtifact(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	inputRoot := filepath.Join(root, "in")
	_ = os.MkdirAll(inputRoot, 0o700)
	line := `{"time":"2026-10-14T09:59:58Z","rule":"blocked insert","output_fields":{"k8s.ns.name":"payments","k8s.pod.name":"api-0","k8s.pod.uid":"pod-1"}}`
	_ = os.WriteFile(filepath.Join(inputRoot, "events.jsonl"), []byte(line), 0o600)
	source, _ := q4runtime.NewJSONLFileSource(inputRoot, 1<<20)
	raw, _ := evidence.New(evidence.Options{Root: filepath.Join(root, "ev"), MaxBytes: 1 << 20})
	store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(root, "db.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.DB().ExecContext(ctx, `CREATE TRIGGER fail_q4_evidence BEFORE INSERT ON evidence WHEN NEW.source='FALCO' BEGIN SELECT RAISE(ABORT,'blocked for test'); END`); err != nil {
		t.Fatal(err)
	}
	ref := &domain.WorkloadRef{Cluster: "lab", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "d-1", APIVersion: "apps/v1"}
	importer, _ := q4runtime.NewImporter(q4runtime.ImporterOptions{Source: source, Attributor: fakeAttributor{ref: ref, method: "POD_UID_CURRENT_OWNER_CHAIN"}, Repository: store.RuntimeEvents(), Raw: raw, IDs: idgen.New(clock.Fixed{T: ingested}), Clock: clock.Fixed{T: ingested}})
	_, err = importer.Import(ctx, q4runtime.ImportRequest{Source: q4runtime.SourceFalco, RelativePath: "events.jsonl", ProvenanceKind: q4runtime.ProvenanceManual, DeclaredCluster: "lab"})
	if err == nil {
		t.Fatal("import passed despite SQLite failure")
	}
	var imports, events, evidences int
	_ = store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM q4_runtime_imports`).Scan(&imports)
	_ = store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM q4_runtime_events`).Scan(&events)
	_ = store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE source='FALCO'`).Scan(&evidences)
	if imports != 0 || events != 0 || evidences != 0 {
		t.Fatalf("transaction leaked rows imports=%d events=%d evidence=%d", imports, events, evidences)
	}
	files, err := filepath.Glob(filepath.Join(raw.Root(), "q4", "falco", "*.json"))
	if err != nil || len(files) != 0 {
		t.Fatalf("new artifact was not cleaned after rollback: %v %v", files, err)
	}
}

func TestEvidenceFSFailureCreatesNoSQLiteRows(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	inputRoot := filepath.Join(root, "in")
	_ = os.MkdirAll(inputRoot, 0o700)
	_ = os.WriteFile(filepath.Join(inputRoot, "events.jsonl"), []byte(`{"time":"2026-10-14T09:59:58Z","rule":"large artifact"}`), 0o600)
	source, _ := q4runtime.NewJSONLFileSource(inputRoot, 1<<20)
	raw, _ := evidence.New(evidence.Options{Root: filepath.Join(root, "ev"), MaxBytes: 8})
	store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(root, "db.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	importer, _ := q4runtime.NewImporter(q4runtime.ImporterOptions{Source: source, Repository: store.RuntimeEvents(), Raw: raw, IDs: idgen.New(clock.Fixed{T: ingested}), Clock: clock.Fixed{T: ingested}})
	if _, err := importer.Import(ctx, q4runtime.ImportRequest{Source: q4runtime.SourceFalco, RelativePath: "events.jsonl", ProvenanceKind: q4runtime.ProvenanceManual}); err == nil {
		t.Fatal("import passed despite EvidenceFS size limit")
	}
	var count int
	_ = store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM q4_runtime_imports`).Scan(&count)
	if count != 0 {
		t.Fatalf("EvidenceFS failure created %d SQLite rows", count)
	}
}

func TestUnresolvedEvidenceNeverInventsWorkload(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	inputRoot := filepath.Join(root, "in")
	_ = os.MkdirAll(inputRoot, 0o700)
	_ = os.WriteFile(filepath.Join(inputRoot, "events.jsonl"), []byte(`{"time":"2026-10-14T09:59:58Z","rule":"x","output_fields":{"k8s.ns.name":"payments","k8s.pod.name":"gone-0","k8s.pod.uid":"old-pod-uid"}}`), 0o600)
	source, _ := q4runtime.NewJSONLFileSource(inputRoot, 1<<20)
	raw, _ := evidence.New(evidence.Options{Root: filepath.Join(root, "ev"), MaxBytes: 1 << 20})
	store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(root, "db.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	importer, _ := q4runtime.NewImporter(q4runtime.ImporterOptions{Source: source, Attributor: fakeAttributor{diagnostic: "POD_UID_NOT_FOUND"}, Repository: store.RuntimeEvents(), Raw: raw, IDs: idgen.New(clock.Fixed{T: ingested}), Clock: clock.Fixed{T: ingested}})
	record, err := importer.Import(ctx, q4runtime.ImportRequest{Source: q4runtime.SourceFalco, RelativePath: "events.jsonl", ProvenanceKind: q4runtime.ProvenanceManual, DeclaredCluster: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	events, err := store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{Unresolved: true})
	if err != nil || len(events) != 1 {
		t.Fatalf("unresolved event not queryable: %v %v", events, err)
	}
	event := events[0]
	if event.WorkloadRef != nil || event.Assignment != q4runtime.AssignmentUnresolved || event.Evidence == nil || event.Evidence.SubjectRef.Kind != domain.SubjectKindK8sResource {
		t.Fatalf("unresolved event was misattributed: %+v", event)
	}
	if event.Evidence.SubjectRef.Resource.UID != "old-pod-uid" || event.Evidence.SubjectRef.Workload != nil || record.EventCount != 1 {
		t.Fatalf("unresolved evidence identity invalid: %+v", event.Evidence)
	}
}

func TestFileSourceRejectsPathTraversalAndOversizedInput(t *testing.T) {
	root := t.TempDir()
	source, err := q4runtime.NewJSONLFileSource(root, 8)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.ReadFile(context.Background(), "../secret.jsonl"); !errors.Is(err, q4runtime.ErrInvalidSourcePath) {
		t.Fatalf("path traversal error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "large.jsonl"), []byte(strings.Repeat("x", 9)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := source.ReadFile(context.Background(), "large.jsonl"); !errors.Is(err, q4runtime.ErrSourceTooLarge) {
		t.Fatalf("size error = %v", err)
	}
}

func TestImporterCancellationStopsBeforePersistence(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	importer, err := q4runtime.NewImporter(q4runtime.ImporterOptions{Source: cancelSource{}, Repository: cancelRepo{}, Raw: cancelRaw{}, IDs: idgen.New(clock.Fixed{T: ingested}), Clock: clock.Fixed{T: ingested}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = importer.Import(ctx, q4runtime.ImportRequest{Source: q4runtime.SourceFalco, RelativePath: "x", ProvenanceKind: q4runtime.ProvenanceManual})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel error = %v", err)
	}
}

type cancelSource struct{}

func (cancelSource) ReadFile(ctx context.Context, _ string) (q4runtime.SourceFile, error) {
	return q4runtime.SourceFile{}, ctx.Err()
}

type cancelRepo struct{}

func (cancelRepo) FindImport(context.Context, string, string) (q4runtime.ImportRecord, bool, error) {
	return q4runtime.ImportRecord{}, false, nil
}
func (cancelRepo) GetEvent(context.Context, string, string) (q4runtime.RuntimeEvent, error) {
	return q4runtime.RuntimeEvent{}, q4runtime.ErrEventNotFound
}
func (cancelRepo) SaveImport(context.Context, q4runtime.ImportRecord, []q4runtime.RuntimeEvent) (q4runtime.ImportRecord, error) {
	return q4runtime.ImportRecord{}, nil
}
func (cancelRepo) ListImports(context.Context, string, int) ([]q4runtime.ImportRecord, error) {
	return nil, nil
}
func (cancelRepo) ListEvents(context.Context, q4runtime.ImportFilter) ([]q4runtime.RuntimeEvent, error) {
	return nil, nil
}

type cancelRaw struct{}

func (cancelRaw) Put(string, []byte) (string, error) { return "", nil }
func (cancelRaw) Delete(string) error                { return nil }

type uidReader struct {
	pods    []cluster.PodSnapshot
	listErr error
	cluster string
}

func (r uidReader) Cluster() string { return r.cluster }
func (r uidReader) ListPods(context.Context, cluster.ListOptions) (cluster.ListResult[cluster.PodSnapshot], error) {
	return cluster.ListResult[cluster.PodSnapshot]{Items: r.pods}, r.listErr
}

type fakeOwners struct {
	ref                      domain.WorkloadRef
	cache                    domain.WorkloadRef
	cacheOK                  bool
	refreshErr, errorResolve error
}

func (o fakeOwners) Refresh(context.Context, string) error { return o.refreshErr }
func (o fakeOwners) Resolve(context.Context, cluster.PodSnapshot) (domain.WorkloadRef, error) {
	return o.ref, o.errorResolve
}
func (o fakeOwners) ResolveCached(string) (domain.WorkloadRef, bool) { return o.cache, o.cacheOK }

func TestKubernetesAttributorRequiresMatchingUIDClusterAndNamespace(t *testing.T) {
	ref := domain.WorkloadRef{Cluster: "lab", Namespace: "payments", Kind: "Deployment", Name: "api", UID: "deploy-1", APIVersion: "apps/v1"}
	reader := uidReader{cluster: "lab", pods: []cluster.PodSnapshot{{Cluster: "lab", Namespace: "payments", Name: "api-0", UID: "pod-1"}}}
	owners := fakeOwners{ref: ref}
	a := q4runtime.KubernetesAttributor{Reader: reader, Owners: owners}
	event := &q4runtime.RuntimeEvent{Cluster: "lab", Namespace: "payments", PodName: "api-0", PodUID: "pod-1"}
	got, method, diagnostic := a.Attribute(context.Background(), event)
	if got == nil || method != "POD_UID_CURRENT_OWNER_CHAIN" || diagnostic != "" {
		t.Fatalf("attribution = %+v %s %s", got, method, diagnostic)
	}
	event.PodUID = "new-pod-uid"
	got, _, diagnostic = a.Attribute(context.Background(), event)
	if got != nil || diagnostic != "POD_UID_NOT_FOUND" {
		t.Fatalf("recreated pod was misattributed: %+v %s", got, diagnostic)
	}
	event.PodUID = "pod-1"
	event.Cluster = "other"
	got, _, diagnostic = a.Attribute(context.Background(), event)
	if got != nil || diagnostic != "CLUSTER_MISMATCH" {
		t.Fatalf("cluster mismatch = %+v %s", got, diagnostic)
	}
	reader.listErr = cluster.ErrForbidden
	event.Cluster = "lab"
	a.Reader = reader
	got, _, diagnostic = a.Attribute(context.Background(), event)
	if got != nil || diagnostic != "POD_READ_FORBIDDEN" {
		t.Fatalf("forbidden result = %+v %s", got, diagnostic)
	}
}

func TestKubernetesAttributorUsesUIDCacheForDeletedPodAndNeverPodNameAlone(t *testing.T) {
	oldRef := domain.WorkloadRef{Cluster: "lab", Namespace: "payments", Kind: "Deployment", Name: "api-old", UID: "deployment-old", APIVersion: "apps/v1"}
	reader := uidReader{cluster: "lab", pods: []cluster.PodSnapshot{{Cluster: "lab", Namespace: "payments", Name: "api-0", UID: "new-pod-uid"}}}
	owners := fakeOwners{cache: oldRef, cacheOK: true}
	a := q4runtime.KubernetesAttributor{Reader: reader, Owners: owners}
	event := &q4runtime.RuntimeEvent{Cluster: "lab", Namespace: "payments", PodName: "api-0", PodUID: "old-pod-uid"}
	ref, method, diagnostic := a.Attribute(context.Background(), event)
	if ref == nil || ref.UID != oldRef.UID || method != "POD_UID_OWNER_CACHE" || diagnostic != "POD_NOT_CURRENT_CACHE_OWNER_USED" {
		t.Fatalf("deleted Pod cache attribution = %+v %s %s", ref, method, diagnostic)
	}
	event.PodUID = "new-pod-uid"
	event.PodName = "reused-name"
	ref, _, diagnostic = a.Attribute(context.Background(), event)
	if ref != nil || diagnostic != "POD_NAME_UID_MISMATCH" {
		t.Fatalf("Pod name reuse was not rejected: %+v %s", ref, diagnostic)
	}
	event.Namespace = "other"
	ref, _, diagnostic = a.Attribute(context.Background(), event)
	if ref != nil || diagnostic != "POD_UID_NOT_FOUND" {
		t.Fatalf("cross-namespace owner cache was accepted: %+v %s", ref, diagnostic)
	}
}

func TestSourceOnlyFixtureRemainsUnresolvedAndDoesNotClaimCollectionTime(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	inputRoot := filepath.Join(root, "in")
	if err := os.MkdirAll(inputRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inputRoot, "fixture.jsonl"), []byte(`{"time":"2026-10-14T09:59:58Z","rule":"synthetic fixture","priority":"Warning"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := q4runtime.NewJSONLFileSource(inputRoot, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := evidence.New(evidence.Options{Root: filepath.Join(root, "ev"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(root, "db.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	importer, err := q4runtime.NewImporter(q4runtime.ImporterOptions{Source: source, Repository: store.RuntimeEvents(), Raw: raw, IDs: idgen.New(clock.Fixed{T: ingested}), Clock: clock.Fixed{T: ingested}})
	if err != nil {
		t.Fatal(err)
	}
	record, err := importer.Import(ctx, q4runtime.ImportRequest{Source: q4runtime.SourceFalco, RelativePath: "fixture.jsonl", ProvenanceKind: q4runtime.ProvenanceFixture})
	if err != nil {
		t.Fatal(err)
	}
	if record.CollectedAt != nil || !record.ImportedAt.Equal(ingested) || record.Provenance.AuthenticityVerified {
		t.Fatalf("collection/import provenance was blurred: %+v", record)
	}
	events, err := store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{Unresolved: true})
	if err != nil || len(events) != 1 {
		t.Fatalf("fixture event missing: %v %v", events, err)
	}
	if events[0].WorkloadRef != nil || events[0].Evidence != nil || !containsCode(events[0].DiagnosticCodes, "KUBERNETES_CONTEXT_MISSING") || !containsCode(events[0].DiagnosticCodes, "COLLECTION_WINDOW_UNKNOWN") {
		t.Fatalf("source-only fixture became a workload fact: %+v", events[0])
	}
}

func TestFileSourceRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.jsonl")
	if err := os.WriteFile(outsideFile, []byte(`{"rule":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := q4runtime.NewJSONLFileSource(root, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "outside.jsonl")
	if err := os.Symlink(outsideFile, link); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if _, err := source.ReadFile(context.Background(), "outside.jsonl"); !errors.Is(err, q4runtime.ErrInvalidSourcePath) {
		t.Fatalf("symlink escape error = %v", err)
	}
}

func containsCode(codes []string, code string) bool {
	for _, item := range codes {
		if item == code {
			return true
		}
	}
	return false
}
