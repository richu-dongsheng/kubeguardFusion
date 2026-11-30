package runtime_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

const (
	tetragonExec = "TETRAGON_PROCESS_EXEC"
	tetragonExit = "TETRAGON_PROCESS_EXIT"
)

func TestTetragonExecAndExitDeduplication(t *testing.T) {
	var originalKeys map[string]string
	for _, tt := range []struct {
		name      string
		types     []string
		wantCount int
	}{
		{"exec then exit", []string{tetragonExec, tetragonExit}, 2},
		{"exit then exec", []string{tetragonExit, tetragonExec}, 2},
		{"duplicate exec", []string{tetragonExec, tetragonExec}, 1},
		{"duplicate exit", []string{tetragonExit, tetragonExit}, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := newTetragonImportFixture(t)
			first := tetragonEventLine(tt.types[0])
			second := tetragonEventLine(tt.types[1])
			record := fixture.run(t, "original.jsonl", first+second)
			if record.EventCount != 2 || record.NewEventCount != tt.wantCount {
				t.Fatalf("original import parsed=%d new=%d, want 2/%d", record.EventCount, record.NewEventCount, tt.wantCount)
			}
			duplicate := fixture.run(t, "different-content.jsonl", "\n"+second+first)
			if duplicate.ImportKey == record.ImportKey || duplicate.NewEventCount != 0 {
				t.Fatalf("cross-file replay = %+v", duplicate)
			}
			keys := fixture.eventKeys(t, duplicate.ImportKey)
			if len(keys) != tt.wantCount || keys[tt.types[0]] == "" || keys[tt.types[1]] == "" ||
				(tt.wantCount == 2 && keys[tetragonExec] == keys[tetragonExit]) {
				t.Fatalf("unexpected persisted event keys: %v", keys)
			}
			if tt.wantCount == 2 {
				if originalKeys == nil {
					originalKeys = keys
				} else if !maps.Equal(originalKeys, keys) {
					t.Fatalf("input order changed keys: %v vs %v", originalKeys, keys)
				}
			}
		})
	}
}

func TestTetragonLegacyKeyCoexistsWithTypedKeys(t *testing.T) {
	for _, oldType := range []string{tetragonExec, tetragonExit} {
		t.Run(oldType, func(t *testing.T) {
			fixture := newTetragonImportFixture(t)
			otherType := tetragonExec
			if oldType == tetragonExec {
				otherType = tetragonExit
			}
			original := tetragonEventLine(oldType) + tetragonEventLine(otherType)
			legacyKey, oldImport := fixture.seedLegacy(t, original, oldType, otherType)
			sameFile := fixture.run(t, "already-imported.jsonl", original)
			if sameFile.ImportKey != oldImport.ImportKey || sameFile.NewEventCount != 1 {
				t.Fatalf("same-file replay did not return the original import: %+v", sameFile)
			}
			if keys := fixture.eventKeys(t, oldImport.ImportKey); !maps.Equal(keys, map[string]string{oldType: legacyKey}) {
				t.Fatalf("legacy import links changed: %v", keys)
			}
			crossFile := fixture.run(t, "new-export.jsonl", tetragonEventLine(otherType)+tetragonEventLine(oldType))
			if crossFile.NewEventCount != 1 {
				t.Fatalf("new export inserted %d rows, want only the missing type", crossFile.NewEventCount)
			}
			keys := fixture.eventKeys(t, crossFile.ImportKey)
			if len(keys) != 2 || keys[oldType] != legacyKey || keys[otherType] == "" || keys[otherType] == legacyKey {
				t.Fatalf("unexpected legacy and typed keys: %v", keys)
			}
			duplicate := fixture.run(t, "repeat.jsonl", "\n"+original)
			allKeys := fixture.eventKeys(t, "")
			if duplicate.NewEventCount != 0 || !maps.Equal(keys, allKeys) {
				t.Fatalf("replay created duplicate rows: new=%d keys=%v", duplicate.NewEventCount, allKeys)
			}
		})
	}
}

type tetragonImportFixture struct {
	root     string
	importer *q4runtime.Importer
	repo     *sqlite.RuntimeEventRepo
}

func newTetragonImportFixture(t *testing.T) tetragonImportFixture {
	t.Helper()
	root := t.TempDir()
	source, err := q4runtime.NewJSONLFileSource(root, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := evidence.New(evidence.Options{Root: filepath.Join(root, "evidence"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(context.Background(), sqlite.Options{Path: filepath.Join(root, "runtime.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	repo := store.RuntimeEvents()
	clk := clock.Fixed{T: ingested}
	importer, err := q4runtime.NewImporter(q4runtime.ImporterOptions{Source: source, Repository: repo, Raw: raw, IDs: idgen.New(clk), Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	return tetragonImportFixture{root: root, importer: importer, repo: repo}
}

func (f tetragonImportFixture) run(t *testing.T, file, contents string) q4runtime.ImportRecord {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, file), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	record, err := f.importer.Import(context.Background(), q4runtime.ImportRequest{Source: q4runtime.SourceTetragon, RelativePath: file, ProvenanceKind: q4runtime.ProvenanceManual})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func (f tetragonImportFixture) eventKeys(t *testing.T, importKey string) map[string]string {
	t.Helper()
	events, err := f.repo.ListEvents(context.Background(), q4runtime.ImportFilter{ImportKey: importKey, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	keys := make(map[string]string, len(events))
	for _, event := range events {
		if _, exists := keys[event.EventType]; exists {
			t.Fatalf("duplicate stored %s: %s", event.EventType, event.EventKey)
		}
		keys[event.EventType] = event.EventKey
	}
	return keys
}

func (f tetragonImportFixture) seedLegacy(t *testing.T, original, firstType, secondType string) (string, q4runtime.ImportRecord) {
	t.Helper()
	fileHash := tetragonTestHash(original)
	sourceID := "sha256:" + tetragonTestHash("exec-42")
	eventKey := tetragonTestHash("TETRAGON\x00source-id\x00node-1\x00\x00" + sourceID + "\x00")
	provenance := q4runtime.Provenance{Kind: q4runtime.ProvenanceManual, SourceFileSHA256: fileHash, FormatVersion: q4runtime.SchemaVersion}
	record := q4runtime.ImportRecord{
		ImportKey: "tetragon:" + fileHash, Source: q4runtime.SourceTetragon, SourceFileSHA256: fileHash,
		ArtifactSHA256: tetragonTestHash("legacy normalized fixture"), RawRef: "q4/tetragon/" + fileHash + ".json",
		ImportedAt: ingested, FileSize: int64(len(original)), EventCount: 2, UnresolvedCount: 2, Provenance: provenance,
	}
	first := q4runtime.RuntimeEvent{
		SchemaVersion: q4runtime.SchemaVersion, Source: q4runtime.SourceTetragon, EventKey: eventKey, EventType: firstType,
		SourceEventID: sourceID, Node: "node-1", Assignment: q4runtime.AssignmentUnresolved, Provenance: provenance,
		ObservedAt: ingested.Add(-2 * time.Second), IngestedAt: ingested, EventTimeExact: true,
	}
	second := first
	second.EventType = secondType
	saved, err := f.repo.SaveImport(context.Background(), record, []q4runtime.RuntimeEvent{first, second})
	if err != nil || saved.NewEventCount != 1 {
		t.Fatalf("seed legacy SQLite rows: new=%d err=%v", saved.NewEventCount, err)
	}
	return eventKey, saved
}

func tetragonEventLine(eventType string) string {
	kind := strings.ToLower(strings.TrimPrefix(eventType, "TETRAGON_"))
	return `{"time":"2026-10-14T09:59:58Z","node_name":"node-1","` + kind + `":{"process":{"exec_id":"exec-42","binary":"/bin/sh"}}}` + "\n"
}

func tetragonTestHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
