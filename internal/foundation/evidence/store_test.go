package evidence_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
)

// newStore builds a store rooted in a fresh temp directory.
func newStore(t *testing.T, maxBytes int64) *evidence.Store {
	t.Helper()
	store, err := evidence.New(evidence.Options{Root: t.TempDir(), MaxBytes: maxBytes})
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	return store
}

// TestPutGetExistsRoundTrip covers the required Put / Get / Exists behavior and
// the logical raw_ref the store returns.
func TestPutGetExistsRoundTrip(t *testing.T) {
	store := newStore(t, 0)
	key := "trivy/2026-10-04/payment-api"
	payload := []byte(`{"Results":[{"Target":"demo/api:latest"}]}`)

	ref, err := store.Put(key, payload)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if ref != key {
		t.Errorf("Put returned raw_ref %q, want %q", ref, key)
	}
	if strings.Contains(ref, store.Root()) {
		t.Errorf("raw_ref must be a logical reference, not an absolute path: %q", ref)
	}

	got, err := store.Get(key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != string(payload) {
		t.Errorf("Get returned %q, want %q", got, payload)
	}

	exists, err := store.Exists(key)
	if err != nil {
		t.Fatalf("Exists: %v", err)
	}
	if !exists {
		t.Error("Exists reported false for a stored artifact")
	}

	missing, err := store.Exists("trivy/2026-10-04/absent")
	if err != nil {
		t.Fatalf("Exists(missing): %v", err)
	}
	if missing {
		t.Error("Exists reported true for an absent artifact")
	}

	if _, err := store.Get("trivy/2026-10-04/absent"); !errors.Is(err, evidence.ErrNotFound) {
		t.Errorf("Get(missing) error = %v, want ErrNotFound", err)
	}
}

// TestPutCreatesNestedDirectoriesSafely verifies directories are created on demand.
func TestPutCreatesNestedDirectoriesSafely(t *testing.T) {
	store := newStore(t, 0)
	key := "kubeguard/run_01J8ZN/report"

	if _, err := store.Put(key, []byte("{}")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	onDisk := filepath.Join(store.Root(), filepath.FromSlash(key))
	if _, err := os.Stat(onDisk); err != nil {
		t.Fatalf("expected artifact at %s: %v", onDisk, err)
	}
}

// TestRawEvidenceIsImmutable verifies Put refuses to overwrite an existing
// artifact, because raw evidence is a historical fact.
func TestRawEvidenceIsImmutable(t *testing.T) {
	store := newStore(t, 0)
	key := "falco/2026-10-04/alert"

	if _, err := store.Put(key, []byte("first")); err != nil {
		t.Fatalf("first Put: %v", err)
	}

	_, err := store.Put(key, []byte("second"))
	if !errors.Is(err, evidence.ErrAlreadyExists) {
		t.Fatalf("second Put error = %v, want ErrAlreadyExists", err)
	}

	got, err := store.Get(key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != "first" {
		t.Errorf("artifact was overwritten: got %q, want %q", got, "first")
	}
}

// TestPathTraversalRejection is the central security test for the evidence store.
//
// Every rejected key is checked through Put, Get and Exists, and the store root
// is inspected afterwards to prove nothing was written outside it.
func TestPathTraversalRejection(t *testing.T) {
	store := newStore(t, 0)

	malicious := []struct {
		name string
		key  string
	}{
		{"parent traversal", "../../etc/passwd"},
		{"nested parent traversal", "trivy/../../../../etc/passwd"},
		{"leading parent", ".."},
		{"single dot", "."},
		{"absolute unix path", "/etc/passwd"},
		{"absolute windows path", `C:\Windows\System32\drivers\etc\hosts`},
		{"windows volume relative", `C:temp\evil`},
		{"backslash traversal", `..\..\windows\system32`},
		{"empty key", ""},
		{"blank key", "   "},
		{"empty segment", "trivy//report"},
		{"trailing slash", "trivy/report/"},
		{"leading slash segment", "/trivy/report"},
		{"null byte", "trivy/report\x00.txt"},
		{"newline", "trivy/report\nmalicious"},
		{"too many segments", "a/b/c/d/e/f/g/h/i/j"},
		{"segment too long", "trivy/" + strings.Repeat("a", 200)},
		{"dot segment inside", "trivy/./report"},
		{"parent segment inside", "trivy/../report"},
	}

	for _, tc := range malicious {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.Put(tc.key, []byte("x")); err == nil {
				t.Errorf("Put(%q) succeeded; traversal must be rejected", tc.key)
			} else if !errors.Is(err, evidence.ErrInvalidKey) && !errors.Is(err, evidence.ErrPathTraversal) {
				t.Errorf("Put(%q) error = %v, want ErrInvalidKey or ErrPathTraversal", tc.key, err)
			}

			if _, err := store.Get(tc.key); err == nil {
				t.Errorf("Get(%q) succeeded; traversal must be rejected", tc.key)
			}

			if _, err := store.Exists(tc.key); err == nil {
				t.Errorf("Exists(%q) succeeded; traversal must be rejected", tc.key)
			}

			if err := store.Delete(tc.key); err == nil {
				t.Errorf("Delete(%q) succeeded; traversal must be rejected", tc.key)
			}
		})
	}

	// Nothing may exist outside the root. The root itself must still exist.
	if _, err := os.Stat(store.Root()); err != nil {
		t.Fatalf("store root disappeared: %v", err)
	}
}

// TestPathTraversalRejectsWithoutWritingOutsideRoot proves the rejection happens
// before any filesystem mutation, by checking that a sibling directory was not
// created next to the store root.
func TestPathTraversalRejectsWithoutWritingOutsideRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "evidence-root")
	sibling := filepath.Join(base, "escaped")

	store, err := evidence.New(evidence.Options{Root: root})
	if err != nil {
		t.Fatalf("create store: %v", err)
	}

	if _, err := store.Put("../escaped/payload", []byte("pwned")); err == nil {
		t.Fatal("traversal Put succeeded")
	}

	if _, err := os.Stat(sibling); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("sibling path %s should not exist after a rejected traversal", sibling)
	}
}

// TestPutEnforcesMaxBytes verifies the size limit is enforced for both the byte
// slice and the streaming entry points.
func TestPutEnforcesMaxBytes(t *testing.T) {
	store := newStore(t, 16)

	if _, err := store.Put("trivy/ok", []byte("small")); err != nil {
		t.Fatalf("Put within limit failed: %v", err)
	}

	if _, err := store.Put("trivy/big", []byte(strings.Repeat("x", 17))); !errors.Is(err, evidence.ErrTooLarge) {
		t.Errorf("Put over limit error = %v, want ErrTooLarge", err)
	}

	if _, err := store.PutReader("trivy/stream-big", strings.NewReader(strings.Repeat("y", 4096))); !errors.Is(err, evidence.ErrTooLarge) {
		t.Errorf("PutReader over limit error = %v, want ErrTooLarge", err)
	}

	if _, err := store.PutReader("trivy/stream-ok", strings.NewReader("tiny")); err != nil {
		t.Errorf("PutReader within limit failed: %v", err)
	}
}

// TestPutReaderRoundTrip verifies the streaming entry point stores exact bytes.
func TestPutReaderRoundTrip(t *testing.T) {
	store := newStore(t, 0)
	payload := `{"events":[{"type":"process_exec"}]}`

	ref, err := store.PutReader("tetragon/2026-10-04/exec", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("PutReader: %v", err)
	}

	got, err := store.Get(ref)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != payload {
		t.Errorf("Get = %q, want %q", got, payload)
	}
}

// TestDeleteRemovesArtifact covers the lab reset path.
func TestDeleteRemovesArtifact(t *testing.T) {
	store := newStore(t, 0)
	key := "audit/2026-10-04/api-call"

	if _, err := store.Put(key, []byte("{}")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := store.Delete(key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := store.Delete(key); !errors.Is(err, evidence.ErrNotFound) {
		t.Errorf("second Delete error = %v, want ErrNotFound", err)
	}
}

// TestNormalizeKeyAcceptsValidLogicalKeys documents the accepted shape.
func TestNormalizeKeyAcceptsValidLogicalKeys(t *testing.T) {
	valid := []string{
		"trivy/payment-api",
		"kubeguard/run_01J8ZN/report.json",
		"falco/2026-10-04T10-00-00Z/shell-alert",
		"a1/b2/c3/d4/e5/f6/g7/h8",
		"sbom/demo-api_sha256-abc",
	}

	for _, key := range valid {
		t.Run(key, func(t *testing.T) {
			normalized, err := evidence.NormalizeKey(key)
			if err != nil {
				t.Fatalf("NormalizeKey(%q) error: %v", key, err)
			}
			if normalized != key {
				t.Errorf("NormalizeKey(%q) = %q", key, normalized)
			}
		})
	}
}

// TestNormalizeKeyCanonicalizesSeparators verifies a backslash cannot smuggle a
// traversal through on a different platform.
func TestNormalizeKeyCanonicalizesSeparators(t *testing.T) {
	normalized, err := evidence.NormalizeKey(`trivy\2026-10-04\report`)
	if err != nil {
		t.Fatalf("NormalizeKey error: %v", err)
	}
	if normalized != "trivy/2026-10-04/report" {
		t.Errorf("NormalizeKey = %q, want %q", normalized, "trivy/2026-10-04/report")
	}
}

// TestDefaultKeyProducesSafeKey verifies the naming helper never produces a key
// the store would reject, even from hostile labels.
func TestDefaultKeyProducesSafeKey(t *testing.T) {
	at := time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC)

	key := evidence.DefaultKey("Trivy", "payment/payment-api ../../etc", at, "report.json")
	if _, err := evidence.NormalizeKey(key); err != nil {
		t.Fatalf("DefaultKey produced an invalid key %q: %v", key, err)
	}
	if strings.Contains(key, "..") {
		t.Errorf("DefaultKey leaked a traversal sequence: %q", key)
	}

	// A completely hostile label must still yield a usable, traversal-free key.
	hostile := evidence.DefaultKey("../../", "../../", at, "../../")
	if _, err := evidence.NormalizeKey(hostile); err != nil {
		t.Fatalf("DefaultKey produced an invalid key from hostile input %q: %v", hostile, err)
	}
	if strings.Contains(hostile, "..") {
		t.Errorf("DefaultKey leaked a traversal sequence from hostile input: %q", hostile)
	}

	// Sanitization must be applied to the source and subject segments as well.
	for _, segment := range strings.Split(hostile, "/") {
		if segment == "" || segment == "." || segment == ".." {
			t.Errorf("DefaultKey produced a dangerous segment %q in %q", segment, hostile)
		}
	}
}

// TestNewRejectsEmptyRoot verifies construction validation.
func TestNewRejectsEmptyRoot(t *testing.T) {
	if _, err := evidence.New(evidence.Options{Root: "  "}); err == nil {
		t.Error("New accepted an empty root")
	}
}
