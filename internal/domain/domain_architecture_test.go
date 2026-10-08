package domain_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// forbiddenDomainImports lists the packages the Canonical Domain Model must never
// depend on (agent.md §4, 05 §48, TASK-M1-001 architecture rules):
//
//	Domain -> Kubernetes client-go
//	Domain -> SQLite drivers
//	Domain -> HTTP frameworks
//	Domain -> tool-specific SDKs
//
// The domain package may import only the Go standard library.
var forbiddenDomainImports = []string{
	"k8s.io/",
	"modernc.org/sqlite",
	"database/sql",
	"net/http",
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage",
	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters",
	"github.com/richu-dongsheng/kubeguard-fusion/internal/api",
}

// TestDomainImportsOnlyStandardLibrary is an architecture guard.
//
// It parses every non-test source file in internal/domain and asserts that no
// import escapes the standard library. This keeps the dependency direction frozen
// even if a future change is made by accident or by an over-eager generator.
func TestDomainImportsOnlyStandardLibrary(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read domain directory: %v", err)
	}

	fset := token.NewFileSet()
	checked := 0

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}

		file, err := parser.ParseFile(fset, filepath.Clean(name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		checked++

		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatalf("unquote import in %s: %v", name, err)
			}

			// Standard library imports never contain a dot in the first path
			// segment. Anything else is a third-party or internal dependency.
			if !strings.Contains(firstSegment(path), ".") {
				continue
			}

			for _, forbidden := range forbiddenDomainImports {
				if strings.HasPrefix(path, forbidden) {
					t.Errorf("%s imports %q, which the Canonical Domain Model must not depend on", name, path)
				}
			}

			t.Errorf("%s imports non-standard package %q; internal/domain must stay dependency-free", name, path)
		}
	}

	if checked == 0 {
		t.Fatal("no domain source files were checked; the guard would silently pass")
	}
}

// firstSegment returns the first slash-separated element of an import path.
func firstSegment(path string) string {
	if idx := strings.Index(path, "/"); idx >= 0 {
		return path[:idx]
	}
	return path
}
