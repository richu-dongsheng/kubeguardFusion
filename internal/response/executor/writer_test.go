package executor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWritePlaneBindsExactClusterServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "write.yaml")
	contents := `apiVersion: v1
kind: Config
clusters:
- name: lab
  cluster:
    server: https://api.example.test:6443/
    insecure-skip-tls-verify: true
contexts:
- name: lab
  context:
    cluster: lab
    user: writer
current-context: lab
users:
- name: writer
  user: {}
`
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := New(Options{KubeconfigPath: path, Context: "lab", ClusterIdentity: "lab", ClusterServer: "https://api.example.test:6443", Timeout: 1})
	if err != nil || w == nil || w.ClusterIdentity() != "lab" {
		t.Fatalf("matching server rejected: writer=%v err=%v", w, err)
	}
	if _, err := New(Options{KubeconfigPath: path, Context: "lab", ClusterIdentity: "lab", ClusterServer: "https://other.example.test:6443"}); err == nil || !strings.Contains(err.Error(), "unapproved cluster server") {
		t.Fatalf("mismatched server error = %v", err)
	}
}
