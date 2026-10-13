package trivy

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

func TestRealTrivyMetadata(t *testing.T) {
	if os.Getenv("KUBEGUARD_Q1_REAL_SCAN") != "1" {
		t.Skip("set KUBEGUARD_Q1_REAL_SCAN=1 to read the installed Trivy metadata")
	}
	executable := os.Getenv("KUBEGUARD_TRIVY_EXECUTABLE")
	if executable == "" {
		var err error
		executable, err = exec.LookPath("trivy")
		if err != nil {
			t.Skip("Trivy executable is not configured or on PATH")
		}
	}
	adapter, err := New(Config{Executable: executable, CacheDir: os.Getenv("KUBEGUARD_TRIVY_CACHE_DIR"), Timeout: 15 * time.Second})
	if err != nil {
		t.Fatalf("construct Trivy Adapter: %v", err)
	}
	metadata, err := adapter.Metadata(context.Background())
	if err != nil {
		t.Fatalf("read Trivy metadata through Adapter: %v", err)
	}
	if metadata.Version != "0.75.0" || metadata.DatabaseVersion != "2" || metadata.DatabaseUpdatedAt == "" {
		t.Fatalf("unexpected installed Trivy metadata: %+v", metadata)
	}
}

// TestRealTrivyDigestScan is opt-in because it contacts the public OCI registry.
// It never loads kubeconfig and always skips Trivy's database update.
func TestRealTrivyDigestScan(t *testing.T) {
	if os.Getenv("KUBEGUARD_Q1_REAL_SCAN") != "1" {
		t.Skip("set KUBEGUARD_Q1_REAL_SCAN=1 to run the public digest integration test")
	}
	executable := os.Getenv("KUBEGUARD_TRIVY_EXECUTABLE")
	if executable == "" {
		var err error
		executable, err = exec.LookPath("trivy")
		if err != nil {
			t.Skip("Trivy executable is not configured or on PATH")
		}
	}
	adapter, err := New(Config{Executable: executable, CacheDir: os.Getenv("KUBEGUARD_TRIVY_CACHE_DIR"), Timeout: 90 * time.Second})
	if err != nil {
		t.Fatalf("construct Trivy Adapter: %v", err)
	}
	metadata, err := adapter.Metadata(context.Background())
	if err != nil {
		t.Fatalf("read Trivy metadata: %v", err)
	}
	if metadata.Version != "0.75.0" || metadata.DatabaseVersion != "2" {
		t.Fatalf("unexpected real Trivy metadata: %+v", metadata)
	}
	image := domain.ImageRef{
		Registry: "docker.io", Repository: "library/alpine",
		Digest: "sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1",
	}
	report, err := adapter.ScanImage(context.Background(), image)
	if err != nil {
		t.Fatalf("real digest scan failed: %v", err)
	}
	if report.SchemaVersion != 2 || !reportMatchesTarget(report, "docker.io/library/alpine@"+image.Digest, image.Digest) {
		t.Fatalf("real Trivy report is not bound to requested digest: schema=%d artifact=%q repoDigests=%v",
			report.SchemaVersion, report.ArtifactName, report.RepoDigests)
	}
}
