package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	trivyadapter "github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/trivy"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/config"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/cachelock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
)

func main() {
	os.Exit(run())
}

func run() int {
	configPath := flag.String("config", "configs/local/app.yaml", "KubeGuard Fusion configuration file")
	verifyImage := flag.String("verify-image", "", "optional immutable registry/repository@sha256:digest to scan with the prepared DB")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "CONFIG_INVALID")
		return 2
	}
	if cfg.ReplayMode() {
		fmt.Fprintln(os.Stderr, "REPLAY_READ_ONLY")
		return 2
	}
	if strings.TrimSpace(cfg.Q1.TrivyExecutable) == "" {
		fmt.Fprintln(os.Stderr, "TRIVY_DISABLED")
		return 2
	}
	executable, err := trivyadapter.ResolveExecutable(cfg.Q1.TrivyExecutable)
	if err != nil {
		fmt.Fprintln(os.Stderr, q1.DiagnosticScannerUnavailable)
		return 2
	}
	dir, release, err := cachelock.Trivy(cfg.Q1.TrivyCacheDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer release()
	adapter, err := trivyadapter.New(trivyadapter.Config{
		Executable:     executable,
		CacheDir:       dir,
		DBRepositories: cfg.Q1.TrivyDBRepositories,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, q1.DiagnosticScannerUnavailable)
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	status, err := adapter.EnsureDatabase(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, q1.FailureCode(err))
		return 1
	}
	if status == trivyadapter.DatabaseMaintenanceUpdated {
		fmt.Fprintln(os.Stdout, "TRIVY_DB_UPDATED_METADATA_VERIFIED")
	} else {
		fmt.Fprintln(os.Stdout, "TRIVY_DB_METADATA_READY")
	}
	if strings.TrimSpace(*verifyImage) == "" {
		return 0
	}
	image, ok := parseImageReference(*verifyImage)
	if !ok {
		fmt.Fprintln(os.Stderr, q1.DiagnosticIdentityUnresolved)
		return 2
	}
	report, err := adapter.ScanImage(ctx, image)
	if err != nil {
		fmt.Fprintln(os.Stderr, q1.FailureCode(err))
		return 1
	}
	fmt.Fprintln(os.Stdout, "TRIVY_DB_READY")
	fmt.Printf("TRIVY_SCAN_COMPLETED targets=%d vulnerabilities=%d\n", report.VulnerabilityTargetCount, len(report.Vulnerabilities))
	return 0
}

func parseImageReference(value string) (domain.ImageRef, bool) {
	reference, digest, ok := strings.Cut(strings.TrimSpace(value), "@")
	if !ok || strings.Contains(digest, "@") || len(digest) != len("sha256:")+64 || !strings.EqualFold(digest[:len("sha256:")], "sha256:") {
		return domain.ImageRef{}, false
	}
	if decoded, err := hex.DecodeString(digest[len("sha256:"):]); err != nil || len(decoded) != 32 {
		return domain.ImageRef{}, false
	}
	registry, repository, ok := strings.Cut(reference, "/")
	if !ok || registry == "" || repository == "" || strings.Contains(repository, ":") {
		return domain.ImageRef{}, false
	}
	return domain.ImageRef{Registry: registry, Repository: repository, Digest: digest}, true
}
