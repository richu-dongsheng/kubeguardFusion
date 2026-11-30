package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseTrivyMetadata(t *testing.T) {
	output := "Version: 0.75.0\nVulnerability DB:\n  Version: 2\n  UpdatedAt: 2026-10-23 13:13:41.529244645 +0000 UTC\n  NextUpdate: 2026-10-24 13:13:41.529244154 +0000 UTC\n"
	got := parseTrivyMetadata(output)
	if got.Version != "0.75.0" || got.DatabaseVersion != "2" || got.DatabaseUpdatedAt != "2026-10-23 13:13:41.529244645 +0000 UTC" {
		t.Fatalf("parseTrivyMetadata() = %+v", got)
	}
}

func TestParseTrivyMetadataRejectsUnrecognizedOutput(t *testing.T) {
	if got := parseTrivyMetadata("not a Trivy version response"); got.Version != "" || got.DatabaseVersion != "" || got.DatabaseUpdatedAt != "" {
		t.Fatalf("parseTrivyMetadata() accepted unrecognized output: %+v", got)
	}
}

func TestCosignPublicKeyFileAvailable(t *testing.T) {
	root := t.TempDir()
	keyPath := filepath.Join(root, "release.pub")
	if err := os.WriteFile(keyPath, []byte("public key fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !cosignPublicKeyFileAvailable(keyPath) {
		t.Fatal("regular readable public key file was rejected")
	}
	if cosignPublicKeyFileAvailable(root) {
		t.Fatal("directory was accepted as a public key file")
	}
	if cosignPublicKeyFileAvailable(filepath.Join(root, "missing.pub")) {
		t.Fatal("missing public key file was accepted")
	}
}

func TestRunVersionCommandWindowsBatchWrapper(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows batch wrappers are platform-specific")
	}
	root := filepath.Join(t.TempDir(), "path with % token")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "fake-tool.cmd")
	if err := os.WriteFile(path, []byte("@echo off\r\necho version-1 %1\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	output, err := runVersionCommand(ctx, path, "--version")
	if err != nil {
		t.Fatalf("runVersionCommand() error = %v", err)
	}
	if got := strings.TrimSpace(string(output)); got != "version-1 --version" {
		t.Fatalf("runVersionCommand() = %q", got)
	}
	if _, err := runVersionCommand(ctx, path, "--version & whoami"); err == nil {
		t.Fatal("unsafe batch argument was accepted")
	}
}
