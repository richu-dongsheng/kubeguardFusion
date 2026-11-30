package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	args := os.Args[1:]
	cacheDir := ""
	if len(args) > 0 && args[0] == "--cache-dir" {
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "cache directory argument missing")
			os.Exit(2)
		}
		cacheDir = args[1]
		args = args[2:]
	}
	if cacheDir != "" {
		_ = os.MkdirAll(cacheDir, 0700)
		_ = appendLine(filepath.Join(cacheDir, "calls.log"), strings.Join(args, " "))
	}
	if len(args) == 1 && args[0] == "--version" {
		if _, err := os.Stat(filepath.Join(cacheDir, "scan-cache-lock")); err == nil {
			fmt.Fprintln(os.Stderr, "database cache is locked")
			os.Exit(1)
		}
		printVersion(cacheDir)
		return
	}
	if len(args) > 0 && args[0] == "image" && contains(args, "--download-db-only") {
		updateDatabase(cacheDir)
		return
	}
	target := ""
	if len(args) > 0 {
		target = args[len(args)-1]
	}
	switch {
	case strings.Contains(target, "/cachelock@"):
		path := filepath.Join(cacheDir, "scan-cache-lock")
		lock, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			fmt.Fprintln(os.Stderr, "database cache is locked")
			os.Exit(1)
		}
		_ = lock.Close()
		defer os.Remove(path)
		time.Sleep(250 * time.Millisecond)
		writeReport(target)
	case strings.Contains(target, "/envprobe@"):
		if os.Getenv("HTTP_PROXY") != "http://http-proxy.example:8080" ||
			os.Getenv("HTTPS_PROXY") != "http://proxy-user:proxy-password@proxy.example:8443" ||
			os.Getenv("NO_PROXY") != ".cluster.local,localhost" ||
			os.Getenv("KGF_AGENT_API_TOKEN") != "" || os.Getenv("KGF_AGENT_PROVIDER_API_KEY") != "" ||
			os.Getenv("KUBECONFIG") != "" {
			fmt.Fprintln(os.Stderr, "environment policy check failed")
			os.Exit(9)
		}
		writeReport(target)
	case strings.Contains(target, "/sleep@"):
		time.Sleep(5 * time.Second)
	case strings.Contains(target, "/stdoutlarge@"):
		_, _ = os.Stdout.Write(make([]byte, 2048))
	case strings.Contains(target, "/stderrlarge@"):
		_, _ = os.Stderr.Write(make([]byte, 2048))
	case strings.Contains(target, "/invalid@"):
		fmt.Print("{")
	case strings.Contains(target, "/notarget@"):
		writeReportWithResults(target, []any{map[string]any{"Target": "config", "Class": "config", "Type": "kubernetes", "Misconfigurations": []any{}}})
	case strings.Contains(target, "/exit@"):
		fmt.Fprintln(os.Stderr, "registry denied")
		os.Exit(1)
	default:
		writeReport(target)
	}
}

func printVersion(cacheDir string) {
	state := readState(cacheDir)
	fmt.Print("Version: 0.75.0\n")
	if state == "missing" {
		return
	}
	updatedAt := time.Now().UTC().Add(-time.Minute)
	if state == "stale" || state == "stale-after-update" || state == "update-failure" || state == "network-failure" || state == "update-timeout" || state == "update-slow" {
		updatedAt = updatedAt.Add(-48 * time.Hour)
	}
	databaseVersion := "2"
	if state == "unsupported" || state == "unsupported-after-update" {
		databaseVersion = "99"
	}
	nextUpdate := updatedAt.Add(24 * time.Hour)
	downloadedAt := time.Now().UTC().Add(-2 * time.Minute)
	fmt.Printf("Vulnerability DB:\n  Version: %s\n  UpdatedAt: %s\n  NextUpdate: %s\n  DownloadedAt: %s\n",
		databaseVersion, updatedAt.Format(time.RFC3339Nano), nextUpdate.Format(time.RFC3339Nano), downloadedAt.Format(time.RFC3339Nano))
}

func updateDatabase(cacheDir string) {
	if cacheDir == "" {
		fmt.Fprintln(os.Stderr, "cache directory argument missing")
		os.Exit(2)
	}
	state := readState(cacheDir)
	count := readUpdateCount(cacheDir) + 1
	_ = os.WriteFile(filepath.Join(cacheDir, "update-count"), []byte(fmt.Sprint(count)), 0600)
	switch state {
	case "update-failure":
		fmt.Fprintln(os.Stderr, "database update failed")
		os.Exit(1)
	case "network-failure":
		fmt.Fprintln(os.Stderr, "failed to connect: no such host")
		os.Exit(1)
	case "update-timeout":
		time.Sleep(5 * time.Second)
	case "update-slow":
		time.Sleep(300 * time.Millisecond)
		_ = os.WriteFile(filepath.Join(cacheDir, "fake-db-state"), []byte("fresh"), 0600)
	case "stale-after-update":
		return
	case "unsupported-after-update":
		return
	default:
		_ = os.WriteFile(filepath.Join(cacheDir, "fake-db-state"), []byte("fresh"), 0600)
	}
}

func readState(cacheDir string) string {
	if cacheDir == "" {
		return "fresh"
	}
	data, err := os.ReadFile(filepath.Join(cacheDir, "fake-db-state"))
	if err != nil {
		return "fresh"
	}
	return strings.TrimSpace(string(data))
}

func readUpdateCount(cacheDir string) int {
	data, err := os.ReadFile(filepath.Join(cacheDir, "update-count"))
	if err != nil {
		return 0
	}
	var count int
	_, _ = fmt.Sscan(string(data), &count)
	return count
}

func appendLine(path, line string) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = fmt.Fprintln(file, line)
	return err
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func writeReport(target string) {
	results := []any{}
	if strings.Contains(target, "/vuln@") || strings.Contains(target, "/unknown@") || strings.Contains(target, "/badseverity@") {
		severity := "HIGH"
		if strings.Contains(target, "/unknown@") {
			severity = "UNKNOWN"
		}
		if strings.Contains(target, "/badseverity@") {
			severity = "SEVERE"
		}
		results = append(results, map[string]any{
			"Target": "test", "Class": "os-pkgs", "Type": "alpine", "Vulnerabilities": []any{map[string]any{
				"VulnerabilityID": "CVE-2026-1234", "PkgName": "demo", "InstalledVersion": "1.0",
				"FixedVersion": "1.1", "Severity": severity, "Title": "fixture vulnerability",
			}},
		})
	}
	writeReportWithResults(target, results)
}

func writeReportWithResults(target string, results []any) {
	report := map[string]any{
		"SchemaVersion": 2,
		"ArtifactName":  target,
		"ArtifactType":  "container_image",
		"Metadata":      map[string]any{"RepoDigests": []string{target}},
		"Results":       results,
	}
	_ = json.NewEncoder(os.Stdout).Encode(report)
}
