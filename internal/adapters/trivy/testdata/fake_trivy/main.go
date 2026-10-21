package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "--cache-dir" {
		if len(args) < 3 || !strings.Contains(args[1], "cache with spaces") {
			fmt.Fprintln(os.Stderr, "cache directory argument missing")
			os.Exit(2)
		}
		args = args[2:]
	}
	if len(args) == 1 && args[0] == "--version" {
		fmt.Printf("Version: 0.75.0\nVulnerability DB:\n  Version: 2\n  UpdatedAt: %s\n", time.Now().UTC().Format(time.RFC3339Nano))
		return
	}
	target := ""
	if len(args) > 0 {
		target = args[len(args)-1]
	}
	switch {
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
