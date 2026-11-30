// Command doctor performs read-only local and optional Kubernetes preflight checks.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	k8sadapter "github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubernetes"
	trivyadapter "github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/trivy"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/config"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q1"
	"k8s.io/client-go/tools/clientcmd"
)

var (
	trivyVersionPattern   = regexp.MustCompile(`(?m)^Version:\s*v?([^\s]+)`)
	trivyDBPattern        = regexp.MustCompile(`(?m)^Vulnerability DB:\s*\r?\n\s*Version:\s*(\d+)`)
	trivyUpdatedPattern   = regexp.MustCompile(`(?m)^\s*UpdatedAt:\s*([^\r\n]+)`)
	errWindowsWrapperPath = errors.New("unsupported Windows command wrapper path")
	errWindowsWrapperArg  = errors.New("unsupported Windows command wrapper argument")
)

type reporter struct{ failures int }

func (r *reporter) add(level, component, check, impact string) {
	fmt.Printf("[%s] %-12s %-34s %s\n", level, component, check, impact)
	if level == "FAIL" {
		r.failures++
	}
}

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	flags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	configPath := flags.String("config", "", "Fusion configuration path; defaults to KUBEGUARD_CONFIG or configs/local/app.yaml")
	checkCluster := flags.Bool("check-cluster", false, "make read-only requests to the configured Kubernetes API")
	namespace := flags.String("namespace", "", "target namespace for workload permission checks")
	deployment := flags.String("deployment", "", "target Deployment for Q3/Q2 permission checks")
	distribution := flags.Bool("distribution", false, "check the standalone UI and listening address")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if (*namespace == "") != (*deployment == "") || (!*checkCluster && (*namespace != "" || *deployment != "")) {
		fmt.Fprintln(os.Stderr, "FAIL CONFIG target namespace and deployment must be supplied together with -check-cluster")
		return 2
	}

	path, explicit, err := chooseConfig(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "[FAIL] CONFIG       configuration could not be selected")
		return 1
	}
	var cfg config.Config
	loaded := false
	if path != "" {
		if explicit {
			cfg, err = config.Load(path)
			loaded = err == nil
		} else {
			cfg, loaded, err = config.LoadOrDefault(path)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "[FAIL] CONFIG       configuration is invalid; inspect the named fields without sharing secret values")
			return 1
		}
	} else {
		cfg = config.Default()
		cfg, err = cfg.ResolvePaths("")
		if err != nil {
			fmt.Fprintln(os.Stderr, "[FAIL] CONFIG       built-in configuration is invalid")
			return 1
		}
	}

	r := &reporter{}
	if loaded {
		r.add("PASS", "CONFIG", "configuration parsed", "strict YAML validation passed; secret values are not displayed")
	} else {
		r.add("WARN", "CONFIG", "configuration file absent", "built-in defaults are active; live Kubernetes analysis and optional scanners may be disabled")
	}
	if *distribution {
		if info, err := os.Stat(filepath.Join("web", "dist", "index.html")); err != nil || !info.Mode().IsRegular() {
			r.add("FAIL", "FRONTEND", "production frontend missing", "extract web/dist alongside the executable")
		} else {
			r.add("PASS", "FRONTEND", "production frontend present", "standalone UI does not require a development toolchain")
		}
	} else {
		r.add("PASS", "GO", "toolchain", runtime.Version())
		checkCommandVersion(r, "FRONTEND", "Node.js", "node", "frontend development server unavailable", "--version")
		checkCommandVersion(r, "FRONTEND", "npm", "npm", "frontend package scripts unavailable", "--version")
	}
	checkPorts(r, cfg, *distribution)
	checkStoragePaths(r, cfg)
	if cfg.ReplayMode() {
		if info, err := os.Stat(cfg.Storage.SQLitePath); err != nil || !info.Mode().IsRegular() {
			r.add("FAIL", "REPLAY", "archive database missing", "extract the reviewed replay data package")
		}
		if info, err := os.Stat(cfg.Storage.EvidenceDir); err != nil || !info.IsDir() {
			r.add("FAIL", "REPLAY", "EvidenceFS missing", "extract the reviewed replay data package")
		}
		r.add("PASS", "REPLAY", "offline dependency boundary", "Kubernetes, scanners, AI providers and response writes are disabled")
		return preflightResult(r)
	}
	checkKubeconfig(r, cfg)
	checkTrivy(r, cfg)
	checkCosign(r, cfg)
	checkQ2(r, cfg)
	checkQ4(r, cfg)
	checkHubble(r, cfg)
	checkAgent(r, cfg)
	if *checkCluster {
		checkKubernetes(r, cfg, *namespace, *deployment)
	} else if cfg.Cluster.ReadPlaneConfigured() {
		r.add("WARN", "KUBERNETES", "API and RBAC not tested", "pass -check-cluster -namespace <ns> -deployment <name> to make bounded read-only API checks")
	}
	return preflightResult(r)
}

func preflightResult(r *reporter) int {
	if r.failures > 0 {
		fmt.Printf("\nPreflight: FAIL (%d blocking local/configuration check(s)); WARN entries are incomplete or optional capabilities.\n", r.failures)
		return 1
	}
	fmt.Println("\nPreflight: PASS with listed WARN limitations. No cluster changes or database updates were performed.")
	return 0
}

func chooseConfig(explicit string) (string, bool, error) {
	if strings.TrimSpace(explicit) != "" {
		path, err := filepath.Abs(explicit)
		return path, true, err
	}
	if env := strings.TrimSpace(os.Getenv("KUBEGUARD_CONFIG")); env != "" {
		path, err := filepath.Abs(env)
		return path, true, err
	}
	local := "configs/local/app.yaml"
	if _, err := os.Stat(local); err == nil {
		path, absErr := filepath.Abs(local)
		return path, false, absErr
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}
	return "", false, nil
}

func checkCommandVersion(r *reporter, component, label, executable, impact string, args ...string) {
	path, err := exec.LookPath(executable)
	if err != nil {
		r.add("WARN", component, label+" missing", impact)
		return
	}
	if runtime.GOOS == "windows" && filepath.Ext(path) == "" {
		if wrapper, wrapperErr := exec.LookPath(executable + ".cmd"); wrapperErr == nil {
			path = wrapper
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	output, err := runVersionCommand(ctx, path, args...)
	if err != nil {
		impact := "tool version process could not be started; capability remains unverified"
		if errors.Is(err, errWindowsWrapperPath) {
			impact = "tool wrapper path contains unsupported characters; capability remains unverified"
		} else if errors.Is(err, errWindowsWrapperArg) {
			impact = "tool version arguments could not be safely passed to the wrapper"
		} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			impact = "tool version check timed out; capability remains unverified"
		} else if exitErr, ok := err.(*exec.ExitError); ok {
			impact = fmt.Sprintf("tool version check exited with status %d; capability remains unverified", exitErr.ExitCode())
		} else {
			impact = fmt.Sprintf("tool version process failed (%T); capability remains unverified", err)
		}
		r.add("WARN", component, label+" version unavailable", impact+"; version check failed")
		return
	}
	version := strings.TrimSpace(string(output))
	if len(version) > 80 || strings.ContainsAny(version, "\r\n") {
		version = "version reported"
	}
	r.add("PASS", component, label, version)
}

func checkPorts(r *reporter, cfg config.Config, distribution bool) {
	checkPort := func(component, address, occupiedLevel string) {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			r.add(occupiedLevel, component, "port is unavailable", "identify the existing listener or invalid address before starting this service")
			return
		}
		_ = listener.Close()
		r.add("PASS", component, "port is available", "local bind check passed")
	}
	checkPort("BACKEND", cfg.Server.Addr(), "FAIL")
	if !distribution {
		checkPort("FRONTEND", "127.0.0.1:5173", "WARN")
	}
	if !config.IsLoopbackListenHost(cfg.Server.Host) {
		level := "WARN"
		if distribution {
			level = "FAIL"
		}
		r.add(level, "BACKEND", "non-loopback bind", "the desktop launcher requires a loopback address")
	}
}

func checkStoragePaths(r *reporter, cfg config.Config) {
	checkParent := func(component, label, path string, directory bool) {
		if strings.TrimSpace(path) == "" {
			r.add("FAIL", component, label+" path missing", "startup persistence cannot be initialized")
			return
		}
		checkPath := path
		if !directory {
			checkPath = filepath.Dir(path)
		}
		info, err := os.Stat(checkPath)
		if err != nil {
			r.add("WARN", component, label+" directory absent", "bootstrap may create it; parent write access is not verified by this read-only check")
			return
		}
		if !info.IsDir() {
			r.add("FAIL", component, label+" parent is not a directory", "startup cannot create or open the configured data")
			return
		}
		r.add("PASS", component, label+" parent exists", "write permission is verified only when the application opens the store")
	}
	checkParent("PERSISTENCE", "SQLite", cfg.Storage.SQLitePath, false)
	checkParent("PERSISTENCE", "Evidence", cfg.Storage.EvidenceDir, true)
	if cfg.Q2.Configured() {
		checkParent("Q2", "temporary snapshot", cfg.Q2.SnapshotDir, true)
	}
	if temp, err := os.Stat(os.TempDir()); err != nil || !temp.IsDir() {
		r.add("WARN", "RUNTIME", "temporary directory unavailable", "Q2 temporary scans may fail")
	} else {
		r.add("PASS", "RUNTIME", "temporary directory exists", "temporary file write access is not tested")
	}
}

func checkKubeconfig(r *reporter, cfg config.Config) {
	if !cfg.Cluster.ReadPlaneConfigured() {
		r.add("WARN", "KUBERNETES", "read plane disabled", "live Workload analysis is unavailable; server may still start in degraded mode")
		return
	}
	info, err := os.Stat(cfg.Cluster.ReadKubeconfigPath)
	if err != nil || info.IsDir() {
		r.add("WARN", "KUBERNETES", "kubeconfig unavailable", "configured read-plane path does not identify a readable file")
		return
	}
	data, err := clientcmd.LoadFromFile(cfg.Cluster.ReadKubeconfigPath)
	if err != nil || data == nil {
		r.add("WARN", "KUBERNETES", "kubeconfig invalid", "file could not be parsed; credential contents are not displayed")
		return
	}
	contextName := strings.TrimSpace(cfg.Cluster.Context)
	if contextName == "" {
		contextName = data.CurrentContext
	}
	ctx, ok := data.Contexts[contextName]
	if !ok || ctx == nil || data.Clusters[ctx.Cluster] == nil {
		r.add("WARN", "KUBERNETES", "context invalid", "configured context or referenced cluster is absent")
		return
	}
	r.add("PASS", "KUBERNETES", "kubeconfig context", "configured context and cluster entry exist; API connectivity is checked only with -check-cluster")
}

func checkTrivy(r *reporter, cfg config.Config) {
	if !cfg.Q1.Configured() {
		r.add("WARN", "Q1", "Trivy disabled", "Q1 image scan is not configured; no vulnerability conclusion is available")
		return
	}
	executable, err := trivyadapter.ResolveExecutable(cfg.Q1.TrivyExecutable)
	if err != nil {
		r.add("WARN", "Q1", "Trivy unavailable", "Q1 image scan coverage will be incomplete")
		return
	}
	args := []string{}
	if cfg.Q1.TrivyCacheDir != "" {
		if info, statErr := os.Stat(cfg.Q1.TrivyCacheDir); statErr != nil || !info.IsDir() {
			r.add("WARN", "Q1", "Trivy cache unavailable", "configured cache is missing; the doctor will not create or update it")
			return
		}
		args = append(args, "--cache-dir", cfg.Q1.TrivyCacheDir)
	}
	args = append(args, "--version")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, executable, args...).Output()
	if err != nil {
		r.add("WARN", "Q1", "Trivy version check failed", "Q1 scan coverage cannot be confirmed")
		return
	}
	metadata := parseTrivyMetadata(string(output))
	if metadata.Version == "" {
		r.add("WARN", "Q1", "Trivy version unrecognized", "Q1 scan coverage cannot be confirmed")
		return
	}
	if code := q1.DatabaseFreshnessDiagnostic(metadata, time.Now().UTC()); code != "" {
		r.add("WARN", "Q1", "Trivy DB "+code, "read-only check found no approved fresh DB; Q1 cannot treat an empty result as safe")
		return
	}
	impact := fmt.Sprintf("Trivy %s; DB schema %s meets the approved 24-hour freshness window; image registry access is not tested", metadata.Version, metadata.DatabaseVersion)
	r.add("PASS", "Q1", "Trivy and DB metadata", impact)
}

func parseTrivyMetadata(output string) q1.ScannerMetadata {
	var metadata q1.ScannerMetadata
	if match := trivyVersionPattern.FindStringSubmatch(output); len(match) == 2 {
		metadata.Version = match[1]
	}
	if match := trivyDBPattern.FindStringSubmatch(output); len(match) == 2 {
		metadata.DatabaseVersion = match[1]
	}
	if match := trivyUpdatedPattern.FindStringSubmatch(output); len(match) == 2 {
		metadata.DatabaseUpdatedAt = strings.TrimSpace(match[1])
	}
	return metadata
}

func checkCosign(r *reporter, cfg config.Config) {
	policy := strings.TrimSpace(cfg.Q1.CosignPublicKeyPath) != "" || strings.TrimSpace(cfg.Q1.CertificateIdentity) != ""
	if !policy {
		r.add("WARN", "Q1", "Cosign trust policy absent", "signature coverage is incomplete; this does not mean signature verification failed")
		return
	}
	if strings.TrimSpace(cfg.Q1.CosignPublicKeyPath) != "" && !cosignPublicKeyFileAvailable(cfg.Q1.CosignPublicKeyPath) {
		r.add("WARN", "Q1", "Cosign public key unavailable", "configured trust policy file is missing, unreadable or not a regular file")
		return
	}
	if _, err := trivyadapter.ResolveExecutable(cfg.Q1.CosignExecutable); err != nil {
		r.add("WARN", "Q1", "Cosign unavailable", "configured trust policy cannot be evaluated")
		return
	}
	r.add("PASS", "Q1", "Cosign tool and policy configured", "the doctor does not verify workload signatures or registry reachability")
}

func cosignPublicKeyFileAvailable(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	return err == nil && info.Mode().IsRegular()
}

func checkQ2(r *reporter, cfg config.Config) {
	if !cfg.Q2.Configured() {
		r.add("WARN", "Q2", "KubeGuard-Lite disabled", "static manifest analysis is unavailable; other stages remain independent")
		return
	}
	if _, err := exec.LookPath(cfg.Q2.PythonExecutable); err != nil {
		r.add("WARN", "Q2", "Python unavailable", "KubeGuard-Lite cannot run")
		return
	}
	if info, err := os.Stat(cfg.Q2.EngineDir); err != nil || !info.IsDir() {
		r.add("WARN", "Q2", "engine directory unavailable", "KubeGuard-Lite cannot run")
		return
	}
	r.add("PASS", "Q2", "Python and engine directory", "configured local engine is present; Python dependencies are not executed by doctor")
}

func checkQ4(r *reporter, cfg config.Config) {
	if info, err := os.Stat(cfg.Q4.RuntimeImportDir); err != nil || !info.IsDir() {
		r.add("WARN", "Q4", "runtime import directory absent", "Falco/Tetragon events require explicit JSONL export and import; no collector is started")
		return
	}
	r.add("PASS", "Q4", "runtime import directory", "manual import path exists; continuous sensor collection is not provided")
}

func checkHubble(r *reporter, cfg config.Config) {
	if cfg.Hubble.Enabled {
		r.add("WARN", "Q3", "Hubble source not connected", "configuration exists but the production Relay gRPC adapter is not wired in Bootstrap; static Q3 remains available")
		return
	}
	r.add("WARN", "Q3", "Hubble disabled", "no dynamic Flow evidence is collected; static NetworkPolicy and Attack Path analysis are independent")
}

func checkAgent(r *reporter, cfg config.Config) {
	if !cfg.Agent.Enabled {
		r.add("WARN", "AGENT", "Agent disabled", "AI advisory is unavailable; deterministic Q1-Q5 analysis is unaffected")
		return
	}
	if cfg.Agent.LocalDemoMode {
		if !config.IsLoopbackListenHost(cfg.Server.Host) {
			r.add("FAIL", "AGENT", "unsafe demo bind", "local demo mode requires a literal loopback server host")
			return
		}
		r.add("PASS", "AGENT", "loopback demo configuration", "provider key is request-scoped; no key is displayed or stored by doctor")
		return
	}
	token := strings.TrimSpace(os.Getenv(cfg.Agent.APIBearerTokenEnv))
	if len(token) < 32 {
		r.add("WARN", "AGENT", "Agent bearer token unavailable", "Agent will be unavailable; deterministic analysis remains unaffected")
		return
	}
	r.add("PASS", "AGENT", "Agent server credential present", "credential value is not displayed; Provider connectivity and key validity are not tested")
}

func checkKubernetes(r *reporter, cfg config.Config, namespace, deployment string) {
	if !cfg.Cluster.ReadPlaneConfigured() {
		r.add("WARN", "KUBERNETES", "read plane not configured", "cluster permission checks cannot run")
		return
	}
	reader, err := k8sadapter.Open(k8sadapter.Options{KubeconfigPath: cfg.Cluster.ReadKubeconfigPath, Context: cfg.Cluster.Context})
	if err != nil {
		r.add("WARN", "KUBERNETES", "read plane initialization failed", "check kubeconfig credential plugin and context settings")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	health := reader.Health(ctx)
	if health.Status != cluster.ConnectivityReachable {
		check := "API server unreachable"
		impact := "network, proxy or endpoint requires owner review; Nodes are not probed"
		if strings.Contains(health.Error, "permission") {
			check = "API discovery permission denied"
			impact = "the API probe identity was denied; this is not a cluster-offline conclusion"
		} else if strings.Contains(health.Error, "identity was rejected") {
			check = "API credentials rejected"
			impact = "refresh the configured read-only credential through the approved process"
		}
		r.add("WARN", "KUBERNETES", check, impact)
		return
	}
	r.add("PASS", "KUBERNETES", "API server reachable", "read-only version probe succeeded")

	check := func(label string, err error) bool {
		if err != nil {
			r.add("WARN", "KUBERNETES", label+" forbidden/unavailable", resourceImpact(err))
			return false
		}
		r.add("PASS", "KUBERNETES", label, "read-only API request succeeded")
		return true
	}
	_, nsErr := reader.ListNamespaces(ctx, cluster.ListOptions{Limit: 1})
	check("list namespaces", nsErr)
	_, podErr := reader.ListPods(ctx, cluster.ListOptions{Limit: 1})
	check("list Pods across namespaces", podErr)

	_, workloadErr := reader.ListWorkloads(ctx, cluster.ListOptions{Namespace: namespace, Limit: 1})
	ok := check("list Deployments", workloadErr)
	if !ok || deployment == "" {
		return
	}
	object, err := reader.GetDeployment(ctx, namespace, deployment)
	if err != nil {
		r.add("WARN", "KUBERNETES", "get target Deployment failed", resourceImpact(err))
		return
	}
	ref := domain.WorkloadRef{Cluster: reader.Cluster(), Namespace: object.Namespace, Kind: "Deployment", Name: object.Name, UID: string(object.UID), APIVersion: "apps/v1"}
	if ref.UID == "" {
		r.add("WARN", "KUBERNETES", "target Deployment UID missing", "the object identity could not be verified")
		return
	}
	r.add("PASS", "KUBERNETES", "target Deployment found", "UID was read from the current API object")

	_, rsErr := reader.ListReplicaSets(ctx, cluster.ListOptions{Namespace: namespace, Limit: 1})
	check("list ReplicaSets in target namespace", rsErr)
	if rbac, ok := any(reader).(cluster.RBACReader); ok {
		_, err := rbac.ListServiceAccounts(ctx, namespace)
		check("list ServiceAccounts in target namespace", err)
		_, err = rbac.ListRoles(ctx, namespace)
		check("list Roles in target namespace", err)
		_, err = rbac.ListRoleBindings(ctx, namespace)
		check("list RoleBindings in target namespace", err)
		_, err = rbac.ListClusterRoles(ctx)
		check("list ClusterRoles", err)
		_, err = rbac.ListClusterRoleBindings(ctx)
		check("list ClusterRoleBindings", err)
	} else {
		r.add("WARN", "Q3", "RBAC reader unavailable", "Q3 effective-permission analysis cannot run")
	}
	if network, ok := any(reader).(cluster.NetworkReader); ok {
		snapshot, err := network.GetNetworkSnapshot(ctx, ref)
		if err != nil {
			r.add("WARN", "Q3", "network snapshot failed", resourceImpact(err))
			return
		}
		for _, status := range snapshot.ReadStatus {
			if status.Complete {
				r.add("PASS", "Q3", "read "+status.Resource, "read-only API snapshot complete")
			} else {
				impact := "network evidence may be incomplete"
				if status.Code != "" {
					impact += " (" + status.Code + ")"
				}
				r.add("WARN", "Q3", "read "+status.Resource, impact)
			}
		}
	} else {
		r.add("WARN", "Q3", "network reader unavailable", "Q3 NetworkPolicy, Service and EndpointSlice analysis cannot run")
	}
}

func resourceImpact(err error) string {
	switch {
	case errors.Is(err, cluster.ErrForbidden), errors.Is(err, cluster.ErrUnauthorized):
		return "Fusion's required read permission or identity is missing; this is not an empty-resource result"
	case errors.Is(err, cluster.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return "API request timed out; connectivity and coverage remain unverified"
	case errors.Is(err, cluster.ErrUnreachable):
		return "API request failed; cluster availability is not inferred from Nodes access"
	default:
		return "resource read failed; analysis coverage remains incomplete"
	}
}
