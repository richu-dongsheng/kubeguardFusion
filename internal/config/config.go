// Package config loads the minimal KubeGuard Fusion application configuration.
//
// Scope for TASK-M1-001: server, storage (SQLite metadata + evidence store),
// the Kubernetes read plane and the evidence store limits. Configuration for
// modules that do not exist yet is deliberately NOT modelled, so the loader
// cannot drift ahead of the implementation.
//
// Secret handling rules (agent.md §14, 05 §37, TASK-M1-001 security section):
//
//   - kubeconfig *paths* are configuration, kubeconfig *contents* are never
//     read, logged, returned or persisted by this package;
//   - no credential material, bearer token, client certificate, private key or
//     API key may appear in a Config value or in an error message;
//   - errors reference field names, never values, for anything credential-like.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Defaults are the built-in local-development defaults. They mirror
// configs/app.example.yaml.
const (
	DefaultServerHost = "127.0.0.1"
	DefaultServerPort = 8080

	DefaultSQLitePath                  = "./var/kubeguard-fusion.db"
	DefaultEvidenceDir                 = "./var/evidence"
	DefaultTrivyDBCheckIntervalSeconds = 12 * 60 * 60

	// DefaultEvidenceMaxBytes bounds a single raw artifact. Raw tool output can
	// be large, but unbounded writes into the evidence store are a denial-of-
	// service risk for a constrained host.
	DefaultEvidenceMaxBytes int64 = 64 << 20 // 64 MiB
)

var defaultTrivyDBRepositories = []string{
	"ghcr.io/aquasecurity/trivy-db:2",
	"mirror.gcr.io/aquasec/trivy-db:2",
}

// Config is the root application configuration.
type Config struct {
	Mode              string              `yaml:"mode"`
	ArchiveConfigPath string              `yaml:"archive_config_path"`
	Server            ServerConfig        `yaml:"server"`
	Storage           StorageConfig       `yaml:"storage"`
	Cluster           ClusterConfig       `yaml:"cluster"`
	EvidenceStore     EvidenceStoreConfig `yaml:"evidence_store"`
	Q2                Q2Config            `yaml:"q2"`
	Q1                Q1Config            `yaml:"q1"`
	Hubble            HubbleConfig        `yaml:"hubble"`
	Q4                Q4Config            `yaml:"q4"`
	Agent             AgentConfig         `yaml:"agent"`
	Response          ResponseConfig      `yaml:"response"`

	// sourcePath is the file this configuration was loaded from, if any. It is
	// unexported so it is never serialized back out.
	sourcePath string

	// baseDir 是解析相对路径的基准目录。
	//
	// 加载配置文件时它等于**配置文件所在目录**，这正是冻结的语义：
	// 配置里的相对路径相对于配置文件自身，而不是进程工作目录。
	baseDir string
}

func (c Config) ReplayMode() bool { return c.Mode == "replay" }

// ServerConfig configures the HTTP transport.
type ServerConfig struct {
	Host string `yaml:"host"`
	Port Port   `yaml:"port"`
}

// Addr renders the listen address.
func (s ServerConfig) Addr() string {
	return net.JoinHostPort(s.Host, strconv.Itoa(int(s.Port)))
}

// StorageConfig configures platform persistence.
//
// SQLite holds queryable canonical metadata and state. Raw artifacts live in the
// filesystem evidence store and are linked by raw_ref (05 §28).
type StorageConfig struct {
	SQLitePath  string `yaml:"sqlite_path"`
	EvidenceDir string `yaml:"evidence_dir"`
}

// ClusterConfig configures the Kubernetes access planes.
//
// The deployment architecture is out-of-cluster: kubeconfig -> client-go ->
// Kubernetes API. Read and write credentials are configured separately and
// M1-001 only implements the read plane (05 §37).
type ClusterConfig struct {
	// ReadKubeconfigPath is the kubeconfig used for all read-only analysis.
	ReadKubeconfigPath string `yaml:"read_kubeconfig_path"`
	// WriteKubeconfigPath belongs to the independent, opt-in Write Plane. It is
	// never used by the read-only analysis adapter.
	WriteKubeconfigPath string `yaml:"write_kubeconfig_path"`
	// WriteClusterServer is the exact API server endpoint approved for the
	// independent Write Plane. It prevents a kubeconfig context alias from
	// silently redirecting a write credential to another cluster.
	WriteClusterServer string `yaml:"write_cluster_server"`
	// Context selects the kubeconfig context. Empty means "current context".
	Context string `yaml:"context"`
	// WriteContext is optional and is resolved only inside the independent
	// Write Plane kubeconfig. It must not silently reuse the read context.
	WriteContext string `yaml:"write_context"`
	// Write Plane is opt-in and independently credentialed. It is never used by
	// the read-plane adapter.
	WriteEnabled               bool   `yaml:"write_enabled"`
	WriteClusterIdentity       string `yaml:"write_cluster_identity"`
	WriteAllowedNamespace      string `yaml:"write_allowed_namespace"`
	WriteAllowedDeploymentName string `yaml:"write_allowed_deployment_name"`
	WriteAllowedDeploymentUID  string `yaml:"write_allowed_deployment_uid"`
}

// ReadPlaneConfigured reports whether read-plane access is configured at all.
// It deliberately does not reveal the path value.
func (c ClusterConfig) ReadPlaneConfigured() bool {
	return strings.TrimSpace(c.ReadKubeconfigPath) != ""
}

// EvidenceStoreConfig bounds the generic filesystem evidence store.
type EvidenceStoreConfig struct {
	// MaxBytes is the largest single artifact accepted by the store. Zero means
	// "use DefaultEvidenceMaxBytes".
	MaxBytes int64 `yaml:"max_bytes"`
}

// Q2Config optionally enables the local KubeGuard-Lite scanner for live
// Deployment analysis. An empty PythonExecutable leaves the existing M1
// AnalysisRun skeleton available with Q2 explicitly unanalysed.
type Q2Config struct {
	PythonExecutable string `yaml:"python_executable"`
	EngineDir        string `yaml:"engine_dir"`
	SnapshotDir      string `yaml:"snapshot_dir"`
}

// Q1Config optionally enables the digest-pinned Trivy/Cosign scan path.
type Q1Config struct {
	TrivyExecutable                string   `yaml:"trivy_executable"`
	TrivyCacheDir                  string   `yaml:"trivy_cache_dir"`
	TrivyDBCheckIntervalSeconds    int      `yaml:"trivy_db_check_interval_seconds"`
	TrivyDBRepositories            []string `yaml:"trivy_db_repositories"`
	CosignExecutable               string   `yaml:"cosign_executable"`
	CosignPublicKeyPath            string   `yaml:"cosign_public_key_path"`
	CertificateIdentity            string   `yaml:"certificate_identity"`
	OIDCIssuer                     string   `yaml:"oidc_issuer"`
	CosignRepository               string   `yaml:"cosign_repository"`
	CosignTrustedImageRepositories []string `yaml:"cosign_trusted_image_repositories"`
}

// Q4Config bounds explicit runtime event imports to a local configured root.
// It does not start a receiver or background file poller.
type Q4Config struct {
	RuntimeImportDir string `yaml:"runtime_import_dir"`
}

// HubbleConfig bounds the optional read-only historical Relay query. Phase A
// wires this configuration and source contract; the official gRPC transport
// is installed separately once its dependency is approved.
type HubbleConfig struct {
	Enabled        bool   `yaml:"enabled"`
	RelayAddress   string `yaml:"relay_address"`
	WindowSeconds  int    `yaml:"window_seconds"`
	TimeoutSeconds int    `yaml:"timeout_seconds"`
	MaxFlows       int    `yaml:"max_flows"`
	TLS            bool   `yaml:"tls"`
	CAFile         string `yaml:"ca_file"`
	ClientCertFile string `yaml:"client_cert_file"`
	ClientKeyFile  string `yaml:"client_key_file"`
	ServerName     string `yaml:"server_name"`
}

func (c HubbleConfig) Configured() bool { return c.Enabled }

// AgentConfig enables the explicitly opt-in, read-only LLM assistant. Normal
// mode reads platform/provider fallback secrets from named environment
// variables at bootstrap; local demo mode accepts only request-scoped provider
// keys and does not read either environment variable.
type AgentConfig struct {
	Enabled bool `yaml:"enabled"`
	// LocalDemoMode removes the independent Agent bearer credential only for a
	// server explicitly bound to a loopback IP. The HTTP layer additionally
	// requires a same-origin browser request.
	LocalDemoMode          bool     `yaml:"local_demo_mode"`
	ProviderURL            string   `yaml:"provider_url"`
	ProviderModel          string   `yaml:"provider_model"`
	ProviderAllowedDomains []string `yaml:"provider_allowed_domains"`
	ProviderAPIKeyEnv      string   `yaml:"provider_api_key_env"`
	APIBearerTokenEnv      string   `yaml:"api_bearer_token_env"`
	RequestTimeoutSeconds  int      `yaml:"request_timeout_seconds"`
	MaxSteps               int      `yaml:"max_steps"`
	MaxToolCalls           int      `yaml:"max_tool_calls"`
	MaxContextBytes        int      `yaml:"max_context_bytes"`
	MaxInputTokens         int      `yaml:"max_input_tokens"`
	MaxOutputTokens        int      `yaml:"max_output_tokens"`
	MaxTotalTokens         int      `yaml:"max_total_tokens"`
	// MaxCostMicros is enforced only when at least one unit price is configured.
	MaxCostMicros int64 `yaml:"max_cost_micros"`
	// Unit prices are optional estimates in micro currency units per million
	// tokens; zero disables cost estimation without disabling token budgets.
	InputCostPerMillionMicros  int64 `yaml:"input_cost_per_million_micros"`
	OutputCostPerMillionMicros int64 `yaml:"output_cost_per_million_micros"`
}

// ResponseConfig controls the protected Operator entry point. It is separate
// from AgentConfig so an Agent bearer token can never authorize a write.
type ResponseConfig struct {
	Enabled              bool   `yaml:"enabled"`
	OperatorTokenEnv     string `yaml:"operator_token_env"`
	DelegatedEnabled     bool   `yaml:"delegated_enabled"`
	LeaseDurationSeconds int    `yaml:"lease_duration_seconds"`
}

func (c Q1Config) Configured() bool { return strings.TrimSpace(c.TrivyExecutable) != "" }

// Configured reports whether the complete Q2 scanner boundary is configured.
func (c Q2Config) Configured() bool { return strings.TrimSpace(c.PythonExecutable) != "" }

// Port accepts either a YAML integer (port: 8080) or a quoted string
// (port: "8080"), so a copied example file cannot fail to parse.
type Port int

// UnmarshalYAML implements yaml.Unmarshaler for Port.
func (p *Port) UnmarshalYAML(value *yaml.Node) error {
	var asInt int
	if err := value.Decode(&asInt); err == nil {
		*p = Port(asInt)
		return nil
	}

	var asString string
	if err := value.Decode(&asString); err != nil {
		return fmt.Errorf("config: server.port must be an integer or numeric string")
	}
	n, err := strconv.Atoi(strings.TrimSpace(asString))
	if err != nil {
		return fmt.Errorf("config: server.port must be numeric")
	}
	*p = Port(n)
	return nil
}

// Default returns the built-in defaults. Paths stay exactly as written so the
// caller decides how to resolve them.
func Default() Config {
	return Config{
		Server: ServerConfig{
			Host: DefaultServerHost,
			Port: DefaultServerPort,
		},
		Storage: StorageConfig{
			SQLitePath:  DefaultSQLitePath,
			EvidenceDir: DefaultEvidenceDir,
		},
		Cluster: ClusterConfig{},
		Q1: Q1Config{
			TrivyDBCheckIntervalSeconds: DefaultTrivyDBCheckIntervalSeconds,
			TrivyDBRepositories:         append([]string(nil), defaultTrivyDBRepositories...),
		},
		EvidenceStore: EvidenceStoreConfig{
			MaxBytes: DefaultEvidenceMaxBytes,
		},
		Q4:     Q4Config{RuntimeImportDir: "./var/runtime-imports"},
		Hubble: HubbleConfig{WindowSeconds: 300, TimeoutSeconds: 10, MaxFlows: 500},
		Agent: AgentConfig{
			ProviderAPIKeyEnv:     "KGF_AGENT_PROVIDER_API_KEY",
			APIBearerTokenEnv:     "KGF_AGENT_API_TOKEN",
			RequestTimeoutSeconds: 45,
			MaxSteps:              6,
			MaxToolCalls:          8,
			MaxContextBytes:       65536,
			MaxInputTokens:        8000,
			MaxOutputTokens:       1500,
			MaxTotalTokens:        16000,
			MaxCostMicros:         1000000,
		},
		Response: ResponseConfig{
			OperatorTokenEnv:     "KGF_OPERATOR_TOKEN",
			LeaseDurationSeconds: 300,
		},
	}
}

// Load reads configuration from path.
//
// The file is decoded with strict, case-sensitive field matching so that a
// typo or a stale key is reported instead of silently ignored (01 §16 rule 4
// forbids silently changing meaning).
func Load(path string) (Config, error) {
	cfg := Default()

	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: read file: %w", err)
	}

	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		// yaml reports unknown keys and type mismatches; it never echoes file
		// contents, so no credential material can leak through this message.
		return Config{}, fmt.Errorf("config: parse file: %w", err)
	}

	// 基准目录必须是**绝对路径**。
	//
	// 否则当调用方传入相对配置文件路径（例如 "configs/local/app.yaml"）时，
	// filepath.Dir 只会返回 "configs/local"，解析结果会变成
	// "configs/local/var/..." 这种"相对但被拼过"的半成品路径 ——
	// 它仍然依赖进程工作目录，正好违背本次修正的目的。
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: resolve config file path: %w", err)
	}

	cfg.sourcePath = absolutePath
	cfg.baseDir = filepath.Dir(absolutePath)

	// 路径解析必须发生在校验之前：
	// 配置文件里的相对路径是相对于“配置文件所在目录”解析的，
	// 而校验（例如 kubeconfig 是否存在）需要看到解析后的真实位置。
	if err := cfg.resolvePaths(); err != nil {
		return Config{}, err
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// LoadOrDefault reads configuration from path when the file exists and returns
// the built-in defaults otherwise.
//
// This keeps local development and the existing /health smoke path working on a
// machine with no config file yet. A file that exists but is invalid is an
// error, never a silent fallback.
func LoadOrDefault(path string) (Config, bool, error) {
	_, err := os.Stat(path)
	switch {
	case err == nil:
		cfg, loadErr := Load(path)
		return cfg, true, loadErr
	case errors.Is(err, os.ErrNotExist):
		cfg := Default()
		if vErr := cfg.Validate(); vErr != nil {
			return Config{}, false, vErr
		}
		return cfg, false, nil
	default:
		return Config{}, false, fmt.Errorf("config: stat file: %w", err)
	}
}

// SourcePath returns the file this configuration came from, or "" for defaults.
func (c Config) SourcePath() string { return c.sourcePath }

// Validate checks the configuration for internally impossible values.
//
// It intentionally does not require a kubeconfig to exist: a machine with no
// cluster must still be able to start the server in a degraded, read-only-off
// state (05 §47).
func (c Config) Validate() error {
	if c.Mode != "" && c.Mode != "live" && !c.ReplayMode() {
		return errors.New("config: mode must be live or replay")
	}
	if c.ReplayMode() && !IsLoopbackListenHost(c.Server.Host) {
		return errors.New("config: replay mode requires a loopback listener")
	}
	if c.ArchiveConfigPath != "" && (c.ReplayMode() || !IsLoopbackListenHost(c.Server.Host)) {
		return errors.New("config: an attached archive requires a loopback live listener")
	}
	if strings.TrimSpace(c.Server.Host) == "" {
		return errors.New("config: server.host must not be empty")
	}
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return fmt.Errorf("config: server.port must be between 1 and 65535, got %d", c.Server.Port)
	}
	if strings.TrimSpace(c.Storage.SQLitePath) == "" {
		return errors.New("config: storage.sqlite_path must not be empty")
	}
	if strings.TrimSpace(c.Storage.EvidenceDir) == "" {
		return errors.New("config: storage.evidence_dir must not be empty")
	}
	if c.EvidenceStore.MaxBytes < 0 {
		return errors.New("config: evidence_store.max_bytes must not be negative")
	}
	q2Fields := []string{c.Q2.PythonExecutable, c.Q2.EngineDir, c.Q2.SnapshotDir}
	configured := 0
	for _, field := range q2Fields {
		if strings.TrimSpace(field) != "" {
			configured++
		}
	}
	if configured != 0 && configured != len(q2Fields) {
		return errors.New("config: q2 requires python_executable, engine_dir, and snapshot_dir together")
	}
	if strings.ContainsRune(c.Q2.PythonExecutable, '\x00') || strings.ContainsRune(c.Q2.EngineDir, '\x00') ||
		strings.ContainsRune(c.Q2.SnapshotDir, '\x00') {
		return errors.New("config: q2 paths contain an invalid character")
	}
	if strings.ContainsRune(c.Q1.TrivyExecutable, '\x00') || strings.ContainsRune(c.Q1.TrivyCacheDir, '\x00') || strings.ContainsRune(c.Q1.CosignExecutable, '\x00') ||
		strings.ContainsRune(c.Q1.CosignPublicKeyPath, '\x00') || strings.ContainsRune(c.Q1.CertificateIdentity, '\x00') || strings.ContainsRune(c.Q1.OIDCIssuer, '\x00') ||
		strings.ContainsRune(c.Q1.CosignRepository, '\x00') {
		return errors.New("config: q1 settings contain an invalid character")
	}
	if c.Q1.TrivyDBCheckIntervalSeconds < 0 || c.Q1.TrivyDBCheckIntervalSeconds > 30*24*60*60 {
		return errors.New("config: q1.trivy_db_check_interval_seconds must be between 0 and 30 days")
	}
	if len(c.Q1.TrivyDBRepositories) > 8 {
		return errors.New("config: q1.trivy_db_repositories accepts at most 8 entries")
	}
	seenTrivyDBRepositories := make(map[string]struct{}, len(c.Q1.TrivyDBRepositories))
	for _, repository := range c.Q1.TrivyDBRepositories {
		if !validTrivyDBRepository(repository) {
			return errors.New("config: q1.trivy_db_repositories entries must be exact OCI repository references")
		}
		if _, duplicate := seenTrivyDBRepositories[repository]; duplicate {
			return errors.New("config: q1.trivy_db_repositories entries must be unique")
		}
		seenTrivyDBRepositories[repository] = struct{}{}
	}
	if strings.TrimSpace(c.Q4.RuntimeImportDir) == "" || strings.ContainsRune(c.Q4.RuntimeImportDir, '\x00') {
		return errors.New("config: q4.runtime_import_dir must be a valid directory path")
	}
	if err := c.Hubble.validate(); err != nil {
		return err
	}
	if (strings.TrimSpace(c.Q1.CertificateIdentity) == "") != (strings.TrimSpace(c.Q1.OIDCIssuer) == "") ||
		(strings.TrimSpace(c.Q1.CosignPublicKeyPath) != "" && strings.TrimSpace(c.Q1.CertificateIdentity) != "") {
		return errors.New("config: q1 requires exactly one complete Cosign trust policy")
	}
	if strings.ContainsAny(c.Q1.CertificateIdentity, "*?[]") {
		return errors.New("config: q1 certificate identity must be exact")
	}
	cosignPolicyConfigured := strings.TrimSpace(c.Q1.CosignPublicKeyPath) != "" || strings.TrimSpace(c.Q1.CertificateIdentity) != "" || strings.TrimSpace(c.Q1.OIDCIssuer) != ""
	if cosignPolicyConfigured && len(c.Q1.CosignTrustedImageRepositories) == 0 {
		return errors.New("config: q1.cosign_trusted_image_repositories is required with a Cosign trust policy")
	}
	for _, repository := range c.Q1.CosignTrustedImageRepositories {
		if !validRegistryRepository(repository) {
			return errors.New("config: q1.cosign_trusted_image_repositories entries must be exact registry/repository names")
		}
	}
	if c.Q1.CosignRepository != "" && !validRegistryRepository(c.Q1.CosignRepository) {
		return errors.New("config: q1.cosign_repository must be an exact registry/repository name")
	}
	if err := c.Cluster.validate(); err != nil {
		return err
	}
	if strings.TrimSpace(c.Response.OperatorTokenEnv) == "" || !validEnvName(c.Response.OperatorTokenEnv) {
		return errors.New("config: response.operator_token_env is invalid")
	}
	if c.Response.LeaseDurationSeconds < 1 || c.Response.LeaseDurationSeconds > 900 {
		return errors.New("config: response.lease_duration_seconds must be between 1 and 900")
	}
	return nil
}

// Validate checks the optional Agent configuration independently from core
// service configuration so a disabled or invalid Agent cannot prevent Q1-Q5
// services from starting.
func (c AgentConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if strings.TrimSpace(c.ProviderURL) == "" || strings.TrimSpace(c.ProviderModel) == "" || len(c.ProviderModel) > 128 || strings.ContainsAny(c.ProviderModel, "\r\n\x00") {
		return errors.New("config: agent requires provider_url and provider_model when enabled")
	}
	if !c.LocalDemoMode && (strings.TrimSpace(c.APIBearerTokenEnv) == "" || (strings.TrimSpace(c.ProviderAPIKeyEnv) != "" && c.ProviderAPIKeyEnv == c.APIBearerTokenEnv)) {
		return errors.New("config: agent requires an api_bearer_token_env distinct from any configured provider_api_key_env")
	}
	for _, name := range []string{c.ProviderAPIKeyEnv, c.APIBearerTokenEnv} {
		if strings.TrimSpace(name) == "" {
			continue
		}
		if !validEnvName(name) {
			return errors.New("config: agent environment variable names are invalid")
		}
	}
	if c.RequestTimeoutSeconds < 1 || c.RequestTimeoutSeconds > 120 || c.MaxSteps < 1 || c.MaxSteps > 12 ||
		c.MaxToolCalls < 1 || c.MaxToolCalls > 16 || c.MaxContextBytes < 4096 || c.MaxContextBytes > 262144 ||
		c.MaxInputTokens < 256 || c.MaxInputTokens > 100000 || c.MaxOutputTokens < 64 || c.MaxOutputTokens > 16000 || c.MaxTotalTokens < c.MaxOutputTokens || c.MaxTotalTokens > 100000 ||
		c.MaxCostMicros <= 0 || c.MaxCostMicros > 1000000000000 || c.InputCostPerMillionMicros < 0 || c.InputCostPerMillionMicros > 1000000000000 || c.OutputCostPerMillionMicros < 0 || c.OutputCostPerMillionMicros > 1000000000000 {
		return errors.New("config: agent execution budgets are invalid")
	}
	u, err := url.Parse(c.ProviderURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" ||
		(u.Port() != "" && u.Port() != "443") || net.ParseIP(u.Hostname()) != nil {
		return errors.New("config: agent provider_url must be an HTTPS URL with a DNS hostname")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if strings.ContainsAny(host, "\x00\r\n") || !validDNSName(host) {
		return errors.New("config: agent provider_url hostname is invalid")
	}
	allowed := make(map[string]struct{}, len(c.ProviderAllowedDomains))
	for _, entry := range c.ProviderAllowedDomains {
		domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(entry), "."))
		if !validDNSName(domain) || net.ParseIP(domain) != nil {
			return errors.New("config: agent provider_allowed_domains must contain exact DNS hostnames")
		}
		allowed[domain] = struct{}{}
	}
	if _, ok := allowed[host]; !ok {
		return errors.New("config: agent provider_url hostname must match provider_allowed_domains exactly")
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." || strings.Contains(segment, "\\") {
			return errors.New("config: agent provider_url path is invalid")
		}
	}
	return nil
}

// IsLoopbackListenHost accepts only literal loopback IP addresses for the
// unauthenticated local demo mode. Hostnames are deliberately rejected to
// avoid DNS rebinding and resolver-dependent bind behavior.
func IsLoopbackListenHost(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.IsLoopback()
}

func validEnvName(value string) bool {
	if value == "" || !((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z') || value[0] == '_') {
		return false
	}
	for i := 1; i < len(value); i++ {
		c := value[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func (c HubbleConfig) validate() error {
	if c.WindowSeconds < 1 || c.WindowSeconds > 3600 || c.TimeoutSeconds < 1 || c.TimeoutSeconds > 120 || c.MaxFlows < 1 || c.MaxFlows > 5000 {
		return errors.New("config: hubble window, timeout, or flow limit is outside supported bounds")
	}
	if strings.ContainsAny(c.RelayAddress+c.ServerName, "\x00\r\n") || strings.ContainsRune(c.CAFile, '\x00') || strings.ContainsRune(c.ClientCertFile, '\x00') || strings.ContainsRune(c.ClientKeyFile, '\x00') {
		return errors.New("config: hubble settings contain an invalid character")
	}
	certConfigured := strings.TrimSpace(c.ClientCertFile) != ""
	keyConfigured := strings.TrimSpace(c.ClientKeyFile) != ""
	if certConfigured != keyConfigured {
		return errors.New("config: hubble client certificate and key must be configured together")
	}
	if !c.Enabled && strings.TrimSpace(c.RelayAddress) == "" {
		if c.TLS || strings.TrimSpace(c.CAFile+c.ClientCertFile+c.ClientKeyFile+c.ServerName) != "" {
			return errors.New("config: hubble TLS options require a relay_address")
		}
		return nil
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(c.RelayAddress))
	if err != nil || strings.TrimSpace(host) == "" || port == "" {
		return errors.New("config: hubble.relay_address must be an explicit host:port")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return errors.New("config: hubble.relay_address port is invalid")
	}
	local := strings.EqualFold(host, "localhost")
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		local = true
	}
	if c.Enabled && !local && !c.TLS {
		return errors.New("config: non-loopback Hubble Relay requires TLS")
	}
	if !c.TLS && (strings.TrimSpace(c.CAFile) != "" || certConfigured || strings.TrimSpace(c.ServerName) != "") {
		return errors.New("config: hubble TLS options require tls: true")
	}
	for _, path := range []string{c.CAFile, c.ClientCertFile, c.ClientKeyFile} {
		if strings.TrimSpace(path) == "" {
			continue
		}
		info, statErr := os.Stat(path)
		if statErr != nil || info.IsDir() {
			return errors.New("config: configured Hubble TLS file is unavailable")
		}
	}
	return nil
}

func validDNSName(value string) bool {
	if len(value) < 3 || len(value) > 253 || !strings.Contains(value, ".") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// validate checks the cluster section.
//
// A configured kubeconfig path must point at an existing regular file, so the
// failure is reported at startup as a clear configuration error instead of
// surfacing later as an opaque client-go error. The path value itself is never
// included in the error message, because kubeconfig locations are treated as
// sensitive (agent.md §14).
func (c ClusterConfig) validate() error {
	if p := strings.TrimSpace(c.ReadKubeconfigPath); p != "" {
		info, err := os.Stat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return errors.New("config: cluster.read_kubeconfig_path does not exist")
			}
			return fmt.Errorf("config: cluster.read_kubeconfig_path is not readable: %w", err)
		}
		if info.IsDir() {
			return errors.New("config: cluster.read_kubeconfig_path must be a file, not a directory")
		}
	}
	if c.WriteEnabled {
		p := strings.TrimSpace(c.WriteKubeconfigPath)
		if p == "" {
			return errors.New("config: write plane requires cluster.write_kubeconfig_path")
		}
		if readPath := strings.TrimSpace(c.ReadKubeconfigPath); readPath != "" && filepath.Clean(readPath) == filepath.Clean(p) {
			return errors.New("config: write plane requires a kubeconfig separate from the read plane")
		}
		info, err := os.Stat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return errors.New("config: cluster.write_kubeconfig_path does not exist")
			}
			return fmt.Errorf("config: cluster.write_kubeconfig_path is not readable: %w", err)
		}
		if info.IsDir() {
			return errors.New("config: cluster.write_kubeconfig_path must be a file, not a directory")
		}
		if strings.TrimSpace(c.WriteClusterIdentity) == "" || strings.TrimSpace(c.WriteAllowedNamespace) == "" || strings.TrimSpace(c.WriteAllowedDeploymentName) == "" || strings.TrimSpace(c.WriteAllowedDeploymentUID) == "" {
			return errors.New("config: write plane requires cluster identity and deployment allowlist")
		}
		u, err := url.Parse(strings.TrimSpace(c.WriteClusterServer))
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return errors.New("config: write plane requires an exact HTTPS cluster server")
		}
	}
	return nil
}

// ResolvePaths resolves relative paths against baseDir and returns a copy of the
// configuration with absolute paths.
//
// 语义（真实 K3s Gate 后正式确定）：
//
//	配置文件内部的相对文件路径一律相对于**配置文件所在目录**解析，
//	而不是相对于 process current working directory。
//
// 因此 configs/local/app.yaml 里的
//
//	read_kubeconfig_path: "./kubeconfig-readonly.yaml"
//
// 解析为 configs/local/kubeconfig-readonly.yaml，
// 无论 Go Server 从哪个 working directory 启动。
//
// Load 已经用配置文件目录解析过一遍，所以对已加载的配置再次调用本方法
// 是幂等的（绝对路径保持不变）。baseDir 为空时沿用配置自身的 baseDir，
// 仍未设置则回退到进程工作目录（仅用于手工构造配置的测试场景）。
func (c Config) ResolvePaths(baseDir string) (Config, error) {
	resolved := c

	if strings.TrimSpace(baseDir) != "" {
		absoluteBase, err := filepath.Abs(baseDir)
		if err != nil {
			return Config{}, fmt.Errorf("config: resolve base directory: %w", err)
		}
		resolved.baseDir = absoluteBase
	}

	if err := resolved.resolvePaths(); err != nil {
		return Config{}, err
	}
	return resolved, nil
}

// resolvePaths 按 baseDir 把配置中的所有文件路径字段解析为绝对路径。
//
// baseDir 的确定顺序：
//
//  1. 已显式设置的 baseDir（来自 Load 的配置文件目录）；
//  2. 否则退回到进程工作目录。
func (c *Config) resolvePaths() error {
	baseDir := strings.TrimSpace(c.baseDir)
	if baseDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("config: determine working directory: %w", err)
		}
		baseDir = wd
	}

	c.Storage.SQLitePath = resolvePath(baseDir, c.Storage.SQLitePath)
	c.Storage.EvidenceDir = resolvePath(baseDir, c.Storage.EvidenceDir)
	c.ArchiveConfigPath = resolvePath(baseDir, c.ArchiveConfigPath)

	// kubeconfig 路径与 storage 路径采用完全一致的规则：
	// 相对路径相对于配置文件目录，绝对路径保持绝对语义。
	c.Cluster.ReadKubeconfigPath = resolveOptionalPath(baseDir, c.Cluster.ReadKubeconfigPath)
	c.Cluster.WriteKubeconfigPath = resolveOptionalPath(baseDir, c.Cluster.WriteKubeconfigPath)
	c.Q2.EngineDir = resolveOptionalPath(baseDir, c.Q2.EngineDir)
	c.Q2.SnapshotDir = resolveOptionalPath(baseDir, c.Q2.SnapshotDir)
	if strings.TrimSpace(c.Q2.PythonExecutable) != "" &&
		(filepath.IsAbs(c.Q2.PythonExecutable) || strings.ContainsAny(c.Q2.PythonExecutable, `/\\`) || filepath.VolumeName(c.Q2.PythonExecutable) != "") {
		c.Q2.PythonExecutable = resolvePath(baseDir, c.Q2.PythonExecutable)
	}
	if strings.TrimSpace(c.Q1.TrivyExecutable) != "" &&
		(filepath.IsAbs(c.Q1.TrivyExecutable) || strings.ContainsAny(c.Q1.TrivyExecutable, `/\\`) || filepath.VolumeName(c.Q1.TrivyExecutable) != "") {
		c.Q1.TrivyExecutable = resolvePath(baseDir, c.Q1.TrivyExecutable)
	}
	if strings.TrimSpace(c.Q1.TrivyCacheDir) != "" {
		c.Q1.TrivyCacheDir = resolvePath(baseDir, c.Q1.TrivyCacheDir)
	}
	if strings.TrimSpace(c.Q1.CosignExecutable) != "" &&
		(filepath.IsAbs(c.Q1.CosignExecutable) || strings.ContainsAny(c.Q1.CosignExecutable, `/\\`) || filepath.VolumeName(c.Q1.CosignExecutable) != "") {
		c.Q1.CosignExecutable = resolvePath(baseDir, c.Q1.CosignExecutable)
	}
	c.Q1.CosignPublicKeyPath = resolveOptionalPath(baseDir, c.Q1.CosignPublicKeyPath)
	c.Q4.RuntimeImportDir = resolvePath(baseDir, c.Q4.RuntimeImportDir)
	c.Hubble.CAFile = resolveOptionalPath(baseDir, c.Hubble.CAFile)
	c.Hubble.ClientCertFile = resolveOptionalPath(baseDir, c.Hubble.ClientCertFile)
	c.Hubble.ClientKeyFile = resolveOptionalPath(baseDir, c.Hubble.ClientKeyFile)

	if c.EvidenceStore.MaxBytes == 0 {
		c.EvidenceStore.MaxBytes = DefaultEvidenceMaxBytes
	}
	return nil
}

// resolvePath makes p absolute relative to baseDir.
//
// 使用 filepath.IsAbs / filepath.Join / filepath.Clean，Windows 与 Linux 行为一致。
func resolvePath(baseDir, p string) string {
	if strings.TrimSpace(p) == "" {
		return p
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Clean(filepath.Join(baseDir, p))
}

// resolveOptionalPath 与 resolvePath 相同，但保留空值语义（未配置就是未配置）。
func resolveOptionalPath(baseDir, p string) string {
	if strings.TrimSpace(p) == "" {
		return p
	}
	return resolvePath(baseDir, p)
}

// Redacted returns a copy of the configuration safe for structured logging.
//
// Filesystem paths are replaced with a placeholder. The context name is kept
// because it is a non-secret selector that operators need in order to diagnose
// which cluster is in use.
func (c Config) Redacted() Config {
	out := c
	out.Storage.SQLitePath = redactIfSet(c.Storage.SQLitePath)
	out.Storage.EvidenceDir = redactIfSet(c.Storage.EvidenceDir)
	out.ArchiveConfigPath = redactIfSet(c.ArchiveConfigPath)
	out.Cluster.ReadKubeconfigPath = redactIfSet(c.Cluster.ReadKubeconfigPath)
	out.Cluster.WriteKubeconfigPath = redactIfSet(c.Cluster.WriteKubeconfigPath)
	out.Cluster.WriteClusterServer = redactIfSet(c.Cluster.WriteClusterServer)
	out.Q2.PythonExecutable = redactIfSet(c.Q2.PythonExecutable)
	out.Q2.EngineDir = redactIfSet(c.Q2.EngineDir)
	out.Q2.SnapshotDir = redactIfSet(c.Q2.SnapshotDir)
	out.Q1.TrivyExecutable = redactIfSet(c.Q1.TrivyExecutable)
	out.Q1.TrivyCacheDir = redactIfSet(c.Q1.TrivyCacheDir)
	out.Q1.CosignExecutable = redactIfSet(c.Q1.CosignExecutable)
	out.Q1.CosignPublicKeyPath = redactIfSet(c.Q1.CosignPublicKeyPath)
	out.Q1.CosignRepository = redactIfSet(c.Q1.CosignRepository)
	out.Q1.CertificateIdentity = redactIfSet(c.Q1.CertificateIdentity)
	out.Q1.OIDCIssuer = redactIfSet(c.Q1.OIDCIssuer)
	out.Q4.RuntimeImportDir = redactIfSet(c.Q4.RuntimeImportDir)
	out.Hubble.RelayAddress = redactIfSet(c.Hubble.RelayAddress)
	out.Hubble.CAFile = redactIfSet(c.Hubble.CAFile)
	out.Hubble.ClientCertFile = redactIfSet(c.Hubble.ClientCertFile)
	out.Hubble.ClientKeyFile = redactIfSet(c.Hubble.ClientKeyFile)
	out.Hubble.ServerName = redactIfSet(c.Hubble.ServerName)
	out.Agent.ProviderURL = redactIfSet(c.Agent.ProviderURL)
	out.Agent.ProviderModel = redactIfSet(c.Agent.ProviderModel)
	out.Agent.ProviderAllowedDomains = nil
	out.sourcePath = redactIfSet(c.sourcePath)
	return out
}

func validRegistryRepository(value string) bool {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "://") || strings.ContainsAny(value, "@*?[]\\\x00\r\n\t ") {
		return false
	}
	parts := strings.Split(value, "/")
	if len(parts) < 2 || parts[0] == "" {
		return false
	}
	for _, part := range parts[1:] {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func validTrivyDBRepository(value string) bool {
	return value == strings.TrimSpace(value) && !strings.Contains(value, ",") && validRegistryRepository(value)
}

func redactIfSet(v string) string {
	if strings.TrimSpace(v) == "" {
		return ""
	}
	return "<redacted>"
}
