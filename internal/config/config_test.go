package config_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/config"
)

// writeConfig writes a temporary YAML config file and returns its path.
func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "app.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// TestDefaultsAreUsable verifies the built-in defaults match the committed
// example and validate cleanly, which is what lets the server start with no
// config file present.
func TestDefaultsAreUsable(t *testing.T) {
	cfg := config.Default()

	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
	if got, want := cfg.Server.Host, config.DefaultServerHost; got != want {
		t.Errorf("default host = %q, want %q", got, want)
	}
	if got, want := cfg.Server.Port, config.Port(config.DefaultServerPort); got != want {
		t.Errorf("default port = %d, want %d", got, want)
	}
	if got, want := cfg.Server.Addr(), "127.0.0.1:8080"; got != want {
		t.Errorf("default addr = %q, want %q", got, want)
	}
	if got, want := cfg.Storage.SQLitePath, config.DefaultSQLitePath; got != want {
		t.Errorf("default sqlite path = %q, want %q", got, want)
	}
	if got, want := cfg.EvidenceStore.MaxBytes, config.DefaultEvidenceMaxBytes; got != want {
		t.Errorf("default evidence max bytes = %d, want %d", got, want)
	}
	if cfg.Cluster.ReadPlaneConfigured() {
		t.Error("cluster read plane must not be configured by default")
	}
	if cfg.Agent.Enabled {
		t.Error("Agent provider calls must be disabled by default")
	}
	if cfg.Hubble.Enabled {
		t.Error("Hubble collection must be disabled by default")
	}
}

func TestHubbleRelayConfigurationRequiresTLSOffLoopbackAndBoundsQuery(t *testing.T) {
	cfg := config.Default()
	cfg.Hubble.Enabled = true
	cfg.Hubble.RelayAddress = "127.0.0.1:4245"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loopback development Relay config rejected: %v", err)
	}
	cfg.Hubble.RelayAddress = "192.0.2.10:4245"
	if err := cfg.Validate(); err == nil {
		t.Fatal("non-loopback Relay without TLS passed validation")
	}
	cfg.Hubble.TLS = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("non-loopback Relay with TLS rejected: %v", err)
	}
	cfg.Hubble.MaxFlows = 5001
	if err := cfg.Validate(); err == nil {
		t.Fatal("unbounded Hubble Flow limit passed validation")
	}
}

func TestAgentRequiresExactPublicHTTPSDomainAndIndependentEnvironmentNames(t *testing.T) {
	cfg := config.Default()
	cfg.Agent.Enabled = true
	cfg.Agent.ProviderURL = "https://api.example.com/v1"
	cfg.Agent.ProviderModel = "owner-selected-model"
	cfg.Agent.ProviderAllowedDomains = []string{"api.example.com"}
	cfg.Agent.InputCostPerMillionMicros = 1000000
	cfg.Agent.OutputCostPerMillionMicros = 2000000
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid core config rejected: %v", err)
	}
	if err := cfg.Agent.Validate(); err != nil {
		t.Fatalf("valid opt-in Agent config rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*config.Config)
	}{
		{"http provider", func(c *config.Config) { c.Agent.ProviderURL = "http://api.example.com/v1" }},
		{"unlisted host", func(c *config.Config) { c.Agent.ProviderURL = "https://other.example.com/v1" }},
		{"wildcard domain", func(c *config.Config) { c.Agent.ProviderAllowedDomains = []string{"*.example.com"} }},
		{"private address", func(c *config.Config) {
			c.Agent.ProviderURL = "https://127.0.0.1/v1"
			c.Agent.ProviderAllowedDomains = []string{"127.0.0.1"}
		}},
		{"shared secret env name", func(c *config.Config) { c.Agent.APIBearerTokenEnv = c.Agent.ProviderAPIKeyEnv }},
		{"negative input price", func(c *config.Config) { c.Agent.InputCostPerMillionMicros = -1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			copy := cfg
			tc.mutate(&copy)
			if err := copy.Agent.Validate(); err == nil {
				t.Fatal("unsafe Agent configuration passed validation")
			}
			if err := copy.Validate(); err != nil {
				t.Fatalf("optional Agent misconfiguration must not invalidate core config: %v", err)
			}
		})
	}

	redacted := cfg.Redacted()
	if redacted.Agent.ProviderURL == cfg.Agent.ProviderURL || len(redacted.Agent.ProviderAllowedDomains) != 0 {
		t.Fatal("Agent provider endpoint was not redacted from Config.Redacted")
	}
}

func TestAgentAllowsRequestScopedProviderKeyWithoutProviderKeyEnvironmentName(t *testing.T) {
	cfg := config.Default()
	cfg.Agent.Enabled = true
	cfg.Agent.ProviderURL = "https://api.deepseek.com"
	cfg.Agent.ProviderModel = "deepseek-flash"
	cfg.Agent.ProviderAllowedDomains = []string{"api.deepseek.com"}
	cfg.Agent.ProviderAPIKeyEnv = ""
	cfg.Agent.APIBearerTokenEnv = "KGF_AGENT_API_TOKEN"
	if err := cfg.Agent.Validate(); err != nil {
		t.Fatalf("request-scoped-key configuration rejected: %v", err)
	}
	cfg.Agent.APIBearerTokenEnv = ""
	if err := cfg.Agent.Validate(); err == nil {
		t.Fatal("Agent bearer token environment name must remain required")
	}
	cfg.Agent.LocalDemoMode = true
	if err := cfg.Agent.Validate(); err != nil {
		t.Fatalf("loopback demo mode must allow request-scoped Provider keys without a platform token: %v", err)
	}
}

func TestLocalAgentDemoBindHostMustBeLiteralLoopbackIP(t *testing.T) {
	for _, tc := range []struct {
		host string
		want bool
	}{
		{host: "127.0.0.1", want: true},
		{host: "::1", want: true},
		{host: "localhost", want: false},
		{host: "0.0.0.0", want: false},
		{host: "192.0.2.1", want: false},
	} {
		if got := config.IsLoopbackListenHost(tc.host); got != tc.want {
			t.Errorf("IsLoopbackListenHost(%q) = %t, want %t", tc.host, got, tc.want)
		}
	}
}

// TestLoadCommittedExampleFile loads the real configs/app.example.yaml so the
// example can never drift away from the loader.
func TestLoadCommittedExampleFile(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "app.example.yaml")

	if _, err := os.Stat(path); err != nil {
		t.Skipf("committed example not present: %v", err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load committed example: %v", err)
	}

	if got, want := cfg.Server.Host, "127.0.0.1"; got != want {
		t.Errorf("example host = %q, want %q", got, want)
	}
	if got, want := cfg.Server.Port, config.Port(8080); got != want {
		t.Errorf("example port = %d, want %d", got, want)
	}
	if cfg.Agent.ProviderAPIKeyEnv != "" {
		t.Errorf("example provider API key env = %q, want empty for request-scoped keys", cfg.Agent.ProviderAPIKeyEnv)
	}
	// 示例里的相对路径在 Load 时已经相对**配置文件所在目录**解析为绝对路径。
	//
	// 注意：示例位于 configs/ 下，但存储路径写成 "../var/..."，
	// 因此解析结果落在**仓库根目录**的 var/ 下，而不是 configs/var/。
	// 这里断言解析结果与"配置文件目录 + 配置里的相对路径"完全一致，
	// 从而同时固定"相对配置文件目录"这一语义与示例文件的实际写法。
	configDir, err := filepath.Abs(filepath.Join("..", "..", "configs"))
	if err != nil {
		t.Fatalf("resolve configs dir: %v", err)
	}
	if got, want := cfg.Storage.SQLitePath,
		filepath.Clean(filepath.Join(configDir, "..", "var", "kubeguard-fusion.db")); got != want {
		t.Errorf("example sqlite path = %q, want %q", got, want)
	}
	if got, want := cfg.Storage.EvidenceDir,
		filepath.Clean(filepath.Join(configDir, "..", "var", "evidence")); got != want {
		t.Errorf("example evidence dir = %q, want %q", got, want)
	}
	if !filepath.IsAbs(cfg.Storage.SQLitePath) {
		t.Errorf("example sqlite path is not absolute: %q", cfg.Storage.SQLitePath)
	}
	// 示例没有配置 kubeconfig，必须保持为空（未配置就是未配置）。
	if cfg.Cluster.ReadKubeconfigPath != "" {
		t.Errorf("example read kubeconfig path = %q, want empty", cfg.Cluster.ReadKubeconfigPath)
	}
	// The example documents evidence_store.max_bytes explicitly, so the committed
	// template and the loader cannot drift apart.
	if got, want := cfg.EvidenceStore.MaxBytes, int64(67108864); got != want {
		t.Errorf("example evidence max bytes = %d, want %d", got, want)
	}
	if got, want := cfg.EvidenceStore.MaxBytes, config.DefaultEvidenceMaxBytes; got != want {
		t.Errorf("example max bytes = %d must equal the built-in default %d", got, want)
	}
}

func TestLoadCompetitionStandaloneLiveTemplate(t *testing.T) {
	templatePath := filepath.Join("..", "..", "configs", "app.demo.yaml")
	contents, err := os.ReadFile(templatePath)
	if err != nil {
		t.Fatalf("read demo template: %v", err)
	}

	root := t.TempDir()
	configDir := filepath.Join(root, "configs")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	configPath := filepath.Join(configDir, "app.demo.yaml")
	if err := os.WriteFile(configPath, contents, 0o600); err != nil {
		t.Fatalf("write demo config: %v", err)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("load demo config: %v", err)
	}
	if got, want := cfg.Server.Addr(), "127.0.0.1:18087"; got != want {
		t.Errorf("demo server address = %q, want %q", got, want)
	}
	if cfg.Cluster.ReadPlaneConfigured() {
		t.Error("demo template must not configure a Kubernetes credential")
	}
	if cfg.Q1.TrivyExecutable != "" {
		t.Errorf("demo Trivy executable = %q, want disabled", cfg.Q1.TrivyExecutable)
	}
	if cfg.Q2.PythonExecutable != "" || cfg.Q2.EngineDir != "" || cfg.Q2.SnapshotDir != "" {
		t.Error("demo Q2 scanner must be fully disabled as one valid configuration unit")
	}
	if cfg.Agent.Enabled || cfg.Agent.LocalDemoMode || cfg.Response.Enabled {
		t.Error("demo template must keep Agent and Response disabled")
	}
	if got, want := cfg.Storage.SQLitePath, filepath.Join(root, "var", "desktop-live", "fusion.db"); got != want {
		t.Errorf("demo sqlite path = %q, want %q", got, want)
	}
	if got, want := cfg.Storage.EvidenceDir, filepath.Join(root, "var", "desktop-live", "evidence"); got != want {
		t.Errorf("demo evidence path = %q, want %q", got, want)
	}
}

// TestLoadResolvesRelativePathsAgainstConfigDir 是 TASK-M1-004 的核心回归测试。
//
// 真实 K3s Gate 曾暴露：configs/local/app.yaml 里写
// read_kubeconfig_path: "./kubeconfig-readonly.yaml" 会失败，
// 因为它被相对于**进程工作目录**解析了。
//
// 冻结语义：相对路径相对于**配置文件所在目录**解析。
func TestLoadResolvesRelativePathsAgainstConfigDir(t *testing.T) {
	// 1) config 在临时子目录中。
	root := t.TempDir()
	configDir := filepath.Join(root, "configs", "local")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}

	// 2) kubeconfig 与 config 同目录。
	kubeconfigPath := filepath.Join(configDir, "kubeconfig-readonly.yaml")
	if err := os.WriteFile(kubeconfigPath, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatalf("write kubeconfig: %v", err)
	}

	// 3) 配置里使用 "./kubeconfig-readonly.yaml" 这种相对写法。
	configPath := filepath.Join(configDir, "app.yaml")
	contents := "cluster:\n" +
		"  read_kubeconfig_path: \"./kubeconfig-readonly.yaml\"\n" +
		"  context: \"lab\"\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	// 4) loader 得到正确的绝对/规范化路径。
	if got, want := cfg.Cluster.ReadKubeconfigPath, filepath.Clean(kubeconfigPath); got != want {
		t.Errorf("read_kubeconfig_path = %q, want %q", got, want)
	}
	if !filepath.IsAbs(cfg.Cluster.ReadKubeconfigPath) {
		t.Errorf("read_kubeconfig_path is not absolute: %q", cfg.Cluster.ReadKubeconfigPath)
	}
	// storage 路径同样相对配置文件目录。
	if got, want := cfg.Storage.SQLitePath, filepath.Join(configDir, "var", "kubeguard-fusion.db"); got != want {
		t.Errorf("sqlite_path = %q, want %q", got, want)
	}
	if got, want := cfg.Storage.EvidenceDir, filepath.Join(configDir, "var", "evidence"); got != want {
		t.Errorf("evidence_dir = %q, want %q", got, want)
	}
}

// TestLoadResolutionIsIndependentOfWorkingDirectory 覆盖"从不同工作目录启动"。
//
// 测试通过 os.Chdir 切换进程工作目录，验证解析结果与工作目录无关。
// 由于 os.Chdir 影响整个进程，本测试不并行执行。
func TestLoadResolutionIsIndependentOfWorkingDirectory(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "configs", "local")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	kubeconfigPath := filepath.Join(configDir, "kubeconfig-readonly.yaml")
	if err := os.WriteFile(kubeconfigPath, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatalf("write kubeconfig: %v", err)
	}
	configPath := filepath.Join(configDir, "app.yaml")
	if err := os.WriteFile(configPath,
		[]byte("cluster:\n  read_kubeconfig_path: \"./kubeconfig-readonly.yaml\"\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	original, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(original) })

	var results []string
	// 两个完全不同的工作目录。
	for _, wd := range []string{root, configDir} {
		if err := os.Chdir(wd); err != nil {
			t.Fatalf("Chdir(%s): %v", wd, err)
		}
		cfg, err := config.Load(configPath)
		if err != nil {
			t.Fatalf("Load from %s: %v", wd, err)
		}
		results = append(results, cfg.Cluster.ReadKubeconfigPath)
	}

	if results[0] != results[1] {
		t.Errorf("resolution depends on working directory: %q vs %q", results[0], results[1])
	}
	if got, want := results[0], filepath.Clean(kubeconfigPath); got != want {
		t.Errorf("resolved path = %q, want %q", got, want)
	}
}

// TestLoadKeepsAbsoluteKubeconfigPathAbs 验证绝对路径保持绝对语义。
func TestLoadKeepsAbsoluteKubeconfigPathAbs(t *testing.T) {
	root := t.TempDir()
	absoluteKubeconfig := filepath.Join(root, "elsewhere", "kubeconfig.yaml")
	if err := os.MkdirAll(filepath.Dir(absoluteKubeconfig), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(absoluteKubeconfig, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatalf("write kubeconfig: %v", err)
	}

	configPath := filepath.Join(root, "app.yaml")
	contents := "cluster:\n  read_kubeconfig_path: " + strconv.Quote(absoluteKubeconfig) + "\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got, want := cfg.Cluster.ReadKubeconfigPath, filepath.Clean(absoluteKubeconfig); got != want {
		t.Errorf("absolute path changed: %q, want %q", got, want)
	}
	if !filepath.IsAbs(cfg.Cluster.ReadKubeconfigPath) {
		t.Errorf("absolute path lost its absolute semantics: %q", cfg.Cluster.ReadKubeconfigPath)
	}
}

func TestQ2PathsResolveFromConfigDirectoryAndRedact(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "configs", "local")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "app.yaml")
	contents := "q2:\n" +
		"  python_executable: \"./venvs/kgl/python.exe\"\n" +
		"  engine_dir: \"../../engines/kubeguard-lite\"\n" +
		"  snapshot_dir: \"../../var/q2-scan\"\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	if !cfg.Q2.Configured() {
		t.Fatal("Q2 config should be enabled")
	}
	for name, got := range map[string]string{
		"python":   cfg.Q2.PythonExecutable,
		"engine":   cfg.Q2.EngineDir,
		"snapshot": cfg.Q2.SnapshotDir,
	} {
		if !filepath.IsAbs(got) {
			t.Errorf("%s path is not absolute: %q", name, got)
		}
	}
	wantPython := filepath.Clean(filepath.Join(configDir, "venvs", "kgl", "python.exe"))
	if cfg.Q2.PythonExecutable != wantPython {
		t.Errorf("python path = %q, want %q", cfg.Q2.PythonExecutable, wantPython)
	}
	redacted := cfg.Redacted()
	if redacted.Q2.PythonExecutable != "<redacted>" || redacted.Q2.EngineDir != "<redacted>" || redacted.Q2.SnapshotDir != "<redacted>" {
		t.Errorf("Q2 paths were not redacted: %+v", redacted.Q2)
	}
}

func TestQ2ConfigMustBeComplete(t *testing.T) {
	cfg := config.Default()
	cfg.Q2.EngineDir = "./engines/kubeguard-lite"
	if err := cfg.Validate(); err == nil {
		t.Fatal("partial Q2 config must be rejected")
	}
}

func TestQ1PathsResolveFromConfigDirectoryAndExactIdentityIsRequired(t *testing.T) {
	path := writeConfig(t, "server:\n  host: 127.0.0.1\n  port: 8080\nq1:\n  trivy_executable: ./tools/trivy.exe\n  cosign_executable: ./tools/cosign.exe\n  cosign_public_key_path: ./keys/release.pub\n  cosign_trusted_image_repositories:\n    - registry.example/team/app\n  cosign_repository: ghcr.io/team/signatures\n")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load Q1 config: %v", err)
	}
	base := filepath.Dir(path)
	for got, want := range map[string]string{
		cfg.Q1.TrivyExecutable:     filepath.Join(base, "tools", "trivy.exe"),
		cfg.Q1.CosignExecutable:    filepath.Join(base, "tools", "cosign.exe"),
		cfg.Q1.CosignPublicKeyPath: filepath.Join(base, "keys", "release.pub"),
	} {
		if filepath.Clean(got) != filepath.Clean(want) {
			t.Errorf("resolved path = %q, want %q", got, want)
		}
	}
	if cfg.Q1.TrivyExecutable == "./tools/trivy.exe" || cfg.Q1.CosignPublicKeyPath == "./keys/release.pub" {
		t.Fatal("Q1 executable or trust-key path was not resolved")
	}
	if strings.Contains(cfg.Redacted().Q1.CosignPublicKeyPath, "release.pub") {
		t.Fatal("redacted config exposed the Cosign public-key path")
	}
	if strings.Contains(cfg.Redacted().Q1.CosignRepository, "team/signatures") {
		t.Fatal("redacted config exposed the Cosign signature repository")
	}

	invalid := config.Default()
	invalid.Q1.TrivyExecutable = "trivy"
	invalid.Q1.CertificateIdentity = "release@.*"
	invalid.Q1.OIDCIssuer = "https://issuer.example.invalid"
	if err := invalid.Validate(); err == nil {
		t.Fatal("Validate() accepted a wildcard certificate identity")
	}
}

// TestLoadRelativeKubeconfigMissingIsClearAndRedacted 覆盖第 7 项要求：
// 文件不存在时给出清晰且脱敏的错误。
func TestTrivyDatabaseMaintenanceDefaultsAndValidation(t *testing.T) {
	cfg := config.Default()
	if cfg.Q1.TrivyDBCheckIntervalSeconds != 12*60*60 {
		t.Fatalf("Trivy DB check interval = %d, want 12 hours", cfg.Q1.TrivyDBCheckIntervalSeconds)
	}
	if len(cfg.Q1.TrivyDBRepositories) != 2 || cfg.Q1.TrivyDBRepositories[0] != "ghcr.io/aquasecurity/trivy-db:2" {
		t.Fatalf("Trivy DB repositories = %#v, want GHCR first", cfg.Q1.TrivyDBRepositories)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config is invalid: %v", err)
	}

	for _, test := range []struct {
		name   string
		mutate func(*config.Config)
	}{
		{name: "negative interval", mutate: func(c *config.Config) { c.Q1.TrivyDBCheckIntervalSeconds = -1 }},
		{name: "excessive interval", mutate: func(c *config.Config) { c.Q1.TrivyDBCheckIntervalSeconds = 31 * 24 * 60 * 60 }},
		{name: "invalid repository", mutate: func(c *config.Config) { c.Q1.TrivyDBRepositories = []string{"https://ghcr.io/aquasecurity/trivy-db:2"} }},
		{name: "duplicate repository", mutate: func(c *config.Config) {
			c.Q1.TrivyDBRepositories = []string{"ghcr.io/aquasecurity/trivy-db:2", "ghcr.io/aquasecurity/trivy-db:2"}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := config.Default()
			test.mutate(&invalid)
			if err := invalid.Validate(); err == nil {
				t.Fatal("Validate() accepted invalid Trivy DB maintenance settings")
			}
		})
	}

	path := writeConfig(t, "server:\n  host: 127.0.0.1\n  port: 8080\nq1:\n  trivy_executable: trivy\n")
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatalf("load legacy Q1 config without maintenance fields: %v", err)
	}
	if loaded.Q1.TrivyDBCheckIntervalSeconds != 12*60*60 || len(loaded.Q1.TrivyDBRepositories) == 0 {
		t.Fatalf("legacy config did not inherit maintenance defaults: %+v", loaded.Q1)
	}
}

func TestCosignTrustPolicyRequiresExactImageRepositoryScope(t *testing.T) {
	valid := config.Default()
	valid.Q1.CertificateIdentity = "https://github.com/kyverno/kyverno/.github/workflows/release.yaml@refs/tags/v1.19.1"
	valid.Q1.OIDCIssuer = "https://token.actions.githubusercontent.com"
	if err := valid.Validate(); err == nil || !strings.Contains(err.Error(), "cosign_trusted_image_repositories") {
		t.Fatalf("Validate() without trust scope = %v, want scoped-policy error", err)
	}
	valid.Q1.CosignTrustedImageRepositories = []string{"reg.kyverno.io/kyverno/reports-controller"}
	valid.Q1.CosignRepository = "ghcr.io/kyverno/signatures"
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate() scoped exact policy: %v", err)
	}
	for _, bad := range []string{"https://ghcr.io/team/image", "ghcr.io/team/*", "user:pass@ghcr.io/team/image", "ghcr.io/team/../image"} {
		invalid := valid
		invalid.Q1.CosignTrustedImageRepositories = []string{bad}
		if err := invalid.Validate(); err == nil {
			t.Errorf("Validate() accepted non-exact image scope %q", bad)
		}
	}
}

func TestLoadRelativeKubeconfigMissingIsClearAndRedacted(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "app.yaml")
	contents := "cluster:\n  read_kubeconfig_path: \"./secret-dir/missing-kubeconfig.yaml\"\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	_, err := config.Load(configPath)
	if err == nil {
		t.Fatal("Load accepted a missing kubeconfig")
	}

	msg := err.Error()
	if !strings.Contains(msg, "read_kubeconfig_path") {
		t.Errorf("error should name the field, got: %v", err)
	}
	// 错误信息不得回显路径内容。
	for _, leaked := range []string{"secret-dir", "missing-kubeconfig", root} {
		if strings.Contains(msg, leaked) {
			t.Errorf("error leaked path fragment %q: %v", leaked, err)
		}
	}
}

// TestResolvePathsIsIdempotent 验证重复解析不会改变结果。
//
// Load 已经解析过一次；启动流程会再调用一次 ResolvePaths。
func TestResolvePathsIsIdempotent(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "cfg")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	kubeconfigPath := filepath.Join(configDir, "kubeconfig.yaml")
	if err := os.WriteFile(kubeconfigPath, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatalf("write kubeconfig: %v", err)
	}
	configPath := filepath.Join(configDir, "app.yaml")
	if err := os.WriteFile(configPath,
		[]byte("cluster:\n  read_kubeconfig_path: \"./kubeconfig.yaml\"\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	first, err := cfg.ResolvePaths(configDir)
	if err != nil {
		t.Fatalf("ResolvePaths #1: %v", err)
	}
	second, err := first.ResolvePaths(configDir)
	if err != nil {
		t.Fatalf("ResolvePaths #2: %v", err)
	}

	if first.Cluster.ReadKubeconfigPath != second.Cluster.ReadKubeconfigPath {
		t.Errorf("kubeconfig path changed on re-resolve: %q → %q",
			first.Cluster.ReadKubeconfigPath, second.Cluster.ReadKubeconfigPath)
	}
	if first.Storage.SQLitePath != second.Storage.SQLitePath {
		t.Errorf("sqlite path changed on re-resolve: %q → %q",
			first.Storage.SQLitePath, second.Storage.SQLitePath)
	}
	if first.Storage.EvidenceDir != second.Storage.EvidenceDir {
		t.Errorf("evidence dir changed on re-resolve: %q → %q",
			first.Storage.EvidenceDir, second.Storage.EvidenceDir)
	}
	if first.Q4.RuntimeImportDir != second.Q4.RuntimeImportDir || first.Q4.RuntimeImportDir != filepath.Join(configDir, "var", "runtime-imports") {
		t.Errorf("Q4 import directory = %q, want stable config-relative path %q", first.Q4.RuntimeImportDir, filepath.Join(configDir, "var", "runtime-imports"))
	}
}

// TestResolvePathsResolvesWriteKubeconfigToo 验证 write plane 路径同规则。
func TestResolvePathsResolvesWriteKubeconfigToo(t *testing.T) {
	base := t.TempDir()

	cfg := config.Default()
	cfg.Cluster.ReadKubeconfigPath = "./read.yaml"
	cfg.Cluster.WriteKubeconfigPath = "./write.yaml"
	cfg.Cluster.Context = "read-context"
	cfg.Cluster.WriteContext = "write-context"

	resolved, err := cfg.ResolvePaths(base)
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}

	if got, want := resolved.Cluster.ReadKubeconfigPath, filepath.Join(base, "read.yaml"); got != want {
		t.Errorf("read path = %q, want %q", got, want)
	}
	if got, want := resolved.Cluster.WriteKubeconfigPath, filepath.Join(base, "write.yaml"); got != want {
		t.Errorf("write path = %q, want %q", got, want)
	}
	if resolved.Cluster.Context != "read-context" || resolved.Cluster.WriteContext != "write-context" {
		t.Fatalf("kubeconfig contexts changed during path resolution: read=%q write=%q", resolved.Cluster.Context, resolved.Cluster.WriteContext)
	}
}

// TestResolvePathsKeepsEmptyOptionalPathsEmpty 验证未配置就是未配置。
func TestResolvePathsKeepsEmptyOptionalPathsEmpty(t *testing.T) {
	resolved, err := config.Default().ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}

	if resolved.Cluster.ReadKubeconfigPath != "" {
		t.Errorf("unset read kubeconfig path became %q", resolved.Cluster.ReadKubeconfigPath)
	}
	if resolved.Cluster.WriteKubeconfigPath != "" {
		t.Errorf("unset write kubeconfig path became %q", resolved.Cluster.WriteKubeconfigPath)
	}
}

// TestConfigLoaderSmokeRealisticLayout 是 TASK-M1-004 要求的 config loader smoke。
//
// 它复现真实 K3s Gate 的目录布局，但不读取任何 kubeconfig 凭据内容：
//
//	<tmp>/configs/local/app.yaml
//	<tmp>/configs/local/kubeconfig-readonly.yaml     ← 只写入无害的占位 YAML
//
// 断言 app.yaml 里的 "./kubeconfig-readonly.yaml" 解析到同目录的文件，
// 且 storage 路径也落在配置文件所在目录之下。
func TestConfigLoaderSmokeRealisticLayout(t *testing.T) {
	root := t.TempDir()
	localDir := filepath.Join(root, "configs", "local")
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	// 占位文件：只含 apiVersion/kind，绝不含任何凭据。
	kubeconfigPath := filepath.Join(localDir, "kubeconfig-readonly.yaml")
	if err := os.WriteFile(kubeconfigPath,
		[]byte("apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n"), 0o600); err != nil {
		t.Fatalf("write placeholder kubeconfig: %v", err)
	}

	appConfigPath := filepath.Join(localDir, "app.yaml")
	contents := "server:\n" +
		"  host: \"127.0.0.1\"\n" +
		"  port: 8080\n" +
		"storage:\n" +
		"  sqlite_path: \"./var/kubeguard-fusion.db\"\n" +
		"  evidence_dir: \"./var/evidence\"\n" +
		"cluster:\n" +
		"  read_kubeconfig_path: \"./kubeconfig-readonly.yaml\"\n" +
		"  write_kubeconfig_path: \"\"\n" +
		"  context: \"lab\"\n"
	if err := os.WriteFile(appConfigPath, []byte(contents), 0o600); err != nil {
		t.Fatalf("write app config: %v", err)
	}

	cfg, loaded, err := config.LoadOrDefault(appConfigPath)
	if err != nil {
		t.Fatalf("LoadOrDefault: %v", err)
	}
	if !loaded {
		t.Fatal("config file existed but was not loaded")
	}

	if got, want := cfg.Cluster.ReadKubeconfigPath, filepath.Clean(kubeconfigPath); got != want {
		t.Errorf("read_kubeconfig_path = %q, want %q", got, want)
	}
	if got, want := cfg.Storage.SQLitePath, filepath.Join(localDir, "var", "kubeguard-fusion.db"); got != want {
		t.Errorf("sqlite_path = %q, want %q", got, want)
	}
	if got, want := cfg.Storage.EvidenceDir, filepath.Join(localDir, "var", "evidence"); got != want {
		t.Errorf("evidence_dir = %q, want %q", got, want)
	}
	if !cfg.Cluster.ReadPlaneConfigured() {
		t.Error("read plane should be reported as configured")
	}
	// SourcePath 现在是绝对路径，便于日志中定位实际加载的文件。
	if !filepath.IsAbs(cfg.SourcePath()) {
		t.Errorf("SourcePath() = %q, want an absolute path", cfg.SourcePath())
	}
}

// TestPortAcceptsIntegerAndString covers the flexible YAML port decoding.
func TestPortAcceptsIntegerAndString(t *testing.T) {
	cases := []struct {
		name     string
		yaml     string
		wantPort int
	}{
		{"integer", "server:\n  host: \"127.0.0.1\"\n  port: 9090\n", 9090},
		{"quoted string", "server:\n  host: \"127.0.0.1\"\n  port: \"9091\"\n", 9091},
		{"unquoted string", "server:\n  host: \"127.0.0.1\"\n  port: 9092\n", 9092},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.Load(writeConfig(t, tc.yaml))
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if int(cfg.Server.Port) != tc.wantPort {
				t.Errorf("port = %d, want %d", cfg.Server.Port, tc.wantPort)
			}
		})
	}
}

// TestLoadRejectsUnknownField verifies strict decoding, so a typo or stale key is
// reported instead of silently ignored (01 §16 rule 4).
func TestLoadRejectsUnknownField(t *testing.T) {
	path := writeConfig(t, "server:\n  host: \"127.0.0.1\"\n  portt: 8080\n")

	_, err := config.Load(path)
	if err == nil {
		t.Fatal("Load accepted an unknown field")
	}
	if !strings.Contains(err.Error(), "portt") {
		t.Errorf("error should name the unknown field, got: %v", err)
	}
}

// TestLoadRejectsMalformedYAML verifies explicit parse errors.
func TestLoadRejectsMalformedYAML(t *testing.T) {
	path := writeConfig(t, "server: [unclosed\n")

	if _, err := config.Load(path); err == nil {
		t.Fatal("Load accepted malformed YAML")
	}
}

// TestValidateRejectsImpossibleValues covers the explicit validation errors.
func TestValidateRejectsImpossibleValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*config.Config)
		want   string
	}{
		{"empty host", func(c *config.Config) { c.Server.Host = " " }, "server.host"},
		{"port zero", func(c *config.Config) { c.Server.Port = 0 }, "server.port"},
		{"port too high", func(c *config.Config) { c.Server.Port = 70000 }, "server.port"},
		{"empty sqlite path", func(c *config.Config) { c.Storage.SQLitePath = "" }, "sqlite_path"},
		{"empty evidence dir", func(c *config.Config) { c.Storage.EvidenceDir = "" }, "evidence_dir"},
		{"negative max bytes", func(c *config.Config) { c.EvidenceStore.MaxBytes = -1 }, "max_bytes"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			tc.mutate(&cfg)

			err := cfg.Validate()
			if err == nil {
				t.Fatal("Validate accepted an invalid configuration")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q should mention %q", err, tc.want)
			}
		})
	}
}

// TestClusterValidationNeverLeaksKubeconfigPath is a security test: a kubeconfig
// path is treated as sensitive, so validation errors must describe the field and
// never echo the value (agent.md §14, TASK-M1-001 security requirements).
func TestClusterValidationNeverLeaksKubeconfigPath(t *testing.T) {
	const secretPath = "/home/competition-user/secret-kubeconfig-prod.yaml"

	cfg := config.Default()
	cfg.Cluster.ReadKubeconfigPath = secretPath
	cfg.Cluster.Context = "prod-admin"

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate accepted a non-existent kubeconfig path")
	}

	if strings.Contains(err.Error(), secretPath) {
		t.Errorf("validation error leaked the kubeconfig path: %v", err)
	}
	if strings.Contains(err.Error(), "competition-user") {
		t.Errorf("validation error leaked a path fragment: %v", err)
	}
	if !strings.Contains(err.Error(), "read_kubeconfig_path") {
		t.Errorf("validation error should name the field, got: %v", err)
	}
}

// TestClusterValidationRejectsDirectory verifies a directory is not accepted as a
// kubeconfig file.
func TestClusterValidationRejectsDirectory(t *testing.T) {
	cfg := config.Default()
	cfg.Cluster.ReadKubeconfigPath = t.TempDir()

	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted a directory as a kubeconfig")
	}
}

// TestClusterValidationAcceptsExistingFile verifies a real file passes.
func TestClusterValidationAcceptsExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatalf("write fake kubeconfig: %v", err)
	}

	cfg := config.Default()
	cfg.Cluster.ReadKubeconfigPath = path

	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected an existing kubeconfig file: %v", err)
	}
	if !cfg.Cluster.ReadPlaneConfigured() {
		t.Error("ReadPlaneConfigured should be true for a configured path")
	}
}

func TestWritePlaneValidationRequiresExactServerAndAllowlist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "write-kubeconfig")
	if err := os.WriteFile(path, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Cluster.WriteEnabled = true
	cfg.Cluster.WriteKubeconfigPath = path
	cfg.Cluster.WriteClusterIdentity = "lab"
	cfg.Cluster.WriteAllowedNamespace = "kgf"
	cfg.Cluster.WriteAllowedDeploymentName = "demo"
	cfg.Cluster.WriteAllowedDeploymentUID = "uid"
	cfg.Cluster.ReadKubeconfigPath = path
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted the read-plane kubeconfig for the write plane")
	}
	cfg.Cluster.ReadKubeconfigPath = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted write plane without exact server")
	}
	cfg.Cluster.WriteClusterServer = "https://api.example.test:6443"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected complete write plane: %v", err)
	}
}

// TestLoadOrDefaultFallsBackOnlyWhenMissing verifies the startup-friendly loader.
func TestLoadOrDefaultFallsBackOnlyWhenMissing(t *testing.T) {
	t.Run("missing file uses defaults", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "absent.yaml")

		cfg, loaded, err := config.LoadOrDefault(missing)
		if err != nil {
			t.Fatalf("LoadOrDefault: %v", err)
		}
		if loaded {
			t.Error("loaded must be false when the file is missing")
		}
		if cfg.Server.Port != config.Port(config.DefaultServerPort) {
			t.Errorf("expected defaults, got port %d", cfg.Server.Port)
		}
	})

	t.Run("present but invalid file is an error", func(t *testing.T) {
		path := writeConfig(t, "server:\n  port: 99999\n")

		if _, _, err := config.LoadOrDefault(path); err == nil {
			t.Fatal("LoadOrDefault must not silently fall back over an invalid file")
		}
	})

	t.Run("present valid file is loaded", func(t *testing.T) {
		path := writeConfig(t, "server:\n  host: \"0.0.0.0\"\n  port: 18080\n")

		cfg, loaded, err := config.LoadOrDefault(path)
		if err != nil {
			t.Fatalf("LoadOrDefault: %v", err)
		}
		if !loaded {
			t.Error("loaded must be true when the file is present")
		}
		if cfg.Server.Port != config.Port(18080) {
			t.Errorf("port = %d, want 18080", cfg.Server.Port)
		}
		if cfg.SourcePath() != path {
			t.Errorf("SourcePath() = %q, want %q", cfg.SourcePath(), path)
		}
	})
}

// TestResolvePathsMakesStorageAbsolute verifies relative paths are resolved
// against the config directory, and that absolute paths are preserved.
func TestResolvePathsMakesStorageAbsolute(t *testing.T) {
	base := t.TempDir()

	cfg := config.Default()
	absolute := filepath.Join(base, "explicit", "store.db")
	cfg.Storage.SQLitePath = absolute

	resolved, err := cfg.ResolvePaths(base)
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}

	if !filepath.IsAbs(resolved.Storage.SQLitePath) {
		t.Errorf("sqlite path is not absolute: %q", resolved.Storage.SQLitePath)
	}
	if resolved.Storage.SQLitePath != filepath.Clean(absolute) {
		t.Errorf("absolute path changed: %q", resolved.Storage.SQLitePath)
	}

	wantEvidence := filepath.Join(base, "var", "evidence")
	if resolved.Storage.EvidenceDir != wantEvidence {
		t.Errorf("evidence dir = %q, want %q", resolved.Storage.EvidenceDir, wantEvidence)
	}

	// The original must not be mutated.
	if cfg.Storage.EvidenceDir != config.DefaultEvidenceDir {
		t.Error("ResolvePaths mutated the receiver")
	}
}

// TestResolvePathsFillsZeroMaxBytes verifies the zero value becomes the default
// rather than disabling the size limit.
func TestResolvePathsFillsZeroMaxBytes(t *testing.T) {
	cfg := config.Default()
	cfg.EvidenceStore.MaxBytes = 0

	resolved, err := cfg.ResolvePaths(t.TempDir())
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	if resolved.EvidenceStore.MaxBytes != config.DefaultEvidenceMaxBytes {
		t.Errorf("max bytes = %d, want default %d", resolved.EvidenceStore.MaxBytes, config.DefaultEvidenceMaxBytes)
	}
}

// TestRedactedHidesPathsAndKeepsContext verifies the logging-safe copy.
func TestRedactedHidesPathsAndKeepsContext(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.SQLitePath = "/var/lib/kubeguard/secret-location.db"
	cfg.Cluster.ReadKubeconfigPath = "/home/user/.kube/prod-admin.conf"
	cfg.Cluster.WriteKubeconfigPath = "/home/user/.kube/prod-writer.conf"
	cfg.Cluster.Context = "prod-admin"

	redacted := cfg.Redacted()

	for name, value := range map[string]string{
		"storage.sqlite_path":           redacted.Storage.SQLitePath,
		"cluster.read_kubeconfig_path":  redacted.Cluster.ReadKubeconfigPath,
		"cluster.write_kubeconfig_path": redacted.Cluster.WriteKubeconfigPath,
		"q4.runtime_import_dir":         redacted.Q4.RuntimeImportDir,
	} {
		if strings.Contains(value, "/home/user") || strings.Contains(value, "/var/lib") {
			t.Errorf("%s was not redacted: %q", name, value)
		}
	}

	// The context name is a non-secret selector and stays visible for diagnosis.
	if redacted.Cluster.Context != "prod-admin" {
		t.Errorf("context should be preserved, got %q", redacted.Cluster.Context)
	}

	// The original must be untouched.
	if cfg.Storage.SQLitePath != "/var/lib/kubeguard/secret-location.db" {
		t.Error("Redacted mutated the receiver")
	}
}

// TestRedactedKeepsEmptyValuesEmpty verifies an unset value is not turned into a
// misleading placeholder.
func TestRedactedKeepsEmptyValuesEmpty(t *testing.T) {
	redacted := config.Default().Redacted()

	if redacted.Cluster.ReadKubeconfigPath != "" {
		t.Errorf("unset kubeconfig path became %q", redacted.Cluster.ReadKubeconfigPath)
	}
}
