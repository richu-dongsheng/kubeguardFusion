package bootstrap

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/config"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

func TestInitAgentWithValidMockProviderConfiguration(t *testing.T) {
	base := t.TempDir()
	store, err := sqlite.Open(context.Background(), sqlite.Options{Path: filepath.Join(base, "agent.db")})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()

	cfg := config.Default()
	cfg.Agent.Enabled = true
	cfg.Agent.ProviderURL = "https://mock.example.test"
	cfg.Agent.ProviderModel = "mock-model"
	cfg.Agent.ProviderAllowedDomains = []string{"mock.example.test"}
	// Token budgets remain mandatory; cost estimation is intentionally omitted.
	cfg.Agent.InputCostPerMillionMicros = 0
	cfg.Agent.OutputCostPerMillionMicros = 0
	providerEnv := "KGF_TEST_PROVIDER_KEY"
	tokenEnv := "KGF_TEST_AGENT_TOKEN"
	t.Setenv(providerEnv, "provider-secret-value")
	t.Setenv(tokenEnv, "01234567890123456789012345678901")
	cfg.Agent.ProviderAPIKeyEnv = providerEnv
	cfg.Agent.APIBearerTokenEnv = tokenEnv

	app := &App{Config: cfg, Analysis: &analysis.Service{}, SQLite: store}
	if err := app.initAgent(); err != nil {
		t.Fatalf("initAgent: %v", err)
	}
	if app.Agent == nil {
		t.Fatal("valid provider configuration did not initialize Agent")
	}
}

func TestInitAgentWithoutProviderEnvironmentKeyAllowsRequestScopedDeepSeekKey(t *testing.T) {
	store, err := sqlite.Open(context.Background(), sqlite.Options{Path: filepath.Join(t.TempDir(), "agent.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg := config.Default()
	cfg.Agent.Enabled = true
	cfg.Agent.ProviderURL = "https://api.deepseek.com"
	cfg.Agent.ProviderModel = "deepseek-flash"
	cfg.Agent.ProviderAllowedDomains = []string{"api.deepseek.com"}
	cfg.Agent.ProviderAPIKeyEnv = ""
	cfg.Agent.APIBearerTokenEnv = "KGF_TEST_AGENT_TOKEN_BYOK"
	t.Setenv(cfg.Agent.APIBearerTokenEnv, "01234567890123456789012345678901")
	app := &App{Config: cfg, Analysis: &analysis.Service{}, SQLite: store}
	if err := app.initAgent(); err != nil {
		t.Fatalf("BYOK-only Agent initialization: %v", err)
	}
	if app.Agent == nil {
		t.Fatal("Agent did not initialize with request-scoped Provider credentials")
	}
}

func TestInitAgentLocalDemoDoesNotRequirePlatformOrServerProviderCredentials(t *testing.T) {
	store, err := sqlite.Open(context.Background(), sqlite.Options{Path: filepath.Join(t.TempDir(), "agent-local-demo.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg := config.Default()
	cfg.Agent.Enabled = true
	cfg.Agent.LocalDemoMode = true
	cfg.Agent.ProviderURL = "https://api.deepseek.com"
	cfg.Agent.ProviderModel = "deepseek-flash"
	cfg.Agent.ProviderAllowedDomains = []string{"api.deepseek.com"}
	cfg.Agent.ProviderAPIKeyEnv = ""
	cfg.Agent.APIBearerTokenEnv = ""
	app := &App{Config: cfg, Analysis: &analysis.Service{}, SQLite: store}
	if err := app.initAgent(); err != nil {
		t.Fatalf("loopback demo Agent initialization: %v", err)
	}
	if app.Agent == nil || app.AgentBearerToken != "" {
		t.Fatal("local demo Agent should initialize without storing a server or platform token")
	}
}

func TestInitAgentLocalDemoRejectsNonLoopbackServerBind(t *testing.T) {
	cfg := config.Default()
	cfg.Agent.Enabled = true
	cfg.Agent.LocalDemoMode = true
	cfg.Agent.ProviderURL = "https://api.deepseek.com"
	cfg.Agent.ProviderModel = "deepseek-flash"
	cfg.Agent.ProviderAllowedDomains = []string{"api.deepseek.com"}
	cfg.Agent.ProviderAPIKeyEnv = ""
	cfg.Agent.APIBearerTokenEnv = ""
	cfg.Server.Host = "0.0.0.0"
	app := &App{Config: cfg}
	err := app.initAgent()
	if err == nil || agentInitDiagnostic(err).Code != "AGENT_LOCAL_DEMO_REQUIRES_LOOPBACK" {
		t.Fatalf("non-loopback bind must reject local Agent mode with a fixed diagnosis, got %v", err)
	}
}

func TestInitAgentDiagnosticsDoNotContainSecrets(t *testing.T) {
	store, err := sqlite.Open(context.Background(), sqlite.Options{Path: filepath.Join(t.TempDir(), "agent.db")})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer store.Close()
	cfg := config.Default()
	cfg.Agent.Enabled = true
	cfg.Agent.ProviderURL = "https://mock.example.test"
	cfg.Agent.ProviderModel = "mock-model"
	cfg.Agent.ProviderAllowedDomains = []string{"mock.example.test"}
	cfg.Agent.InputCostPerMillionMicros = 1
	cfg.Agent.OutputCostPerMillionMicros = 1
	cfg.Agent.ProviderAPIKeyEnv = "KGF_TEST_PROVIDER_KEY_MISSING"
	cfg.Agent.APIBearerTokenEnv = "KGF_TEST_AGENT_TOKEN_MISSING"
	app := &App{Config: cfg, Analysis: &analysis.Service{}, SQLite: store}
	err = app.initAgent()
	if err == nil {
		t.Fatal("missing credentials must fail")
	}
	d := agentInitDiagnostic(err)
	if d.Code != "AGENT_CREDENTIAL_MISSING" {
		t.Fatalf("diagnostic code = %q, want AGENT_CREDENTIAL_MISSING", d.Code)
	}
	if got := d.Code + " " + d.Reason; got == "" || strings.Contains(got, "provider-secret-value") {
		t.Fatalf("diagnostic contains secret material: %q", got)
	}
}
