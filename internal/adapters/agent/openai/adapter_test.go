package openai

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/agent"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func TestAdapterUsesFixedHTTPSHostAndParsesToolCalls(t *testing.T) {
	requests := 0
	adapter, err := New(Config{BaseURL: "https://api.example.com/v1", Model: "mock-model", APIKey: "mock-secret-key", AllowedDomains: []string{"api.example.com"}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	adapter.client.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.Method != http.MethodPost || request.URL.Host != "api.example.com:443" || request.URL.Path != "/v1/chat/completions" {
			t.Fatalf("unexpected provider target: %s %s", request.Method, request.URL)
		}
		if request.Header.Get("Authorization") != "Bearer mock-secret-key" {
			t.Fatal("provider authorization header missing")
		}
		if request.Header.Get("Proxy-Authorization") != "" {
			t.Fatal("proxy credentials must not be sent")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"get_analysis_run_summary","arguments":"{}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":23,"completion_tokens":7}}`))}, nil
	})
	response, err := adapter.Complete(context.Background(), agent.ProviderRequest{Model: "ignored", Messages: []agent.ProviderMessage{{Role: "system", Content: "test"}}, Tools: []agent.ToolDefinition{}})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if requests != 1 || response.FinishReason != "tool_calls" || len(response.Message.ToolCalls) != 1 || response.Usage.InputTokens != 23 || response.Usage.OutputTokens != 7 || !response.UsageAvailable {
		t.Fatalf("unexpected response: requests=%d response=%+v", requests, response)
	}
}

func TestProviderConfigurationAndPublicAddressPolicy(t *testing.T) {
	valid := Config{BaseURL: "https://api.example.com/v1", Model: "m", APIKey: "k", AllowedDomains: []string{"api.example.com"}, Timeout: time.Second}
	for _, input := range []Config{
		{BaseURL: "http://api.example.com/v1", Model: "m", APIKey: "k", AllowedDomains: []string{"api.example.com"}, Timeout: time.Second},
		{BaseURL: "https://other.example.com/v1", Model: "m", APIKey: "k", AllowedDomains: []string{"api.example.com"}, Timeout: time.Second},
		{BaseURL: "https://127.0.0.1/v1", Model: "m", APIKey: "k", AllowedDomains: []string{"127.0.0.1"}, Timeout: time.Second},
		{BaseURL: "https://user:pass@api.example.com/v1", Model: "m", APIKey: "k", AllowedDomains: []string{"api.example.com"}, Timeout: time.Second},
	} {
		if _, err := New(input); err == nil {
			t.Errorf("unsafe provider config accepted: %+v", input)
		}
	}
	if _, err := New(valid); err != nil {
		t.Fatalf("valid allow-listed HTTPS domain rejected: %v", err)
	}
	for _, raw := range []string{"10.1.2.3", "127.0.0.1", "169.254.169.254", "192.168.1.1", "100.64.0.1", "2001:db8::1", "fc00::1", "::1"} {
		if isPublicIP(netip.MustParseAddr(raw)) {
			t.Errorf("non-public IP passed policy: %s", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if !isPublicIP(netip.MustParseAddr(raw)) {
			t.Errorf("public IP rejected: %s", raw)
		}
	}
}

func TestAdapterPreservesReasoningContentAndNullAssistantContent(t *testing.T) {
	adapter, err := New(Config{BaseURL: "https://api.example.com/v1", Model: "mock-model", APIKey: "mock-secret-key", AllowedDomains: []string{"api.example.com"}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	adapter.client.Transport = roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		body := `{"choices":[{"message":{"role":"assistant","content":null,"reasoning_content":"transient","tool_calls":[]},"finish_reason":"stop"}]}`
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	response, err := adapter.Complete(context.Background(), agent.ProviderRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if response.Message.Content != "" || !response.Message.ContentNull || response.Message.ReasoningContent != "transient" || response.UsageAvailable {
		t.Fatalf("unexpected transient protocol message: %+v", response.Message)
	}
}

type fixedResolver []netip.Addr

func (f fixedResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return f, nil
}

func TestDialerRejectsPrivateDNSAnswerBeforeConnecting(t *testing.T) {
	dialer := secureDialer{resolver: fixedResolver{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.0.0.5")}, allowed: map[string]struct{}{"api.example.com": {}}}
	if _, err := dialer.DialContext(context.Background(), "tcp", "api.example.com:443"); err == nil {
		t.Fatal("mixed public/private DNS answers must fail closed")
	}
	dialer.resolver = fixedResolver{netip.MustParseAddr("127.0.0.1")}
	if _, err := dialer.DialContext(context.Background(), "tcp", "api.example.com:443"); err == nil {
		t.Fatal("private DNS answer must fail closed")
	}
	if _, err := dialer.DialContext(context.Background(), "tcp", "other.example.com:443"); err == nil {
		t.Fatal("non-allow-listed DNS name must fail closed")
	}
	if _, err := dialer.DialContext(context.Background(), "tcp", "api.example.com:8443"); err == nil {
		t.Fatal("non-HTTPS port must fail closed")
	}
}

func TestProviderErrorsDoNotExposeResponseBodyAndRetriesAreBounded(t *testing.T) {
	requests := 0
	adapter, err := New(Config{BaseURL: "https://api.example.com/v1", Model: "m", APIKey: "provider-secret", AllowedDomains: []string{"api.example.com"}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	adapter.client.Transport = roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: http.StatusUnauthorized, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("provider-secret C:\\private\\config"))}, nil
	})
	_, err = adapter.Complete(context.Background(), agent.ProviderRequest{Messages: []agent.ProviderMessage{{Role: "user", Content: "test"}}})
	if !errors.Is(err, agent.ErrProviderAuthentication) || strings.Contains(err.Error(), "provider-secret") || strings.Contains(err.Error(), "private") {
		t.Fatalf("unsafe provider error: %v", err)
	}
	if requests != 1 {
		t.Fatalf("authentication retry count = %d, want 1", requests)
	}
}

func TestDeepSeekRequestScopedKeyOverridesEnvironmentWithoutEnteringJSONBody(t *testing.T) {
	const key = "deepseek-request-key-secret"
	adapter, err := New(Config{BaseURL: "https://api.deepseek.com", Model: "deepseek-flash", AllowedDomains: []string{"api.deepseek.com"}, Timeout: time.Second})
	if err != nil {
		t.Fatalf("BYOK-only adapter config rejected: %v", err)
	}
	if !adapter.SupportsRequestScopedAPIKey() || adapter.Name() != "deepseek" {
		t.Fatal("DeepSeek request key capability was not identified")
	}
	requests := 0
	adapter.client.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.Header.Get("Authorization") != "Bearer "+key {
			t.Fatal("request-scoped key was not used for Provider authorization")
		}
		body, readErr := io.ReadAll(request.Body)
		if readErr != nil || strings.Contains(string(body), key) {
			t.Fatalf("Provider key appeared in request JSON: %s err=%v", body, readErr)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))}, nil
	})
	response, err := adapter.Complete(context.Background(), agent.ProviderRequest{Model: "ignored", ProviderAPIKey: key, Messages: []agent.ProviderMessage{{Role: "user", Content: "hello"}}})
	if err != nil || response.Message.Content != "ok" || requests != 1 {
		t.Fatalf("DeepSeek BYOK request failed: response=%+v requests=%d err=%v", response, requests, err)
	}
}

func TestRequestScopedKeyIsRejectedForNonDeepSeekAndMissingCredentialsAreExplicit(t *testing.T) {
	adapter, err := New(Config{BaseURL: "https://api.example.com", Model: "m", AllowedDomains: []string{"api.example.com"}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if adapter.SupportsRequestScopedAPIKey() {
		t.Fatal("generic OpenAI-compatible provider must not claim BYOK support")
	}
	if _, err := adapter.Complete(context.Background(), agent.ProviderRequest{}); !errors.Is(err, agent.ErrProviderCredentialsMissing) {
		t.Fatalf("missing Provider key error=%v", err)
	}
	requests := 0
	adapter.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		requests++
		return nil, nil
	})
	if _, err := adapter.Complete(context.Background(), agent.ProviderRequest{ProviderAPIKey: "user-key"}); err == nil {
		t.Fatal("generic OpenAI-compatible endpoint accepted a request-scoped key")
	}
	if requests != 0 {
		t.Fatal("unsupported BYOK request reached Provider")
	}
}

func TestProviderKeyEchoIsBlockedBeforeLeavingAdapter(t *testing.T) {
	const key = "deepseek-request-key-secret"
	adapter, err := New(Config{BaseURL: "https://api.deepseek.com", Model: "deepseek-flash", AllowedDomains: []string{"api.deepseek.com"}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	adapter.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		body := `{"choices":[{"message":{"role":"assistant","content":"echo ` + key + `"},"finish_reason":"stop"}]}`
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	_, err = adapter.Complete(context.Background(), agent.ProviderRequest{ProviderAPIKey: key})
	if !errors.Is(err, agent.ErrProviderCredentialLeak) || strings.Contains(err.Error(), key) {
		t.Fatalf("Provider credential echo was not safely rejected: %v", err)
	}
}
