// Package openai implements a constrained OpenAI-compatible chat-completions
// adapter. It never logs request or response bodies and only dials configured
// public HTTPS DNS names.
package openai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/agent"
)

const (
	maxRequestBytes  = 1 << 20
	maxResponseBytes = 1 << 20
)

var errProvider = errors.New("agent provider request failed")

type Config struct {
	BaseURL        string
	Model          string
	APIKey         string
	AllowedDomains []string
	Timeout        time.Duration
}

type Adapter struct {
	endpoint *url.URL
	model    string
	apiKey   string
	allowed  map[string]struct{}
	client   *http.Client
}

func New(config Config) (*Adapter, error) {
	endpoint, err := url.Parse(strings.TrimSpace(config.BaseURL))
	if err != nil || endpoint.Scheme != "https" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		endpoint.Hostname() == "" || (endpoint.Port() != "" && endpoint.Port() != "443") || net.ParseIP(endpoint.Hostname()) != nil ||
		!validDNSName(normalizeHost(endpoint.Hostname())) || strings.TrimSpace(config.Model) == "" || len(config.Model) > 128 || strings.ContainsAny(config.Model, "\r\n\x00") ||
		len(config.APIKey) > 8192 || strings.ContainsAny(config.APIKey, "\r\n\x00") || config.Timeout <= 0 {
		return nil, errors.New("agent provider: configuration is invalid")
	}
	host := normalizeHost(endpoint.Hostname())
	allowed := make(map[string]struct{}, len(config.AllowedDomains))
	for _, candidate := range config.AllowedDomains {
		candidate = normalizeHost(candidate)
		if candidate == "" || net.ParseIP(candidate) != nil || !validDNSName(candidate) {
			return nil, errors.New("agent provider: allowed domain list is invalid")
		}
		allowed[candidate] = struct{}{}
	}
	if _, ok := allowed[host]; !ok {
		return nil, errors.New("agent provider: endpoint hostname is not explicitly allowed")
	}
	endpoint.Host = host
	if endpoint.Port() == "" {
		endpoint.Host = net.JoinHostPort(host, "443")
	}
	endpoint.Path = strings.TrimRight(endpoint.Path, "/")
	if !strings.HasSuffix(endpoint.Path, "/chat/completions") {
		endpoint.Path += "/chat/completions"
	}
	if endpoint.Path == "/chat/completions" {
		endpoint.Path = "/chat/completions"
	}

	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           secureDialer{resolver: net.DefaultResolver, allowed: allowed}.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: config.Timeout,
		ExpectContinueTimeout: time.Second,
	}
	return &Adapter{
		endpoint: endpoint, model: strings.TrimSpace(config.Model), apiKey: config.APIKey, allowed: allowed,
		client: &http.Client{Transport: transport, Timeout: config.Timeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func (a *Adapter) Name() string {
	if a == nil || a.endpoint == nil {
		return "openai-compatible"
	}
	if a.SupportsRequestScopedAPIKey() {
		return "deepseek"
	}
	sum := sha256.Sum256([]byte(a.endpoint.String()))
	return "openai-compatible:" + hex.EncodeToString(sum[:8])
}
func (a *Adapter) Model() string { return a.model }

func (a *Adapter) SupportsRequestScopedAPIKey() bool {
	return a != nil && a.endpoint != nil && normalizeHost(a.endpoint.Hostname()) == "api.deepseek.com"
}

func (a *Adapter) Complete(ctx context.Context, request agent.ProviderRequest) (agent.ProviderResponse, error) {
	if a == nil || a.client == nil || a.endpoint == nil {
		return agent.ProviderResponse{}, errProvider
	}
	key := request.ProviderAPIKey
	if strings.TrimSpace(key) != "" && !a.SupportsRequestScopedAPIKey() {
		return agent.ProviderResponse{}, errProvider
	}
	if strings.TrimSpace(key) == "" {
		key = a.apiKey
	}
	if strings.TrimSpace(key) == "" {
		return agent.ProviderResponse{}, agent.ErrProviderCredentialsMissing
	}
	if len(key) > 8192 || strings.ContainsAny(key, "\r\n\x00") {
		return agent.ProviderResponse{}, agent.ErrProviderCredentialsMissing
	}
	request.Model = a.model
	body, err := json.Marshal(request)
	if err != nil || len(body) > maxRequestBytes {
		return agent.ProviderResponse{}, errProvider
	}
	var response agent.ProviderResponse
	for attempt := 0; attempt < 2; attempt++ {
		response, err = a.completeOnce(ctx, body, key)
		if err == nil {
			return response, nil
		}
		if errors.Is(err, agent.ErrProviderAuthentication) || errors.Is(err, agent.ErrProviderCredentialsMissing) || errors.Is(err, agent.ErrProviderCredentialLeak) {
			return agent.ProviderResponse{}, err
		}
		if ctx.Err() != nil || attempt == 1 {
			break
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return agent.ProviderResponse{}, errProvider
		case <-timer.C:
		}
	}
	return agent.ProviderResponse{}, errProvider
}

func (a *Adapter) completeOnce(ctx context.Context, body []byte, key string) (agent.ProviderResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return agent.ProviderResponse{}, errProvider
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := a.client.Do(req)
	if err != nil {
		return agent.ProviderResponse{}, errProvider
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return agent.ProviderResponse{}, agent.ErrProviderAuthentication
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return agent.ProviderResponse{}, errProvider
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return agent.ProviderResponse{}, errProvider
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes {
		return agent.ProviderResponse{}, errProvider
	}
	var envelope struct {
		Choices []struct {
			Message      agent.ProviderMessage `json:"message"`
			FinishReason string                `json:"finish_reason"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens     *int `json:"prompt_tokens"`
			CompletionTokens *int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || len(envelope.Choices) != 1 {
		return agent.ProviderResponse{}, errProvider
	}
	choice := envelope.Choices[0]
	usage := agent.Usage{}
	usageAvailable := envelope.Usage != nil && envelope.Usage.PromptTokens != nil && envelope.Usage.CompletionTokens != nil
	if usageAvailable {
		if *envelope.Usage.PromptTokens < 0 || *envelope.Usage.CompletionTokens < 0 {
			return agent.ProviderResponse{}, errProvider
		}
		usage.InputTokens = *envelope.Usage.PromptTokens
		usage.OutputTokens = *envelope.Usage.CompletionTokens
	}
	parsed := agent.ProviderResponse{
		Message:        choice.Message,
		FinishReason:   choice.FinishReason,
		Usage:          usage,
		UsageAvailable: usageAvailable,
	}
	if providerResponseContainsKey(parsed, key) {
		return agent.ProviderResponse{}, agent.ErrProviderCredentialLeak
	}
	return parsed, nil
}

func providerResponseContainsKey(response agent.ProviderResponse, key string) bool {
	if key == "" {
		return false
	}
	contains := func(value string) bool { return strings.Contains(value, key) }
	message := response.Message
	if contains(message.Content) || contains(message.ReasoningContent) || contains(message.Name) || contains(message.ToolCallID) {
		return true
	}
	for _, call := range message.ToolCalls {
		if contains(call.ID) || contains(call.Function.Name) || contains(call.Function.Arguments) {
			return true
		}
	}
	return false
}

func normalizeHost(value string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}

func validDNSName(host string) bool {
	if len(host) < 3 || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}

type resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type secureDialer struct {
	resolver resolver
	allowed  map[string]struct{}
	dialer   net.Dialer
}

func (d secureDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return nil, errProvider
	}
	host = normalizeHost(host)
	if _, ok := d.allowed[host]; !ok {
		return nil, errProvider
	}
	ips, err := d.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, errProvider
	}
	for _, ip := range ips {
		if !isPublicIP(ip) {
			return nil, errProvider
		}
	}
	var last error
	for _, ip := range ips {
		conn, dialErr := d.dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), strconv.Itoa(443)))
		if dialErr == nil {
			return conn, nil
		}
		last = dialErr
	}
	_ = last // underlying dial errors are intentionally not exposed.
	return nil, errProvider
}

var blockedPrefixes = func() []netip.Prefix {
	values := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23",
		"2001:db8::/32", "2001:20::/28", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		out = append(out, netip.MustParsePrefix(value))
	}
	return out
}()

func isPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
