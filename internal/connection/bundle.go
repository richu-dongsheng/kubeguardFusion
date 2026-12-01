// Package connection manages local, single-active-cluster connection profiles.
package connection

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	api "k8s.io/client-go/tools/clientcmd/api"
	v1 "k8s.io/client-go/tools/clientcmd/api/v1"
	"sigs.k8s.io/yaml"
)

const MaxKubeconfig = 256 << 10

var safeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/@+ -]{0,127}$`)
var ErrInvalidConfig = errors.New("KUBECONFIG_INVALID")
var ErrUnsafeConfig = errors.New("KUBECONFIG_UNSUPPORTED")
var ErrContext = errors.New("CONTEXT_NOT_FOUND")

type Bundle struct {
	raw *api.Config
}

func Parse(raw []byte) (*Bundle, error) {
	if len(raw) == 0 || len(raw) > MaxKubeconfig {
		return nil, ErrInvalidConfig
	}
	var schema v1.Config
	if yaml.UnmarshalStrict(raw, &schema) != nil || schema.Kind != "Config" || schema.APIVersion != "v1" {
		return nil, ErrInvalidConfig
	}
	// clientcmd converts the named lists to maps. Reject duplicate identities
	// before conversion so the selected context is always unambiguous.
	names := make(map[string]bool)
	for _, c := range schema.Contexts {
		if !safeName.MatchString(c.Name) || names[c.Name] {
			return nil, ErrInvalidConfig
		}
		names[c.Name] = true
	}
	clear(names)
	for _, c := range schema.Clusters {
		if !safeName.MatchString(c.Name) || names[c.Name] {
			return nil, ErrInvalidConfig
		}
		names[c.Name] = true
	}
	clear(names)
	for _, u := range schema.AuthInfos {
		if !safeName.MatchString(u.Name) || names[u.Name] {
			return nil, ErrInvalidConfig
		}
		names[u.Name] = true
	}
	cfg, err := clientcmd.Load(raw)
	if err != nil || len(cfg.Contexts) == 0 || len(cfg.Contexts) > 32 {
		return nil, ErrInvalidConfig
	}
	for _, context := range cfg.Contexts {
		if context == nil || cfg.Clusters[context.Cluster] == nil || cfg.AuthInfos[context.AuthInfo] == nil {
			return nil, ErrContext
		}
	}
	for _, c := range cfg.Clusters {
		if !validCluster(c) {
			return nil, ErrUnsafeConfig
		}
	}
	for _, u := range cfg.AuthInfos {
		if !validAuth(u) {
			return nil, ErrUnsafeConfig
		}
	}
	// Metadata travels back to the operator. Reject fields that embed a
	// credential supplied anywhere in the same kubeconfig.
	for name := range cfg.Contexts {
		if containsCredential(name, cfg) {
			return nil, ErrUnsafeConfig
		}
	}
	for _, c := range cfg.Clusters {
		if containsCredential(c.Server, cfg) {
			return nil, ErrUnsafeConfig
		}
	}
	if cfg.CurrentContext != "" && cfg.Contexts[cfg.CurrentContext] == nil {
		return nil, ErrContext
	}
	return &Bundle{raw: cfg}, nil
}

func containsCredential(value string, cfg *api.Config) bool {
	for _, u := range cfg.AuthInfos {
		if u.Token != "" && strings.Contains(value, u.Token) {
			return true
		}
	}
	return false
}

func validCluster(c *api.Cluster) bool {
	if c == nil || c.InsecureSkipTLSVerify || c.CertificateAuthority != "" || c.ProxyURL != "" || c.TLSServerName != "" {
		return false
	}
	u, err := url.Parse(c.Server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return false
	}
	return x509.NewCertPool().AppendCertsFromPEM(c.CertificateAuthorityData)
}

func validAuth(u *api.AuthInfo) bool {
	if u == nil || u.Exec != nil || u.AuthProvider != nil || u.TokenFile != "" ||
		u.ClientCertificate != "" || u.ClientKey != "" || u.Username != "" || u.Password != "" ||
		u.Impersonate != "" || u.ImpersonateUID != "" || len(u.ImpersonateGroups) != 0 || len(u.ImpersonateUserExtra) != 0 {
		return false
	}
	if u.Token != "" {
		return !strings.ContainsFunc(u.Token, unicode.IsSpace) && !strings.ContainsFunc(u.Token, unicode.IsControl) &&
			len(u.ClientCertificateData) == 0 && len(u.ClientKeyData) == 0
	}
	_, err := tls.X509KeyPair(u.ClientCertificateData, u.ClientKeyData)
	return err == nil
}

func (b *Bundle) Contexts() []string {
	return sortedKeys(b.raw.Contexts)
}

func (b *Bundle) CurrentContext() string { return b.raw.CurrentContext }

func (b *Bundle) selectContext(name string) (*rest.Config, string, string, error) {
	c := b.raw.Contexts[name]
	if c == nil {
		return nil, "", "", ErrContext
	}
	server := b.raw.Clusters[c.Cluster]
	cfg, err := clientcmd.NewNonInteractiveClientConfig(*b.raw, name, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	if err != nil {
		return nil, "", "", ErrInvalidConfig
	}
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	cfg.Timeout, cfg.QPS, cfg.Burst = 8*time.Second, 5, 10
	cfg.WarningHandler = rest.NoWarnings{}
	digest := sha256.New()
	remainder := server.CertificateAuthorityData
	for {
		var block *pem.Block
		block, remainder = pem.Decode(remainder)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			_, _ = digest.Write(block.Bytes)
		}
	}
	return cfg, strings.TrimSuffix(server.Server, "/"), hex.EncodeToString(digest.Sum(nil)), nil
}

func HTTPClient(cfg *rest.Config) (*http.Client, error) {
	client, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client, nil
}
