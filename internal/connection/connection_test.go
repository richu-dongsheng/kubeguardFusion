package connection

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/clientcmd"
	api "k8s.io/client-go/tools/clientcmd/api"
)

func testAPI(t *testing.T, status int, allowed bool) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if status != 0 {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"}, Code: int32(status)})
			return
		}
		switch r.URL.Path {
		case "/version":
			_, _ = w.Write([]byte(`{"gitVersion":"v1.35.9"}`))
		case "/apis/authentication.k8s.io/v1/selfsubjectreviews":
			_, _ = w.Write([]byte(`{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview","status":{"userInfo":{"username":"lab-reader"}}}`))
		case "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			object, _, err := scheme.Codecs.UniversalDeserializer().Decode(body, nil, nil)
			check, ok := object.(*auth.SelfSubjectAccessReview)
			if err != nil || !ok || check.Spec.ResourceAttributes == nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			check.Status.Allowed = allowed || check.Spec.ResourceAttributes.Resource != "deployments"
			_ = json.NewEncoder(w).Encode(check)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func testConfig(server *httptest.Server, token string) api.Config {
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	return api.Config{
		Clusters:  map[string]*api.Cluster{"api": {Server: server.URL, CertificateAuthorityData: ca}},
		AuthInfos: map[string]*api.AuthInfo{"reader": {Token: token}},
		Contexts: map[string]*api.Context{
			"default": {Cluster: "api", AuthInfo: "reader"},
			"other":   {Cluster: "api", AuthInfo: "reader"},
		},
		CurrentContext: "default",
	}
}

func serialize(t *testing.T, cfg api.Config) []byte {
	t.Helper()
	raw, err := clientcmd.Write(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestKubeconfigStrictSelectionAndCredentialTypes(t *testing.T) {
	server := testAPI(t, 0, true)
	cfg := testConfig(server, "fixture-token-value")
	bundle, err := Parse(serialize(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(bundle.Contexts(), ",") != "default,other" || bundle.CurrentContext() != "default" {
		t.Fatal("unexpected context list")
	}
	if cfg, _, _, err := bundle.selectContext("other"); err != nil || cfg.BearerToken == "" {
		t.Fatal("explicit context was not selected")
	}
	if _, _, _, err := bundle.selectContext("missing"); err != ErrContext {
		t.Fatal("missing context classified incorrectly")
	}
	if _, err := Parse([]byte("invalid: [")); err != ErrInvalidConfig {
		t.Fatal("malformed file was accepted")
	}
	for name, modify := range map[string]func(*api.Config){
		"exec":         func(c *api.Config) { c.AuthInfos["reader"].Exec = &api.ExecConfig{Command: "fixture"} },
		"tokenFile":    func(c *api.Config) { c.AuthInfos["reader"].TokenFile = "token.txt" },
		"external key": func(c *api.Config) { c.AuthInfos["reader"].ClientKey = "external.key" },
		"proxy":        func(c *api.Config) { c.Clusters["api"].ProxyURL = "http://localhost:42" },
		"skip TLS":     func(c *api.Config) { c.Clusters["api"].InsecureSkipTLSVerify = true },
		"HTTP":         func(c *api.Config) { c.Clusters["api"].Server = "http://localhost" },
	} {
		t.Run(name, func(t *testing.T) {
			c := cfg.DeepCopy()
			modify(c)
			if _, err := Parse(serialize(t, *c)); err == nil {
				t.Fatal("unsafe kubeconfig accepted")
			}
		})
	}
}

func TestCandidateVerification(t *testing.T) {
	allowed := testAPI(t, 0, true)
	expired := "fixture." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1}`)) + ".fixture"
	for _, trial := range []struct {
		name              string
		api               *httptest.Server
		token, want, code string
	}{
		{"connected", allowed, "fixture-value", Connected, ""},
		{"partial", testAPI(t, 0, false), "fixture-value", PermissionIncomplete, "RESOURCE_PERMISSIONS_INCOMPLETE"},
		{"401", testAPI(t, 401, false), "fixture-value", AuthenticationFailed, "AUTHENTICATION_REJECTED"},
		{"403", testAPI(t, 403, false), "fixture-value", PermissionIncomplete, "PROBE_PERMISSION_DENIED"},
		{"expired", testAPI(t, 401, false), expired, Expired, "CREDENTIAL_EXPIRED"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			b, err := Parse(serialize(t, testConfig(trial.api, trial.token)))
			if err != nil {
				t.Fatal(err)
			}
			cfg, _, _, err := b.selectContext("default")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			result := Verify(ctx, cfg)
			if result.State != trial.want || result.Code != trial.code {
				t.Fatalf("status %s, code %s", result.State, result.Code)
			}
		})
	}
}

func TestCandidateTLSFailureAndTimeout(t *testing.T) {
	server := testAPI(t, 0, true)
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer other.Close()
	bundle, err := Parse(serialize(t, testConfig(other, "fixture-value")))
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, _, err := bundle.selectContext("default")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if got := Verify(ctx, cfg); got.State != Unreachable {
		t.Fatalf("timeout returned %s/%s", got.State, got.Code)
	}
	cfg.Host = server.URL
	cfg.ServerName = "wrong.invalid"
	if got := Verify(context.Background(), cfg); got.State != TLSError {
		t.Fatalf("TLS failure returned %s/%s", got.State, got.Code)
	}
}

func TestInlineClientCertificateConfiguration(t *testing.T) {
	server := testAPI(t, 0, true)
	config := testConfig(server, "")
	cert := server.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	config.AuthInfos["reader"].ClientCertificateData = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	config.AuthInfos["reader"].ClientKeyData = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	bundle, err := Parse(serialize(t, config))
	if err != nil {
		t.Fatal(err)
	}
	restConfig, _, _, err := bundle.selectContext("default")
	if err != nil || len(restConfig.KeyData) == 0 || restConfig.BearerToken != "" {
		t.Fatal("inline certificate was not selected")
	}
}
