package connection

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	authentication "k8s.io/api/authentication/v1"
	authorization "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

const (
	Connected            = "CONNECTED"
	AuthenticationFailed = "AUTHENTICATION_FAILED"
	PermissionIncomplete = "PERMISSION_INCOMPLETE"
	Expired              = "EXPIRED"
	Unreachable          = "UNREACHABLE"
	TLSError             = "TLS_ERROR"
	Unknown              = "UNKNOWN"
)

type Permission struct {
	Group    string `json:"group"`
	Resource string `json:"resource"`
	Verb     string `json:"verb"`
	State    string `json:"state"`
	Required bool   `json:"required"`
}

type Result struct {
	State          string       `json:"state"`
	Authentication string       `json:"authentication"`
	Code           string       `json:"code,omitempty"`
	ServerVersion  string       `json:"server_version,omitempty"`
	CheckedAt      time.Time    `json:"checked_at"`
	Permissions    []Permission `json:"permissions"`
}

type resourceSpec struct {
	group, name string
	get, list   bool
}

// Required operations follow the existing Doctor and Reader coverage. WATCH
// and the optional Cilium CRDs are shown independently of core availability.
var resources = []resourceSpec{
	{"", "namespaces", true, true}, {"", "pods", false, true},
	{"apps", "deployments", true, true}, {"apps", "replicasets", false, true},
	{"", "serviceaccounts", false, true}, {"", "services", false, true},
	{"discovery.k8s.io", "endpointslices", false, true},
	{"networking.k8s.io", "networkpolicies", false, true},
	{"rbac.authorization.k8s.io", "roles", false, true},
	{"rbac.authorization.k8s.io", "rolebindings", false, true},
	{"rbac.authorization.k8s.io", "clusterroles", false, true},
	{"rbac.authorization.k8s.io", "clusterrolebindings", false, true},
	{"cilium.io", "ciliumnetworkpolicies", false, false},
	{"cilium.io", "ciliumclusterwidenetworkpolicies", false, false},
}

func Verify(ctx context.Context, cfg *rest.Config) Result {
	result := Result{State: Unknown, Authentication: Unknown, CheckedAt: time.Now().UTC()}
	client, err := HTTPClient(cfg)
	if err != nil {
		result.Code = ErrInvalidConfig.Error()
		return result
	}
	defer client.CloseIdleConnections()
	set, err := kubernetes.NewForConfigAndClient(cfg, client)
	if err != nil {
		result.Code = ErrInvalidConfig.Error()
		return result
	}
	// Use a real context-bound /version request. The client-go Discovery method
	// exposed to the current Reader does not accept a context.
	var version struct{ GitVersion string }
	body, err := set.Discovery().RESTClient().Get().AbsPath("/version").Do(ctx).Raw()
	if err != nil {
		setProbeFailure(&result, cfg, err)
		return result
	}
	if json.Unmarshal(body, &version) != nil || !safeName.MatchString(version.GitVersion) {
		result.Code = "API_VERSION_INVALID"
		return result
	}
	if cfg.BearerToken == "" || !strings.Contains(version.GitVersion, cfg.BearerToken) {
		result.ServerVersion = version.GitVersion
	}
	identity, err := set.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authentication.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		setProbeFailure(&result, cfg, err)
		return result
	}
	if identity.Status.UserInfo.Username == "" || identity.Status.UserInfo.Username == "system:anonymous" {
		result.Authentication, result.Code = "REJECTED", "IDENTITY_UNVERIFIED"
		return result
	}
	result.Authentication = "AUTHENTICATED"
	for _, spec := range resources {
		for _, verb := range []string{"get", "list", "watch"} {
			required := (verb == "get" && spec.get) || (verb == "list" && spec.list)
			result.Permissions = append(result.Permissions, Permission{
				Group: spec.group, Resource: spec.name, Verb: verb, Required: required, State: Unknown,
			})
		}
	}
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			for index := range jobs {
				p := &result.Permissions[index]
				check, err := set.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorization.SelfSubjectAccessReview{
					Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorization.ResourceAttributes{
						Group: p.Group, Resource: p.Resource, Verb: p.Verb,
					}},
				}, metav1.CreateOptions{})
				switch {
				case apierrors.IsUnauthorized(err):
					p.State = "UNAUTHENTICATED"
				case err != nil || check.Status.EvaluationError != "":
					p.State = Unknown
				case check.Status.Allowed:
					p.State = "ALLOWED"
				default:
					p.State = "DENIED"
				}
			}
		})
	}
	for i := range result.Permissions {
		jobs <- i
	}
	close(jobs)
	workers.Wait()
	for _, p := range result.Permissions {
		if p.State == "UNAUTHENTICATED" {
			rejected(&result, cfg)
			return result
		}
	}
	for _, p := range result.Permissions {
		if p.Required && p.State != "ALLOWED" {
			result.State, result.Code = PermissionIncomplete, "RESOURCE_PERMISSIONS_INCOMPLETE"
			return result
		}
	}
	result.State = Connected
	return result
}

func setProbeFailure(report *Result, cfg *rest.Config, err error) {
	var certificateInvalid x509.CertificateInvalidError
	var unknownAuthority x509.UnknownAuthorityError
	var hostnameError x509.HostnameError
	var verifyError *tls.CertificateVerificationError
	var netError net.Error
	switch {
	case apierrors.IsUnauthorized(err):
		rejected(report, cfg)
	case apierrors.IsForbidden(err):
		report.State, report.Code = PermissionIncomplete, "PROBE_PERMISSION_DENIED"
	case errors.As(err, &verifyError), errors.As(err, &certificateInvalid), errors.As(err, &unknownAuthority), errors.As(err, &hostnameError):
		report.State, report.Code = TLSError, "TLS_VERIFICATION_FAILED"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netError):
		report.State, report.Code = Unreachable, "API_UNREACHABLE"
	default:
		report.Code = "API_PROBE_FAILED"
	}
}

func rejected(report *Result, cfg *rest.Config) {
	report.State = AuthenticationFailed
	report.Authentication, report.Code = "REJECTED", "AUTHENTICATION_REJECTED"
	// The JWT hint is unverified. It only classifies a rejection and can
	// never grant access or establish identity.
	fields := strings.Split(cfg.BearerToken, ".")
	if len(fields) == 3 {
		var claim struct{ Exp int64 }
		body, err := base64.RawURLEncoding.DecodeString(fields[1])
		if err == nil && json.Unmarshal(body, &claim) == nil && claim.Exp > 0 && claim.Exp <= time.Now().Unix() {
			report.State, report.Authentication, report.Code = Expired, Expired, "CREDENTIAL_EXPIRED"
		}
	}
}

func (r *Registry) Validate(ctx context.Context, selection Selection) (Profile, error) {
	profile, err := r.load(selection)
	if err != nil {
		return Profile{}, err
	}
	cfg, err := r.RESTConfig(profile)
	if err != nil {
		return Profile{}, err
	}
	profile.Validation = Verify(ctx, cfg)
	profile.LastValidatedAt = profile.Validation.CheckedAt
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.saveMetadata(profile); err != nil {
		return Profile{}, err
	}
	return profile, nil
}
