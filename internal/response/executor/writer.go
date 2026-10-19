package executor

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const ReviewLabelKey = "security.kubeguard-fusion.io/reviewed"

type DeploymentWriter interface {
	ClusterIdentity() string
	Get(ctx context.Context, namespace, name string) (*appsv1.Deployment, error)
	AddReviewLabel(ctx context.Context, namespace, name, uid, resourceVersion string) (*appsv1.Deployment, error)
	RestoreReviewLabel(ctx context.Context, namespace, name, uid, resourceVersion string, present bool, value string) (*appsv1.Deployment, error)
	VerifyReviewLabel(ctx context.Context, namespace, name, uid string) (*appsv1.Deployment, error)
}

type Options struct {
	KubeconfigPath  string
	Context         string
	ClusterIdentity string
	ClusterServer   string
	Timeout         time.Duration
}

type Writer struct {
	client  kubernetes.Interface
	cluster string
	server  string
	timeout time.Duration
}

func New(opts Options) (*Writer, error) {
	if strings.TrimSpace(opts.KubeconfigPath) == "" || strings.TrimSpace(opts.ClusterIdentity) == "" || !validClusterServer(opts.ClusterServer) {
		return nil, errors.New("write plane requires kubeconfig, cluster identity and cluster server")
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = opts.KubeconfigPath
	overrides := &clientcmd.ConfigOverrides{CurrentContext: opts.Context}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides).ClientConfig()
	if err != nil {
		return nil, errors.New("write plane kubeconfig is unavailable")
	}
	if canonicalServer(cfg.Host) != canonicalServer(opts.ClusterServer) {
		return nil, errors.New("write plane kubeconfig targets an unapproved cluster server")
	}
	client, err := kubernetes.NewForConfig(applyTimeout(cfg, opts.Timeout))
	if err != nil {
		return nil, errors.New("write plane client is unavailable")
	}
	return newWriter(client, opts.ClusterIdentity, canonicalServer(cfg.Host), opts.Timeout), nil
}

func NewWithClientset(client kubernetes.Interface, cluster string, timeout time.Duration) (*Writer, error) {
	if client == nil || strings.TrimSpace(cluster) == "" {
		return nil, errors.New("write plane client and cluster identity are required")
	}
	return newWriter(client, cluster, "", timeout), nil
}
func newWriter(c kubernetes.Interface, cluster, server string, timeout time.Duration) *Writer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Writer{client: c, cluster: cluster, server: server, timeout: timeout}
}

func canonicalServer(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	return strings.TrimRight(u.String(), "/")
}

func validClusterServer(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Path == "" || u.Path == "/")
}

// ClusterIdentity is the administrator-bound identity supplied when this
// independent Write Plane was constructed. It is intentionally separate from
// the read-plane client and is checked again by the typed executor.
func (w *Writer) ClusterIdentity() string {
	if w == nil {
		return ""
	}
	return w.cluster
}
func applyTimeout(cfg *rest.Config, d time.Duration) *rest.Config {
	if d <= 0 {
		d = 10 * time.Second
	}
	cfg.Timeout = d
	return cfg
}

func (w *Writer) Get(ctx context.Context, namespace, name string) (*appsv1.Deployment, error) {
	if w == nil || w.client == nil {
		return nil, errors.New("write plane is disabled")
	}
	c, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()
	d, err := w.client.AppsV1().Deployments(namespace).Get(c, name, metav1.GetOptions{})
	if err != nil {
		return nil, sanitize(err)
	}
	return d, nil
}
func (w *Writer) AddReviewLabel(ctx context.Context, namespace, name, uid, rv string) (*appsv1.Deployment, error) {
	return w.patchLabel(ctx, namespace, name, uid, rv, true, ReviewLabelKey, "true")
}
func (w *Writer) RestoreReviewLabel(ctx context.Context, namespace, name, uid, rv string, present bool, value string) (*appsv1.Deployment, error) {
	return w.patchLabel(ctx, namespace, name, uid, rv, present, ReviewLabelKey, value)
}
func (w *Writer) patchLabel(ctx context.Context, namespace, name, uid, rv string, present bool, key, value string) (*appsv1.Deployment, error) {
	d, err := w.Get(ctx, namespace, name)
	if err != nil {
		return nil, err
	}
	if string(d.UID) != uid || d.ResourceVersion != rv {
		return nil, errors.New("write plane target precondition changed")
	}
	var patch []byte
	if present {
		patch = []byte(fmt.Sprintf(`{"metadata":{"resourceVersion":%q,"labels":{"%s":"%s"}}}`, rv, key, value))
	} else {
		patch = []byte(fmt.Sprintf(`{"metadata":{"resourceVersion":%q,"labels":{"%s":null}}}`, rv, key))
	}
	c, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()
	out, err := w.client.AppsV1().Deployments(namespace).Patch(c, name, types.MergePatchType, patch, metav1.PatchOptions{})
	if err != nil {
		return nil, sanitize(err)
	}
	return out, nil
}
func (w *Writer) VerifyReviewLabel(ctx context.Context, namespace, name, uid string) (*appsv1.Deployment, error) {
	d, err := w.Get(ctx, namespace, name)
	if err != nil {
		return nil, err
	}
	if string(d.UID) != uid || d.Labels[ReviewLabelKey] != "true" {
		return nil, errors.New("write plane verification failed")
	}
	return d, nil
}
func sanitize(err error) error {
	if apierrors.IsUnauthorized(err) {
		return errors.New("write plane unauthorized")
	}
	if apierrors.IsForbidden(err) {
		return errors.New("write plane forbidden")
	}
	if apierrors.IsConflict(err) {
		return errors.New("write plane conflict")
	}
	return errors.New("write plane operation failed")
}

var _ DeploymentWriter = (*Writer)(nil)
