// Package q2 contains the deterministic Deployment-to-manifest projection.
package q2

import (
	"errors"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"gopkg.in/yaml.v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
)

var (
	ErrNilDeployment       = errors.New("q2 manifest: deployment must not be nil")
	ErrUnsupportedWorkload = errors.New("q2 manifest: only apps/v1 Deployment is supported")
	ErrMissingIdentity     = errors.New("q2 manifest: deployment name and namespace are required")
	ErrInvalidSource       = errors.New("q2 manifest: deployment object is incomplete or does not match its WorkloadRef")
)

// NormalizedManifest is the scanner input plus non-scanner source metadata.
// Source metadata is deliberately not injected into the YAML document.
type NormalizedManifest struct {
	YAML   []byte
	Source SourceMetadata
}

// SourceMetadata links the projection to the existing logical workload and
// exact live object revision; it is internal and never serialized to scanner YAML.
type SourceMetadata struct {
	Ref             domain.WorkloadRef
	UID             string
	Generation      int64
	ResourceVersion string
	// PodSecurity is a minimal, explicit projection used by Q5 amplification
	// rules. It never contains the original PodSpec or unrelated metadata.
	PodSecurity PodSecurityFacts
}

type PodSecurityFacts struct {
	ServiceAccountName           string   `json:"service_account_name"`
	AutomountServiceAccountToken *bool    `json:"automount_service_account_token,omitempty"`
	PrivilegedContainers         []string `json:"privileged_containers"`
}

// DeploymentInput combines the existing WorkloadRef with its live client-go
// object. The ref is validated so this normalizer cannot create a second identity.
type DeploymentInput struct {
	Ref        domain.WorkloadRef
	Deployment *appsv1.Deployment
}

// Normalizer projects only fields consumed by KubeGuard-Lite. It performs no
// defaulting, security decision, mutation, or Kubernetes write operation.
type Normalizer struct{}

func NewManifestNormalizer() Normalizer { return Normalizer{} }

func (Normalizer) Normalize(input DeploymentInput) (NormalizedManifest, error) {
	deployment := input.Deployment
	if deployment == nil {
		return NormalizedManifest{}, ErrNilDeployment
	}
	if (deployment.APIVersion != "" && deployment.APIVersion != "apps/v1") ||
		(deployment.Kind != "" && deployment.Kind != "Deployment") {
		return NormalizedManifest{}, ErrUnsupportedWorkload
	}
	if strings.TrimSpace(deployment.Name) == "" || strings.TrimSpace(deployment.Namespace) == "" {
		return NormalizedManifest{}, ErrMissingIdentity
	}
	if strings.TrimSpace(input.Ref.Cluster) == "" || input.Ref.Kind != "Deployment" ||
		input.Ref.Namespace != deployment.Namespace || input.Ref.Name != deployment.Name ||
		(input.Ref.UID != "" && input.Ref.UID != string(deployment.UID)) ||
		(input.Ref.APIVersion != "" && input.Ref.APIVersion != "apps/v1") ||
		len(deployment.Spec.Template.Spec.Containers) == 0 {
		return NormalizedManifest{}, ErrInvalidSource
	}

	output := deploymentManifest{
		APIVersion: "apps/v1",
		Kind:       "Deployment",
		Metadata:   metadataManifest{Name: deployment.Name, Namespace: deployment.Namespace},
		Spec: deploymentSpecManifest{
			Template: podTemplateManifest{Spec: podSpecManifestFrom(deployment.Spec.Template.Spec)},
		},
	}
	data, err := yaml.Marshal(output)
	if err != nil {
		return NormalizedManifest{}, errors.New("q2 manifest: marshal sanitized deployment")
	}
	return NormalizedManifest{
		YAML: data,
		Source: SourceMetadata{
			Ref:             input.Ref,
			UID:             string(deployment.UID),
			Generation:      deployment.Generation,
			ResourceVersion: deployment.ResourceVersion,
			PodSecurity:     podSecurityFacts(deployment.Spec.Template.Spec),
		},
	}, nil
}

func podSecurityFacts(spec corev1.PodSpec) PodSecurityFacts {
	facts := PodSecurityFacts{
		ServiceAccountName:           spec.ServiceAccountName,
		AutomountServiceAccountToken: cloneBool(spec.AutomountServiceAccountToken),
		PrivilegedContainers:         []string{},
	}
	for _, container := range append(append([]corev1.Container(nil), spec.InitContainers...), spec.Containers...) {
		if container.SecurityContext != nil && container.SecurityContext.Privileged != nil && *container.SecurityContext.Privileged {
			facts.PrivilegedContainers = append(facts.PrivilegedContainers, container.Name)
		}
	}
	return facts
}

func cloneBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

type deploymentManifest struct {
	APIVersion string                 `yaml:"apiVersion"`
	Kind       string                 `yaml:"kind"`
	Metadata   metadataManifest       `yaml:"metadata"`
	Spec       deploymentSpecManifest `yaml:"spec"`
}
type metadataManifest struct {
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace"`
}
type deploymentSpecManifest struct {
	Template podTemplateManifest `yaml:"template"`
}
type podTemplateManifest struct {
	Spec podSpecManifest `yaml:"spec"`
}

type podSpecManifest struct {
	HostNetwork             *bool                       `yaml:"hostNetwork,omitempty"`
	HostPID                 *bool                       `yaml:"hostPID,omitempty"`
	HostIPC                 *bool                       `yaml:"hostIPC,omitempty"`
	AutomountServiceAccount *bool                       `yaml:"automountServiceAccountToken,omitempty"`
	SecurityContext         *podSecurityContextManifest `yaml:"securityContext,omitempty"`
	Volumes                 *[]volumeManifest           `yaml:"volumes,omitempty"`
	Containers              []containerManifest         `yaml:"containers"`
	InitContainers          *[]containerManifest        `yaml:"initContainers,omitempty"`
	OS                      *podOSManifest              `yaml:"os,omitempty"`
}
type podOSManifest struct {
	Name string `yaml:"name"`
}
type podSecurityContextManifest struct {
	RunAsUser    *int64                  `yaml:"runAsUser,omitempty"`
	RunAsNonRoot *bool                   `yaml:"runAsNonRoot,omitempty"`
	Seccomp      *seccompProfileManifest `yaml:"seccompProfile,omitempty"`
}
type seccompProfileManifest struct {
	Type             corev1.SeccompProfileType `yaml:"type"`
	LocalhostProfile *string                   `yaml:"localhostProfile,omitempty"`
}
type volumeManifest struct {
	Name     string            `yaml:"name"`
	HostPath *hostPathManifest `yaml:"hostPath,omitempty"`
}
type hostPathManifest struct {
	Path string               `yaml:"path"`
	Type *corev1.HostPathType `yaml:"type,omitempty"`
}
type containerManifest struct {
	Name            string                     `yaml:"name"`
	Image           string                     `yaml:"image"`
	SecurityContext *containerSecurityManifest `yaml:"securityContext,omitempty"`
	Resources       *resourcesManifest         `yaml:"resources,omitempty"`
}
type containerSecurityManifest struct {
	Privileged               *bool                   `yaml:"privileged,omitempty"`
	AllowPrivilegeEscalation *bool                   `yaml:"allowPrivilegeEscalation,omitempty"`
	ReadOnlyRootFilesystem   *bool                   `yaml:"readOnlyRootFilesystem,omitempty"`
	RunAsUser                *int64                  `yaml:"runAsUser,omitempty"`
	RunAsNonRoot             *bool                   `yaml:"runAsNonRoot,omitempty"`
	Seccomp                  *seccompProfileManifest `yaml:"seccompProfile,omitempty"`
	Capabilities             *capabilitiesManifest   `yaml:"capabilities,omitempty"`
}
type capabilitiesManifest struct {
	Add  *[]corev1.Capability `yaml:"add,omitempty"`
	Drop *[]corev1.Capability `yaml:"drop,omitempty"`
}
type resourcesManifest struct {
	Limits *map[string]string `yaml:"limits,omitempty"`
}

func podSpecManifestFrom(spec corev1.PodSpec) podSpecManifest {
	out := podSpecManifest{
		AutomountServiceAccount: spec.AutomountServiceAccountToken,
		Containers:              containersFrom(spec.Containers),
	}
	// PodSpec host namespace fields are Go bools, not pointers. A client-go
	// object cannot distinguish absent from explicit false. Emit only positive
	// values so the projection does not manufacture explicit negative settings.
	if spec.HostNetwork {
		out.HostNetwork = boolPtr(true)
	}
	if spec.HostPID {
		out.HostPID = boolPtr(true)
	}
	if spec.HostIPC {
		out.HostIPC = boolPtr(true)
	}
	if spec.SecurityContext != nil {
		out.SecurityContext = podSecurityFrom(spec.SecurityContext)
	}
	if spec.Volumes != nil {
		volumes := make([]volumeManifest, 0, len(spec.Volumes))
		for _, volume := range spec.Volumes {
			item := volumeManifest{Name: volume.Name}
			if volume.HostPath != nil {
				item.HostPath = &hostPathManifest{Path: volume.HostPath.Path, Type: volume.HostPath.Type}
			}
			// Keep a minimal entry per source volume so KGL indexes still refer
			// to the original positions without copying unrelated volume data.
			volumes = append(volumes, item)
		}
		out.Volumes = &volumes
	}
	if spec.InitContainers != nil {
		containers := containersFrom(spec.InitContainers)
		out.InitContainers = &containers
	}
	if spec.OS != nil {
		out.OS = &podOSManifest{Name: string(spec.OS.Name)}
	}
	return out
}

func podSecurityFrom(in *corev1.PodSecurityContext) *podSecurityContextManifest {
	return &podSecurityContextManifest{
		RunAsUser: in.RunAsUser, RunAsNonRoot: in.RunAsNonRoot,
		Seccomp: seccompFrom(in.SeccompProfile),
	}
}

func containersFrom(in []corev1.Container) []containerManifest {
	out := make([]containerManifest, 0, len(in))
	for _, container := range in {
		item := containerManifest{
			Name: container.Name, Image: container.Image,
			Resources: resourcesFrom(container.Resources),
		}
		if container.SecurityContext != nil {
			item.SecurityContext = containerSecurityFrom(container.SecurityContext)
		}
		out = append(out, item)
	}
	return out
}

func containerSecurityFrom(in *corev1.SecurityContext) *containerSecurityManifest {
	return &containerSecurityManifest{
		Privileged: in.Privileged, AllowPrivilegeEscalation: in.AllowPrivilegeEscalation,
		ReadOnlyRootFilesystem: in.ReadOnlyRootFilesystem, RunAsUser: in.RunAsUser,
		RunAsNonRoot: in.RunAsNonRoot, Seccomp: seccompFrom(in.SeccompProfile),
		Capabilities: capabilitiesFrom(in.Capabilities),
	}
}

func seccompFrom(in *corev1.SeccompProfile) *seccompProfileManifest {
	if in == nil {
		return nil
	}
	return &seccompProfileManifest{Type: in.Type, LocalhostProfile: in.LocalhostProfile}
}

func capabilitiesFrom(in *corev1.Capabilities) *capabilitiesManifest {
	if in == nil {
		return nil
	}
	var add, drop *[]corev1.Capability
	if in.Add != nil {
		copy := append([]corev1.Capability{}, in.Add...)
		add = &copy
	}
	if in.Drop != nil {
		copy := append([]corev1.Capability{}, in.Drop...)
		drop = &copy
	}
	return &capabilitiesManifest{Add: add, Drop: drop}
}

func resourcesFrom(in corev1.ResourceRequirements) *resourcesManifest {
	if in.Limits == nil {
		return nil
	}
	limits := quantityMap(in.Limits)
	return &resourcesManifest{Limits: &limits}
}

func quantityMap(in corev1.ResourceList) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[string(key)] = value.String()
	}
	return out
}

func boolPtr(value bool) *bool { return &value }
