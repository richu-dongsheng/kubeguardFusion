package kubernetes

import (
	"io"
	"os"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

type rbacManifest struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name      string `yaml:"name"`
		Namespace string `yaml:"namespace"`
	} `yaml:"metadata"`
	AggregationRule *yaml.Node `yaml:"aggregationRule"`
	Rules           []struct {
		APIGroups       []string `yaml:"apiGroups"`
		Resources       []string `yaml:"resources"`
		ResourceNames   []string `yaml:"resourceNames"`
		NonResourceURLs []string `yaml:"nonResourceURLs"`
		Verbs           []string `yaml:"verbs"`
	} `yaml:"rules"`
	Subjects []struct {
		Kind      string `yaml:"kind"`
		Name      string `yaml:"name"`
		Namespace string `yaml:"namespace"`
	} `yaml:"subjects"`
	RoleRef struct {
		APIGroup string `yaml:"apiGroup"`
		Kind     string `yaml:"kind"`
		Name     string `yaml:"name"`
	} `yaml:"roleRef"`
}

func TestQ3CiliumReadOnlyRBACManifestIsNarrowAndReadOnly(t *testing.T) {
	file, err := os.Open("../../../configs/rbac/q3-cilium-readonly.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	manifests := make([]rbacManifest, 0, 2)
	for {
		var manifest rbacManifest
		err := decoder.Decode(&manifest)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode RBAC manifest: %v", err)
		}
		if manifest.Kind != "" {
			manifests = append(manifests, manifest)
		}
	}
	if len(manifests) != 2 {
		t.Fatalf("manifest object count = %d, want ClusterRole and ClusterRoleBinding", len(manifests))
	}

	role, binding := manifests[0], manifests[1]
	if role.APIVersion != "rbac.authorization.k8s.io/v1" || role.Kind != "ClusterRole" ||
		role.Metadata.Name != "kgf-readonly-cilium-policy-reader" || role.Metadata.Namespace != "" {
		t.Fatalf("unexpected ClusterRole identity: %+v", role)
	}
	if len(role.Rules) != 1 || !reflect.DeepEqual(role.Rules[0].APIGroups, []string{"cilium.io"}) ||
		!reflect.DeepEqual(role.Rules[0].Resources, []string{"ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies"}) ||
		len(role.Rules[0].ResourceNames) != 0 || len(role.Rules[0].NonResourceURLs) != 0 ||
		!reflect.DeepEqual(role.Rules[0].Verbs, []string{"get", "list", "watch"}) || role.AggregationRule != nil {
		t.Fatalf("Cilium permissions are not the exact read-only allowlist: %+v", role.Rules)
	}
	if binding.APIVersion != "rbac.authorization.k8s.io/v1" || binding.Kind != "ClusterRoleBinding" ||
		binding.Metadata.Name != role.Metadata.Name || binding.Metadata.Namespace != "" || len(binding.Subjects) != 1 ||
		binding.Subjects[0].Kind != "ServiceAccount" || binding.Subjects[0].Name != "kgf-readonly" ||
		binding.Subjects[0].Namespace != "kubeguard-fusion-system" ||
		binding.RoleRef.APIGroup != "rbac.authorization.k8s.io" || binding.RoleRef.Kind != "ClusterRole" ||
		binding.RoleRef.Name != role.Metadata.Name {
		t.Fatalf("ClusterRoleBinding is not restricted to the intended read-only ServiceAccount: %+v", binding)
	}
}
