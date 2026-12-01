//go:build windows

package connection

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestProtectedRegistrySeparatesConnectionsAndVersions(t *testing.T) {
	registry, err := NewRegistry(filepath.Join(t.TempDir(), "连接 空格"))
	if err != nil {
		t.Fatal(err)
	}
	firstAPI := testAPI(t, 0, true)
	one := serialize(t, testConfig(firstAPI, "fixture-only-registry-sentinel"))
	two := serialize(t, testConfig(testAPI(t, 0, true), "second-fixture-credential"))
	first, err := registry.Save(one, "first", "", Selection{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := registry.Save(two, "second", "", Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == second.ID || registry.DataRoot(first) == registry.DataRoot(second) {
		t.Fatal("identity collision")
	}
	renewed, err := registry.Save(one, "renewed", "default", first.Selection)
	if err != nil || renewed.ID != first.ID || renewed.Version == first.Version {
		t.Fatal("credential renewal did not preserve data identity")
	}
	if _, err := registry.Save(two, "wrong", "default", first.Selection); err != ErrIdentity {
		t.Fatal("cross cluster renewal accepted")
	}
	cfg, err := registry.RESTConfig(first)
	if err != nil || cfg.BearerToken != "fixture-only-registry-sentinel" {
		t.Fatal("failed to restore credential")
	}
	for _, name := range []string{first.KubeconfigRef, first.Version + ".json"} {
		data, err := os.ReadFile(filepath.Join(registry.Root(), name))
		if err != nil || bytes.Contains(data, []byte(cfg.BearerToken)) {
			t.Fatal("credential not protected")
		}
	}
	public, _ := json.Marshal(first)
	if bytes.Contains(public, []byte("kubeconfig_reference")) || bytes.Contains(public, []byte(cfg.BearerToken)) {
		t.Fatal("credential reference leaked")
	}
}
