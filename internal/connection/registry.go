package connection

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/rest"
)

type Selection struct {
	ID      string `json:"connection_id"`
	Version string `json:"config_version"`
}

type Profile struct {
	Selection
	DisplayName      string    `json:"display_name"`
	KubeconfigRef    string    `json:"-"`
	Context          string    `json:"context_name"`
	Endpoint         string    `json:"cluster_endpoint"`
	CAFingerprint    string    `json:"ca_fingerprint"`
	StorageNamespace string    `json:"storage_namespace"`
	CreatedAt        time.Time `json:"created_at"`
	LastValidatedAt  time.Time `json:"last_validated_at"`
	Validation       Result    `json:"validation"`
}

type savedProfile struct {
	Profile
	Reference string `json:"kubeconfig_reference"`
}

type sealedConfig struct {
	Selection Selection
	Raw       []byte
}

type Registry struct {
	root string
	mu   sync.Mutex
}

var identifier = regexp.MustCompile(`^[a-f0-9]{32}$`)
var ErrSelection = errors.New("CONNECTION_VERSION_NOT_FOUND")
var ErrIdentity = errors.New("CONNECTION_IDENTITY_CHANGED")

func sortedKeys[T any](items map[string]T) []string {
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func NewRegistry(root string) (*Registry, error) {
	if !filepath.IsAbs(root) || privateDirectory(root) != nil {
		return nil, ErrStorage
	}
	return &Registry{root: root}, nil
}

func (r *Registry) Root() string { return r.root }

func NewID() string {
	var data [16]byte
	_, _ = rand.Read(data[:])
	return hex.EncodeToString(data[:])
}

// Save writes a new immutable version. Reusing an ID is limited to credential
// renewal for the same endpoint, CA and context. Each blob contains one version.
func (r *Registry) Save(raw []byte, display, contextName string, previous Selection) (Profile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, err := Parse(raw)
	if err != nil {
		return Profile{}, err
	}
	display = strings.TrimSpace(display)
	if display == "" || len(display) > 160 || strings.ContainsAny(display, "\n\r\x00") || containsCredential(display, b.raw) {
		return Profile{}, ErrInvalidConfig
	}
	if contextName == "" {
		contextName = b.CurrentContext()
	}
	_, endpoint, ca, err := b.selectContext(contextName)
	if err != nil {
		return Profile{}, err
	}
	id, version := NewID(), NewID()
	now := time.Now().UTC()
	if previous != (Selection{}) {
		existing, err := r.load(previous)
		if err != nil {
			return Profile{}, err
		}
		if existing.Endpoint != endpoint || existing.CAFingerprint != ca || existing.Context != contextName {
			return Profile{}, ErrIdentity
		}
		id, now = existing.ID, existing.CreatedAt
	}
	profile := Profile{
		Selection: Selection{ID: id, Version: version}, DisplayName: display,
		Context: contextName, Endpoint: endpoint, CAFingerprint: ca, StorageNamespace: id,
		CreatedAt: now, KubeconfigRef: version + ".dpapi",
	}
	plain, err := json.Marshal(sealedConfig{Selection: profile.Selection, Raw: raw})
	if err != nil {
		return Profile{}, ErrStorage
	}
	defer clear(plain)
	cipher, err := protect(plain, true)
	if err != nil {
		return Profile{}, err
	}
	if err := writeAtomic(filepath.Join(r.root, profile.KubeconfigRef), cipher); err != nil {
		return Profile{}, err
	}
	if err := r.saveMetadata(profile); err != nil {
		_ = os.Remove(filepath.Join(r.root, profile.KubeconfigRef))
		return Profile{}, err
	}
	return profile, nil
}

func (r *Registry) saveMetadata(profile Profile) error {
	return WriteJSON(filepath.Join(r.root, profile.Version+".json"), savedProfile{Profile: profile, Reference: profile.KubeconfigRef})
}

func (r *Registry) load(selection Selection) (Profile, error) {
	if !identifier.MatchString(selection.ID) || !identifier.MatchString(selection.Version) {
		return Profile{}, ErrSelection
	}
	data, err := readRegistryFile(filepath.Join(r.root, selection.Version+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return Profile{}, ErrSelection
	}
	var saved savedProfile
	if err != nil || json.Unmarshal(data, &saved) != nil {
		return Profile{}, ErrStorage
	}
	profile := saved.Profile
	if profile.Selection != selection || profile.StorageNamespace != selection.ID || saved.Reference != selection.Version+".dpapi" {
		return Profile{}, ErrSelection
	}
	profile.KubeconfigRef = saved.Reference
	return profile, nil
}

func (r *Registry) Get(selection Selection) (Profile, error) { return r.load(selection) }

func (r *Registry) List() ([]Profile, error) {
	entries, err := os.ReadDir(r.root)
	if err != nil {
		return nil, ErrStorage
	}
	items := make([]Profile, 0)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") ||
			!identifier.MatchString(strings.TrimSuffix(entry.Name(), ".json")) {
			continue
		}
		data, err := readRegistryFile(filepath.Join(r.root, entry.Name()))
		var saved savedProfile
		if err != nil || json.Unmarshal(data, &saved) != nil {
			return nil, ErrStorage
		}
		p, err := r.load(saved.Selection)
		if err != nil {
			return nil, err
		}
		items = append(items, p)
	}
	return items, nil
}

func (r *Registry) RESTConfig(p Profile) (*rest.Config, error) {
	fresh, err := r.load(p.Selection)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(r.root, fresh.KubeconfigRef))
	if err != nil {
		return nil, ErrStorage
	}
	plain, err := protect(data, false)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	var sealed sealedConfig
	if json.Unmarshal(plain, &sealed) != nil || sealed.Selection != fresh.Selection {
		return nil, ErrIdentity
	}
	defer clear(sealed.Raw)
	bundle, err := Parse(sealed.Raw)
	if err != nil {
		return nil, err
	}
	cfg, endpoint, fingerprint, err := bundle.selectContext(fresh.Context)
	if err != nil || fresh.Endpoint != endpoint || fresh.CAFingerprint != fingerprint {
		return nil, ErrIdentity
	}
	return cfg, nil
}

func (r *Registry) DataRoot(profile Profile) string {
	return filepath.Join(r.root, "data", profile.StorageNamespace)
}
