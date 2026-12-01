package connection

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

type Switch struct {
	ID        string    `json:"id"`
	LaunchID  string    `json:"-"`
	Target    Selection `json:"target"`
	Previous  Selection `json:"previous"`
	State     string    `json:"state"`
	Code      string    `json:"code,omitempty"`
	Cancelled int       `json:"cancelled_runs"`
	UpdatedAt time.Time `json:"updated_at"`
}

type storedSwitch struct {
	Switch
	Owner string `json:"launch_id"`
}

func (r *Registry) Switch() (Switch, error) {
	var value storedSwitch
	err := r.read("switch.json", &value)
	value.Switch.LaunchID = value.Owner
	return value.Switch, err
}

func (r *Registry) SaveSwitch(value Switch) error {
	value.UpdatedAt = time.Now().UTC()
	return WriteJSON(filepath.Join(r.root, "switch.json"), storedSwitch{Switch: value, Owner: value.LaunchID})
}

func (r *Registry) Active() (Selection, error) {
	var value Selection
	err := r.read("active.json", &value)
	return value, err
}

func (r *Registry) SaveActive(value Selection) error {
	return WriteJSON(filepath.Join(r.root, "active.json"), value)
}

func (r *Registry) read(name string, value any) error {
	data, err := readRegistryFile(filepath.Join(r.root, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || json.Unmarshal(data, value) != nil {
		return ErrStorage
	}
	return nil
}

func (r *Registry) OperatorToken() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	path := filepath.Join(r.root, "operator.dpapi")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		token := []byte(NewID() + NewID())
		defer clear(token)
		sealed, err := protect(token, true)
		if err != nil {
			return "", err
		}
		if err := writeAtomic(path, sealed); err != nil {
			return "", err
		}
		return string(token), nil
	}
	if err != nil {
		return "", ErrStorage
	}
	plain, err := protect(data, false)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	return string(plain), nil
}
