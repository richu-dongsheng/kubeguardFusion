package cachelock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Trivy reserves the configured cache for the lifetime of this server or
// preflight command. The OS releases the lock even on abnormal process exit.
func Trivy(configuredDir string) (string, func(), error) {
	dir := strings.TrimSpace(configuredDir)
	if dir == "" {
		userCache, err := os.UserCacheDir()
		if err != nil {
			return "", nil, errors.New("Trivy cache directory is unavailable")
		}
		dir = filepath.Join(userCache, "trivy")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", nil, errors.New("cannot create Trivy cache directory")
	}
	file, err := os.OpenFile(filepath.Join(dir, ".kubeguard-fusion.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return "", nil, errors.New("cannot open Trivy cache lock")
	}
	if err := lockFile(file); err != nil {
		_ = file.Close()
		return "", nil, errors.New("Trivy cache is in use or does not support exclusive locking")
	}
	return dir, func() { _ = file.Close() }, nil
}
