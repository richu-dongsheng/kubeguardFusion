//go:build !windows

package connection

import "os"

func protect([]byte, bool) ([]byte, error)         { return nil, ErrStorage }
func privateDirectory(string) error                { return ErrStorage }
func replaceFile(from, to string) error            { return os.Rename(from, to) }
func readRegistryFile(path string) ([]byte, error) { return os.ReadFile(path) }
