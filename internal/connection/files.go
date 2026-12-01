package connection

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

var ErrStorage = errors.New("CONNECTION_STORAGE_ERROR")

func WriteJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return ErrStorage
	}
	return writeAtomic(path, data)
}

func writeAtomic(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".pending-*")
	if err != nil {
		return ErrStorage
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return ErrStorage
	}
	if err := replaceFile(file.Name(), path); err != nil {
		return ErrStorage
	}
	return nil
}
