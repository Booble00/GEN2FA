//go:build !windows

package vaultstore

import (
	"os"
)

func replaceExisting(source, destination string) error {
	return os.Rename(source, destination)
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
