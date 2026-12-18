//go:build !windows

package vaultstore

import "os"

func restrictExistingPath(path string, isDirectory bool) error {
	if isDirectory {
		return os.Chmod(path, 0o700)
	}
	return os.Chmod(path, 0o600)
}
