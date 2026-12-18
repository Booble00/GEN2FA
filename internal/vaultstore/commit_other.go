//go:build !windows

package vaultstore

import "os"

// A hard-link creation is atomic and does not replace an existing destination.
// Both paths live in the same directory/filesystem. The caller removes source
// after commit as part of its deferred cleanup.
func commitNoReplace(source, destination string) error {
	if err := os.Link(source, destination); err != nil {
		return err
	}
	_ = os.Remove(source)
	return nil
}
