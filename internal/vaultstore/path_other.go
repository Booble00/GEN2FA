//go:build !windows

package vaultstore

import "os"

func hasReparsePoint(_ string, info os.FileInfo) (bool, error) {
	return info.Mode()&os.ModeSymlink != 0, nil
}
