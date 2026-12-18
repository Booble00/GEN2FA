//go:build !windows

package main

import "os"

func commitBackupExport(source, destination string) error {
	if err := os.Link(source, destination); err != nil {
		return err
	}
	return os.Remove(source)
}
