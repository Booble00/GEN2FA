//go:build windows

package main

import "golang.org/x/sys/windows"

func commitBackupExport(source, destination string) error {
	sourcePtr, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	destinationPtr, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return err
	}
	// No REPLACE_EXISTING flag: an existing export is never overwritten.
	return windows.MoveFileEx(sourcePtr, destinationPtr, windows.MOVEFILE_WRITE_THROUGH)
}
