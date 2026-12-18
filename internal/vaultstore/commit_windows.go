//go:build windows

package vaultstore

import "golang.org/x/sys/windows"

// commitNoReplace moves the same-directory temporary file atomically and fails
// rather than replacing an existing vault. WRITE_THROUGH asks Windows to flush
// the move operation before returning.
func commitNoReplace(source, destination string) error {
	sourcePtr, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	destinationPtr, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(sourcePtr, destinationPtr, windows.MOVEFILE_WRITE_THROUGH)
}
