//go:build windows

package vaultstore

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// restrictExistingPath installs a protected DACL granting full access only to
// the current user, LocalSystem, and the local Administrators group. Directory
// ACEs are inheritable by child files and folders.
func restrictExistingPath(path string, isDirectory bool) error {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("obtener SID del usuario actual: %w", err)
	}
	userSID := user.User.Sid.String()
	if userSID == "" {
		return fmt.Errorf("el SID del usuario actual está vacío")
	}

	inherit := ""
	if isDirectory {
		inherit = "OICI"
	}
	// D:P protects this DACL from inheriting broader permissions from parent
	// directories. SYSTEM and Administrators retain recovery/maintenance access.
	sddl := fmt.Sprintf("D:P(A;%s;FA;;;SY)(A;%s;FA;;;BA)(A;%s;FA;;;%s)", inherit, inherit, inherit, userSID)
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("crear descriptor de seguridad: %w", err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("obtener DACL: %w", err)
	}
	flags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, flags, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("establecer DACL privada: %w", err)
	}
	return nil
}
