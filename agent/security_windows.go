//go:build windows

package main

import (
	"fmt"

	"golang.org/x/sys/windows"
)

func restrictPathAccess(path string, directory bool) error {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("read current Windows account: %w", err)
	}

	inherit := ""
	if directory {
		inherit = "OICI"
	}
	sddl := fmt.Sprintf(
		"D:P(A;%s;FA;;;SY)(A;%s;FA;;;BA)(A;%s;FA;;;%s)",
		inherit,
		inherit,
		inherit,
		tokenUser.User.Sid.String(),
	)
	securityDescriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("build Windows access rules: %w", err)
	}
	dacl, _, err := securityDescriptor.DACL()
	if err != nil {
		return fmt.Errorf("read Windows access rules: %w", err)
	}

	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("apply Windows access rules: %w", err)
	}
	return nil
}
