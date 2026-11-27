package main

import (
	"fmt"
	"os"
)

func ensureSecureDataDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return fmt.Errorf("create agent data directory: %w", err)
	}
	if err := restrictPathAccess(path, true); err != nil {
		return fmt.Errorf("restrict agent data directory access: %w", err)
	}
	return nil
}
