//go:build !windows

package main

import "context"

func readNativeUSBInventory(context.Context) ([]nativeUSBDevice, error) {
	return nil, errCollectorMissing
}
