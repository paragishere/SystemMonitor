//go:build !windows

package main

import "errors"

func subscribeUSBDiskNotifications() (<-chan usbSignal, func(), error) {
	return nil, nil, errors.New("disk interface notifications require Windows")
}
