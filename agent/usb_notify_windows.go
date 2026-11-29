//go:build windows

package main

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	diskNotifications      = windows.NewLazySystemDLL("cfgmgr32.dll")
	registerDiskNotify     = diskNotifications.NewProc("CM_Register_Notification")
	unregisterDiskNotify   = diskNotifications.NewProc("CM_Unregister_Notification")
	notificationTargets    sync.Map
	nextNotificationTarget atomic.Uintptr
	diskNotifyCallback     = windows.NewCallback(onDiskNotification)
)

type diskNotifyFilter struct {
	Size, Flags, FilterType, Reserved uint32
	Class                             windows.GUID
	// The native union also contains a 200-WCHAR device instance ID.
	UnionPadding [384]byte
}

func onDiskNotification(_ uintptr, token uintptr, action uint32, data unsafe.Pointer, size uint32) uintptr {
	if action != 0 && action != 1 {
		return 0
	}
	target, ok := notificationTargets.Load(token)
	if !ok {
		return 0
	}
	var path string
	const symbolicLinkOffset = 24 // two DWORDs followed by the device class GUID
	if data != nil && size > symbolicLinkOffset && size <= 4096 && size%2 == 0 && *(*uint32)(data) == 0 {
		path = windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Add(data, symbolicLinkOffset)), (size-symbolicLinkOffset)/2))
	}
	select {
	case target.(chan usbSignal) <- usbSignal{path: path, removed: action == 1, at: time.Now().UTC()}:
	default: // A later periodic sample still reconciles any overflow.
	}
	return 0
}

func subscribeUSBDiskNotifications() (<-chan usbSignal, func(), error) {
	if err := registerDiskNotify.Find(); err != nil {
		return nil, nil, err
	}
	if err := unregisterDiskNotify.Find(); err != nil {
		return nil, nil, err
	}
	filter := diskNotifyFilter{
		Class: windows.GUID{Data1: 0x53f56307, Data2: 0xb6bf, Data3: 0x11d0, Data4: [8]byte{0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b}},
	}
	filter.Size = uint32(unsafe.Sizeof(filter))
	token := nextNotificationTarget.Add(1)
	signals := make(chan usbSignal, 64)
	notificationTargets.Store(token, signals)
	var handle uintptr
	code, _, _ := registerDiskNotify.Call(uintptr(unsafe.Pointer(&filter)), token, diskNotifyCallback, uintptr(unsafe.Pointer(&handle)))
	if code != 0 {
		notificationTargets.Delete(token)
		return nil, nil, fmt.Errorf("register disk interface notifications: CONFIGRET %d", code)
	}
	return signals, func() {
		notificationTargets.Delete(token)
		_, _, _ = unregisterDiskNotify.Call(handle)
	}, nil
}
