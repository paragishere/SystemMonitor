//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type nativeCollectorSource struct{}

var (
	windowsEventAPI = windows.NewLazySystemDLL("wevtapi.dll")
	openEventLog    = windowsEventAPI.NewProc("EvtOpenLog")
	getEventLogInfo = windowsEventAPI.NewProc("EvtGetLogInfo")
	closeEventLog   = windowsEventAPI.NewProc("EvtClose")
)

func eventSourceError(err error) error {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		err = syscall.Errno(exit.ExitCode())
	}
	switch {
	case errors.Is(err, syscall.Errno(5)):
		return errCollectorDenied
	case errors.Is(err, syscall.Errno(15007)), errors.Is(err, syscall.Errno(15000)):
		return errCollectorMissing
	default:
		return fmt.Errorf("Windows event log operation failed: %w", err)
	}
}

func (nativeCollectorSource) bounds(ctx context.Context, channel string) (eventLogBounds, error) {
	if err := ctx.Err(); err != nil {
		return eventLogBounds{}, err
	}
	name, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return eventLogBounds{}, err
	}
	// EvtOpenChannelPath opens the local channel, with no session credentials.
	handle, _, err := openEventLog.Call(0, uintptr(unsafe.Pointer(name)), 1)
	if handle == 0 {
		return eventLogBounds{}, eventSourceError(err)
	}
	defer closeEventLog.Call(handle)
	var variant struct {
		value uint64
		count uint32
		kind  uint32
	}
	read := func(property uintptr) (uint64, error) {
		var used uint32
		ok, _, err := getEventLogInfo.Call(handle, property, unsafe.Sizeof(variant), uintptr(unsafe.Pointer(&variant)), uintptr(unsafe.Pointer(&used)))
		if ok == 0 {
			return 0, eventSourceError(err)
		}
		if variant.kind != 10 {
			return 0, fmt.Errorf("unexpected Windows event log property type")
		}
		return variant.value, nil
	}
	count, err := read(5) // EvtLogNumberOfLogRecords
	if err != nil || count == 0 {
		return eventLogBounds{}, err
	}
	oldest, err := read(6) // EvtLogOldestRecordNumber
	if err != nil {
		return eventLogBounds{}, err
	}
	if oldest == 0 || count-1 > ^uint64(0)-oldest {
		return eventLogBounds{}, fmt.Errorf("invalid Windows event log bounds")
	}
	return eventLogBounds{OldestRecordID: oldest, NewestRecordID: oldest + count - 1, RecordCount: count}, nil
}

func (nativeCollectorSource) page(ctx context.Context, channel, query string, count int) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	output, err := runWevtutil(ctx, maxEventQueryOutput, "qe", channel, "/q:"+query,
		fmt.Sprintf("/c:%d", count), "/rd:false", "/f:xml", "/e:Events")
	if err != nil {
		return "", eventSourceError(err)
	}
	return string(output), nil
}
