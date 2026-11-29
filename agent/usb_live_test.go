package main

import (
	"testing"
	"time"
)

func TestRealtimeUSBRemovalAndReconnect(t *testing.T) {
	now := time.Now().UTC()
	path := "usb#example-interface"
	interfaceID := protectedUSBInterface("synthetic-key", path)
	if interfaceID == path || interfaceID == "" {
		t.Fatal("disk interface was not protected")
	}
	device := usbDevice{Name: "Synthetic USB", InterfaceID: interfaceID, LastSeen: now}
	state := usbInventoryState{Initialized: true, Devices: map[string]usbDevice{"device": device, "other": {InterfaceID: "other"}}}
	if applyNativeRemoval(&state, interfaceID, now.Add(-time.Second)) || applyNativeRemoval(&state, "unknown", now) {
		t.Fatal("accepted a stale or unmapped notification")
	}
	removed := now.Add(time.Second)
	if !applyNativeRemoval(&state, interfaceID, removed) || applyNativeRemoval(&state, interfaceID, removed) {
		t.Fatal("known removal did not deduplicate")
	}
	if len(state.Devices) != 1 || len(state.Pending) != 1 || state.Pending[0].Details["observation_source"] != "disk_interface" {
		t.Fatal("removed wrong interface or lost its queued evidence")
	}
	reconnected := removed.Add(time.Second)
	state = reconcileUSB(state, map[string]usbDevice{"device": device}, USBInventoryConfig{}, reconnected)
	if state.Pending[1].EventType != "usb_connected" || applyNativeRemoval(&state, interfaceID, removed) {
		t.Fatal("older notification affected the reconnected device")
	}
}

func TestRealtimeCollectorIdentity(t *testing.T) {
	now := time.Now()
	launch := collectorLaunch{pid: 31, parent: 44, path: "system/powershell.exe", started: now, exited: now.Add(time.Second)}
	cases := []struct {
		pid, parent uint64
		path        string
		at          time.Time
		want        bool
	}{
		{31, 44, "system/PowerShell.exe", now, true},
		{31, 43, launch.path, now, false},
		{32, 44, launch.path, now, false},
		{31, 44, "other/powershell.exe", now, false},
		{31, 44, launch.path, now.Add(-time.Second), false},
		{31, 44, launch.path, now.Add(2 * time.Second), false},
	}
	for _, tc := range cases {
		if got := matchesCollectorLaunch([]collectorLaunch{launch}, tc.pid, tc.parent, tc.path, tc.at); got != tc.want {
			t.Fatalf("unexpected match for %+v: %v", tc, got)
		}
	}
}
