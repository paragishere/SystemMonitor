package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestUSBInventoryDurableReplayAndRemovalConfirmation(t *testing.T) {
	old := DataDirectory
	DataDirectory = t.TempDir()
	t.Cleanup(func() { DataDirectory = old })
	now := time.Date(2026, 11, 29, 14, 0, 0, 0, time.UTC)
	config := USBInventoryConfig{Enabled: true, IntervalSeconds: 30, ReportUnrecognized: true}
	disk := nativeUSBDevice{UniqueID: "secret raw device id", Serial: "do not store this serial", Name: "Fixture USB", Bytes: 32768, DriveLetters: []string{"K", "G", "G"}}
	rows := []nativeUSBDevice{disk}
	var queryError error
	read := func(context.Context) ([]nativeUSBDevice, error) { return rows, queryError }
	var accepted []SecrustEvent
	var attempted string
	reject := true
	send := func(_ context.Context, batch []SecrustEvent) error {
		if reject {
			attempted = batch[0].EventUID
			return errors.New("fixture outage")
		}
		accepted = append(accepted, batch...)
		return nil
	}
	run := func() usbInventoryState {
		t.Helper()
		before, err := readUSBInventoryState()
		if err != nil {
			t.Fatal(err)
		}
		if err := runUSBInventory(context.Background(), config, "fixture-only", before, read, func(s usbInventoryState) error {
			return saveProtectedCollectorJSON(usbInventoryStateFile, s)
		}, send, now); err != nil {
			t.Fatal(err)
		}
		now = now.Add(31 * time.Second)
		after, err := readUSBInventoryState()
		if err != nil {
			t.Fatal(err)
		}
		return after
	}
	state := run()
	if state.Status != "delivery_failed" || len(state.Pending) != 1 || state.Pending[0].EventType != "usb_storage_detected" {
		t.Fatal("baseline was not retained")
	}
	encoded, _ := json.Marshal(state)
	if strings.Contains(string(encoded), disk.UniqueID) || strings.Contains(string(encoded), disk.Serial) {
		t.Fatal("private inventory identifiers escaped")
	}
	reject = false
	run()
	if len(accepted) != 1 || accepted[0].EventUID != attempted {
		t.Fatal("restart changed the durable UID or emitted duplicates")
	}
	rows = nil
	run() // first missing snapshot
	queryError = errors.New("fixture inventory error")
	if after := run(); after.Status != "unavailable" || len(after.Devices) != 1 || len(accepted) != 1 {
		t.Fatal("provider error created a removal")
	}
	queryError = nil
	rows = []nativeUSBDevice{disk}
	run() // rapid reconnect before second missing snapshot
	if len(accepted) != 1 {
		t.Fatal("one missing snapshot created a false transition")
	}
	rows = nil
	run()
	run()
	if len(accepted) != 2 || accepted[1].EventType != "usb_disconnected" {
		t.Fatal("two snapshots did not confirm removal")
	}
	rows = []nativeUSBDevice{disk}
	run()
	other := disk
	other.UniqueID = "different"
	rows = append(rows, other)
	run()
	run()
	if len(accepted) != 5 || accepted[2].EventType != "usb_connected" || accepted[3].EventType != "usb_connected" ||
		accepted[4].EventType != "unrecognized_usb_storage" || accepted[4].Severity != "medium" || accepted[0].Details["device_id"] != accepted[2].Details["device_id"] {
		t.Fatal("reconnection or policy finding was wrong")
	}
}

func TestUSBNativeReadOnlyInventory(t *testing.T) {
	if os.Getenv("SECRUST_TEST_USB_INVENTORY") != "1" {
		t.Skip("native storage probe is opt-in")
	}
	rows, err := readNativeUSBInventory(context.Background())
	if errors.Is(err, errCollectorDenied) || errors.Is(err, errCollectorMissing) {
		t.Skipf("native provider unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	devices, err := normalizeUSBInventory(rows, "disposable-test-key")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("read-only native inventory normalized %d USB disks", len(devices))
}
