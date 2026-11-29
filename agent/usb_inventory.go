package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	usbInventoryChannel   = "USB Inventory"
	usbInventoryStateFile = "usb_inventory_state.json"
	maxUSBDevices         = 16
	maxUSBPending         = 96
	maxUSBStateBytes      = 96 << 10
	maxUSBStorageBytes    = 1<<53 - 1
)

type USBInventoryConfig struct {
	Enabled            bool     `json:"enabled"`
	IntervalSeconds    int      `json:"interval_seconds,omitempty"`
	ReportUnrecognized bool     `json:"report_unrecognized,omitempty"`
	TrustedDeviceIDs   []string `json:"trusted_device_ids,omitempty"`
}

var (
	usbProtectedID = regexp.MustCompile("^[a-f0-9]{32}$")
	usbUnsafeLabel = regexp.MustCompile("[^A-Za-z0-9 ._()+-]+")
)

func validateUSBInventoryConfig(cfg *USBInventoryConfig, v2 bool) error {
	if cfg == nil {
		return nil
	}
	if cfg.Enabled && !v2 || cfg.IntervalSeconds != 0 &&
		(cfg.IntervalSeconds < 30 || cfg.IntervalSeconds > 3600) || len(cfg.TrustedDeviceIDs) > 64 {
		return errors.New("USB inventory requires V2 collectors and an interval of 30 to 3600 seconds")
	}
	for _, id := range cfg.TrustedDeviceIDs {
		if !usbProtectedID.MatchString(id) {
			return errors.New("invalid trusted USB device identifier")
		}
	}
	return nil
}

// Raw storage identifiers exist only between the native inventory provider and
// normalization. Only USB mass-storage objects enter this structure.
type nativeUSBDevice struct {
	UniqueID, Serial, Name, Manufacturer, Model string
	InterfacePath                               string
	Bytes                                       uint64
	DriveLetters                                []string
}

type usbDevice struct {
	Name, Manufacturer, Model string
	InterfaceID               string
	LastSeen                  time.Time
	Bytes                     uint64
	DriveLetters              []string
	Missing                   uint8
}

type usbInventoryState struct {
	Initialized                             bool
	Devices                                 map[string]usbDevice
	InitialIDs                              []string
	Pending                                 []SecrustEvent
	LastAttempt, LastCollection, LastUpload time.Time
	Status                                  string
	Failures                                uint64
}

func normalizeUSBInventory(rows []nativeUSBDevice, key string) (map[string]usbDevice, error) {
	if len(rows) > maxUSBDevices {
		return nil, errors.New("USB inventory exceeded its device limit")
	}
	devices := make(map[string]usbDevice, len(rows))
	clean := func(label string) string {
		label = usbUnsafeLabel.ReplaceAllString(label, " ")
		label = strings.Join(strings.Fields(label), " ")
		return label[:min(80, len(label))]
	}
	for _, row := range rows {
		source := strings.TrimSpace(row.UniqueID)
		if source == "" || source == "-" || strings.Trim(source, "0 ") == "" {
			serial := strings.TrimSpace(row.Serial)
			if serial == "" || serial == "-" || strings.Trim(serial, "0 ") == "" {
				return nil, errors.New("USB inventory contains a disk without stable identity")
			}
			source = "serial:" + row.Model + ":" + serial
		} else {
			source = "id:" + source
		}
		id := protectedIdentifier(key, "usb-storage", source)
		if _, exists := devices[id]; id == "" || exists || row.Bytes == 0 || row.Bytes > maxUSBStorageBytes {
			return nil, errors.New("USB inventory contains an ambiguous or invalid disk")
		}
		device := usbDevice{Name: clean(row.Name), Manufacturer: clean(row.Manufacturer), Model: clean(row.Model), Bytes: row.Bytes,
			InterfaceID: protectedUSBInterface(key, row.InterfacePath)}
		for _, letter := range row.DriveLetters {
			if len(letter) == 1 && letter[0] >= 'A' && letter[0] <= 'Z' {
				device.DriveLetters = append(device.DriveLetters, letter)
			}
		}
		slices.Sort(device.DriveLetters)
		device.DriveLetters = slices.Compact(device.DriveLetters)
		if len(device.DriveLetters) > 26 {
			return nil, errors.New("invalid USB drive mapping")
		}
		devices[id] = device
	}
	return devices, nil
}

func usbEvent(kind, id string, data usbDevice, now time.Time) SecrustEvent {
	var uid [32]byte
	_, _ = rand.Read(uid[:])
	d := map[string]any{"schema_version": 2, "channel": usbInventoryChannel, "category": "device",
		"device_id": id, "device_class": "usb_storage", "storage_bytes": data.Bytes, "connection_status": "connected"}
	for name, value := range map[string]string{"device_name": data.Name, "manufacturer": data.Manufacturer, "model": data.Model} {
		if value != "" {
			d[name] = value
		}
	}
	if len(data.DriveLetters) > 0 {
		d["drive_letters"] = data.DriveLetters
	}
	event := SecrustEvent{EventUID: hex.EncodeToString(uid[:]), EventType: kind, Severity: "info", OccurredAt: now.UTC().Format(time.RFC3339Nano), Details: d}
	if kind == "usb_disconnected" {
		d["connection_status"] = "disconnected"
	}
	if kind == "unrecognized_usb_storage" {
		setEndpointFinding(&event, "device.unrecognized_usb_storage", "medium", 40)
	}
	return event
}

func reconcileUSB(state usbInventoryState, observed map[string]usbDevice, cfg USBInventoryConfig, now time.Time) usbInventoryState {
	next := state
	next.Devices = maps.Clone(state.Devices)
	if next.Devices == nil {
		next.Devices = make(map[string]usbDevice)
	}
	next.Pending = slices.Clone(state.Pending)
	for _, id := range slices.Sorted(maps.Keys(state.Devices)) {
		previous := state.Devices[id]
		if _, present := observed[id]; present {
			continue
		}
		if previous.Missing == 0 {
			previous.Missing = 1
			next.Devices[id] = previous
			continue
		}
		next.Pending = append(next.Pending, usbEvent("usb_disconnected", id, previous, now))
		delete(next.Devices, id)
	}
	for _, id := range slices.Sorted(maps.Keys(observed)) {
		device := observed[id]
		device.LastSeen = now
		if previous, present := state.Devices[id]; present {
			// Missing optional enrichment does not remove the disk.
			if device.Manufacturer == "" {
				device.Manufacturer = previous.Manufacturer
			}
			if device.Model == "" {
				device.Model = previous.Model
			}
			if len(device.DriveLetters) == 0 {
				device.DriveLetters = previous.DriveLetters
			}
			if device.InterfaceID == "" {
				device.InterfaceID = previous.InterfaceID
			}
		} else if !state.Initialized {
			next.InitialIDs = append(next.InitialIDs, id)
			next.Pending = append(next.Pending, usbEvent("usb_storage_detected", id, device, now))
		} else {
			next.Pending = append(next.Pending, usbEvent("usb_connected", id, device, now))
			if cfg.ReportUnrecognized && !slices.Contains(state.InitialIDs, id) && !slices.Contains(cfg.TrustedDeviceIDs, id) {
				next.Pending = append(next.Pending, usbEvent("unrecognized_usb_storage", id, device, now))
			}
		}
		next.Devices[id] = device
	}
	next.Initialized = true
	next.LastCollection = now
	return next
}

func readUSBInventoryState() (usbInventoryState, error) {
	path := filepath.Join(DataDirectory, usbInventoryStateFile)
	var state usbInventoryState
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxUSBStateBytes+1))
	if err != nil {
		return state, err
	}
	if len(raw) > maxUSBStateBytes || json.Unmarshal(raw, &state) != nil ||
		len(state.Devices) > 2*maxUSBDevices || len(state.InitialIDs) > maxUSBDevices || len(state.Pending) > maxUSBPending {
		return usbInventoryState{}, errors.New("invalid USB inventory checkpoint")
	}
	return state, nil
}

func collectNativeUSB(ctx context.Context, cfg USBInventoryConfig, key string, send func(context.Context, []SecrustEvent) error, now time.Time) error {
	state, err := readUSBInventoryState()
	if err != nil {
		return err
	}
	save := func(value usbInventoryState) error { return saveProtectedCollectorJSON(usbInventoryStateFile, value) }
	return runUSBInventory(ctx, cfg, key, state, readNativeUSBInventory, save, send, now)
}

func runUSBInventory(ctx context.Context, cfg USBInventoryConfig, key string, state usbInventoryState,
	read func(context.Context) ([]nativeUSBDevice, error), save func(usbInventoryState) error,
	send func(context.Context, []SecrustEvent) error, now time.Time) error {
	interval := cfg.IntervalSeconds
	if interval == 0 {
		interval = 30
	}
	if !state.LastAttempt.IsZero() && now.Sub(state.LastAttempt) >= 0 && now.Sub(state.LastAttempt) < time.Duration(interval)*time.Second {
		return nil
	}
	state.LastAttempt = now
	rows, err := read(ctx)
	if err == nil {
		var inventory map[string]usbDevice
		inventory, err = normalizeUSBInventory(rows, key)
		if err == nil {
			next := reconcileUSB(state, inventory, cfg, now)
			if len(next.Pending) <= maxUSBPending && len(next.Devices) <= 2*maxUSBDevices {
				state = next
				state.Status = "operational"
			} else {
				state.Status = "delivery_failed"
				state.Failures++
			}
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		state.Status = "unavailable"
		if errors.Is(err, errCollectorDenied) {
			state.Status = "permission_denied"
		}
		if errors.Is(err, errCollectorMissing) {
			state.Status = "missing"
		}
		state.Failures++
		log.Printf("collector %s: %s", usbInventoryChannel, state.Status)
	}
	// Save the new snapshot and the complete stable-ID outbox before making
	// a network request. Failed saves preserve the on-disk cursor and batch.
	if err := save(state); err != nil {
		return fmt.Errorf("save USB inventory and outbox: %w", err)
	}
	return deliverUSBState(ctx, state, save, send, now)
}

func deliverUSBState(ctx context.Context, state usbInventoryState, save func(usbInventoryState) error,
	send func(context.Context, []SecrustEvent) error, now time.Time) error {
	if len(state.Pending) == 0 {
		return nil
	}
	if err := send(ctx, state.Pending); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		state.Failures++
		if state.Status == "operational" {
			state.Status = "delivery_failed"
		}
		log.Printf("collector %s: delivery failed; retained %d pending events", usbInventoryChannel, len(state.Pending))
		return save(state)
	}
	state.Pending = nil
	state.LastUpload = now
	log.Println("[+] Secrust event delivery accepted")
	return save(state)
}

func usbHealth(enabled bool) map[string]any {
	if !enabled {
		return map[string]any{"status": "disabled"}
	}
	state, err := readUSBInventoryState()
	if err != nil {
		return map[string]any{"status": "state_error"}
	}
	status := state.Status
	if status == "" {
		status = "pending"
	}
	item := map[string]any{"status": status, "failures": state.Failures, "pending_page_events": len(state.Pending)}
	if mode := liveUSBMode.Load(); mode != nil {
		item["notification_mode"] = *mode
	}
	if !state.LastCollection.IsZero() {
		item["last_collection"] = state.LastCollection
	}
	if !state.LastUpload.IsZero() {
		item["last_upload"] = state.LastUpload
	}
	return item
}
