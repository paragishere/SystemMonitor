package main

import (
	"context"
	"log"
	"strings"
	"sync/atomic"
	"time"
)

type usbWorkerKey struct{}

type usbSignal struct {
	path    string
	removed bool
	at      time.Time
}

var liveUSBMode atomic.Pointer[string]

func protectedUSBInterface(key, path string) string {
	return protectedIdentifier(key, "usb-disk-interface", strings.TrimLeft(strings.TrimSpace(path), string([]byte{92, 63})))
}

func startUSBWorker(ctx context.Context, cfg AgentConfig, client *SecrustClient) (context.Context, <-chan struct{}) {
	done := make(chan struct{})
	if cfg.USBInventory == nil || !cfg.USBInventory.Enabled {
		close(done)
		return ctx, done
	}
	go func() {
		defer close(done)
		observeUSB(ctx, *cfg.USBInventory, cfg.AgentKey, client)
	}()
	return context.WithValue(ctx, usbWorkerKey{}, true), done
}

func observeUSB(ctx context.Context, cfg USBInventoryConfig, key string, client *SecrustClient) {
	signals, stop, err := subscribeUSBDiskNotifications()
	mode := "native"
	if err != nil {
		mode = "polling"
		log.Print("USB disk notifications unavailable; using periodic inventory")
	} else {
		defer stop()
	}
	liveUSBMode.Store(&mode)
	defer liveUSBMode.Store(nil)
	interval := cfg.IntervalSeconds
	if interval == 0 {
		interval = 30
	}
	tick := time.NewTicker(time.Duration(interval) * time.Second)
	defer tick.Stop()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	var pending <-chan time.Time
	var followup bool
	scan := func(force bool) {
		state, err := readUSBInventoryState()
		if err == nil {
			if force {
				state.LastAttempt = time.Time{}
			}
			err = runUSBInventory(ctx, cfg, key, state, readNativeUSBInventory, saveUSBState, client.sendUSBPage, time.Now().UTC())
		}
		if err != nil && ctx.Err() == nil {
			log.Print("USB inventory state update failed")
		}
	}
	scan(true)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			scan(false)
		case sig := <-signals:
			if sig.removed && sig.path != "" {
				if recordNativeRemoval(ctx, key, sig, client.sendUSBPage) {
					continue
				}
			}
			// Let Windows settle its storage/partition view and coalesce bursts.
			timer.Reset(400 * time.Millisecond)
			pending = timer.C
			followup = true
		case <-pending:
			pending = nil
			scan(true)
			if followup {
				followup = false
				timer.Reset(time.Second)
				pending = timer.C
			}
		}
	}
}

func saveUSBState(state usbInventoryState) error {
	return saveProtectedCollectorJSON(usbInventoryStateFile, state)
}

func (client *SecrustClient) sendUSBPage(ctx context.Context, events []SecrustEvent) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return retryWithBackoff(ctx, func(attempt context.Context) error { return client.SendEvents(attempt, events) })
}

func recordNativeRemoval(ctx context.Context, key string, sig usbSignal, send func(context.Context, []SecrustEvent) error) bool {
	state, err := readUSBInventoryState()
	if err != nil || !applyNativeRemoval(&state, protectedUSBInterface(key, sig.path), sig.at) {
		return false
	}
	if saveUSBState(state) != nil {
		return false
	}
	if err := deliverUSBState(ctx, state, saveUSBState, send, time.Now().UTC()); err != nil && ctx.Err() == nil {
		log.Print("USB disk notification delivery state update failed")
	}
	return true
}

func applyNativeRemoval(state *usbInventoryState, id string, at time.Time) bool {
	if id == "" || !state.Initialized || len(state.Pending) >= maxUSBPending {
		return false
	}
	var known string
	for deviceID, device := range state.Devices {
		if device.InterfaceID != id {
			continue
		}
		if known != "" {
			return false
		}
		known = deviceID
	}
	if known == "" || at.IsZero() || at.Before(state.Devices[known].LastSeen) {
		return false
	}
	event := usbEvent("usb_disconnected", known, state.Devices[known], at)
	event.Details["observation_source"] = "disk_interface"
	state.Pending = append(state.Pending, event)
	delete(state.Devices, known)
	return true
}
