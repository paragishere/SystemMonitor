//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestManagedStopEventCancelsForegroundAgent(t *testing.T) {
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	eventName := `Local\SecrustAgentStop-` + hex.EncodeToString(suffix[:])
	name, err := windows.UTF16PtrFromString(eventName)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateEvent(nil, 1, 0, name)
	if err != nil {
		t.Fatalf("create isolated stop event: %v", err)
	}
	defer windows.CloseHandle(handle)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- waitForManagedStopEvent(ctx, handle, cancel) }()
	if err := windows.SetEvent(handle); err != nil {
		t.Fatalf("signal isolated stop event: %v", err)
	}
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("stop watcher returned %v", err)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("managed stop event did not cancel the agent")
	}
}

func TestManagedMutexPreventsDuplicateAgentForSameDataDirectory(t *testing.T) {
	directory := t.TempDir()
	first, duplicate, err := acquireManagedAgentMutex(directory)
	if err != nil || duplicate {
		t.Fatalf("first managed mutex = handle %v duplicate %t err %v", first, duplicate, err)
	}
	defer windows.CloseHandle(first)
	second, duplicate, err := acquireManagedAgentMutex(directory)
	if err != nil {
		t.Fatalf("second managed mutex: %v", err)
	}
	defer windows.CloseHandle(second)
	if !duplicate {
		t.Fatal("second process acquired a duplicate-agent lock")
	}
}
