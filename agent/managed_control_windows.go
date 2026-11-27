//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/windows"
)

var managedIdentifier = regexp.MustCompile(`^[a-fA-F0-9]{32}$`)

type managedReadyState struct {
	PID       int    `json:"pid"`
	SessionID string `json:"session_id"`
}

// runManagedConsole is used only by the local secrust-agent wrapper. Stop is
// signaled through a per-run Windows event; no process termination is needed.
func runManagedConsole(eventName, sessionID, dataDirectory string) error {
	normalizedSessionID := strings.ToLower(sessionID)
	expectedEventName := `Local\SecrustAgentStop-` + normalizedSessionID
	if !managedIdentifier.MatchString(sessionID) || !strings.EqualFold(eventName, expectedEventName) {
		return errors.New("invalid management session")
	}
	if err := os.Setenv("SECRUST_AGENT_DATA_DIR", dataDirectory); err != nil {
		return errors.New("could not select isolated agent data directory")
	}
	cfg, err := LoadAgentConfig()
	if err != nil {
		return fmt.Errorf("load agent configuration: %w", err)
	}
	if _, err := NewSecrustClient(cfg); err != nil {
		return fmt.Errorf("validate agent configuration: %w", err)
	}
	mutex, alreadyRunning, err := acquireManagedAgentMutex(DataDirectory)
	if err != nil {
		return fmt.Errorf("acquire agent process lock: %w", err)
	}
	if alreadyRunning {
		_ = windows.CloseHandle(mutex)
		return errors.New("a managed Secrust agent is already running for this data directory")
	}
	defer windows.CloseHandle(mutex)

	stopEvent, err := openManagedStopEvent(eventName)
	if err != nil {
		return errors.New("could not open management stop signal")
	}
	defer windows.CloseHandle(stopEvent)

	readyPath := filepath.Join(DataDirectory, "managed-agent-ready-"+normalizedSessionID+".json")
	ready, _ := json.Marshal(managedReadyState{PID: os.Getpid(), SessionID: normalizedSessionID})
	if err := os.WriteFile(readyPath, ready, 0600); err != nil {
		return errors.New("could not report agent startup status")
	}
	if err := restrictPathAccess(readyPath, false); err != nil {
		_ = os.Remove(readyPath)
		return errors.New("could not secure agent startup status")
	}
	defer os.Remove(readyPath)

	ctx, cancel := context.WithCancel(context.Background())
	watchDone := make(chan error, 1)
	go func() {
		watchDone <- waitForManagedStopEvent(ctx, stopEvent, cancel)
	}()
	log.Printf("managed console agent started; backend configured")
	runConsoleAgent(ctx)
	cancel()
	if err := <-watchDone; err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("managed stop watcher ended: %v", err)
	}
	return nil
}

func acquireManagedAgentMutex(dataDirectory string) (windows.Handle, bool, error) {
	clean := strings.ToLower(filepath.Clean(dataDirectory))
	digest := sha256.Sum256([]byte(clean))
	name, err := windows.UTF16PtrFromString(`Local\SecrustAgent-` + hex.EncodeToString(digest[:16]))
	if err != nil {
		return 0, false, err
	}
	// Existence, rather than thread ownership, is the lock. Windows removes
	// the named mutex when the last process handle closes.
	handle, err := windows.CreateMutex(nil, false, name)
	if handle == 0 {
		return 0, false, err
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return handle, true, nil
	}
	if err != nil {
		_ = windows.CloseHandle(handle)
		return 0, false, err
	}
	return handle, false, nil
}

func openManagedStopEvent(eventName string) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(eventName)
	if err != nil {
		return 0, err
	}
	return windows.OpenEvent(windows.SYNCHRONIZE, false, name)
}

func waitForManagedStopEvent(ctx context.Context, handle windows.Handle, cancel context.CancelFunc) error {
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		result, err := windows.WaitForSingleObject(handle, 250)
		if err != nil {
			return err
		}
		if result == uint32(windows.WAIT_OBJECT_0) {
			log.Printf("graceful stop requested")
			return nil
		}
		if result != uint32(windows.WAIT_TIMEOUT) {
			return fmt.Errorf("unexpected stop event wait result %d", result)
		}
	}
}

// Keep a compile-time reference to the timeout used by the manager handshake.
