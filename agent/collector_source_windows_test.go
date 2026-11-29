//go:build windows

package main

import (
	"context"
	"os"
	"testing"
)

func TestNativeCollectorReadOnlySystemChannel(t *testing.T) {
	if os.Getenv("SECRUST_TEST_READONLY_SYSTEM_CHANNEL") != "1" {
		t.Skip("read-only Windows System channel smoke is opt-in")
	}
	source := nativeCollectorSource{}
	bounds, err := source.bounds(context.Background(), "System")
	if err != nil || bounds.RecordCount == 0 {
		t.Fatalf("System log metadata unavailable: %v", err)
	}
	raw, err := source.page(context.Background(), "System", "*[System[EventRecordID > 0]]", 1)
	if err != nil {
		t.Fatal(err)
	}
	records := 0
	err = decodeCollectorRecords(raw, func(r windowsEventRecord) error {
		if r.System.Channel != "System" || r.System.EventRecordID == "" || parseEventTime(r.System.TimeCreated.SystemTime).IsZero() {
			t.Fatal("unexpected native System record identity")
		}
		records++
		return nil
	})
	if err != nil || records != 1 {
		t.Fatalf("system record count %d, error %v", records, err)
	}
}

func TestNativeCollectorReadOnlyConfiguredRecords(t *testing.T) {
	if os.Getenv("SECRUST_TEST_READONLY_SYSTEM_CHANNEL") != "1" {
		t.Skip("read-only native collector smoke is opt-in")
	}
	source := nativeCollectorSource{}
	channels := map[string][]int{
		"System": {7045}, securityEventChannel: {4624, 4625, 4672},
		powerShellChannel: {4103, 4104}, powerShellCoreChannel: {4103, 4104},
		defenderChannel: {1116, 1117, 1118, 5001, 5007},
	}
	for name, ids := range channels {
		t.Run(name, func(t *testing.T) {
			if _, err := source.bounds(context.Background(), name); err != nil {
				t.Skipf("channel unavailable: %v", err)
			}
			output, err := source.page(context.Background(), name, collectorQuery(ids, 0), 1)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := parseCollectorPage(output, name, "disposable-verification-only", CollectorConfig{EventIDs: ids}, 0, 1)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 {
				t.Skip("no retained matching events")
			}
			t.Log("one real matching record parsed; no payload printed or transmitted")
		})
	}
}
