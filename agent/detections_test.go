package main

import (
	"fmt"
	"testing"
	"time"
)

func TestSuccessfulAfterBruteForceRequiresSameSourceIP(t *testing.T) {
	base := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	events := make([]SecurityEvent, 0, 11)
	for i := 0; i < 10; i++ {
		events = append(events, SecurityEvent{
			EventID:     4625,
			Timestamp:   base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
			SourceIP:    "192.0.2.10",
			AccountName: "test-user",
		})
	}
	success := SecurityEvent{
		EventID:     4624,
		Timestamp:   base.Add(20 * time.Second).Format(time.RFC3339Nano),
		SourceIP:    "198.51.100.20",
		AccountName: "test-user",
	}
	events = append(events, success)

	if alerts := detectSuccessfulAfterBruteForce(events); len(alerts) != 0 {
		t.Fatalf("different source IPs produced a false alert: %+v", alerts)
	}

	events[len(events)-1].SourceIP = "192.0.2.10"
	alerts := detectSuccessfulAfterBruteForce(events)
	if len(alerts) != 1 {
		t.Fatalf("expected one same-source alert, got %d", len(alerts))
	}
	if alerts[0].Description == "" || alerts[0].SourceIP != "192.0.2.10" {
		t.Fatalf("unexpected same-source alert: %+v", alerts[0])
	}
}

func TestSuccessfulAfterBruteForceIgnoresUnknownSource(t *testing.T) {
	base := time.Now().UTC()
	events := make([]SecurityEvent, 0, 11)
	for i := 0; i < 10; i++ {
		events = append(events, SecurityEvent{
			EventID:   4625,
			Timestamp: base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
			SourceIP:  "-",
		})
	}
	events = append(events, SecurityEvent{
		EventID:   4624,
		Timestamp: base.Add(20 * time.Second).Format(time.RFC3339Nano),
		SourceIP:  "-",
	})
	if alerts := detectSuccessfulAfterBruteForce(events); len(alerts) != 0 {
		t.Fatalf("unknown source generated an alert: %s", fmt.Sprint(alerts))
	}
}
