package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func testSecrustClient(t *testing.T, serverURL string) *SecrustClient {
	t.Helper()
	client, err := NewSecrustClient(AgentConfig{
		ServerURL: serverURL,
		AgentKey:  "synthetic-test-agent-key",
		HostID:    "synthetic-host-id",
	})
	if err != nil {
		t.Fatalf("create test client: %v", err)
	}
	return client
}

func TestSecrustHeartbeatIntegration(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/endpoint/heartbeat" {
			t.Errorf("unexpected heartbeat request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("X-Agent-Key"); got != "synthetic-test-agent-key" {
			t.Errorf("unexpected agent credential header")
		}
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := testSecrustClient(t, server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.SendHeartbeat(ctx); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("expected one heartbeat request, got %d", requests.Load())
	}
}

func TestSecrustEventUploadIntegration(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/endpoint/events" {
			t.Errorf("unexpected event request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("X-Agent-Key"); got != "synthetic-test-agent-key" {
			t.Errorf("unexpected agent credential header")
		}
		var payload SecrustEventBatch
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode event request: %v", err)
		}
		if len(payload.Events) != 1 || payload.Events[0].EventUID != "synthetic-event" {
			t.Errorf("unexpected event payload: %+v", payload)
		}
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := testSecrustClient(t, server.URL)
	event := SecrustEvent{
		EventUID:   "synthetic-event",
		EventID:    4625,
		EventType:  "failed_logon",
		Severity:   "medium",
		RiskScore:  50,
		OccurredAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.SendEvents(ctx, []SecrustEvent{event}); err != nil {
		t.Fatalf("send event batch: %v", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("expected one event request, got %d", requests.Load())
	}
}
