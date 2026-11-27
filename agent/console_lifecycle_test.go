package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunHeartbeatLoopSendsRepeatedHeartbeatsAndStops(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/endpoint/heartbeat" {
			t.Errorf("unexpected heartbeat request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("X-Agent-Key") != "synthetic-loop-key" {
			t.Error("heartbeat did not use the synthetic test credential")
		}
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, err := NewSecrustClient(AgentConfig{
		ServerURL: server.URL,
		HostID:    "synthetic-loop-host",
		AgentKey:  "synthetic-loop-key",
	})
	if err != nil {
		t.Fatalf("create synthetic heartbeat client: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runHeartbeatLoop(ctx, client, 10*time.Millisecond)
	}()

	deadline := time.After(time.Second)
	for requests.Load() < 3 {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatalf("heartbeat loop sent %d requests, want at least 3", requests.Load())
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("heartbeat loop did not stop after context cancellation")
	}
	if requests.Load() < 3 {
		t.Fatalf("heartbeat count after shutdown = %d, want at least 3", requests.Load())
	}
}

func TestContinuousCollectionLoopRunsImmediatelyRepeatsAndStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var cycles atomic.Int32
	go func() {
		defer close(done)
		runContinuousCollectionLoop(ctx, 10*time.Millisecond, func(context.Context) error {
			if cycles.Add(1) == 3 {
				cancel()
			}
			return nil
		})
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("continuous collection loop did not stop after cancellation")
	}
	if got := cycles.Load(); got != 3 {
		t.Fatalf("collection cycles = %d, want exactly 3", got)
	}
}
