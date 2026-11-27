package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestToSecrustEvent(t *testing.T) {
	input := SecurityEvent{
		EventID:     4625,
		Timestamp:   "2026-10-29T01:47:35.4760000Z",
		Computer:    "PARAG",
		AccountName: "test-user",
		EventType:   "failed_logon",
		SourceIP:    "-",
		RiskScore:   50,
		Severity:    "medium",
	}

	got, err := ToSecrustEvent(input)
	if err != nil {
		t.Fatal(err)
	}

	if got.EventUID == "" {
		t.Fatal("event UID must not be empty")
	}
	if got.EventID != input.EventID {
		t.Fatalf("event ID mismatch: got %d", got.EventID)
	}
	if got.SourceIP != "" {
		t.Fatalf("expected invalid placeholder IP to be omitted, got %q", got.SourceIP)
	}
	if got.OccurredAt != "2026-10-29T01:47:35.476Z" {
		t.Fatalf("unexpected normalized timestamp: %s", got.OccurredAt)
	}

	second, err := ToSecrustEvent(input)
	if err != nil {
		t.Fatal(err)
	}
	if got.EventUID != second.EventUID {
		t.Fatal("event UID should be stable for identical events")
	}
}

func TestToSecrustEventRejectsInvalidTimestamp(t *testing.T) {
	_, err := ToSecrustEvent(SecurityEvent{
		EventID:   4624,
		Timestamp: "not-a-timestamp",
		Severity:  "low",
	})
	if err == nil {
		t.Fatal("expected invalid timestamp to be rejected")
	}
}

func TestClientDoesNotForwardCredentialToRedirectTarget(t *testing.T) {
	var targetRequests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Agent-Key") != "" {
			t.Error("agent credential was forwarded to redirect target")
		}
		targetRequests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirect.Close()

	client := testSecrustClient(t, redirect.URL)
	if err := client.SendHeartbeat(context.Background()); err == nil {
		t.Fatal("expected the redirect response to be rejected")
	}
	if targetRequests.Load() != 0 {
		t.Fatalf("redirect target received %d request(s)", targetRequests.Load())
	}
}

func TestRetryWithBackoffRetriesTransientServerErrors(t *testing.T) {
	var attempts atomic.Int32
	err := retryWithBackoff(context.Background(), func(context.Context) error {
		if attempts.Add(1) == 1 {
			return responseStatusError{statusCode: http.StatusServiceUnavailable}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("retry should recover after a transient response: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected two attempts, got %d", attempts.Load())
	}
}

func TestRetryWithBackoffRetriesNetworkFailures(t *testing.T) {
	var attempts atomic.Int32
	err := retryWithBackoff(context.Background(), func(context.Context) error {
		if attempts.Add(1) == 1 {
			return &net.DNSError{Err: "synthetic DNS failure", Name: "secrust.invalid"}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("retry should recover after a transient network failure: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected two attempts, got %d", attempts.Load())
	}
}

func TestRetryWithBackoffDoesNotRetryUnauthorized(t *testing.T) {
	var attempts atomic.Int32
	err := retryWithBackoff(context.Background(), func(context.Context) error {
		attempts.Add(1)
		return responseStatusError{statusCode: http.StatusUnauthorized}
	})
	if err == nil {
		t.Fatal("expected unauthorized response to remain an error")
	}
	if attempts.Load() != 1 {
		t.Fatalf("expected one attempt for unauthorized response, got %d", attempts.Load())
	}
}

func TestUploadEventsAndCheckpointReportsLocalWriteFailure(t *testing.T) {
	previousDirectory := DataDirectory
	DataDirectory = filepath.Join(t.TempDir(), "missing-agent-data")
	t.Cleanup(func() { DataDirectory = previousDirectory })

	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := testSecrustClient(t, server.URL)
	event := SecurityEvent{
		EventID:   4625,
		Timestamp: "2026-11-23T10:15:30Z",
		EventType: "failed_logon",
		Severity:  "low",
	}
	if err := uploadEventsAndCheckpoint(context.Background(), client, []SecurityEvent{event}); err == nil {
		t.Fatal("expected checkpoint write failure to be returned after upload")
	}
	if requests.Load() != 1 {
		t.Fatalf("expected one accepted event request before checkpoint error, got %d", requests.Load())
	}
}

func TestUploadEventsAndCheckpointPreservesCheckpointOnNetworkFailure(t *testing.T) {
	previousDirectory := DataDirectory
	DataDirectory = t.TempDir()
	t.Cleanup(func() { DataDirectory = previousDirectory })

	const checkpoint = "2026-11-23T10:15:30Z"
	if err := saveJSON("agent_state.json", AgentState{LastEventTimestamp: checkpoint}); err != nil {
		t.Fatalf("initialize checkpoint: %v", err)
	}
	client := testSecrustClient(t, "http://127.0.0.1:8080")
	var attempts atomic.Int32
	client.http.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts.Add(1)
		return nil, &net.DNSError{Err: "synthetic network failure", Name: "secrust.invalid"}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := uploadEventsAndCheckpoint(ctx, client, []SecurityEvent{{
		EventID:   4625,
		Timestamp: "2026-11-23T10:16:30Z",
		EventType: "failed_logon",
		Severity:  "low",
	}})
	if err == nil {
		t.Fatal("expected upload to fail while the synthetic network is unavailable")
	}
	if attempts.Load() != 1 {
		t.Fatalf("expected one request before context canceled the retry wait, got %d", attempts.Load())
	}
	if got := loadLastEventTimestamp(); got != checkpoint {
		t.Fatalf("checkpoint advanced after failed network delivery: got %q, want %q", got, checkpoint)
	}
}
