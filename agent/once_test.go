package main

import (
	"context"
	"errors"
	"testing"
)

func TestRunAgentOnceSendsOneHeartbeatAndCollectsOnce(t *testing.T) {
	heartbeats, collections := 0, 0
	err := runAgentOnce(context.Background(), func(context.Context) error {
		heartbeats++
		return nil
	}, func(context.Context) error {
		collections++
		return nil
	})
	if err != nil {
		t.Fatalf("one-shot run failed: %v", err)
	}
	if heartbeats != 1 || collections != 1 {
		t.Fatalf("heartbeat calls=%d collection calls=%d, want 1/1", heartbeats, collections)
	}
}

func TestRunAgentOnceDoesNotCollectAfterHeartbeatFailure(t *testing.T) {
	heartbeats, collections := 0, 0
	wantErr := errors.New("synthetic heartbeat rejection")
	err := runAgentOnce(context.Background(), func(context.Context) error {
		heartbeats++
		return wantErr
	}, func(context.Context) error {
		collections++
		return nil
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("one-shot error=%v, want heartbeat failure", err)
	}
	if heartbeats != 1 || collections != 0 {
		t.Fatalf("heartbeat calls=%d collection calls=%d, want 1/0", heartbeats, collections)
	}
}
