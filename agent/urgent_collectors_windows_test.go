package main

import (
	"context"
	"testing"
	"time"
)

func TestRealtimeNativeDiskRegistration(t *testing.T) {
	signal, closeSubscription, err := subscribeUSBDiskNotifications()
	if err != nil {
		t.Fatal(err)
	}
	defer closeSubscription()
	if signal == nil {
		t.Fatal("missing disk notification queue")
	}
}

func TestRealtimeUrgentCollectionCoalesces(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	defer cancel()
	wake := make(chan string, 4)
	wake <- securityEventChannel
	wake <- securityEventChannel
	wake <- defenderChannel
	cycles := make(chan map[string]bool, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runCollectionLoopWithWake(ctx, time.Hour, wake, func(cycle context.Context) error {
			channels, _ := cycle.Value(urgentCollectorChannels{}).(map[string]bool)
			cycles <- channels
			return nil
		})
	}()
	first := <-cycles
	if first != nil {
		t.Fatal("initial cycle lost full collection")
	}
	select {
	case got := <-cycles:
		if len(got) != 2 || !got[securityEventChannel] || !got[defenderChannel] {
			t.Fatal("wake did not combine the queued channels")
		}
	case <-ctx.Done():
		t.Fatal("urgent collection waited for the normal timer")
	}
	cancel()
	<-done
}
