package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBuildSecurityEventQueryUsesChannelScopedRecordCursor(t *testing.T) {
	initial := buildSecurityEventQuery(0)
	if !strings.Contains(initial, "EventID=4624") || !strings.Contains(initial, "EventID=4625") ||
		!strings.Contains(initial, "EventID=4672") || strings.Contains(initial, "EventRecordID >") {
		t.Fatalf("unexpected initial Security event query: %q", initial)
	}
	resumed := buildSecurityEventQuery(987654321)
	if !strings.Contains(resumed, "EventRecordID > 987654321") {
		t.Fatalf("resumed query does not use the EventRecordID cursor: %q", resumed)
	}
}

func TestParseEventLogBoundsAndAssessRollover(t *testing.T) {
	bounds, err := parseEventLogBounds("numberOfLogRecords: 500\r\noldestRecordNumber: 700\r\n")
	if err != nil {
		t.Fatalf("parse synthetic log info: %v", err)
	}
	if bounds.OldestRecordID != 700 || bounds.NewestRecordID != 1199 || bounds.RecordCount != 500 {
		t.Fatalf("unexpected bounds: %+v", bounds)
	}

	gap := assessEventLogCursor(securityEventChannel, 600, bounds)
	if !gap.RetentionGap || gap.LogReset || gap.StartRecordID != 600 {
		t.Fatalf("retention gap assessment mismatch: %+v", gap)
	}
	reset := assessEventLogCursor(securityEventChannel, 2000, bounds)
	if !reset.LogReset || reset.StartRecordID != 0 {
		t.Fatalf("log reset assessment mismatch: %+v", reset)
	}
	channelChange := assessEventLogCursor("OtherChannel", 100, bounds)
	if !channelChange.ChannelChange || channelChange.StartRecordID != 0 {
		t.Fatalf("channel change assessment mismatch: %+v", channelChange)
	}
	initial := assessEventLogCursor("", 0, bounds)
	if initial.StartRecordID != 0 || initial.RetentionGap || initial.LogReset {
		t.Fatalf("initial collection should start at retained records without a prior gap: %+v", initial)
	}
}

func TestInitialEventCursorBoundsFirstRunToRecentRecords(t *testing.T) {
	got := initialEventCursor(eventLogBounds{
		OldestRecordID: 700,
		NewestRecordID: 28100,
		RecordCount:    27401,
	}, 10)
	if got != 28090 {
		t.Fatalf("recent-record cursor = %d, want 28090", got)
	}
	got = initialEventCursor(eventLogBounds{
		OldestRecordID: 700,
		NewestRecordID: 703,
		RecordCount:    4,
	}, 10)
	if got != 699 {
		t.Fatalf("short-log cursor = %d, want oldest record minus one (699)", got)
	}
	if got := initialEventCursor(eventLogBounds{}, 10); got != 0 {
		t.Fatalf("empty-log cursor = %d, want 0", got)
	}
}

func TestDrainEventPagesProcesses1000SameTimestampRecordsInRecordOrder(t *testing.T) {
	events := make([]SecurityEvent, 1000)
	for index := range events {
		events[index] = syntheticBacklogEvent(uint64(index+1), "2026-11-23T10:15:30Z")
	}
	queryCount := 0
	processed := make([]uint64, 0, len(events))
	processCount := 0
	read := func(_ context.Context, after uint64, limit int) ([]SecurityEvent, error) {
		queryCount++
		page := make([]SecurityEvent, 0, limit)
		for _, event := range events {
			recordID, _ := strconv.ParseUint(event.RecordID, 10, 64)
			if recordID > after {
				page = append(page, event)
				if len(page) == limit {
					break
				}
			}
		}
		return page, nil
	}
	process := func(_ context.Context, page []SecurityEvent) error {
		processCount++
		if len(page) == 0 || len(page) > eventPageSize {
			return fmt.Errorf("invalid batch size %d", len(page))
		}
		for _, event := range page {
			recordID, _ := strconv.ParseUint(event.RecordID, 10, 64)
			processed = append(processed, recordID)
		}
		return nil
	}
	if err := drainEventPages(context.Background(), 0, read, process); err != nil {
		t.Fatalf("drain 1000-event backlog: %v", err)
	}
	if len(processed) != 1000 || processCount != 10 || queryCount != 11 {
		t.Fatalf("drained events=%d pages=%d queries=%d; want 1000/10/11", len(processed), processCount, queryCount)
	}
	for index, recordID := range processed {
		if recordID != uint64(index+1) {
			t.Fatalf("record order/gap at index %d: got %d", index, recordID)
		}
	}
}

func TestDrainEventPagesEnforcesPerCycleCapAcrossPages(t *testing.T) {
	events := make([]SecurityEvent, 250)
	for index := range events {
		events[index] = syntheticBacklogEvent(uint64(index+1), "2026-11-23T10:15:30Z")
	}
	var processed []uint64
	var requestedLimits []int
	read := func(_ context.Context, after uint64, limit int) ([]SecurityEvent, error) {
		requestedLimits = append(requestedLimits, limit)
		page := make([]SecurityEvent, 0, limit)
		for _, event := range events {
			recordID, _ := strconv.ParseUint(event.RecordID, 10, 64)
			if recordID > after {
				page = append(page, event)
				if len(page) == limit {
					break
				}
			}
		}
		return page, nil
	}
	process := func(_ context.Context, page []SecurityEvent) error {
		for _, event := range page {
			recordID, _ := strconv.ParseUint(event.RecordID, 10, 64)
			processed = append(processed, recordID)
		}
		return nil
	}
	if err := drainEventPagesLimited(context.Background(), 0, 105, read, process); err != nil {
		t.Fatalf("drain capped backlog: %v", err)
	}
	if len(processed) != 105 {
		t.Fatalf("processed %d events, want exactly 105", len(processed))
	}
	if len(requestedLimits) != 2 || requestedLimits[0] != eventPageSize || requestedLimits[1] != 5 {
		t.Fatalf("reader limits = %v, want [100 5]", requestedLimits)
	}
	if processed[len(processed)-1] != 105 {
		t.Fatalf("last processed record ID = %d, want 105", processed[len(processed)-1])
	}
}

func TestDrainEventPagesResumesAfterPartialFailure(t *testing.T) {
	previousDirectory := DataDirectory
	DataDirectory = t.TempDir()
	t.Cleanup(func() { DataDirectory = previousDirectory })
	if err := saveJSON("agent_state.json", AgentState{}); err != nil {
		t.Fatalf("initialize page checkpoint: %v", err)
	}

	events := make([]SecurityEvent, 250)
	for index := range events {
		events[index] = syntheticBacklogEvent(uint64(index+1), "2026-11-23T10:15:30Z")
	}
	read := func(_ context.Context, after uint64, limit int) ([]SecurityEvent, error) {
		page := make([]SecurityEvent, 0, limit)
		for _, event := range events {
			recordID, _ := strconv.ParseUint(event.RecordID, 10, 64)
			if recordID > after {
				page = append(page, event)
				if len(page) == limit {
					break
				}
			}
		}
		return page, nil
	}

	pageAttempts := 0
	err := drainEventPages(context.Background(), 0, read, func(_ context.Context, page []SecurityEvent) error {
		pageAttempts++
		if pageAttempts == 2 {
			return fmt.Errorf("synthetic unavailable backend")
		}
		return persistSyntheticPageCheckpoint(t, page)
	})
	if err == nil {
		t.Fatal("synthetic backend failure was not returned")
	}
	stateAfterFailure, err := loadAgentCheckpoint()
	if err != nil || stateAfterFailure.LastEventRecordID != 100 {
		t.Fatalf("partial failure should leave the accepted disk cursor at 100; state=%+v error=%v", stateAfterFailure, err)
	}

	processedAfterRestart := 0
	if err := drainEventPages(context.Background(), stateAfterFailure.LastEventRecordID, read, func(_ context.Context, page []SecurityEvent) error {
		processedAfterRestart += len(page)
		return persistSyntheticPageCheckpoint(t, page)
	}); err != nil {
		t.Fatalf("resume after simulated restart: %v", err)
	}
	stateAfterRestart, err := loadAgentCheckpoint()
	if err != nil || processedAfterRestart != 150 || stateAfterRestart.LastEventRecordID != 250 {
		t.Fatalf("resume processed %d records at cursor %d; want 150 and 250 (error=%v)",
			processedAfterRestart, stateAfterRestart.LastEventRecordID, err)
	}
}

func TestDrainEventPagesDoesNotAdvanceDuringMultiCycleOutage(t *testing.T) {
	events := make([]SecurityEvent, 225)
	for index := range events {
		events[index] = syntheticBacklogEvent(uint64(index+1), "2026-11-23T10:15:30Z")
	}
	read := func(_ context.Context, after uint64, limit int) ([]SecurityEvent, error) {
		page := make([]SecurityEvent, 0, limit)
		for _, event := range events {
			recordID, _ := strconv.ParseUint(event.RecordID, 10, 64)
			if recordID > after {
				page = append(page, event)
				if len(page) == limit {
					break
				}
			}
		}
		return page, nil
	}
	persistedRecordID := uint64(0)
	for outageCycle := 0; outageCycle < 3; outageCycle++ {
		err := drainEventPages(context.Background(), persistedRecordID, read,
			func(context.Context, []SecurityEvent) error { return fmt.Errorf("synthetic prolonged outage") },
		)
		if err == nil || persistedRecordID != 0 {
			t.Fatalf("outage cycle %d advanced cursor to %d or returned no error", outageCycle, persistedRecordID)
		}
	}
	processed := 0
	if err := drainEventPages(context.Background(), persistedRecordID, read, func(_ context.Context, page []SecurityEvent) error {
		processed += len(page)
		persistedRecordID, _ = strconv.ParseUint(page[len(page)-1].RecordID, 10, 64)
		return nil
	}); err != nil {
		t.Fatalf("resume after prolonged outage: %v", err)
	}
	if processed != len(events) || persistedRecordID != uint64(len(events)) {
		t.Fatalf("recovery processed %d records at cursor %d; want %d", processed, persistedRecordID, len(events))
	}
}

func TestDrainEventPagesDoesNotAdvanceRejectedPage(t *testing.T) {
	events := []SecurityEvent{
		syntheticBacklogEvent(1, "2026-11-23T10:15:30Z"),
		syntheticBacklogEvent(2, "2026-11-23T10:15:30Z"),
	}
	persistedRecordID := uint64(0)
	err := drainEventPages(context.Background(), persistedRecordID,
		func(context.Context, uint64, int) ([]SecurityEvent, error) { return events, nil },
		func(context.Context, []SecurityEvent) error { return fmt.Errorf("synthetic invalid batch") },
	)
	if err == nil || persistedRecordID != 0 {
		t.Fatalf("rejected page advanced the cursor: error=%v cursor=%d", err, persistedRecordID)
	}
}

func syntheticBacklogEvent(recordID uint64, timestamp string) SecurityEvent {
	return SecurityEvent{
		EventID:     4625,
		RecordID:    strconv.FormatUint(recordID, 10),
		Channel:     securityEventChannel,
		Timestamp:   timestamp,
		Computer:    "synthetic-host",
		AccountName: "synthetic-user",
		EventType:   "failed_logon",
		SourceIP:    "192.0.2.10",
		Severity:    "low",
	}
}

func persistSyntheticPageCheckpoint(t *testing.T, page []SecurityEvent) error {
	t.Helper()
	if len(page) == 0 {
		return fmt.Errorf("cannot checkpoint an empty page")
	}
	latestTime := parseEventTime(page[0].Timestamp)
	var latestRecordID uint64
	for _, event := range page {
		if parsed := parseEventTime(event.Timestamp); parsed.After(latestTime) {
			latestTime = parsed
		}
		parsedRecordID, err := strconv.ParseUint(event.RecordID, 10, 64)
		if err != nil {
			return err
		}
		if parsedRecordID > latestRecordID {
			latestRecordID = parsedRecordID
		}
	}
	return updateAgentCheckpoint(latestTime.Format(time.RFC3339Nano), securityEventChannel, latestRecordID)
}
