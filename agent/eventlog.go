package main

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	securityEventChannel = "Security"
	eventPageSize        = 100
)

type eventLogBounds struct {
	OldestRecordID uint64
	NewestRecordID uint64
	RecordCount    uint64
}

type eventLogCursorAssessment struct {
	StartRecordID uint64
	RetentionGap  bool
	LogReset      bool
	ChannelChange bool
}

type eventPageReader func(context.Context, uint64, int) ([]SecurityEvent, error)
type eventPageProcessor func(context.Context, []SecurityEvent) error

func buildSecurityEventQuery(afterRecordID uint64) string {
	query := "*[System[(EventID=4624 or EventID=4625 or EventID=4672)"
	if afterRecordID > 0 {
		query += " and EventRecordID > " + strconv.FormatUint(afterRecordID, 10)
	}
	return query + "]]"
}

func parseEventLogBounds(output string) (eventLogBounds, error) {
	var oldest, count uint64
	var hasOldest, hasCount bool
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "oldestrecordnumber":
			parsed, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return eventLogBounds{}, fmt.Errorf("parse oldest event record number")
			}
			oldest, hasOldest = parsed, true
		case "numberoflogrecords":
			parsed, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return eventLogBounds{}, fmt.Errorf("parse event log record count")
			}
			count, hasCount = parsed, true
		}
	}
	if !hasOldest || !hasCount {
		return eventLogBounds{}, fmt.Errorf("event log metadata is missing record bounds")
	}
	if count == 0 {
		return eventLogBounds{}, nil
	}
	if oldest == 0 || count-1 > ^uint64(0)-oldest {
		return eventLogBounds{}, fmt.Errorf("event log metadata has invalid record bounds")
	}
	return eventLogBounds{
		OldestRecordID: oldest,
		NewestRecordID: oldest + count - 1,
		RecordCount:    count,
	}, nil
}

func assessEventLogCursor(channel string, recordID uint64, bounds eventLogBounds) eventLogCursorAssessment {
	assessment := eventLogCursorAssessment{StartRecordID: recordID}
	if recordID == 0 {
		return assessment
	}
	if channel != securityEventChannel {
		assessment.StartRecordID = 0
		assessment.ChannelChange = true
		return assessment
	}
	if bounds.RecordCount == 0 || recordID > bounds.NewestRecordID {
		assessment.StartRecordID = 0
		assessment.LogReset = true
		return assessment
	}
	if bounds.OldestRecordID > recordID && bounds.OldestRecordID-recordID > 1 {
		assessment.RetentionGap = true
	}
	return assessment
}

// initialEventCursor skips history older than the configured channel-record
// window for a new development endpoint. A zero lookback preserves the legacy
// behavior of starting at the oldest retained event.
func initialEventCursor(bounds eventLogBounds, lookback int) uint64 {
	if lookback <= 0 || bounds.RecordCount == 0 {
		return 0
	}
	start := uint64(0)
	if bounds.NewestRecordID > uint64(lookback) {
		start = bounds.NewestRecordID - uint64(lookback)
	}
	if bounds.OldestRecordID > 0 && start < bounds.OldestRecordID-1 {
		start = bounds.OldestRecordID - 1
	}
	return start
}

// drainEventPages holds at most one bounded query page in memory. The processor
// must return nil only after backend acceptance and durable checkpoint update.
func drainEventPages(
	ctx context.Context,
	afterRecordID uint64,
	read eventPageReader,
	process eventPageProcessor,
) error {
	return drainEventPagesLimited(ctx, afterRecordID, 0, read, process)
}

// drainEventPagesLimited optionally bounds the total number of eligible events
// accepted in one collection cycle. A zero limit preserves backlog-draining
// behavior for existing configurations.
func drainEventPagesLimited(
	ctx context.Context,
	afterRecordID uint64,
	maxEvents int,
	read eventPageReader,
	process eventPageProcessor,
) error {
	if maxEvents < 0 {
		return fmt.Errorf("maximum event count cannot be negative")
	}
	processed := 0
	for {
		pageLimit := eventPageSize
		if maxEvents > 0 && maxEvents-processed < pageLimit {
			pageLimit = maxEvents - processed
		}
		if pageLimit == 0 {
			return nil
		}
		page, err := read(ctx, afterRecordID, pageLimit)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			return nil
		}
		if len(page) > pageLimit {
			return fmt.Errorf("event reader returned %d records; maximum is %d", len(page), pageLimit)
		}

		type identifiedEvent struct {
			recordID uint64
			event    SecurityEvent
		}
		identified := make([]identifiedEvent, 0, len(page))
		for _, event := range page {
			if event.Channel != securityEventChannel {
				return fmt.Errorf("event record has unexpected channel")
			}
			recordID, err := strconv.ParseUint(strings.TrimSpace(event.RecordID), 10, 64)
			if err != nil || recordID == 0 {
				return fmt.Errorf("event record has invalid EventRecordID")
			}
			if recordID <= afterRecordID {
				return fmt.Errorf("event reader returned record %d at or before cursor %d", recordID, afterRecordID)
			}
			identified = append(identified, identifiedEvent{recordID: recordID, event: event})
		}
		sort.Slice(identified, func(i, j int) bool {
			return identified[i].recordID < identified[j].recordID
		})

		unique := make([]SecurityEvent, 0, len(identified))
		seen := make(map[uint64]SecurityEvent, len(identified))
		lastRecordID := afterRecordID
		for _, item := range identified {
			if previous, ok := seen[item.recordID]; ok {
				if previous != item.event {
					return fmt.Errorf("conflicting payloads for event record %d", item.recordID)
				}
				continue
			}
			seen[item.recordID] = item.event
			unique = append(unique, item.event)
			lastRecordID = item.recordID
		}
		if len(unique) == 0 {
			return fmt.Errorf("event reader returned a page without unique records")
		}
		if err := process(ctx, unique); err != nil {
			return err
		}
		processed += len(unique)
		afterRecordID = lastRecordID
		if len(page) < pageLimit || (maxEvents > 0 && processed >= maxEvents) {
			return nil
		}
	}
}
