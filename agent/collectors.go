package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const collectorStateName = "collector_state.json"

type CollectorConfig struct {
	EventIDs                 []int               `json:"event_ids"`
	IntervalSeconds          int                 `json:"interval_seconds,omitempty"`
	BatchSize                int                 `json:"batch_size,omitempty"`
	MaxEvents                int                 `json:"max_events_per_cycle,omitempty"`
	InitialLookback          int                 `json:"initial_record_lookback,omitempty"`
	AddressMode              string              `json:"address_mode,omitempty"`
	AccountMode              string              `json:"account_mode,omitempty"`
	ScriptIndicators         bool                `json:"script_indicators,omitempty"`
	FailedLogonThreshold     int                 `json:"failed_logon_threshold,omitempty"`
	FailedLogonWindowSeconds int                 `json:"failed_logon_window_seconds,omitempty"`
	NetworkBlockedOnly       bool                `json:"network_blocked_only,omitempty"`
	DestinationPolicies      []destinationPolicy `json:"destination_policies,omitempty"`
}

func validateCollectors(settings map[string]CollectorConfig) error {
	for channel, config := range settings {
		kinds, known := channelKinds[channel]
		if !known || len(config.EventIDs) > 30 {
			return fmt.Errorf("invalid collector channel or event allowlist length")
		}
		seen := make(map[int]bool, len(config.EventIDs))
		for _, id := range config.EventIDs {
			if _, ok := kinds[id]; !ok || seen[id] {
				return fmt.Errorf("invalid or duplicate collector event ID: %d", id)
			}
			seen[id] = true
		}
		if config.IntervalSeconds != 0 && (config.IntervalSeconds < 30 || config.IntervalSeconds > 3600) ||
			config.BatchSize < 0 || config.BatchSize > 100 || config.MaxEvents < 0 || config.MaxEvents > 1000 ||
			config.InitialLookback < 0 || config.InitialLookback > 1000 ||
			config.AddressMode != "" && config.AddressMode != "masked" && config.AddressMode != "off" ||
			config.AccountMode != "" && config.AccountMode != "protected" && config.AccountMode != "off" {
			return fmt.Errorf("invalid settings for collector %s", channel)
		}
		if config.FailedLogonThreshold != 0 && (channel != securityEventChannel ||
			config.FailedLogonThreshold < 2 || config.FailedLogonThreshold > 100 ||
			config.FailedLogonWindowSeconds < 30 || config.FailedLogonWindowSeconds > 3600) ||
			config.FailedLogonThreshold == 0 && config.FailedLogonWindowSeconds != 0 {
			return fmt.Errorf("invalid failed-logon correlation configuration")
		}
		if err := validateNetworkConfig(channel, config); err != nil {
			return err
		}
	}
	return nil
}

type collectorProgress struct {
	RecordID       uint64                  `json:"record_id,omitempty"`
	Anchor         string                  `json:"anchor,omitempty"`
	Generation     uint64                  `json:"generation,omitempty"`
	Initialized    bool                    `json:"initialized,omitempty"`
	Status         string                  `json:"status"`
	LastAttempt    time.Time               `json:"last_attempt,omitempty"`
	LastCollection time.Time               `json:"last_collection,omitempty"`
	LastUpload     time.Time               `json:"last_upload,omitempty"`
	Failures       uint64                  `json:"failures"`
	Filtered       uint64                  `json:"filtered"`
	RetentionGaps  uint64                  `json:"retention_gaps"`
	CheckpointLag  uint64                  `json:"checkpoint_lag,omitempty"`
	PendingPage    int                     `json:"pending_page_events,omitempty"`
	AuthTracks     map[string]logonTrack   `json:"auth_tracks,omitempty"`
	ProcessTracks  map[uint64]processTrack `json:"process_tracks,omitempty"`
}

type collectedEvent struct {
	recordID  uint64
	timestamp string
	event     SecrustEvent
	eligible  bool
}

type collectorSource interface {
	bounds(context.Context, string) (eventLogBounds, error)
	page(context.Context, string, string, int) (string, error)
}

var (
	errCollectorMissing   = errors.New("event channel missing")
	errCollectorDenied    = errors.New("event channel access denied")
	errCollectorMalformed = errors.New("malformed event log page")
)

func collectorQuery(ids []int, cursor uint64) string {
	values := make([]string, 0, len(ids))
	for _, id := range ids {
		values = append(values, "EventID="+strconv.Itoa(id))
	}
	return fmt.Sprintf("*[System[(%s) and EventRecordID > %d]]", strings.Join(values, " or "), cursor)
}

// Windows Event Log rejects long XPath predicates. Query bounded disjoint
// ID groups from the same cursor, then keep the globally oldest records.
// No partial result can advance the cursor if any query fails.
func readCollectorPage(ctx context.Context, source collectorSource, channel, key string, cfg CollectorConfig,
	generation, after uint64, limit int) ([]collectedEvent, error) {
	const predicateLimit = 16
	rows := make([]collectedEvent, 0, limit)
	for ids := range slices.Chunk(cfg.EventIDs, predicateLimit) {
		subset := cfg
		subset.EventIDs = ids
		output, err := source.page(ctx, channel, collectorQuery(ids, after), limit)
		if err != nil {
			return nil, err
		}
		group, err := parseCollectorPage(output, channel, key, subset, generation, limit)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errCollectorMalformed, err)
		}
		rows = append(rows, group...)
	}
	slices.SortFunc(rows, func(a, b collectedEvent) int {
		if a.recordID < b.recordID {
			return -1
		}
		if a.recordID > b.recordID {
			return 1
		}
		return 0
	})
	return rows[:min(len(rows), limit)], nil
}

func decodeCollectorRecords(output string, visit func(windowsEventRecord) error) error {
	output = strings.TrimSpace(strings.TrimPrefix(output, "\uFEFF"))
	if strings.HasPrefix(output, "<?xml") {
		if end := strings.Index(output, "?>"); end >= 0 {
			output = output[end+2:]
		}
	}
	decoder := xml.NewDecoder(io.MultiReader(strings.NewReader("<Events>"), strings.NewReader(output), strings.NewReader("</Events>")))
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("invalid collector XML")
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "Event" {
			continue
		}
		var record windowsEventRecord
		if err := decoder.DecodeElement(&record, &start); err != nil {
			return fmt.Errorf("invalid collector event XML")
		}
		if err := visit(record); err != nil {
			return err
		}
	}
}

func parseCollectorPage(output, channel, key string, settings CollectorConfig, generation uint64, limit int) ([]collectedEvent, error) {
	page := make([]collectedEvent, 0, limit)
	err := decodeCollectorRecords(output, func(r windowsEventRecord) error {
		id := r.System.EventID
		kind, ok := channelKinds[channel][id]
		if len(page) >= limit || r.System.Channel != channel || !ok || !slices.Contains(settings.EventIDs, id) {
			return fmt.Errorf("event outside collector selection")
		}
		n, err := strconv.ParseUint(r.System.EventRecordID, 10, 64)
		stamp := parseEventTime(r.System.TimeCreated.SystemTime)
		if err != nil || n == 0 || stamp.IsZero() {
			return fmt.Errorf("collector event is missing valid identity")
		}
		when := stamp.UTC().Format(time.RFC3339Nano)
		data := make(map[string]string, len(r.EventData.Data))
		for _, field := range r.EventData.Data {
			data[field.Name] = strings.TrimSpace(field.Value)
		}
		details, keep := collectorDetails(kind, id, data, r.System.Execution.ProcessID, settings, key)
		if id == 4688 {
			pid, _ := details["process_id"].(uint64)
			parent, _ := details["parent_id"].(uint64)
			if knownCollectorProcess(pid, parent, data["NewProcessName"], stamp) {
				details["collector_activity"] = true
			}
		}
		row := collectedEvent{recordID: n, timestamp: when, eligible: keep}
		if keep {
			details["schema_version"] = 2
			details["channel"] = channel
			details["record_id"] = strconv.FormatUint(n, 10)
			details["generation"] = generation
			fingerprint := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d|%d|%s", channel, generation, n, id, when)))
			uid := hex.EncodeToString(fingerprint[:])
			if channel == securityEventChannel && generation == 0 && (id == 4624 || id == 4625 || id == 4672) {
				account := data["TargetUserName"]
				if account == "" || id == 4672 {
					account = data["SubjectUserName"]
				}
				legacy, err := ToSecrustEvent(SecurityEvent{EventID: id, RecordID: r.System.EventRecordID,
					Timestamp: when, Computer: strings.TrimSpace(r.System.Computer), AccountName: account,
					ProcessName: data["ProcessName"], SourceIP: data["IpAddress"], LogonType: data["LogonType"], Severity: "low"})
				if err != nil {
					return err
				}
				uid = legacy.EventUID
			}
			risk := 0
			if id == 4625 {
				risk = 5
			}
			row.event = SecrustEvent{EventUID: uid, EventID: id, EventType: kind.name, Severity: "info",
				RiskScore: risk, OccurredAt: when, Details: details}
		}
		page = append(page, row)
		return nil
	})
	return page, err
}

func loadCollectorState() (map[string]collectorProgress, error) {
	path := filepath.Join(DataDirectory, collectorStateName)
	state := make(map[string]collectorProgress)
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		legacy, err := loadAgentCheckpoint()
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read legacy checkpoint: %w", err)
		}
		if legacy.LastEventChannel == securityEventChannel && legacy.LastEventRecordID != 0 {
			state[securityEventChannel] = collectorProgress{RecordID: legacy.LastEventRecordID, Initialized: true}
		}
		return state, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (64<<10)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 64<<10 {
		return nil, fmt.Errorf("collector state exceeds its size limit")
	}
	if err := json.Unmarshal(data, &state); err != nil || state == nil || len(state) > len(channelKinds) {
		return nil, fmt.Errorf("invalid collector state")
	}
	for channel, cursor := range state {
		if _, ok := channelKinds[channel]; !ok || cursor.Anchor != "" && parseEventTime(cursor.Anchor).IsZero() ||
			len(cursor.AuthTracks) > 96 || len(cursor.ProcessTracks) > maxTrackedProcesses {
			return nil, fmt.Errorf("invalid collector checkpoint")
		}
	}
	return state, nil
}

func saveCollectorState(state map[string]collectorProgress) error {
	return saveProtectedCollectorJSON(collectorStateName, state)
}

func saveProtectedCollectorJSON(name string, state any) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	target := filepath.Join(DataDirectory, name)
	file, err := os.CreateTemp(DataDirectory, "collector-state-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err = restrictPathAccess(file.Name(), false); err == nil {
		if _, err = file.Write(data); err == nil {
			err = file.Sync()
		}
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), target)
}

func runConfiguredCollectors(ctx context.Context, cfg AgentConfig) error {
	client, err := NewSecrustClient(cfg)
	if err != nil {
		return err
	}
	send := func(ctx context.Context, events []SecrustEvent) error {
		timeout, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		return retryWithBackoff(timeout, func(attempt context.Context) error { return client.SendEvents(attempt, events) })
	}
	now := time.Now().UTC()
	var usbErr error
	if cfg.USBInventory != nil && cfg.USBInventory.Enabled && ctx.Value(usbWorkerKey{}) == nil {
		usbErr = collectNativeUSB(ctx, *cfg.USBInventory, cfg.AgentKey, send, now)
	}
	state, err := loadCollectorState()
	if err != nil {
		return errors.Join(usbErr, err)
	}
	return errors.Join(usbErr, runCollectors(ctx, nativeCollectorSource{}, cfg, state, saveCollectorState, send, now))
}

func runCollectors(ctx context.Context, source collectorSource, cfg AgentConfig, state map[string]collectorProgress,
	save func(map[string]collectorProgress) error, send func(context.Context, []SecrustEvent) error, now time.Time) error {
	urgent, _ := ctx.Value(urgentCollectorChannels{}).(map[string]bool)
	channels := make([]string, 0, len(cfg.Collectors))
	for channel := range cfg.Collectors {
		channels = append(channels, channel)
	}
	slices.Sort(channels)
	for _, channel := range channels {
		if err := ctx.Err(); err != nil {
			return err
		}
		if urgent != nil && !urgent[channel] {
			continue
		}
		config, cursor := cfg.Collectors[channel], state[channel]
		if len(config.EventIDs) == 0 {
			if cursor.Status != "disabled" {
				cursor.Status = "disabled"
				state[channel] = cursor
				if err := save(state); err != nil {
					return err
				}
			}
			continue
		}
		if config.IntervalSeconds == 0 {
			config.IntervalSeconds = 30
		}
		if urgent == nil && cursor.Status != "disabled" && now.After(cursor.LastAttempt) && now.Sub(cursor.LastAttempt) < time.Duration(config.IntervalSeconds)*time.Second {
			continue
		}
		cursor.LastAttempt = now
		commit := func(updated collectorProgress) error {
			prior := state[channel]
			state[channel] = updated
			if err := save(state); err != nil {
				state[channel] = prior
				return err
			}
			return nil
		}
		if err := collectChannel(ctx, source, channel, config, cfg.AgentKey, cursor, commit, send, now); err != nil {
			return err // a failed state write must never be treated as a committed cursor
		}
	}
	return nil
}

func collectChannel(ctx context.Context, source collectorSource, channel string, config CollectorConfig, key string,
	cursor collectorProgress, commit func(collectorProgress) error, send func(context.Context, []SecrustEvent) error, now time.Time) error {
	fail := func(err error, status string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, errCollectorMissing) {
			status = "missing"
		}
		if errors.Is(err, errCollectorDenied) {
			status = "permission_denied"
		}
		cursor.Status, cursor.Failures = status, cursor.Failures+1
		log.Printf("collector %s: %s", channel, status)
		return commit(cursor)
	}
	bounds, err := source.bounds(ctx, channel)
	if err != nil {
		return fail(err, "unavailable")
	}
	if bounds.RecordCount == 0 {
		cursor.Status, cursor.LastCollection = "empty", now
		cursor.CheckpointLag, cursor.PendingPage = 0, 0
		return commit(cursor)
	}
	if cursor.RecordID < bounds.NewestRecordID {
		cursor.CheckpointLag = bounds.NewestRecordID - cursor.RecordID
	} else {
		cursor.CheckpointLag = 0
	}
	next := cursor
	reset := cursor.RecordID > bounds.NewestRecordID
	if !reset && cursor.Anchor != "" && cursor.RecordID >= bounds.OldestRecordID {
		query := fmt.Sprintf("*[System[EventRecordID=%d]]", cursor.RecordID)
		xml, err := source.page(ctx, channel, query, 1)
		if err != nil {
			return fail(err, "unavailable")
		}
		var matched bool
		err = decodeCollectorRecords(xml, func(r windowsEventRecord) error {
			matched = r.System.Channel == channel && r.System.EventRecordID == strconv.FormatUint(cursor.RecordID, 10) &&
				parseEventTime(r.System.TimeCreated.SystemTime).Equal(parseEventTime(cursor.Anchor))
			return nil
		})
		if err != nil {
			return fail(err, "malformed_record")
		}
		reset = !matched
	}
	if reset {
		if next.Generation == ^uint64(0) {
			return fail(nil, "invalid_cursor")
		}
		next.Generation++
		next.RecordID, next.Anchor = 0, ""
		next.AuthTracks = nil
		next.ProcessTracks = nil
		log.Printf("collector %s: log reset or replaced cursor", channel)
	} else if cursor.Initialized && cursor.RecordID < bounds.OldestRecordID && bounds.OldestRecordID-cursor.RecordID > 1 {
		next.RetentionGaps++
		log.Printf("collector %s: potential retention gap", channel)
	}
	if !next.Initialized {
		next.Initialized = true
		next.RecordID = initialEventCursor(bounds, config.InitialLookback)
	}
	limit, remaining := config.BatchSize, config.MaxEvents
	if limit == 0 {
		limit = 50
	}
	if remaining == 0 {
		remaining = 100
	}
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		pageLimit := min(limit, remaining)
		rows, err := readCollectorPage(ctx, source, channel, key, config, next.Generation, next.RecordID, pageLimit)
		if err != nil {
			if errors.Is(err, errCollectorMalformed) {
				return fail(err, "malformed_record")
			}
			return fail(err, "unavailable")
		}
		pending := make([]SecrustEvent, 0, len(rows))
		for _, row := range rows {
			if row.recordID <= next.RecordID {
				return fail(nil, "invalid_cursor")
			}
			next.RecordID, next.Anchor = row.recordID, row.timestamp
			if row.eligible {
				pending = append(pending, row.event)
			} else {
				next.Filtered++
			}
		}
		if len(pending) > 0 {
			if channel == securityEventChannel && (slices.Contains(config.EventIDs, 4688) || slices.Contains(config.EventIDs, 4689)) {
				next.ProcessTracks = correlateProcessPage(pending, next.ProcessTracks)
			}
			pending, next.AuthTracks = correlateEndpointEvents(pending, config, next.AuthTracks)
			if err := send(ctx, pending); err != nil {
				cursor.PendingPage = len(pending)
				return fail(err, "delivery_failed")
			}
			next.LastUpload = now
			log.Println("[+] Secrust event delivery accepted")
		}
		next.Status, next.LastCollection = "operational", now
		next.CheckpointLag, next.PendingPage = 0, 0
		if next.RecordID < bounds.NewestRecordID {
			next.CheckpointLag = bounds.NewestRecordID - next.RecordID
		}
		if err := commit(next); err != nil {
			return err
		}
		cursor = next
		if len(rows) < pageLimit {
			return nil
		}
		remaining -= len(rows)
	}
	return nil
}
