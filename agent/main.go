package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	AgentVersion       = "0.2.3"
	HostID             = "windows-agent"
	CollectionInterval = 30 * time.Second
)

var DataDirectory = `C:\ProgramData\SystemMonitor`

func initLogger() {
	logFilePath := filepath.Join(DataDirectory, "agent.log")

	if err := ensureSecureDataDirectory(DataDirectory); err != nil {
		log.Println("[!] Failed to create data directory:", err)
		return
	}

	file, err := os.OpenFile(
		logFilePath,
		os.O_APPEND|os.O_CREATE|os.O_WRONLY,
		0600,
	)

	if err != nil {
		log.Println("[!] Failed to open log file:", err)
		return
	}
	if err := restrictPathAccess(logFilePath, false); err != nil {
		_ = file.Close()
		log.Println("[!] Failed to restrict log file access:", err)
		return
	}

	log.SetOutput(&rotatingAgentLog{file: file, path: logFilePath, limit: 4 << 20})
	log.SetFlags(log.Ldate | log.Ltime)
}

type SecurityEvent struct {
	EventID     int    `json:"event_id"`
	RecordID    string `json:"record_id,omitempty"`
	Channel     string `json:"channel,omitempty"`
	Timestamp   string `json:"timestamp"`
	Computer    string `json:"computer"`
	AccountName string `json:"account"`
	EventType   string `json:"event_type"`
	LogonType   string `json:"logon_type,omitempty"`
	ProcessName string `json:"process,omitempty"`
	SourceIP    string `json:"source_ip,omitempty"`
	RiskScore   int    `json:"risk_score"`
	Severity    string `json:"severity"`
}

type Alert struct {
	ID          string `json:"id"`
	Timestamp   string `json:"timestamp"`
	HostID      string `json:"host_id"`
	AlertType   string `json:"alert_type"`
	Severity    string `json:"severity"`
	RiskScore   int    `json:"risk_score"`
	Description string `json:"description"`
	SourceIP    string `json:"source_ip,omitempty"`
	Account     string `json:"account,omitempty"`
}

type AgentState struct {
	AgentID            string `json:"agent_id"`
	Hostname           string `json:"hostname"`
	OS                 string `json:"os"`
	Version            string `json:"version"`
	Status             string `json:"status"`
	LastHeartbeat      string `json:"last_heartbeat"`
	LastEventTimestamp string `json:"last_event_timestamp"`
	LastEventChannel   string `json:"last_event_channel,omitempty"`
	LastEventRecordID  uint64 `json:"last_event_record_id,omitempty"`
}

func parseEventType(eventID int) string {
	switch eventID {
	case 4624:
		return "successful_logon"
	case 4625:
		return "failed_logon"
	case 4672:
		return "special_privilege"
	default:
		return "unknown"
	}
}

func deduplicateEvents(events []SecurityEvent) []SecurityEvent {
	seen := make(map[string]struct{})
	unique := make([]SecurityEvent, 0, len(events))

	for _, event := range events {
		key := fmt.Sprintf(
			"%d|%s|%s|%s|%s|%s|%s|%s",
			event.EventID,
			event.RecordID,
			event.Timestamp,
			event.Computer,
			event.AccountName,
			event.ProcessName,
			event.SourceIP,
			event.LogonType,
		)

		if _, exists := seen[key]; exists {
			continue
		}

		seen[key] = struct{}{}
		unique = append(unique, event)
	}

	return unique
}

type windowsEventRecord struct {
	System struct {
		EventID       int    `xml:"EventID"`
		EventRecordID string `xml:"EventRecordID"`
		Channel       string `xml:"Channel"`
		Computer      string `xml:"Computer"`
		Execution     struct {
			ProcessID string `xml:"ProcessID,attr"`
		} `xml:"Execution"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

func parseEvents(output string) []SecurityEvent {
	events, _ := parseWindowsEventXML(output)
	return events
}

func parseWindowsEventXML(output string) ([]SecurityEvent, error) {
	var events []SecurityEvent
	output = strings.TrimSpace(output)
	if output == "" {
		return events, nil
	}
	if strings.HasPrefix(output, "<?xml") {
		if end := strings.Index(output, "?>"); end >= 0 {
			output = strings.TrimSpace(output[end+2:])
		}
	}

	decoder := xml.NewDecoder(strings.NewReader("<Events>" + output + "</Events>"))
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode event XML: %w", err)
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "Event" {
			continue
		}

		var record windowsEventRecord
		if err := decoder.DecodeElement(&record, &start); err != nil {
			return nil, fmt.Errorf("decode event record: %w", err)
		}
		id := record.System.EventID
		if id != 4624 && id != 4625 && id != 4672 {
			continue
		}
		recordID := strings.TrimSpace(record.System.EventRecordID)
		parsedRecordID, err := strconv.ParseUint(recordID, 10, 64)
		if err != nil || parsedRecordID == 0 {
			return nil, fmt.Errorf("supported event %d has an invalid EventRecordID", id)
		}

		data := make(map[string]string, len(record.EventData.Data))
		for _, field := range record.EventData.Data {
			data[field.Name] = strings.TrimSpace(field.Value)
		}
		accountName := eventDataValue(data, "TargetUserName")
		if accountName == "" || id == 4672 {
			accountName = eventDataValue(data, "SubjectUserName")
		}
		timestamp := strings.TrimSpace(record.System.TimeCreated.SystemTime)
		parsedTimestamp, err := time.Parse(time.RFC3339Nano, timestamp)
		if err != nil {
			return nil, fmt.Errorf("supported event %d has an invalid timestamp", id)
		}
		timestamp = parsedTimestamp.UTC().Format(time.RFC3339Nano)

		events = append(events, SecurityEvent{
			EventID:     id,
			RecordID:    recordID,
			Channel:     strings.TrimSpace(record.System.Channel),
			Timestamp:   timestamp,
			Computer:    strings.TrimSpace(record.System.Computer),
			AccountName: accountName,
			EventType:   parseEventType(id),
			LogonType:   eventDataValue(data, "LogonType"),
			ProcessName: eventDataValue(data, "ProcessName"),
			SourceIP:    eventDataValue(data, "IpAddress"),
		})
	}
	sort.Slice(events, func(i, j int) bool {
		left, _ := strconv.ParseUint(events[i].RecordID, 10, 64)
		right, _ := strconv.ParseUint(events[j].RecordID, 10, 64)
		return left < right
	})
	return events, nil
}

func eventDataValue(data map[string]string, name string) string {
	return strings.TrimSpace(data[name])
}

func calculateRisk(event SecurityEvent) int {
	switch event.EventID {
	case 4625:
		return 5

	case 4624:
		return 0

	case 4672:
		return 40

	default:
		return 0
	}
}

func severityFromRisk(score int) string {
	switch {
	case score >= 80:
		return "critical"

	case score >= 60:
		return "high"

	case score >= 30:
		return "medium"

	default:
		return "low"
	}
}

func enrichEvents(events []SecurityEvent) {
	for i := range events {
		events[i].RiskScore = calculateRisk(events[i])
		events[i].Severity = severityFromRisk(
			events[i].RiskScore,
		)
	}
}

func saveJSON(filename string, data interface{}) error {
	content, err := json.MarshalIndent(
		data,
		"",
		"  ",
	)

	if err != nil {
		return err
	}

	if err := ensureSecureDataDirectory(DataDirectory); err != nil {
		return err
	}

	filePath := filepath.Join(DataDirectory, filename)

	if err := os.WriteFile(
		filePath,
		content,
		0600,
	); err != nil {
		return err
	}
	return restrictPathAccess(filePath, false)
}
func parseEventTime(value string) time.Time {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
	}

	for _, layout := range layouts {
		t, err := time.Parse(layout, value)

		if err == nil {
			return t
		}
	}

	return time.Time{}
}

func loadLastEventTimestamp() string {
	state, err := loadAgentCheckpoint()
	if err != nil {
		return ""
	}
	return state.LastEventTimestamp
}

func loadAgentCheckpoint() (AgentState, error) {
	statePath := filepath.Join(DataDirectory, "agent_state.json")
	stateData, err := os.ReadFile(statePath)
	if err != nil {
		return AgentState{}, err
	}
	var state AgentState
	if err := json.Unmarshal(stateData, &state); err != nil {
		return AgentState{}, err
	}
	return state, nil
}

func detectBruteForce(events []SecurityEvent) []Alert {
	var alerts []Alert

	for _, current := range events {

		if current.EventID != 4625 {
			continue
		}

		currentTime := parseEventTime(
			current.Timestamp,
		)

		if currentTime.IsZero() {
			continue
		}

		count := 0

		for _, event := range events {

			if event.EventID != 4625 {
				continue
			}

			if current.SourceIP == "" ||
				current.SourceIP == "-" {

				continue
			}

			if event.SourceIP != current.SourceIP {
				continue
			}

			eventTime := parseEventTime(
				event.Timestamp,
			)

			if eventTime.IsZero() {
				continue
			}

			diff := currentTime.Sub(eventTime)

			if diff >= 0 &&
				diff <= 5*time.Minute {

				count++
			}
		}
		// this is the logic for brute force detection, if the count of failed login attempts from the same source IP within 5 minutes is greater than or equal to 3, an alert is generated
		if count >= 10 {

			alert := Alert{
				ID: fmt.Sprintf(
					"BF-%d",
					time.Now().UnixNano(),
				),

				Timestamp: time.Now().Format(
					time.RFC3339,
				),

				HostID: HostID,

				AlertType: "brute_force_login",

				Severity: "high",

				RiskScore: 60,

				Description: fmt.Sprintf(
					"%d failed login attempts detected from the same source IP within 5 minutes",
					count,
				),

				SourceIP: current.SourceIP,

				Account: current.AccountName,
			}

			duplicate := false

			for _, existing := range alerts {

				if existing.SourceIP ==
					alert.SourceIP {

					duplicate = true
					break
				}
			}

			if !duplicate {
				alerts = append(
					alerts,
					alert,
				)
			}
		}
	}

	return alerts
}

func detectSuccessfulAfterBruteForce(
	events []SecurityEvent,
) []Alert {

	var alerts []Alert

	for _, success := range events {

		if success.EventID != 4624 {
			continue
		}

		successIP := strings.TrimSpace(success.SourceIP)
		if successIP == "" || successIP == "-" {
			continue
		}

		successTime := parseEventTime(
			success.Timestamp,
		)

		if successTime.IsZero() {
			continue
		}

		failedCount := 0

		for _, failed := range events {

			if failed.EventID != 4625 {
				continue
			}
			if strings.TrimSpace(failed.SourceIP) != successIP {
				continue
			}

			failedTime := parseEventTime(
				failed.Timestamp,
			)

			if failedTime.IsZero() {
				continue
			}

			diff := successTime.Sub(
				failedTime,
			)

			if diff >= 0 &&
				diff <= 5*time.Minute {

				failedCount++
			}
		}

		if failedCount >= 10 {

			alerts = append(
				alerts,
				Alert{
					ID: fmt.Sprintf(
						"AUTH-%d",
						time.Now().UnixNano(),
					),

					Timestamp: time.Now().Format(
						time.RFC3339,
					),

					HostID: HostID,

					AlertType: "successful_login_after_bruteforce",

					Severity: "critical",

					RiskScore: 90,

					Description: fmt.Sprintf(
						"Successful login detected after %d failed login attempts within 5 minutes",
						failedCount,
					),

					SourceIP: success.SourceIP,

					Account: success.AccountName,
				},
			)
		}
	}

	return alerts
}

func saveAgentState() error {
	if err := ensureSecureDataDirectory(DataDirectory); err != nil {
		return err
	}

	hostname, err := os.Hostname()

	if err != nil {
		hostname = "unknown"
	}

	previousState := AgentState{}
	statePath := filepath.Join(DataDirectory, "agent_state.json")
	if data, err := os.ReadFile(statePath); err == nil {
		if json.Unmarshal(data, &previousState) != nil {
			previousState = AgentState{}
		}
	}

	agentID := HostID
	if cfg, err := LoadAgentConfig(); err == nil && cfg.HostID != "" {
		agentID = cfg.HostID
	}

	state := AgentState{
		AgentID: agentID,

		Hostname: hostname,

		OS: "windows",

		Version: AgentVersion,

		Status: "online",

		LastHeartbeat: time.Now().Format(
			time.RFC3339,
		),
		LastEventTimestamp: previousState.LastEventTimestamp,
		LastEventChannel:   previousState.LastEventChannel,
		LastEventRecordID:  previousState.LastEventRecordID,
	}

	return saveJSON(
		"agent_state.json",
		state,
	)
}

func runAgentCycle() error {
	return runAgentCycleContext(context.Background())
}

func runAgentCycleContext(ctx context.Context) error {
	cfg, err := LoadAgentConfig()
	if err != nil {
		return fmt.Errorf("load collection config: %w", err)
	}
	if cfg.Collectors != nil {
		return runConfiguredCollectors(ctx, cfg)
	}
	fmt.Println("[*] Updating agent state...")
	if err := saveAgentState(); err != nil {
		return fmt.Errorf("save agent state before collection: %w", err)
	}
	checkpoint, err := loadAgentCheckpoint()
	if err != nil {
		return fmt.Errorf("load event checkpoint: %w", err)
	}

	logBounds, err := readSecurityEventLogBounds(ctx)
	if err != nil {
		return err
	}
	assessment := assessEventLogCursor(
		checkpoint.LastEventChannel,
		checkpoint.LastEventRecordID,
		logBounds,
	)
	if checkpoint.LastEventChannel == "" && checkpoint.LastEventRecordID == 0 &&
		cfg.InitialEventRecordLookback > 0 {
		initialCursor := initialEventCursor(logBounds, cfg.InitialEventRecordLookback)
		if initialCursor > 0 {
			if err := initializeEventCheckpoint(securityEventChannel, initialCursor); err != nil {
				return fmt.Errorf("save initial bounded event cursor: %w", err)
			}
			assessment.StartRecordID = initialCursor
		}
	}
	if assessment.LogReset {
		fmt.Println("[!] Security Event Log reset detected; resuming from retained records")
		log.Printf("Security Event Log reset detected; resuming from retained records")
	}
	if assessment.ChannelChange {
		fmt.Println("[!] Event checkpoint channel changed; starting from retained records")
		log.Printf("event checkpoint channel changed; starting from retained records")
	}
	if assessment.RetentionGap {
		fmt.Println("[!] Potential Security Event Log retention gap: older records may no longer be available")
		log.Printf("potential Security Event Log retention gap; older matching records may no longer be available")
	}
	if logBounds.RecordCount == 0 {
		fmt.Println("[*] Security Event Log is empty; no new events found")
		return nil
	}

	fmt.Printf("[*] Collecting Security events in pages of up to %d\n", eventPageSize)
	processed := 0
	err = drainEventPagesLimited(
		ctx,
		assessment.StartRecordID,
		cfg.MaxEventsPerCycle,
		readSecurityEventPage,
		func(batchCtx context.Context, events []SecurityEvent) error {
			if err := processSecurityEventBatch(batchCtx, events); err != nil {
				return err
			}
			processed += len(events)
			return nil
		},
	)
	if err != nil {
		return err
	}
	if processed == 0 {
		fmt.Println("[*] No new events found.")
		return nil
	}
	fmt.Printf("[+] Collection complete; accepted %d event(s)\n", processed)
	return nil
}

func processSecurityEventBatch(ctx context.Context, events []SecurityEvent) error {
	events = deduplicateEvents(events)
	if len(events) == 0 {
		return fmt.Errorf("event page became empty after duplicate suppression")
	}
	enrichEvents(events)
	if err := saveJSON("events.json", events); err != nil {
		return fmt.Errorf("save collected event page: %w", err)
	}

	alerts := append(detectBruteForce(events), detectSuccessfulAfterBruteForce(events)...)
	if err := saveJSON("alerts.json", alerts); err != nil {
		return fmt.Errorf("save event alerts: %w", err)
	}
	if len(alerts) == 0 {
		fmt.Println("[+] No security alerts detected in this page")
	} else {
		fmt.Printf("[!] Alerts detected in this page: %d\n", len(alerts))
	}

	cfg, err := LoadAgentConfig()
	if err != nil {
		return fmt.Errorf("load Secrust sync config: %w", err)
	}
	client, err := NewSecrustClient(cfg)
	if err != nil {
		return fmt.Errorf("create Secrust client: %w", err)
	}
	if err := uploadEventsAndCheckpoint(ctx, client, events); err != nil {
		return fmt.Errorf("upload event page: %w", err)
	}
	fmt.Printf("[+] Uploaded and checkpointed %d event(s)\n", len(events))
	return nil
}

func uploadEventsAndCheckpoint(
	ctx context.Context,
	client *SecrustClient,
	events []SecurityEvent,
) error {
	if len(events) == 0 {
		return nil
	}

	latestEventTime := parseEventTime(events[0].Timestamp)
	for _, event := range events[1:] {
		if eventTime := parseEventTime(event.Timestamp); eventTime.After(latestEventTime) {
			latestEventTime = eventTime
		}
	}
	if latestEventTime.IsZero() {
		return fmt.Errorf("cannot checkpoint events without a valid timestamp")
	}

	checkpointChannel := ""
	var checkpointRecordID uint64
	for _, event := range events {
		channel := strings.TrimSpace(event.Channel)
		recordID := strings.TrimSpace(event.RecordID)
		if recordID == "" {
			if channel != "" {
				return fmt.Errorf("event channel is set but EventRecordID is missing")
			}
			continue
		}
		if channel == "" {
			return fmt.Errorf("event EventRecordID is not scoped to a channel")
		}
		parsedRecordID, err := strconv.ParseUint(recordID, 10, 64)
		if err != nil || parsedRecordID == 0 {
			return fmt.Errorf("event has an invalid EventRecordID")
		}
		if checkpointChannel != "" && checkpointChannel != channel {
			return fmt.Errorf("event page contains multiple channels")
		}
		checkpointChannel = channel
		if parsedRecordID > checkpointRecordID {
			checkpointRecordID = parsedRecordID
		}
	}
	if checkpointChannel != "" && checkpointRecordID == 0 {
		return fmt.Errorf("event page has no usable EventRecordID")
	}

	batch := make([]SecrustEvent, 0, len(events))
	for _, event := range events {
		mapped, err := ToSecrustEvent(event)
		if err != nil {
			return err
		}
		batch = append(batch, mapped)
	}

	syncCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := retryWithBackoff(syncCtx, func(requestCtx context.Context) error {
		return client.SendEvents(requestCtx, batch)
	}); err != nil {
		return err
	}

	latestTimestamp := latestEventTime.UTC().Format(time.RFC3339Nano)
	log.Println("[+] Secrust event delivery accepted")
	if err := updateAgentCheckpoint(latestTimestamp, checkpointChannel, checkpointRecordID); err != nil {
		return fmt.Errorf("save event checkpoint: %w", err)
	}
	return nil
}

func updateAgentLastEventTimestamp(timestamp string) error {
	return updateAgentCheckpoint(timestamp, "", 0)
}

func updateAgentCheckpoint(timestamp, channel string, recordID uint64) error {
	statePath := filepath.Join(
		DataDirectory,
		"agent_state.json",
	)

	data, err := os.ReadFile(statePath)
	if err != nil {
		return err
	}

	var state AgentState

	if err := json.Unmarshal(data, &state); err != nil {
		return err
	}

	if currentTimestamp := parseEventTime(state.LastEventTimestamp); currentTimestamp.IsZero() ||
		parseEventTime(timestamp).After(currentTimestamp) {
		state.LastEventTimestamp = timestamp
	}
	if channel != "" {
		if recordID == 0 {
			return fmt.Errorf("cannot save a channel checkpoint without a record ID")
		}
		state.LastEventChannel = channel
		state.LastEventRecordID = recordID
	}

	updatedData, err := json.MarshalIndent(
		state,
		"",
		"  ",
	)
	if err != nil {
		return err
	}

	if err := os.WriteFile(
		statePath,
		updatedData,
		0600,
	); err != nil {
		return err
	}
	return restrictPathAccess(statePath, false)
}

func initializeEventCheckpoint(channel string, recordID uint64) error {
	if channel == "" || recordID == 0 {
		return fmt.Errorf("initial event checkpoint requires a channel and record ID")
	}
	statePath := filepath.Join(DataDirectory, "agent_state.json")
	data, err := os.ReadFile(statePath)
	if err != nil {
		return err
	}
	var state AgentState
	if err := json.Unmarshal(data, &state); err != nil {
		return err
	}
	if state.LastEventChannel != "" || state.LastEventRecordID != 0 {
		return nil
	}
	state.LastEventChannel = channel
	state.LastEventRecordID = recordID
	updated, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(statePath, updated, 0600); err != nil {
		return err
	}
	return restrictPathAccess(statePath, false)
}

func main() {
	if err := configureConsoleDataDirectory(os.Args, os.Getenv("SECRUST_AGENT_DATA_DIR")); err != nil {
		fmt.Fprintln(os.Stderr, "[!] Invalid console configuration:", err)
		os.Exit(2)
	}
	initLogger()

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--once":
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			if err := runConsoleOnce(ctx); err != nil {
				log.Printf("[!] One-shot agent run failed: %v", err)
				os.Exit(1)
			}
			return

		case "--managed-console":
			if err := runManagedConsole(os.Args[2], os.Args[3], os.Args[4]); err != nil {
				log.Printf("[!] Managed agent stopped: %v", err)
				os.Exit(1)
			}
			return

		case "install":
			err := installService()
			if err != nil {
				fmt.Println("[!] Install failed:", err)
				os.Exit(1)
			}
			fmt.Println("[+] Windows Service installed successfully.")
			return

		case "uninstall":
			err := uninstallService()
			if err != nil {
				fmt.Println("[!] Uninstall failed:", err)
				os.Exit(1)
			}
			fmt.Println("[+] Windows Service uninstalled successfully.")
			return

		case "start":
			err := startService()
			if err != nil {
				fmt.Println("[!] Start failed:", err)
				os.Exit(1)
			}
			fmt.Println("[+] Windows Service started.")
			return

		case "stop":
			err := stopService()
			if err != nil {
				fmt.Println("[!] Stop failed:", err)
				os.Exit(1)
			}
			fmt.Println("[+] Windows Service stopped.")
			return

		case "service":
			err := runService()
			if err != nil {
				fmt.Println("[!] Service error:", err)
				os.Exit(1)
			}
			return
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	runConsoleAgent(ctx)
}

func runConsoleOnce(ctx context.Context) error {
	cfg, err := LoadAgentConfig()
	if err != nil {
		return fmt.Errorf("load Secrust sync config: %w", err)
	}
	client, err := NewSecrustClient(cfg)
	if err != nil {
		return fmt.Errorf("create Secrust client: %w", err)
	}
	return runAgentOnce(ctx, client.SendHeartbeat, runAgentCycleContext)
}

func runContinuousCollectionLoop(
	ctx context.Context,
	interval time.Duration,
	collect func(context.Context) error,
) {
	runCollectionLoopWithWake(ctx, interval, nil, collect)
}

type urgentCollectorChannels struct{}

func runCollectionLoopWithWake(
	ctx context.Context,
	interval time.Duration,
	wake <-chan string,
	collect func(context.Context) error,
) {
	if interval <= 0 {
		interval = CollectionInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	cycle := ctx
	for {
		fmt.Println("[*] Starting collection cycle")
		started := time.Now()
		if err := collect(cycle); err != nil && ctx.Err() == nil {
			log.Printf("[!] Agent cycle failed: %v", err)
		}
		cycle = ctx
		select {
		case <-ctx.Done():
			log.Println("[+] Agent stopped gracefully")
			return
		case <-ticker.C:
		case channel := <-wake:
			delay := time.NewTimer(max(500*time.Millisecond, 3*time.Second-time.Since(started)))
			select {
			case <-ctx.Done():
				delay.Stop()
				return
			case <-delay.C:
			}
			channels := map[string]bool{channel: true}
			for i := len(wake); i > 0; i-- {
				channels[<-wake] = true
			}
			cycle = context.WithValue(ctx, urgentCollectorChannels{}, channels)
		}
	}
}

func runConsoleAgent(ctx context.Context) {
	fmt.Println("================================")
	fmt.Println("      SYSTEM MONITOR AGENT")
	fmt.Println("================================")
	fmt.Println("[+] Version:", AgentVersion)
	fmt.Println("[+] Collection interval:", CollectionInterval)

	if cfg, err := LoadAgentConfig(); err != nil {
		log.Printf("[!] Heartbeat unavailable: %v", err)
	} else if client, err := NewSecrustClient(cfg); err != nil {
		log.Printf("[!] Heartbeat unavailable: %v", err)
	} else {
		collectorContext, usbDone := startUSBWorker(ctx, cfg, client)
		heartbeatDone := make(chan struct{})
		go func() {
			defer close(heartbeatDone)
			runHeartbeatLoop(ctx, client, cfg.HeartbeatInterval())
		}()
		wake, stop := subscribeUrgentCollectors(cfg.Collectors)
		defer stop()
		runCollectionLoopWithWake(collectorContext, CollectionInterval, wake, runAgentCycleContext)
		<-usbDone
		<-heartbeatDone
		return
	}

	runContinuousCollectionLoop(ctx, CollectionInterval, runAgentCycleContext)
}
