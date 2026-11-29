package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func collectorXML(channel string, id int, record uint64, stamp, fields string) string {
	return fmt.Sprintf("<Event><System><Channel>%s</Channel><EventID>%d</EventID><EventRecordID>%d</EventRecordID><TimeCreated SystemTime=%q/></System><EventData>%s</EventData></Event>",
		channel, id, record, stamp, fields)
}

func TestCollectorMetadataPrivacyAndIdentity(t *testing.T) {
	xml := collectorXML(powerShellChannel, 4104, 77, "2026-11-28T04:00:00Z",
		"<Data Name='ScriptBlockText'>-EncodedCommand raw-private-sentinel</Data><Data Name='ScriptBlockId'>fixture-script-id</Data><Data Name='MessageNumber'>1</Data><Data Name='MessageTotal'>2</Data>")
	cfg := CollectorConfig{EventIDs: []int{4104}, ScriptIndicators: true}
	one, err := parseCollectorPage(xml, powerShellChannel, "synthetic-agent-credential", cfg, 0, 1)
	if err != nil || len(one) != 1 {
		t.Fatalf("parse: %v", err)
	}
	two, err := parseCollectorPage(strings.ReplaceAll(xml, powerShellChannel, powerShellCoreChannel), powerShellCoreChannel, "synthetic-agent-credential", cfg, 0, 1)
	if err != nil || one[0].event.EventUID == two[0].event.EventUID {
		t.Fatal("channel identity collided")
	}
	three, err := parseCollectorPage(xml, powerShellChannel, "synthetic-agent-credential", cfg, 1, 1)
	if err != nil || one[0].event.EventUID == three[0].event.EventUID {
		t.Fatal("generation identity collided")
	}
	body, err := json.Marshal(one[0].event)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"raw-private-sentinel", "fixture-script-id", "EncodedCommand", "synthetic-agent-credential"} {
		if strings.Contains(string(body), forbidden) {
			t.Fatal("unapproved field reached the wire")
		}
	}
	if one[0].event.Details["indicator"] != "encoded_command_flag" || len(one[0].event.Details["script_id"].(string)) != 32 {
		t.Fatal("expected coarse script evidence")
	}
	if _, err := parseCollectorPage(xml, powerShellChannel, "", CollectorConfig{EventIDs: []int{4103}}, 0, 1); err == nil {
		t.Fatal("wrong event accepted outside of allowlist")
	}
}

func TestCollectorLegacyCheckpointPreserved(t *testing.T) {
	prior := DataDirectory
	DataDirectory = t.TempDir()
	t.Cleanup(func() { DataDirectory = prior })
	raw := []byte("{\"last_event_channel\":\"Security\",\"last_event_record_id\":29}")
	legacy := filepath.Join(DataDirectory, "agent_state.json")
	if err := os.WriteFile(legacy, raw, 0600); err != nil {
		t.Fatal(err)
	}
	state, err := loadCollectorState()
	if err != nil || state["Security"].RecordID != 29 {
		t.Fatalf("legacy state: %v %#v", err, state)
	}
	state["System"] = collectorProgress{RecordID: 29, Status: "operational", Initialized: true}
	if err := saveCollectorState(state); err != nil {
		t.Fatal(err)
	}
	state["System"] = collectorProgress{RecordID: 30, Status: "operational", Initialized: true}
	if err := saveCollectorState(state); err != nil {
		t.Fatal(err)
	}
	got, err := loadCollectorState()
	if err != nil || got["Security"].RecordID != 29 || got["System"].RecordID != 30 {
		t.Fatalf("independent reload: %v %#v", err, got)
	}
	if unchanged, _ := os.ReadFile(legacy); string(unchanged) != string(raw) {
		t.Fatal("legacy file changed")
	}
}

type fixtureCollectors struct {
	oldest, newest uint64
	stamp          string
}

func (f fixtureCollectors) bounds(_ context.Context, c string) (eventLogBounds, error) {
	if c == defenderChannel {
		return eventLogBounds{}, errCollectorDenied
	}
	return eventLogBounds{OldestRecordID: f.oldest, NewestRecordID: f.newest, RecordCount: f.newest - f.oldest + 1}, nil
}
func (f fixtureCollectors) page(_ context.Context, c, query string, limit int) (string, error) {
	id := 4688
	if c == "System" {
		id = 7045
	}
	var result strings.Builder
	if _, suffix, ok := strings.Cut(query, "EventRecordID="); ok {
		n, _ := strconv.ParseUint(strings.TrimRight(suffix, "]"), 10, 64)
		if n >= f.oldest && n <= f.newest {
			return collectorXML(c, id, n, f.stamp, ""), nil
		}
		return "", nil
	}
	_, suffix, _ := strings.Cut(query, "EventRecordID > ")
	n, _ := strconv.ParseUint(strings.TrimRight(suffix, "]"), 10, 64)
	for i := max(f.oldest, n+1); i <= f.newest && limit > 0; i++ {
		result.WriteString(collectorXML(c, id, i, f.stamp, ""))
		limit--
	}
	return result.String(), nil
}

func TestCollectorOutageAndResetIsolation(t *testing.T) {
	config := AgentConfig{Collectors: map[string]CollectorConfig{
		"Security": {EventIDs: []int{4688}, BatchSize: 1}, "System": {EventIDs: []int{7045}}, defenderChannel: {EventIDs: []int{1116}},
	}}
	state := map[string]collectorProgress{}
	save := func(map[string]collectorProgress) error { return nil }
	source := fixtureCollectors{oldest: 1, newest: 2, stamp: "2026-11-28T04:00:00Z"}
	now := time.Now().UTC()
	var failedID string
	failSecurity := func(_ context.Context, events []SecrustEvent) error {
		if events[0].EventID == 4688 && events[0].Details["record_id"] == "2" {
			failedID = events[0].EventUID
			return errors.New("fixture outage")
		}
		return nil
	}
	if err := runCollectors(context.Background(), source, config, state, save, failSecurity, now); err != nil {
		t.Fatal(err)
	}
	if state["Security"].RecordID != 1 || state["Security"].Status != "delivery_failed" ||
		state["System"].RecordID != 2 || state[defenderChannel].Status != "permission_denied" {
		t.Fatalf("unexpected cursors: %#v", state)
	}
	checkReplay := func(_ context.Context, events []SecrustEvent) error {
		if events[0].EventID == 4688 && events[0].EventUID != failedID {
			t.Fatal("retry UID changed")
		}
		return nil
	}
	if err := runCollectors(context.Background(), source, config, state, save, checkReplay, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if state["Security"].RecordID != 2 {
		t.Fatal("outage recovery did not advance")
	}
	source.stamp = "2026-11-29T04:00:00Z"
	failAll := func(context.Context, []SecrustEvent) error { return errors.New("fixture outage") }
	if err := runCollectors(context.Background(), source, config, state, save, failAll, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if state["Security"].Generation != 0 || state["Security"].RecordID != 2 {
		t.Fatal("reset was committed before acceptance")
	}
	accept := func(context.Context, []SecrustEvent) error { return nil }
	if err := runCollectors(context.Background(), source, config, state, save, accept, now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if state["Security"].Generation != 1 || state["System"].Generation != 1 {
		t.Fatal("reused record IDs were not detected")
	}
	source.oldest, source.newest = 9, 10
	if err := runCollectors(context.Background(), source, config, state, save, accept, now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if state["Security"].RecordID != 10 || state["Security"].RetentionGaps != 1 {
		t.Fatal("retention gap was not recorded or collection did not resume")
	}
}

func TestCollectorCorrelationUsesThresholdAcrossPages(t *testing.T) {
	config := CollectorConfig{FailedLogonThreshold: 2, FailedLogonWindowSeconds: 120}
	event := func(id int, stamp string, uid string) SecrustEvent {
		return SecrustEvent{EventID: id, OccurredAt: stamp, EventUID: uid,
			Severity: "info", Details: map[string]any{"account_id": "protected"}}
	}
	first, state := correlateEndpointEvents([]SecrustEvent{event(4625, "2026-11-28T04:00:00Z", "first")}, config, nil)
	if first[0].Details["rule_id"] != nil {
		t.Fatal("ordinary failure produced a finding")
	}
	second, _ := correlateEndpointEvents([]SecrustEvent{event(4625, "2026-11-28T04:00:02Z", "second"), event(4624, "2026-11-28T04:00:03Z", "third")}, config, state)
	if second[0].Details["rule_id"] != "authentication.repeated_failures" ||
		second[1].Details["rule_id"] != "authentication.success_after_failures" ||
		second[1].Details["correlation_id"] != "first" || state["protected"].Count != 1 {
		t.Fatal("wrong threshold or prior state was mutated")
	}
}

func BenchmarkParseCollectorProcessPage(b *testing.B) {
	var fixture strings.Builder
	for i := range 25 {
		fixture.WriteString(collectorXML("Security", 4688, uint64(i+1), "2026-11-28T04:00:00Z",
			"<Data Name='NewProcessName'>C:\\Windows\\notepad.exe</Data><Data Name='NewProcessId'>0x102</Data>"))
	}
	xml := fixture.String()
	cfg := CollectorConfig{EventIDs: []int{4688}}
	b.SetBytes(int64(len(xml)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := parseCollectorPage(xml, "Security", "synthetic-test-key", cfg, 0, 25); err != nil {
			b.Fatal(err)
		}
	}
}

func TestEveryCollectorAllowlistedIDHasStructuredEnvelope(t *testing.T) {
	for channel, kinds := range channelKinds {
		for id, kind := range kinds {
			row, err := parseCollectorPage(collectorXML(channel, id, 9, "2026-11-28T04:00:00Z", ""),
				channel, "fixture-key", CollectorConfig{EventIDs: []int{id}}, 0, 1)
			if err != nil || len(row) != 1 || !row[0].eligible ||
				row[0].event.EventType != kind.name || row[0].event.Details["category"] != kind.category {
				t.Fatalf("wrong envelope for %s event %d: %v", channel, id, err)
			}
		}
	}
}

func TestCollectorRetainsUIDWhenCheckpointWriteFails(t *testing.T) {
	cfg := AgentConfig{Collectors: map[string]CollectorConfig{"System": {EventIDs: []int{7045}}}}
	fixture := fixtureCollectors{oldest: 1, newest: 1, stamp: "2026-11-28T04:00:00Z"}
	state := map[string]collectorProgress{}
	now := time.Now().UTC()
	var uid string
	send := func(_ context.Context, events []SecrustEvent) error {
		if uid != "" && events[0].EventUID != uid {
			t.Fatal("replay identity changed")
		}
		uid = events[0].EventUID
		return nil
	}
	if err := runCollectors(context.Background(), fixture, cfg, state, func(map[string]collectorProgress) error {
		return errors.New("fixture disk failure")
	}, send, now); err == nil || state["System"].RecordID != 0 || uid == "" {
		t.Fatal("failed write did not preserve cursor")
	}
	if err := runCollectors(context.Background(), fixture, cfg, state, func(map[string]collectorProgress) error { return nil }, send, now.Add(time.Minute)); err != nil ||
		state["System"].RecordID != 1 {
		t.Fatal("could not acknowledge replayed page")
	}
}
