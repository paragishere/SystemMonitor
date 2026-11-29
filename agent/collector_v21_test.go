package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type splitQuerySource struct {
	queries    int
	failSecond bool
}

func (s *splitQuerySource) bounds(context.Context, string) (eventLogBounds, error) {
	return eventLogBounds{}, nil
}
func (s *splitQuerySource) page(_ context.Context, channel, query string, limit int) (string, error) {
	s.queries++
	if strings.Count(query, "EventID=") > 16 || limit != 2 {
		return "", errors.New("predicate or record limit exceeded")
	}
	when := "2026-11-29T13:00:00Z"
	if s.queries == 1 {
		return collectorXML(channel, 4624, 10, when, "") + collectorXML(channel, 4624, 30, when, ""), nil
	}
	if s.failSecond {
		return "", errors.New("second query unavailable")
	}
	return collectorXML(channel, 6416, 20, when, "") + collectorXML(channel, 6416, 40, when, ""), nil
}

func TestV21CollectorSplitsQueriesWithoutSkippingRecords(t *testing.T) {
	cfg := CollectorConfig{EventIDs: []int{4624, 4625, 4634, 4647, 4648, 4672, 4704, 4705, 4720, 4722, 4725, 4726, 4732, 4733, 4740, 4688, 6416}}
	rows, err := readCollectorPage(context.Background(), &splitQuerySource{}, "Security", "fixture-only", cfg, 0, 0, 2)
	if err != nil || len(rows) != 2 || rows[0].recordID != 10 || rows[1].recordID != 20 {
		t.Fatalf("merged oldest events: %v %v", rows, err)
	}
	rows, err = readCollectorPage(context.Background(), &splitQuerySource{failSecond: true}, "Security", "fixture-only", cfg, 0, 0, 2)
	if err == nil || len(rows) != 0 {
		t.Fatal("failed subgroup was exposed as a complete page")
	}
}

func TestV21ProcessHierarchyAndPIDReuse(t *testing.T) {
	makeEvent := func(id int, uid, stamp, name string, pid, parent uint64) SecrustEvent {
		return SecrustEvent{EventID: id, EventUID: uid, OccurredAt: stamp, Details: map[string]any{
			"process_id": pid, "parent_id": parent, "process": name,
		}}
	}
	initial := []SecrustEvent{makeEvent(4688, "parent", "2026-11-29T12:00:00Z", "parent.exe", 5, 0)}
	first := correlateProcessPage(initial, nil)
	late := []SecrustEvent{
		makeEvent(4688, "child", "2026-11-29T12:00:01Z", "child.exe", 6, 5),
		makeEvent(4688, "reused", "2026-11-29T12:00:02Z", "other.exe", 6, 0),
		makeEvent(4689, "oldexit", "2026-11-29T12:00:03Z", "child.exe", 6, 0),
		makeEvent(4689, "newexit", "2026-11-29T12:00:05Z", "other.exe", 6, 0),
	}
	second := correlateProcessPage(late, first)
	if late[0].Details["parent_start_uid"] != "parent" || late[0].Details["parent_process"] != "parent.exe" ||
		late[2].Details["process_start_uid"] != nil || late[3].Details["process_start_uid"] != "reused" ||
		late[3].Details["lifetime_ms"] != int64(3000) || len(second) != 1 || len(first) != 1 {
		t.Fatal("process linkage, stale exit, or lifetime incorrect")
	}
}

func TestV21NetworkDestinationRuleAndPrivacy(t *testing.T) {
	cfg := CollectorConfig{NetworkBlockedOnly: true, AddressMode: "off", DestinationPolicies: []destinationPolicy{
		{ID: "test-range", Prefix: "192.0.2.0/24", Port: 443},
	}}
	if err := validateNetworkConfig("Security", cfg); err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{"SourceAddress": "198.51.100.8", "DestAddress": "192.0.2.8", "DestPort": "443", "Direction": "%%14593"}
	data, keep := collectorDetails(securityKinds[5157], 5157, fields, "", cfg, "fixture-only")
	if !keep || data["destination_policy"] != "test-range" || data["destination_network"] != nil || data["source_network"] != nil {
		t.Fatal("configured rule or privacy projection failed")
	}
	if _, keep := collectorDetails(securityKinds[5156], 5156, fields, "", cfg, "fixture-only"); keep {
		t.Fatal("permitted flow escaped blocked-only filter")
	}
}
