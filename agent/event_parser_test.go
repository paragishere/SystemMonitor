package main

import "testing"

func TestParseWindowsEventXMLNormalizesSecurityEvents(t *testing.T) {
	output := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>4625</EventID><Channel>Security</Channel><TimeCreated SystemTime="2026-11-23T10:15:30.1234567Z"/><EventRecordID>7001</EventRecordID><Computer>host-test</Computer></System>
  <EventData><Data Name="SubjectUserName">SYSTEM</Data><Data Name="TargetUserName">wrong-user</Data><Data Name="LogonType">3</Data><Data Name="ProcessName">C:\Windows\System32\svchost.exe</Data><Data Name="IpAddress">192.0.2.44</Data></EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>4672</EventID><Channel>Security</Channel><TimeCreated SystemTime="2026-11-23T10:16:00Z"/><EventRecordID>7002</EventRecordID><Computer>host-test</Computer></System>
  <EventData><Data Name="SubjectUserName">admin-test</Data></EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>4688</EventID><TimeCreated SystemTime="2026-11-23T10:17:00Z"/><Computer>host-test</Computer></System>
</Event>`

	events := parseEvents(output)
	if len(events) != 2 {
		t.Fatalf("expected two supported event records, got %d", len(events))
	}

	failed := events[0]
	if failed.EventID != 4625 || failed.EventType != "failed_logon" {
		t.Fatalf("unexpected failed-logon classification: %+v", failed)
	}
	if failed.AccountName != "wrong-user" || failed.SourceIP != "192.0.2.44" {
		t.Fatalf("unexpected failed-logon fields: %+v", failed)
	}
	if failed.RecordID != "7001" || failed.Computer != "host-test" || failed.LogonType != "3" {
		t.Fatalf("record metadata was not preserved: %+v", failed)
	}
	if failed.Timestamp != "2026-11-23T10:15:30.1234567Z" {
		t.Fatalf("unexpected normalized time: %s", failed.Timestamp)
	}

	privilege := events[1]
	if privilege.EventID != 4672 || privilege.AccountName != "admin-test" {
		t.Fatalf("unexpected special-privilege account: %+v", privilege)
	}
}

func TestParseWindowsEventXMLNormalizesOffsetSeverityAndSource(t *testing.T) {
	output := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>4625</EventID><Channel>Security</Channel><TimeCreated SystemTime="2026-11-23T12:15:30.1234567+02:00"/><EventRecordID>7100</EventRecordID><Computer>fixture-host</Computer></System>
  <EventData><Data Name="TargetUserName">synthetic-user</Data><Data Name="LogonType">3</Data><Data Name="IpAddress">192.0.2.77</Data></EventData>
</Event>`

	events := parseEvents(output)
	if len(events) != 1 {
		t.Fatalf("expected one supported event, got %d", len(events))
	}
	enrichEvents(events)
	event := events[0]
	if event.RecordID != "7100" || event.Computer != "fixture-host" {
		t.Fatalf("event source metadata was not preserved: record=%q computer=%q", event.RecordID, event.Computer)
	}
	if event.Channel != securityEventChannel {
		t.Fatalf("event channel was not preserved: %q", event.Channel)
	}
	if event.Timestamp != "2026-11-23T10:15:30.1234567Z" {
		t.Fatalf("event timestamp was not normalized to UTC: %q", event.Timestamp)
	}
	if event.SourceIP != "192.0.2.77" || event.EventType != "failed_logon" {
		t.Fatalf("event source or type was not normalized: source=%q type=%q", event.SourceIP, event.EventType)
	}
	if event.RiskScore != 5 || event.Severity != "low" {
		t.Fatalf("event severity normalization mismatch: risk=%d severity=%q", event.RiskScore, event.Severity)
	}
}

func TestParseWindowsEventXMLRejectsMissingCursorFields(t *testing.T) {
	for name, record := range map[string]string{
		"record_id": `<Event><System><EventID>4625</EventID><Channel>Security</Channel><TimeCreated SystemTime="2026-11-23T10:15:30Z"/></System></Event>`,
		"timestamp": `<Event><System><EventID>4625</EventID><Channel>Security</Channel><EventRecordID>7001</EventRecordID></System></Event>`,
		"malformed": `<Event><System><EventID>4625</EventID><EventRecordID>7001</EventRecordID>`,
	} {
		t.Run(name, func(t *testing.T) {
			if events, err := parseWindowsEventXML(record); err == nil {
				t.Fatalf("invalid event XML was accepted with %d event(s)", len(events))
			}
		})
	}
}
