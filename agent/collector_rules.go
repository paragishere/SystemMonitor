package main

import (
	"maps"
	"time"
)

type logonTrack struct {
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Count    int       `json:"count"`
	FirstUID string    `json:"first_uid"`
}

func correlateEndpointEvents(events []SecrustEvent, cfg CollectorConfig, previous map[string]logonTrack) ([]SecrustEvent, map[string]logonTrack) {
	tracks := make(map[string]logonTrack, len(previous))
	if cfg.FailedLogonThreshold > 0 {
		maps.Copy(tracks, previous)
	}
	for i := range events {
		event := &events[i]
		switch event.EventID {
		case 5156, 5157:
			if event.Details["destination_policy"] != nil {
				setEndpointFinding(event, "network.destination_policy", "medium", 45)
			}
		case 1116:
			setEndpointFinding(event, "defender.threat_detected", "high", 80)
		case 1118:
			setEndpointFinding(event, "defender.action_failed", "high", 80)
		case 1102:
			setEndpointFinding(event, "system.audit_log_cleared", "medium", 50)
		case 4688:
			if event.Details["indicator"] == "office_child_interpreter" {
				setEndpointFinding(event, "process.office_child_interpreter", "medium", 50)
			}
		case 4103, 4104:
			if event.Details["indicator"] == "encoded_command_flag" {
				setEndpointFinding(event, "script.encoded_command_flag", "low", 20)
			}
		case 4624, 4625:
			if cfg.FailedLogonThreshold > 0 {
				correlateLogon(event, cfg, tracks)
			}
		}
	}
	return events, tracks
}

func correlateLogon(event *SecrustEvent, cfg CollectorConfig, tracks map[string]logonTrack) {
	account, _ := event.Details["account_id"].(string)
	if account == "" {
		return
	}
	when := parseEventTime(event.OccurredAt)
	window := time.Duration(cfg.FailedLogonWindowSeconds) * time.Second
	for key, active := range tracks {
		if when.Sub(active.First) > window {
			delete(tracks, key)
		}
	}
	track := tracks[account]
	if !track.Last.IsZero() && when.Before(track.Last) {
		return
	}
	if event.EventID == 4624 {
		if track.Count >= cfg.FailedLogonThreshold {
			setEndpointFinding(event, "authentication.success_after_failures", "medium", 55)
			event.Details["correlation_id"], event.Details["related_count"] = track.FirstUID, track.Count
		}
		delete(tracks, account)
		return
	}
	if track.Count == 0 {
		if len(tracks) >= 96 {
			return
		}
		track = logonTrack{First: when, FirstUID: event.EventUID}
	}
	track.Last = when
	if track.Count <= cfg.FailedLogonThreshold {
		track.Count++
	}
	tracks[account] = track
	if track.Count == cfg.FailedLogonThreshold {
		setEndpointFinding(event, "authentication.repeated_failures", "medium", 50)
		event.Details["correlation_id"], event.Details["related_count"] = track.FirstUID, track.Count
	}
}

func setEndpointFinding(event *SecrustEvent, rule, severity string, risk int) {
	event.Details["rule_id"] = rule
	event.Severity, event.RiskScore = severity, risk
}
