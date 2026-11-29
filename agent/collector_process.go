package main

import (
	"maps"
	"time"
)

const (
	maxTrackedProcesses      = 64
	processCorrelationWindow = 12 * time.Hour
)

type processTrack struct {
	UID       string    `json:"uid"`
	Name      string    `json:"name,omitempty"`
	Started   time.Time `json:"started"`
	Collector bool      `json:"collector,omitempty"`
}

// Correlate only records from the same boot channel generation and
// preserve the previous map if the page is rejected or not checkpointed.
func correlateProcessPage(events []SecrustEvent, prior map[uint64]processTrack) map[uint64]processTrack {
	if len(prior) == 0 {
		prior = nil
	}
	tracks := maps.Clone(prior)
	for i := range events {
		event := &events[i]
		if event.EventID != 4688 && event.EventID != 4689 {
			continue
		}
		pid, _ := event.Details["process_id"].(uint64)
		if pid == 0 {
			continue
		}
		when := parseEventTime(event.OccurredAt)
		name, _ := event.Details["process"].(string)
		for id, track := range tracks {
			if when.Sub(track.Started) > processCorrelationWindow {
				delete(tracks, id)
			}
		}
		if event.EventID == 4689 {
			if start, found := tracks[pid]; found && !when.Before(start.Started) &&
				(name == "" || start.Name == "" || name == start.Name) {
				event.Details["process_start_uid"] = start.UID
				event.Details["lifetime_ms"] = when.Sub(start.Started).Milliseconds()
				if start.Collector && name != "" && name == start.Name {
					event.Details["collector_activity"] = true
				}
				delete(tracks, pid)
			}
			continue
		}
		parentID, _ := event.Details["parent_id"].(uint64)
		reported, _ := event.Details["parent_process"].(string)
		if parent, found := tracks[parentID]; found && parentID != pid && !when.Before(parent.Started) &&
			(reported == "" || parent.Name == "" || reported == parent.Name) {
			event.Details["parent_start_uid"] = parent.UID
			if reported == "" && parent.Name != "" {
				event.Details["parent_process"] = parent.Name
			}
		}
		if latest, found := tracks[pid]; found && latest.Started.After(when) {
			continue
		}
		if tracks == nil {
			tracks = make(map[uint64]processTrack)
		}
		if _, found := tracks[pid]; !found && len(tracks) >= maxTrackedProcesses {
			// Evict deterministically so replay yields the same links.
			var victim uint64
			var oldest time.Time
			for id, track := range tracks {
				if victim == 0 || track.Started.Before(oldest) || track.Started.Equal(oldest) && id < victim {
					victim, oldest = id, track.Started
				}
			}
			delete(tracks, victim)
		}
		tagged, _ := event.Details["collector_activity"].(bool)
		tracks[pid] = processTrack{UID: event.EventUID, Name: name, Started: when, Collector: tagged}
	}
	return tracks
}
