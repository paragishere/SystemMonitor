package main

func (c *SecrustClient) collectorHealth() map[string]any {
	state, err := loadCollectorState()
	items := make(map[string]any, len(c.config.Collectors))
	for name, cfg := range c.config.Collectors {
		progress := state[name]
		status := progress.Status
		switch {
		case len(cfg.EventIDs) == 0:
			status = "disabled"
		case err != nil:
			status = "state_error"
		case status == "" || status == "disabled":
			status = "pending"
		}
		item := map[string]any{"status": status, "failures": progress.Failures, "filtered": progress.Filtered, "retention_gaps": progress.RetentionGaps}
		item["checkpoint_lag"] = progress.CheckpointLag
		item["pending_page_events"] = progress.PendingPage
		if !progress.LastCollection.IsZero() {
			item["last_collection"] = progress.LastCollection
		}
		if !progress.LastUpload.IsZero() {
			item["last_upload"] = progress.LastUpload
		}
		items[name] = item
	}
	if c.config.USBInventory != nil {
		items[usbInventoryChannel] = usbHealth(c.config.USBInventory.Enabled)
	}
	return map[string]any{"version": AgentVersion, "collectors": items}
}
