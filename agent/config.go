package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type AgentConfig struct {
	ServerURL                  string                     `json:"server_url"`
	AgentKey                   string                     `json:"agent_key"`
	HostID                     string                     `json:"host_id"`
	HeartbeatIntervalSeconds   int                        `json:"heartbeat_interval_seconds"`
	MaxEventsPerCycle          int                        `json:"max_events_per_cycle,omitempty"`
	InitialEventRecordLookback int                        `json:"initial_event_record_lookback,omitempty"`
	Collectors                 map[string]CollectorConfig `json:"collectors,omitempty"`
	USBInventory               *USBInventoryConfig        `json:"usb_inventory,omitempty"`
}

func configPath() string {
	return filepath.Join(DataDirectory, "config.json")
}

// An isolated data directory may be selected for foreground console modes.
// Windows service lifecycle commands always retain the established ProgramData path.
func configureConsoleDataDirectory(args []string, requested string) error {
	if len(args) > 1 {
		switch args[1] {
		case "install", "uninstall", "start", "stop", "service":
			return nil
		case "--managed-console":
			if len(args) != 5 || strings.TrimSpace(args[4]) == "" {
				return errors.New("managed console requires a stop event, session ID, and data directory")
			}
			managedDirectory := filepath.Clean(strings.TrimSpace(args[4]))
			if strings.TrimSpace(requested) != "" &&
				!strings.EqualFold(filepath.Clean(strings.TrimSpace(requested)), managedDirectory) {
				return errors.New("managed console data directory does not match SECRUST_AGENT_DATA_DIR")
			}
			requested = managedDirectory
		}
	}
	if strings.TrimSpace(requested) != "" {
		DataDirectory = filepath.Clean(strings.TrimSpace(requested))
	}
	return nil
}

func LoadAgentConfig() (AgentConfig, error) {
	if err := ensureSecureDataDirectory(DataDirectory); err != nil {
		return AgentConfig{}, fmt.Errorf("secure agent data directory: %w", err)
	}
	path := configPath()
	if _, statErr := os.Stat(path); statErr == nil {
		if err := restrictPathAccess(path, false); err != nil {
			return AgentConfig{}, fmt.Errorf("secure agent config: %w", err)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return AgentConfig{}, fmt.Errorf("inspect agent config: %w", statErr)
	}
	return loadAgentConfig(path)
}

func loadAgentConfig(path string) (AgentConfig, error) {

	data, err := os.ReadFile(path)
	if err != nil {
		return AgentConfig{}, fmt.Errorf("read agent config: %w", err)
	}

	var cfg AgentConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return AgentConfig{}, fmt.Errorf("parse agent config: %w", err)
	}

	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	cfg.AgentKey = strings.TrimSpace(cfg.AgentKey)
	cfg.HostID = strings.TrimSpace(cfg.HostID)

	if cfg.ServerURL == "" {
		return AgentConfig{}, errors.New("server_url is required")
	}

	parsedURL, err := url.ParseRequestURI(cfg.ServerURL)
	if err != nil || parsedURL.Host == "" ||
		(parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		return AgentConfig{}, errors.New("server_url must be a valid HTTP or HTTPS URL")
	}
	if parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
		return AgentConfig{}, errors.New("server_url must not contain credentials, query parameters, or fragments")
	}
	if parsedURL.Scheme == "http" {
		host := parsedURL.Hostname()
		ip := net.ParseIP(host)
		if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
			return AgentConfig{}, errors.New("HTTP is allowed only for localhost; use HTTPS for remote servers")
		}
	}

	if cfg.HeartbeatIntervalSeconds == 0 {
		cfg.HeartbeatIntervalSeconds = 60
	}

	if cfg.HeartbeatIntervalSeconds < 15 ||
		cfg.HeartbeatIntervalSeconds > 3600 {
		return AgentConfig{}, errors.New("heartbeat interval must be between 15 and 3600 seconds")
	}
	if cfg.MaxEventsPerCycle < 0 || cfg.MaxEventsPerCycle > 1000 {
		return AgentConfig{}, errors.New("maximum events per cycle must be between 0 and 1000")
	}
	if cfg.InitialEventRecordLookback < 0 || cfg.InitialEventRecordLookback > 1000 {
		return AgentConfig{}, errors.New("initial event record lookback must be between 0 and 1000")
	}
	if err := validateCollectors(cfg.Collectors); err != nil {
		return AgentConfig{}, err
	}
	if err := validateUSBInventoryConfig(cfg.USBInventory, cfg.Collectors != nil); err != nil {
		return AgentConfig{}, err
	}

	// An empty key/host ID is allowed during initial setup.
	// Network operations must reject incomplete credentials.
	return cfg, nil
}

func (cfg AgentConfig) HeartbeatInterval() time.Duration {
	return time.Duration(cfg.HeartbeatIntervalSeconds) * time.Second
}
