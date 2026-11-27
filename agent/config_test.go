package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func writeAgentConfig(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatalf("write synthetic config: %v", err)
	}
	return path
}

func TestLoadAgentConfigDefaultsHeartbeatInterval(t *testing.T) {
	path := writeAgentConfig(t, `{"server_url":"http://127.0.0.1:8080","host_id":"host-test","agent_key":"synthetic-key"}`)
	cfg, err := loadAgentConfig(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.HeartbeatIntervalSeconds != 60 {
		t.Fatalf("expected 60-second default, got %d", cfg.HeartbeatIntervalSeconds)
	}
}

func TestLoadAgentConfigUsesDevelopmentHeartbeatInterval(t *testing.T) {
	path := writeAgentConfig(t, `{"server_url":"http://127.0.0.1:8080","host_id":"host-test","agent_key":"synthetic-key","heartbeat_interval_seconds":30}`)
	cfg, err := loadAgentConfig(path)
	if err != nil {
		t.Fatalf("load development config: %v", err)
	}
	if got := cfg.HeartbeatInterval(); got != 30*time.Second {
		t.Fatalf("heartbeat interval = %s, want 30s", got)
	}
}

func TestLoadAgentConfigSupportsBoundedCycleAndRejectsInvalidLimit(t *testing.T) {
	path := writeAgentConfig(t, `{"server_url":"http://127.0.0.1:8080","host_id":"host-test","agent_key":"synthetic-key","max_events_per_cycle":5,"initial_event_record_lookback":10}`)
	cfg, err := loadAgentConfig(path)
	if err != nil {
		t.Fatalf("load bounded config: %v", err)
	}
	if cfg.MaxEventsPerCycle != 5 {
		t.Fatalf("maximum events per cycle = %d, want 5", cfg.MaxEventsPerCycle)
	}
	if cfg.InitialEventRecordLookback != 10 {
		t.Fatalf("initial record lookback = %d, want 10", cfg.InitialEventRecordLookback)
	}

	for _, limit := range []int{-1, 1001} {
		path := writeAgentConfig(t, fmt.Sprintf(`{"server_url":"http://127.0.0.1:8080","max_events_per_cycle":%d}`, limit))
		if _, err := loadAgentConfig(path); err == nil {
			t.Errorf("expected maximum event limit %d to be rejected", limit)
		}
		path = writeAgentConfig(t, fmt.Sprintf(`{"server_url":"http://127.0.0.1:8080","initial_event_record_lookback":%d}`, limit))
		if _, err := loadAgentConfig(path); err == nil {
			t.Errorf("expected initial lookback %d to be rejected", limit)
		}
	}
}

func TestLoadAgentConfigRejectsRemoteHTTP(t *testing.T) {
	path := writeAgentConfig(t, `{"server_url":"http://secrust.example.test","host_id":"host-test","agent_key":"synthetic-key"}`)
	if _, err := loadAgentConfig(path); err == nil {
		t.Fatal("expected cleartext transport to a remote host to be rejected")
	}
}

func TestLoadAgentConfigRejectsURLCredentials(t *testing.T) {
	path := writeAgentConfig(t, `{"server_url":"https://user:pass@secrust.example.test","host_id":"host-test","agent_key":"synthetic-key"}`)
	if _, err := loadAgentConfig(path); err == nil {
		t.Fatal("expected URL credentials to be rejected")
	}
}

func TestDataDirectoryOverrideAppliesToConsoleButNotServiceCommands(t *testing.T) {
	previousDirectory := DataDirectory
	t.Cleanup(func() { DataDirectory = previousDirectory })

	DataDirectory = `C:\ProgramData\SystemMonitor`
	for _, args := range [][]string{{"agent"}, {"agent", "--once"}} {
		configureConsoleDataDirectory(args, `C:\Temp\phase-g`)
		if DataDirectory != filepath.Clean(`C:\Temp\phase-g`) {
			t.Fatalf("console mode %v data directory = %q", args, DataDirectory)
		}
		DataDirectory = `C:\ProgramData\SystemMonitor`
	}
	for _, command := range []string{"install", "uninstall", "start", "stop", "service"} {
		configureConsoleDataDirectory([]string{"agent", command}, `C:\Temp\phase-g`)
		if DataDirectory != `C:\ProgramData\SystemMonitor` {
			t.Fatalf("service command %q changed data directory to %q", command, DataDirectory)
		}
	}
}

func TestManagedConsoleSelectsOnlyItsExplicitIsolatedDirectory(t *testing.T) {
	previousDirectory := DataDirectory
	t.Cleanup(func() { DataDirectory = previousDirectory })
	DataDirectory = `C:\ProgramData\SystemMonitor`
	args := []string{"agent.exe", "--managed-console", `Local\SecrustAgentStop-0123456789abcdef0123456789abcdef`, "0123456789abcdef0123456789abcdef", `C:\Temp\SecrustPhaseGAgent`}
	if err := configureConsoleDataDirectory(args, ""); err != nil {
		t.Fatalf("configure managed console directory: %v", err)
	}
	if DataDirectory != filepath.Clean(`C:\Temp\SecrustPhaseGAgent`) {
		t.Fatalf("managed console data directory = %q", DataDirectory)
	}
	DataDirectory = `C:\ProgramData\SystemMonitor`
	if err := configureConsoleDataDirectory(args, `C:\Other`); err == nil {
		t.Fatal("managed console accepted a conflicting environment data directory")
	}
	if DataDirectory != `C:\ProgramData\SystemMonitor` {
		t.Fatalf("rejected managed override changed the default data directory to %q", DataDirectory)
	}
}

func TestEnsureSecureDataDirectoryKeepsCurrentProcessAccess(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "protected data")
	if err := ensureSecureDataDirectory(directory); err != nil {
		t.Fatalf("secure temporary data directory: %v", err)
	}
	path := filepath.Join(directory, "state.json")
	if err := os.WriteFile(path, []byte("ok"), 0600); err != nil {
		t.Fatalf("write in protected directory: %v", err)
	}
	if err := restrictPathAccess(path, false); err != nil {
		t.Fatalf("secure temporary state file: %v", err)
	}
}

func TestSaveAgentStatePreservesEventCheckpoint(t *testing.T) {
	previousDirectory := DataDirectory
	DataDirectory = t.TempDir()
	t.Cleanup(func() { DataDirectory = previousDirectory })

	checkpoint := "2026-11-23T10:15:30Z"
	if err := saveJSON("agent_state.json", AgentState{
		LastEventTimestamp: checkpoint,
		LastEventChannel:   securityEventChannel,
		LastEventRecordID:  9001,
	}); err != nil {
		t.Fatalf("write initial state: %v", err)
	}
	if err := saveAgentState(); err != nil {
		t.Fatalf("save agent state: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(DataDirectory, "agent_state.json"))
	if err != nil {
		t.Fatalf("read saved state: %v", err)
	}
	var state AgentState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("decode saved state: %v", err)
	}
	if state.LastEventTimestamp != checkpoint {
		t.Fatalf("checkpoint was lost: got %q, want %q", state.LastEventTimestamp, checkpoint)
	}
	if state.LastEventChannel != securityEventChannel || state.LastEventRecordID != 9001 {
		t.Fatalf("record cursor was lost: channel=%q record=%d", state.LastEventChannel, state.LastEventRecordID)
	}
}

func TestSaveAgentStateCreatesInitialState(t *testing.T) {
	previousDirectory := DataDirectory
	DataDirectory = t.TempDir()
	t.Cleanup(func() { DataDirectory = previousDirectory })

	if err := saveAgentState(); err != nil {
		t.Fatalf("create initial agent state: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(DataDirectory, "agent_state.json"))
	if err != nil {
		t.Fatalf("read initial agent state: %v", err)
	}
	var state AgentState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("decode initial agent state: %v", err)
	}
	if state.LastEventTimestamp != "" {
		t.Fatalf("new agent state unexpectedly has an event checkpoint: %q", state.LastEventTimestamp)
	}
}

func TestInitializeEventCheckpointSeedsOnlyAnEmptyCursor(t *testing.T) {
	previousDirectory := DataDirectory
	DataDirectory = t.TempDir()
	t.Cleanup(func() { DataDirectory = previousDirectory })
	if err := saveAgentState(); err != nil {
		t.Fatalf("create temporary state: %v", err)
	}
	if err := initializeEventCheckpoint(securityEventChannel, 9001); err != nil {
		t.Fatalf("seed first-run cursor: %v", err)
	}
	state, err := loadAgentCheckpoint()
	if err != nil || state.LastEventChannel != securityEventChannel || state.LastEventRecordID != 9001 {
		t.Fatalf("seeded checkpoint = %+v, err=%v", state, err)
	}
	if err := initializeEventCheckpoint(securityEventChannel, 9500); err != nil {
		t.Fatalf("leave existing cursor unchanged: %v", err)
	}
	state, err = loadAgentCheckpoint()
	if err != nil || state.LastEventRecordID != 9001 {
		t.Fatalf("existing checkpoint moved to %d, err=%v", state.LastEventRecordID, err)
	}
}

func TestCheckpointReloadHelperProcess(t *testing.T) {
	dataDirectory := os.Getenv("SECRUST_TEST_CHECKPOINT_DIRECTORY")
	if dataDirectory == "" {
		t.Skip("helper process is invoked by TestCheckpointPersistsAcrossProcessRestart")
	}
	DataDirectory = dataDirectory
	want := os.Getenv("SECRUST_TEST_CHECKPOINT_EXPECTED")
	wantRecordID := os.Getenv("SECRUST_TEST_CHECKPOINT_RECORD_ID")
	state, err := loadAgentCheckpoint()
	if err != nil {
		t.Fatalf("load persisted checkpoint: %v", err)
	}
	if state.LastEventTimestamp != want || state.LastEventChannel != securityEventChannel ||
		strconv.FormatUint(state.LastEventRecordID, 10) != wantRecordID {
		t.Fatalf("reloaded checkpoint mismatch: timestamp=%q channel=%q record=%d", state.LastEventTimestamp, state.LastEventChannel, state.LastEventRecordID)
	}
}

func TestCheckpointPersistsAcrossProcessRestart(t *testing.T) {
	previousDirectory := DataDirectory
	DataDirectory = t.TempDir()
	t.Cleanup(func() { DataDirectory = previousDirectory })

	const checkpoint = "2026-11-23T10:15:30.1234567Z"
	if err := saveJSON("agent_state.json", AgentState{
		LastEventTimestamp: checkpoint,
		LastEventChannel:   securityEventChannel,
		LastEventRecordID:  812345,
	}); err != nil {
		t.Fatalf("persist agent checkpoint: %v", err)
	}

	command := exec.Command(os.Args[0], "-test.run=^TestCheckpointReloadHelperProcess$")
	command.Env = append(os.Environ(),
		"SECRUST_TEST_CHECKPOINT_DIRECTORY="+DataDirectory,
		"SECRUST_TEST_CHECKPOINT_EXPECTED="+checkpoint,
		"SECRUST_TEST_CHECKPOINT_RECORD_ID=812345",
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("new agent process could not reload its checkpoint: %v\n%s", err, output)
	}
}

func TestLegacyTimestampCheckpointRemainsCompatible(t *testing.T) {
	previousDirectory := DataDirectory
	DataDirectory = t.TempDir()
	t.Cleanup(func() { DataDirectory = previousDirectory })

	const legacyCheckpoint = "2026-11-23T10:15:30Z"
	if err := saveJSON("agent_state.json", AgentState{LastEventTimestamp: legacyCheckpoint}); err != nil {
		t.Fatalf("write legacy checkpoint: %v", err)
	}
	if err := saveAgentState(); err != nil {
		t.Fatalf("rewrite legacy agent state: %v", err)
	}
	state, err := loadAgentCheckpoint()
	if err != nil {
		t.Fatalf("read migrated legacy state: %v", err)
	}
	if state.LastEventTimestamp != legacyCheckpoint || state.LastEventRecordID != 0 || state.LastEventChannel != "" {
		t.Fatalf("legacy checkpoint migration mismatch: %+v", state)
	}
}
