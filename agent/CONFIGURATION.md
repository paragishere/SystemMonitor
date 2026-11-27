# Secrust Agent Configuration

## Phase J managed development build

The manager reports public backend reachability and accepted authenticated heartbeat evidence separately. After a verified cutover, launch the tested Phase J executable from a manually elevated PowerShell with `& .\tools\secrust-agent.ps1 start -UsePhaseJBuild`. The executable is built as `dev-builds/system-agent-phase-j.exe` with `go build -buildvcs=false -o dev-builds/system-agent-phase-j.exe .`. Status and stop verify the recorded PID, start time, executable and managed session regardless of which build is running. The Phase J build records successful event delivery after backend acknowledgement. The isolated config and EventRecordID checkpoint remain in the existing Phase G data directory.

## Recovery status — 2026-11-27

The latest saved Phase G evidence records 21 synthetic browser scenarios passed, 21 real Security events persisted, 11 accepted managed-agent heartbeats, and checkpoint EventRecordID `340225` matching persisted data. This is historical validation, not a claim that the agent or backend is currently running. The VS Code backend launch does not start the agent. Use the managed `secrust-agent` commands only when intentionally operating the isolated development agent, and keep its existing credential and checkpoint files in place.

## Bounded development console run

The optional `max_events_per_cycle` and `initial_event_record_lookback` settings are intended for an explicitly approved one-shot development test. Zero or omission preserves normal backlog behavior. A temporary test config can set `max_events_per_cycle` to 5 and `initial_event_record_lookback` to 10. On a new isolated state directory, the first run seeds the cursor just before the newest ten Security channel record IDs and accepts no more than five eligible events in that cycle. The current collector selects event IDs 4624, 4625, and 4672.

With no arguments, the executable runs continuous foreground console monitoring until Ctrl+C. `system-agent.exe --once` sends one heartbeat with bounded transient retries, executes one collection cycle, then exits; if the heartbeat is not accepted, event collection is skipped. Both foreground console modes honor `SECRUST_AGENT_DATA_DIR` for an isolated config, checkpoint, and log folder. Windows service lifecycle commands ignore this override and retain `C:\ProgramData\SystemMonitor`. Use an isolated temporary directory and a dedicated development endpoint credential only. Where the current account cannot read the Security channel, launch the console from a manually elevated PowerShell. Console mode does not install or operate the Windows service.

The Windows service and ordinary console default to `C:\ProgramData\SystemMonitor\config.json`; managed Phase G development mode instead reads the isolated temp config described below. Use the endpoint registration section in the Secrust dashboard as a `SUPER_ADMIN` or `MANAGER`; it returns the host ID and a one-time agent key. Save those values locally; never put a key in a command line or project file:

```json
{
  "server_url": "https://secrust.example",
  "host_id": "<host-id-from-dashboard>",
  "agent_key": "<one-time-key-from-dashboard>",
  "heartbeat_interval_seconds": 60
}
```

Use HTTPS for remote servers. HTTP is accepted only for `localhost` or a loopback IP, which supports local development. The optional heartbeat interval defaults to 60 seconds and must be between 15 and 3600 seconds.

The agent restricts its data directory and sensitive files on Windows to SYSTEM, Administrators, and the account running the current process. Collected files and logs are written under the same directory. Console output reports counts and errors without printing event account names, IP addresses, or the agent key.

## Run and service lifecycle

For a console diagnostic run, build from this directory with `go build -o system-agent.exe`, then run the executable. Press Ctrl+C to stop; the console loop cancels the current collection and heartbeat requests.

## Managed development console

The blank example is in `examples/phaseg-agent-config.template.json`. Keep enrolled configurations and credentials in their protected runtime directories.

`Backend: Connected` means the unauthenticated loopback `GET /health` succeeded. Check for a newly accepted heartbeat in the isolated agent log and confirm the matching endpoint's `last_heartbeat` advances in the dashboard before relying on authenticated connectivity. The Phase G credential belongs to the Phase G endpoint in the backend's `data/secrust-fresh-dev.db`. An authenticated heartbeat indicator in the manager would make this distinction visible without reading event contents.

The wrapper validates the Go process readiness marker using its `pid` and `session_id` fields. It compares the saved UTC startup timestamp to the actual process start time so `status` and `stop` can verify the process even when PowerShell deserializes JSON timestamps as date values. If Windows withholds the elevated process's command line or executable path, use the manager from elevated PowerShell to establish process identity.

The approved Phase G development build supports the local PowerShell wrapper in `tools/secrust-agent.ps1`. Install the `secrust-agent` function into the current user's all-hosts PowerShell profile by running `& 'D:\d drive data\major\SystemMonitor\agent\tools\install-secrust-agent-command.ps1'` once, then open a new PowerShell window. Use `secrust-agent start`, `secrust-agent status`, and `secrust-agent stop` from any directory. The wrapper starts only `dev-builds\system-agent-phaseg-managed-20261124.exe`, using `%USERPROFILE%\AppData\Local\Temp\SecrustPhaseGAgent`; it never reads or changes ProgramData configuration. Start uses the normal Windows UAC prompt because Security channel access may require an elevated console. Status, stop, and the one-time profile setup do not require admin rights; if Windows denies process inspection, stop fails safely without signaling or killing a process.

Managed stop uses a per-run local Windows event and the agent's normal cancellation path. It does not call `Stop-Process`; it verifies PID, executable path, process start time, and session marker before signaling. The agent holds a named per-data-directory lock to prevent duplicate managed processes. The wrapper stores only process identity and local backend URL in `managed-agent-state.json`; the key and checkpoint remain in their existing protected files. A missing local backend is reported, but does not prevent the agent from starting; the agent continues its configured heartbeat retries and collection cycles. Stop waits up to 45 seconds and never forces process termination. This is a foreground console process hidden in the background, not a Windows service or boot-start task.

Run `tools\test-secrust-agent-manager.ps1` to exercise the named-event manager protocol with disposable mock PowerShell processes, including start/status, duplicate lock rejection, repeated graceful stop, restart, unavailable local backend detection, and preservation of a synthetic checkpoint. This test does not read the agent configuration or launch the agent executable.

The code supports the `SystemMonitorAgent` Windows service. Running `system-agent.exe install`, `start`, `stop`, or `uninstall` changes the local Windows service and requires administrative rights. The installer configures restart attempts after 5 seconds, 15 seconds, and 1 minute. This session did not run any of those service commands.

The agent collects selected Security log events 4624, 4625, and 4672 from `wevtutil` XML output in oldest-first pages of at most 100 records. It filters each page after the channel-scoped `EventRecordID`, uploads the page, then persists the cursor only after backend acceptance. Agent state retains `last_event_channel` and `last_event_record_id`; the existing `last_event_timestamp` field remains for compatibility. A state file with only the legacy timestamp safely starts from currently retained records and relies on stable event IDs to suppress replay duplicates. This one-time migration can backfill a large retained log.

Transient network errors and HTTP 408, 429, and 5xx responses receive up to three retries with exponential backoff and jitter. A failed upload or checkpoint write is reported and does not move the cursor past an unaccepted page. The agent reads Security log bounds and warns when the cursor appears to have fallen behind retention or the log appears to have reset. Log clearing and rollover can remove records before the agent reads them; gap detection is best effort and does not guarantee lossless recovery.

Tests use synthetic data and local HTTP servers. They do not read this machine's configuration, contact a deployed Secrust server, query the Windows Security log, or operate the Windows service.

To run the optional backend-agent E2E from this directory, use `go test -tags e2e -count=1 -run '^TestSecrustBackendAgentE2E$' .`. It builds the sibling backend, runs it on loopback with a disposable SQLite database, and writes the one-time test credential only to a temporary config file. The test uses synthetic Windows Event XML and does not install or operate a Windows service.
