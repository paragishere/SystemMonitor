# SystemMonitor for SECRUST

**Windows Security Event Log collector and endpoint heartbeat agent**

![Windows](https://img.shields.io/badge/Platform-Windows-0078D4)
![Go](https://img.shields.io/badge/Go-1.26.5-00ADD8)
![Status](https://img.shields.io/badge/Status-Academic%20development-475569)

SystemMonitor sends selected Windows Security events and authenticated heartbeats to the [SECRUST backend and dashboard](https://github.com/paragishere/secrust-rebuild). It supports foreground diagnostics and a managed development console on Windows. This repository contains academic development source.

## Contents

- [Collection and architecture](#collection-and-architecture)
- [Build and enroll](#build-and-enroll)
- [Start, stop and status](#start-stop-and-status)
- [Delivery and recovery](#delivery-and-recovery)
- [Troubleshooting](#troubleshooting)
- [Security and limitations](#security-and-limitations)

## Collection and architecture

| Security event ID | Windows event |
| --- | --- |
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4672 | Special privileges assigned to a new logon |

```mermaid
flowchart LR
    Win["Windows Security log"] --> Collector["Bounded, oldest-first collector"]
    Cursor[("Local EventRecordID checkpoint")] --> Collector
    Collector --> Batch["Normalize and batch"]
    Batch -->|X-Agent-Key| Receiver["SECRUST ingest API"]
    Receiver -->|Accepted| Cursor
    Timer["Heartbeat schedule"] -->|X-Agent-Key| Receiver
    Receiver --> Dashboard["Endpoint health and event activity"]
```

## Build and enroll

Use Windows, PowerShell, and Go 1.26.5 or a compatible patched toolchain.

```powershell
git clone https://github.com/paragishere/SystemMonitor.git
Set-Location SystemMonitor/agent
go build -o system-agent.exe .
```

1. Register a dedicated Windows endpoint in the SECRUST dashboard as an authorized admin or manager.
2. Keep the displayed host ID and one-time agent key in a protected local agent data directory. Create its `config.json` from the [blank template](../agent/examples/phaseg-agent-config.template.json).
3. Use an elevated PowerShell session if your account cannot read the Security channel. Use normal Windows UAC approval. No service installation is required for console mode.

The configuration needs `server_url`, `host_id`, and `agent_key`. The optional `heartbeat_interval_seconds` defaults to 60. Use HTTPS for a remote backend. HTTP is reserved for a loopback origin.

## Start, stop and status

Run in the agent directory. Point the variable at a protected local folder containing your own configuration.

```powershell
$env:SECRUST_AGENT_DATA_DIR = '<absolute-local-data-directory>'
.\system-agent.exe
```

Press **Ctrl+C** in the owning terminal to stop foreground collection. Use `.\system-agent.exe --once` for one logical heartbeat and one collection cycle. The [configuration guide](../agent/CONFIGURATION.md) documents how to bound a diagnostic run on a new isolated cursor.

For the managed development console, use its documented isolated data directory and a dedicated loopback enrollment. Build and manage the Phase J executable from the agent directory:

```powershell
New-Item -ItemType Directory -Force dev-builds | Out-Null
go build -o dev-builds/system-agent-phase-j.exe .
& .\tools\secrust-agent.ps1 start -UsePhaseJBuild
& .\tools\secrust-agent.ps1 status
& .\tools\secrust-agent.ps1 stop
```

The manager uses normal UAC for startup when needed. If status or stop cannot inspect an elevated process, rerun it in elevated PowerShell. The stop command verifies the process identity and signals graceful cancellation.

## Delivery and recovery

The agent authenticates `POST /api/endpoint/heartbeat` and `POST /api/endpoint/events` with the endpoint’s `X-Agent-Key`. Check both **Backend reachability** and **Agent authentication** in managed status. Accepted heartbeats update the endpoint’s last-seen record. The dashboard marks active endpoints stale after roughly two minutes, so choose an interval below that threshold for continuous monitoring.

The collector reads bounded pages of up to 100 records, oldest first. It persists the channel and EventRecordID after acceptance. Stable event IDs and backend deduplication make replay safe if an acknowledgement or local checkpoint write is interrupted. Transient failures use bounded backoff. A rejected upload leaves the cursor at its last successful position. Retention gaps and log resets can make earlier records unavailable.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Backend reachable, agent unauthenticated | Confirm the configured key belongs to the enrolled endpoint and correct backend. Check revocation and the latest accepted heartbeat. |
| Endpoint Offline | Check the heartbeat interval, last accepted heartbeat, and enrolled endpoint identity. |
| Security channel access denied | Check authorized read access or run the development console with normal UAC elevation. |
| Heartbeats accepted, events absent | Confirm eligible events exist after the saved cursor and check delivery status. Preserve the checkpoint. |
| Managed stop refuses to signal | Use elevated PowerShell to verify identity. The manager leaves unverified processes alone. |

## Security and limitations

Keep keys, configuration, checkpoints, and logs outside source control. Restrict local file access and grant only the Windows privileges needed for collection. Rotating a key requires securely updating the same endpoint’s configuration.

The academic project verified real Windows event delivery and heartbeat persistence, plus isolated restart, retry, and checkpoint cases. Coverage is limited to selected Windows Security events. Delivery depends on source retention and backend acceptance. The Go toolchain used for academic checks has documented advisories. Review current dependencies and deployment controls before using the agent beyond a controlled environment.
