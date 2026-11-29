# SystemMonitor for SECRUST

**Windows event, USB storage and endpoint heartbeat agent**

![Windows](https://img.shields.io/badge/Platform-Windows-0078D4)
![Go](https://img.shields.io/badge/Go-1.26.11-00ADD8)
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

| Source | Supported observations |
| --- | --- |
| Security | Logon success and failure (4624, 4625), privilege assignment (4672, 4704, 4705), process creation and exit (4688, 4689), account and group activity, service and task activity, and device audit events. |
| Security network auditing | Optional 5156 and 5157 for allowed and blocked connections. Disabled in the example configuration. |
| System | Service installation (7045). |
| PowerShell and PowerShell Core Operational | Module and script block observations (4103, 4104) when the relevant channel and logging are enabled. Raw script content is excluded. |
| Defender Operational | Detection, action, action failure and protection or configuration changes (1116, 1117, 1118, 5001, 5007). |
| USB storage | Windows disk interface notifications and periodic inventory reconciliation. Includes protected identity, capacity and drive letters when available. |

```mermaid
flowchart LR
    Win["Windows event channels"] --> Collector["Bounded, oldest-first collectors"]
    Disk["Windows disk notifications"] --> USB["USB inventory and durable outbox"]
    USB --> Batch
    Cursor[("Local EventRecordID checkpoint")] --> Collector
    Collector --> Batch["Normalize and batch"]
    Batch -->|X-Agent-Key| Receiver["SECRUST ingest API"]
    Receiver -->|Accepted| Cursor
    Timer["Heartbeat schedule"] -->|X-Agent-Key| Receiver
    Receiver --> Dashboard["Endpoint health and event activity"]
```

## Build and enroll

Use Windows, PowerShell and Go 1.26.11 or a compatible newer toolchain.

```powershell
git clone https://github.com/paragishere/SystemMonitor.git
Set-Location SystemMonitor/agent
go build -o system-agent.exe .
```

1. Register a dedicated Windows endpoint in the SECRUST dashboard as an authorized admin or manager.
2. Keep the displayed host ID and one-time agent key in a protected local agent data directory. Create its `config.json` from the [blank V2 template](../agent/examples/agent-v2-config.template.json). Existing configurations without a collector allowlist use the legacy Security collector.
3. Use an elevated PowerShell session if your account cannot read the Security channel. Use normal Windows UAC approval. No service installation is required for console mode.

The configuration needs `server_url`, `host_id` and `agent_key`. The optional `heartbeat_interval_seconds` defaults to 60. Use HTTPS for a remote backend. HTTP is reserved for a loopback origin. Run the [read-only readiness checker](../agent/tools/test-secrust-audit-readiness.ps1) to see which channels and audit settings are available.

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

Collectors read bounded pages of up to 100 records, oldest first. Each channel persists its EventRecordID after acceptance. Stable IDs and backend deduplication protect replay. Transient failures use bounded backoff. Selected configured Security (4625, 1102) and Defender (1116, 1118) events can wake collection early. USB transitions use an independent bounded durable outbox. Retention gaps and log resets can make earlier records unavailable.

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

The academic project verified real Windows event delivery and heartbeats with earlier builds. Focused tests verified native disk subscription registration, duplicate notification handling, collector identity matching, retry and checkpoint behavior. Agent 0.2.3 physical insertion, removal and detection-to-dashboard latency remain pending. Windows can also withdraw a disk interface during safe ejection or a device-state change. Network aggregation and persistent endpoint alert lifecycle remain open. This is academic development source for controlled environments.
