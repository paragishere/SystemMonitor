$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'secrust-agent.ps1')
$now = [DateTime]::UtcNow
function New-LogLine([int]$Seconds, [string]$Message) {
    return $now.AddSeconds($Seconds).ToLocalTime().ToString('yyyy/MM/dd HH:mm:ss') + ' ' + $Message
}
$lines = @((New-LogLine -10 '[+] Secrust heartbeat accepted'), (New-LogLine -5 '[+] Secrust event delivery accepted'))
$report = Format-AgentDeliveryStatus $lines ($now.AddMinutes(-1)) $now 30 'Connected'
if ($report[0] -notmatch 'Authenticated' -or $report[2] -match 'not observed') { throw 'Accepted evidence missing' }
$report = Format-AgentDeliveryStatus ($lines + (New-LogLine -2 '[!] Heartbeat failed: Secrust returned HTTP 401')) ($now.AddMinutes(-1)) $now 30 'Connected'
if ($report[0] -notmatch 'rejected') { throw 'Rejection must override previous success' }
$report = Format-AgentDeliveryStatus $lines ($now.AddSeconds(-2)) $now 30 'Connected'
if ($report[0] -notmatch 'No accepted') { throw 'Evidence from a prior process must not count' }
$report = Format-AgentDeliveryStatus @((New-LogLine -130 '[+] Secrust heartbeat accepted')) ($now.AddMinutes(-5)) $now 30 'Unavailable'
if ($report[0] -notmatch 'Stale heartbeat.*unreachable') { throw 'Stale heartbeat and unreachable backend must be visible' }
'PASS: delivery status uses scoped accepted heartbeat evidence, rejects stale or unauthorized status, and reports event delivery.'
