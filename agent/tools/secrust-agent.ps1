[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('start', 'stop', 'status')]
    [string] $Action,
    [switch] $UsePhaseJBuild
)

$ErrorActionPreference = 'Stop'
$agentRoot = Split-Path -Parent $PSScriptRoot
$agentExe = Join-Path $agentRoot 'dev-builds\system-agent-phaseg-managed-20261124.exe'
if ($UsePhaseJBuild) {
    if ($Action -ne 'start') { throw 'UsePhaseJBuild is only valid with start.' }
    $agentExe = Join-Path $agentRoot 'dev-builds\system-agent-phase-j.exe'
}
$dataDirectory = Join-Path $env:USERPROFILE 'AppData\Local\Temp\SecrustPhaseGAgent'
$configPath = Join-Path $dataDirectory 'config.json'
$statePath = Join-Path $dataDirectory 'managed-agent-state.json'
$healthTimeoutSeconds = 3

function Get-LoopbackHealth([string] $ServerUrl) {
    try {
        $uri = [Uri] $ServerUrl
        $ip = $null
        $isLoopback = $uri.Host -eq 'localhost' -or
            ([System.Net.IPAddress]::TryParse($uri.Host, [ref] $ip) -and [System.Net.IPAddress]::IsLoopback($ip))
        if (-not $isLoopback -or $uri.Scheme -ne 'http') { return 'Not queried (backend is not local HTTP)' }
        $response = Invoke-WebRequest -Uri ($ServerUrl.TrimEnd('/') + '/health') -Method Get -TimeoutSec $healthTimeoutSeconds -UseBasicParsing
        if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 300) { return 'Connected' }
        return ('Unavailable (HTTP {0})' -f [int] $response.StatusCode)
    } catch {
        $status = $_.Exception.Response.StatusCode
        if ($status) { return ('Unavailable (HTTP {0})' -f [int] $status) }
        return 'Unavailable'
    }
}

function Read-ManagerState {
    if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) { return $null }
    try { return Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json }
    catch { throw 'Agent manager state is unreadable; inspect the isolated data directory before starting or stopping.' }
}

function Get-VerifiedManagedProcess($State, [switch]$AllowRetiredPID) {
    if (-not $State -or -not $State.PID -or -not $State.SessionID) { return $null }
    try { $proc = Get-CimInstance Win32_Process -Filter ('ProcessId = {0}' -f [int] $State.PID) }
    catch { throw 'Windows process identity could not be verified; refusing to signal a process.' }
    if (-not $proc) { return $null }
    try {
        $live = Get-Process -Id ([int] $State.PID)
        $start = $live.StartTime.ToUniversalTime()
        # Recent PowerShell versions deserialize ISO timestamps as DateTime values.
        $recordedStart = ([DateTimeOffset] $State.StartTimeUtc).UtcDateTime
    } catch {
        try { $stillRunning = Get-CimInstance Win32_Process -Filter ('ProcessId = {0}' -f [int] $State.PID) }
        catch { throw 'The recorded process start time could not be verified; refusing to signal it.' }
        if (-not $stillRunning) { return $null }
        throw 'The recorded process start time could not be verified; refusing to signal it.'
    }
    if ($start -ne $recordedStart) {
        if ($AllowRetiredPID) { return $null }
        throw 'The recorded PID start time changed; refusing to signal it.'
    }
    $expectedExe = [IO.Path]::GetFullPath([string] $State.ExecutablePath)
    if (-not $proc.ExecutablePath -or -not [string]::Equals([IO.Path]::GetFullPath($proc.ExecutablePath), $expectedExe, [StringComparison]::OrdinalIgnoreCase)) { throw 'The recorded executable identity could not be verified; refusing to signal it.' }
    if (-not $proc.CommandLine -or $proc.CommandLine -notlike ('*--managed-console*' + [string] $State.SessionID + '*')) { throw 'The recorded PID does not have the expected managed-agent session; refusing to signal it.' }
    return $proc
}

function Save-ManagerState($State) {
    $tempPath = $statePath + '.tmp'
    $State | ConvertTo-Json -Compress | Set-Content -LiteralPath $tempPath -Encoding UTF8
    Move-Item -LiteralPath $tempPath -Destination $statePath -Force
}

function Test-ManagedReadyMarker($Marker, [int] $ProcessId, [string] $SessionId) {
    return $null -ne $Marker -and [int] $Marker.pid -eq $ProcessId -and
        [string] $Marker.session_id -ceq $SessionId
}

function Invoke-AgentStart {
    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) { throw 'The isolated development agent configuration is missing.' }
    if (-not (Test-Path -LiteralPath $agentExe -PathType Leaf)) { throw ('The managed agent executable is missing: {0}' -f $agentExe) }
    $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
    if ([string]::IsNullOrWhiteSpace([string] $config.agent_key) -or [string]::IsNullOrWhiteSpace([string] $config.host_id)) {
        throw 'The isolated agent configuration is incomplete. Configure the development endpoint key locally; the key is never displayed.'
    }
    $health = Get-LoopbackHealth ([string] $config.server_url)

    $state = Read-ManagerState
    if ($state) {
        if (Get-VerifiedManagedProcess $state -AllowRetiredPID) { throw ('Agent is already running (PID {0}).' -f $state.PID) }
        if ([string]$state.SessionID -cmatch '^[0-9a-f]{32}$') {
            $staleReady = Join-Path $dataDirectory ('managed-agent-ready-' + $state.SessionID + '.json')
            if (Test-Path -LiteralPath $staleReady -PathType Leaf) { Remove-Item -LiteralPath $staleReady }
        }
        Remove-Item -LiteralPath $statePath -Force
    }

    $session = [Guid]::NewGuid().ToString('N')
    $eventName = 'Local\SecrustAgentStop-' + $session
    $created = $false
    $stopEvent = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset, $eventName, [ref] $created)
    if (-not $created) { $stopEvent.Dispose(); throw 'Could not create a unique local agent stop signal.' }
    $readyPath = Join-Path $dataDirectory ('managed-agent-ready-' + $session + '.json')
    try {
        $argLine = '--managed-console "{0}" "{1}" "{2}"' -f $eventName, $session, $dataDirectory
        $child = Start-Process -FilePath $agentExe -ArgumentList $argLine -WorkingDirectory $agentRoot -Verb RunAs -WindowStyle Hidden -PassThru
        $live = Get-Process -Id $child.Id
        $snapshot = [ordered]@{
            PID = [int] $child.Id
            SessionID = $session
            EventName = $eventName
            ExecutablePath = [IO.Path]::GetFullPath($agentExe)
            StartTimeUtc = $live.StartTime.ToUniversalTime().ToString('o')
            BackendUrl = [string] $config.server_url
        }
        try { Save-ManagerState $snapshot }
        catch {
            [void] $stopEvent.Set()
            throw 'The agent was started but its local manager state could not be saved; a graceful stop was signaled.'
        }
        $deadline = [DateTime]::UtcNow.AddSeconds(25)
        $ready = $null
        while ([DateTime]::UtcNow -lt $deadline) {
            if (Test-Path -LiteralPath $readyPath -PathType Leaf) {
                try { $ready = Get-Content -LiteralPath $readyPath -Raw | ConvertFrom-Json } catch { $ready = $null }
                if (Test-ManagedReadyMarker $ready $child.Id $session) { break }
                $ready = $null
            }
            try { $child.Refresh(); if ($child.HasExited) { throw 'Agent exited before reporting ready. Check the isolated agent log for a safe error.' } } catch { throw $_ }
            Start-Sleep -Milliseconds 250
        }
        if (-not $ready) {
            [void] $stopEvent.Set()
            throw 'Agent did not become ready within 25 seconds. A graceful stop was signaled; manager state was retained so status/stop can verify it.'
        }
        Write-Output ('Running (PID {0})' -f $snapshot.PID)
        Write-Output ('Backend: {0}' -f $health)
        if ($health -like 'Unavailable*') { Write-Warning 'The agent will continue running and retry on its configured schedule while the local backend is unavailable.' }
    } finally {
        $stopEvent.Dispose()
    }
}

function Invoke-AgentStop {
    $state = Read-ManagerState
    if (-not $state) { Write-Output 'Stopped'; return }
    $proc = Get-VerifiedManagedProcess $state
    if (-not $proc) {
        Remove-Item -LiteralPath $statePath -Force
        Write-Output 'Stopped (no matching managed process)'
        return
    }
    if ([string]$state.SessionID -cnotmatch '^[0-9a-f]{32}$' -or
        [string]$state.EventName -cne ('Local\SecrustAgentStop-' + $state.SessionID)) {
        throw 'The recorded signal does not match the verified agent session.'
    }
    try { $signal = [Threading.EventWaitHandle]::OpenExisting([string] $state.EventName) }
    catch { throw 'The recorded stop signal is unavailable; refusing to terminate any process.' }
    try { [void] $signal.Set() } finally { $signal.Dispose() }
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    while ([DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 250
        if (-not (Get-VerifiedManagedProcess $state)) {
            Remove-Item -LiteralPath $statePath -Force
            Write-Output 'Stopped gracefully'
            return
        }
    }
    throw ('Graceful stop was requested for PID {0}, but it has not exited yet. No forced termination was attempted.' -f $state.PID)
}

function Invoke-AgentStatus {
    $state = Read-ManagerState
    if (-not $state) { Write-Output 'Stopped'; return }
    if (-not (Get-VerifiedManagedProcess $state)) {
        Write-Output 'Stopped'
        return
    }
    Write-Output ('Running (PID {0})' -f $state.PID)
    $health = Get-LoopbackHealth ([string] $state.BackendUrl)
    Write-Output ('Backend reachability: {0}' -f $health)
    $intervalSeconds = 60
    try {
        $cfg = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
        $interval = [int]$cfg.heartbeat_interval_seconds
        if ($interval -ge 15 -and $interval -le 3600) { $intervalSeconds = $interval }
    } catch { }
    $logPath = Join-Path $dataDirectory 'agent.log'
    $lines = @(Get-Content -LiteralPath $logPath -Tail 500 -ErrorAction SilentlyContinue)
    $start = ([DateTimeOffset]$state.StartTimeUtc).UtcDateTime
    Format-AgentDeliveryStatus $lines $start ([DateTime]::UtcNow) $intervalSeconds $health
}

function Format-AgentDeliveryStatus($Lines, [DateTime]$StartUtc, [DateTime]$NowUtc, [int]$IntervalSeconds, [string]$Reachability) {
    $lastHeartbeat = $null
    $lastDelivery = $null
    $lastOutcome = ''
    foreach ($line in $Lines) {
        if ($line -notmatch '^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) (.+)$') { continue }
        $stamp, $message = $Matches[1], $Matches[2]
        $local = [DateTime]::MinValue
        if (-not [DateTime]::TryParseExact($stamp, 'yyyy/MM/dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeLocal, [ref]$local)) { continue }
        $utc = $local.ToUniversalTime()
        if ($utc -lt $StartUtc.AddTicks(-($StartUtc.Ticks % [TimeSpan]::TicksPerSecond)) -or $utc -gt $NowUtc) { continue }
        if ($message -eq 'managed console agent started; backend configured') {
            $lastHeartbeat = $lastDelivery = $null
            $lastOutcome = ''
        } elseif ($message -eq '[+] Secrust heartbeat accepted') {
            $lastHeartbeat = $utc
            $lastOutcome = 'accepted'
        } elseif ($message -match '^\[!\] Heartbeat failed: Secrust returned HTTP (401|403)$') {
            $lastOutcome = 'rejected'
        } elseif ($message -match '^\[\+\] Secrust event delivery accepted$') {
            $lastDelivery = $utc
        }
    }
    $authStatus = 'No accepted heartbeat observed in this run'
    $staleAfter = [Math]::Max(120, 2 * $IntervalSeconds)
    if ($lastOutcome -eq 'rejected') { $authStatus = 'Authentication rejected (401/403)' }
    elseif ($lastHeartbeat -and ($NowUtc - $lastHeartbeat).TotalSeconds -gt $staleAfter) { $authStatus = 'Stale heartbeat' }
    elseif ($lastHeartbeat) { $authStatus = 'Authenticated (accepted heartbeat)' }
    if ($Reachability -like 'Unavailable*') { $authStatus += '; backend unreachable for health check' }
    Write-Output ('Agent authentication: ' + $authStatus)
    Write-Output ('Last accepted heartbeat (UTC): ' + $(if ($lastHeartbeat) { $lastHeartbeat.ToString('o') } else { 'not observed' }))
    Write-Output ('Last accepted event delivery (UTC): ' + $(if ($lastDelivery) { $lastDelivery.ToString('o') } else { 'not observed' }))
}

try {
    if ($Action -in 'start', 'stop') {
        $operationLock = [Threading.Mutex]::new($false, 'Local\SecrustDevelopmentAgentOperations')
        try { $operationLocked = $operationLock.WaitOne(0) }
        catch [Threading.AbandonedMutexException] { $operationLocked = $true }
        if (-not $operationLocked) { throw 'Another agent start or stop is already in progress.' }
    }
    switch ($Action) {
        'start' { Invoke-AgentStart }
        'stop' { Invoke-AgentStop }
        'status' { Invoke-AgentStatus }
    }
} catch {
    Write-Error $_.Exception.Message
    exit 1
} finally {
    if ($operationLock) {
        if ($operationLocked) { $operationLock.ReleaseMutex() }
        $operationLock.Dispose()
    }
}
