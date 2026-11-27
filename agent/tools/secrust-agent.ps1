[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('start', 'stop', 'status')]
    [string] $Action
)

$ErrorActionPreference = 'Stop'
$agentRoot = Split-Path -Parent $PSScriptRoot
$agentExe = Join-Path $agentRoot 'dev-builds\system-agent-phaseg-managed-20261124.exe'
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

function Get-VerifiedManagedProcess($State) {
    if (-not $State -or -not $State.PID -or -not $State.SessionID) { return $null }
    try { $proc = Get-CimInstance Win32_Process -Filter ('ProcessId = {0}' -f [int] $State.PID) }
    catch { throw 'Windows process identity could not be verified; refusing to signal a process.' }
    if (-not $proc) { return $null }
    $expectedExe = [IO.Path]::GetFullPath([string] $State.ExecutablePath)
    if (-not $proc.ExecutablePath -or -not [string]::Equals([IO.Path]::GetFullPath($proc.ExecutablePath), $expectedExe, [StringComparison]::OrdinalIgnoreCase)) { throw 'The recorded PID belongs to a different executable; refusing to signal it.' }
    if (-not $proc.CommandLine -or $proc.CommandLine -notlike ('*--managed-console*' + [string] $State.SessionID + '*')) { throw 'The recorded PID does not have the expected managed-agent session; refusing to signal it.' }
    try {
        $live = Get-Process -Id ([int] $State.PID)
        $start = $live.StartTime.ToUniversalTime()
        # Recent PowerShell versions deserialize ISO timestamps as DateTime values.
        $recordedStart = ([DateTimeOffset] $State.StartTimeUtc).UtcDateTime
        if ($start -ne $recordedStart) { throw 'The recorded PID start time changed; refusing to signal it.' }
    } catch {
        try { $stillRunning = Get-CimInstance Win32_Process -Filter ('ProcessId = {0}' -f [int] $State.PID) }
        catch { throw 'The recorded process start time could not be verified; refusing to signal it.' }
        if (-not $stillRunning) { return $null }
        throw 'The recorded process start time could not be verified; refusing to signal it.'
    }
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
        if (Get-VerifiedManagedProcess $state) { throw ('Agent is already running (PID {0}).' -f $state.PID) }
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
        Remove-Item -LiteralPath $statePath -Force
        Write-Output 'Stopped'
        return
    }
    Write-Output ('Running (PID {0})' -f $state.PID)
    Write-Output ('Backend: {0}' -f (Get-LoopbackHealth ([string] $state.BackendUrl)))
}

try {
    switch ($Action) {
        'start' { Invoke-AgentStart }
        'stop' { Invoke-AgentStop }
        'status' { Invoke-AgentStatus }
    }
} catch {
    Write-Error $_.Exception.Message
    exit 1
}
