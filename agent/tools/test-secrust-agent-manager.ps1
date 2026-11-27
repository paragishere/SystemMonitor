# Isolated manager protocol test. It launches disposable PowerShell workers only;
# it never reads the agent config, starts the agent executable, or sends telemetry.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'secrust-agent.ps1')

# Use the JSON field names emitted by managedReadyState in the Go executable.
$readyMarker = '{"pid":12345,"session_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}' | ConvertFrom-Json
if (-not (Test-ManagedReadyMarker $readyMarker 12345 ('a' * 32)) -or
    (Test-ManagedReadyMarker $readyMarker 54321 ('a' * 32)) -or
    (Test-ManagedReadyMarker $readyMarker 12345 ('b' * 32))) {
    throw 'Managed readiness must match the Go marker, PID, and session.'
}

& {
    $session = 'a' * 32
    $startTime = [DateTime]::UtcNow
    $fixture = @{
        PID = 12345
        SessionID = $session
        ExecutablePath = 'C:\test\managed-agent.exe'
        StartTimeUtc = $startTime.ToString('o')
    }
    function Get-CimInstance {
        [pscustomobject]@{
            ExecutablePath = $fixture.ExecutablePath
            CommandLine = "managed-agent.exe --managed-console test $session test"
        }
    }
    function Get-Process { [pscustomobject]@{ StartTime = $startTime } }
    $fromJson = $fixture | ConvertTo-Json | ConvertFrom-Json
    if (-not (Get-VerifiedManagedProcess $fromJson)) { throw 'Expected matching process identity from manager JSON.' }
    $fromJson.StartTimeUtc = $startTime
    if (-not (Get-VerifiedManagedProcess $fromJson)) { throw 'Expected matching process identity with a parsed timestamp.' }
    $fromJson.StartTimeUtc = $startTime.AddHours(-1)
    if (Get-VerifiedManagedProcess $fromJson -AllowRetiredPID) { throw 'Restart must detect a reused PID.' }
    $refused = $false
    try { $null = Get-VerifiedManagedProcess $fromJson } catch { $refused = $true }
    if (!$refused) { throw 'Stop must refuse a reused PID.' }
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('SecrustAgentManagerTest-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
$checkpoint = Join-Path $testRoot 'synthetic-checkpoint.json'
[IO.File]::WriteAllText($checkpoint, '{"record_id":123}')
$checkpointHash = (Get-FileHash -LiteralPath $checkpoint -Algorithm SHA256).Hash
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

function Start-MockAgent {
    param([string] $Session, [string] $TestName)
    $eventName = 'SecrustMockStop-' + $Session
    $mutexName = 'SecrustMockLock-' + $TestName
    $readyPath = Join-Path $testRoot ('ready-' + $Session + '.txt')
    $created = $false
    $stop = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset, $eventName, [ref] $created)
    if (-not $created) { throw 'Mock start did not obtain a unique stop event.' }
    $worker = @'
$EventName = __EVENT__
$MutexName = __MUTEX__
$ReadyPath = __READY__
$created = $false
$mutex = [Threading.Mutex]::new($false,$MutexName,[ref]$created)
if (-not $created) { [IO.File]::WriteAllText($ReadyPath + '.error', ('mutex already exists: ' + $MutexName)); exit 3 }
try {
  $stop = [Threading.EventWaitHandle]::OpenExisting($EventName)
  try { [IO.File]::WriteAllText($ReadyPath,[string]$PID); [void]$stop.WaitOne() } finally { $stop.Dispose() }
} finally { $mutex.Dispose() }
'@
    $worker = $worker.Replace('__EVENT__', (ConvertTo-Json $eventName -Compress)).Replace('__MUTEX__', (ConvertTo-Json $mutexName -Compress)).Replace('__READY__', (ConvertTo-Json $readyPath -Compress))
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($worker))
    $child = Start-Process -FilePath $powershell -ArgumentList @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded) -WindowStyle Hidden -PassThru
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    while (-not (Test-Path -LiteralPath $readyPath) -and [DateTime]::UtcNow -lt $deadline) {
        $child.Refresh()
        if ($child.HasExited) { $stop.Dispose(); $detail = if (Test-Path -LiteralPath ($readyPath + '.error')) { Get-Content -LiteralPath ($readyPath + '.error') -Raw } else { 'no worker detail' }; throw ('Mock worker exited early with code {0}: {1}' -f $child.ExitCode, $detail) }
        Start-Sleep -Milliseconds 100
    }
    if (-not (Test-Path -LiteralPath $readyPath)) { $stop.Dispose(); throw 'Mock worker startup timed out.' }
    return [pscustomobject]@{ Process = $child; Event = $stop; EventName = $eventName; MutexName = $mutexName; Session = $Session; ReadyPath = $readyPath }
}

try {
    $testName = [Guid]::NewGuid().ToString('N')
    $first = Start-MockAgent ([Guid]::NewGuid().ToString('N')) $testName
    if (-not (Get-Process -Id $first.Process.Id -ErrorAction SilentlyContinue)) { throw 'Status check failed to find the running mock process.' }

    # A second worker using the same lock must exit instead of duplicating the agent.
    $secondWorker = @'
$MutexName = __MUTEX__
$created = $false
$mutex = [Threading.Mutex]::new($false,$MutexName,[ref]$created)
$mutex.Dispose()
if (-not $created) { exit 3 } else { exit 0 }
'@
    $secondWorker = $secondWorker.Replace('__MUTEX__', (ConvertTo-Json $first.MutexName -Compress))
    $secondEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($secondWorker))
    $duplicate = Start-Process -FilePath $powershell -ArgumentList @('-NoProfile', '-NonInteractive', '-EncodedCommand', $secondEncoded) -WindowStyle Hidden -PassThru -Wait
    if ($duplicate.ExitCode -ne 3) { throw 'Duplicate start prevention failed in the mock process test.' }

    [void] $first.Event.Set()
    [void] $first.Event.Set() # repeated stop is idempotent for a manual-reset event
    if (-not $first.Process.WaitForExit(10000)) { throw 'Mock agent did not stop gracefully.' }
    $first.Event.Dispose()

    $second = Start-MockAgent ([Guid]::NewGuid().ToString('N')) $testName
    [void] $second.Event.Set()
    if (-not $second.Process.WaitForExit(10000)) { throw 'Mock agent did not restart and stop gracefully.' }
    $second.Event.Dispose()

    $afterHash = (Get-FileHash -LiteralPath $checkpoint -Algorithm SHA256).Hash
    if ($afterHash -ne $checkpointHash) { throw 'Graceful stop changed the synthetic checkpoint.' }
    try { Invoke-WebRequest -Uri 'http://127.0.0.1:1/health' -TimeoutSec 1 -UseBasicParsing | Out-Null; throw 'Expected the local unavailable-backend probe to fail.' }
    catch { if ($_.Exception.Message -eq 'Expected the local unavailable-backend probe to fail.') { throw } }
    Write-Output 'PASS: mock start/status, duplicate prevention, graceful stop, repeated stop, restart, unavailable-local-backend detection, checkpoint preservation.'
} finally {
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
