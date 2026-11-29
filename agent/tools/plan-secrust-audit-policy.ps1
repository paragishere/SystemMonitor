[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param(
    [ValidateSet('Logon','Special Logon','Logoff','Process Creation','Process Termination','Plug and Play Events',
        'User Account Management','Security Group Management','Authorization Policy Change','Security System Extension',
        'Audit Policy Change','Other Object Access Events','Filtering Platform Connection')]
    [string[]] $Subcategory = @('Logon','Special Logon'),
    [switch] $Apply
)

$ErrorActionPreference = 'Stop'
$selected = @($Subcategory | Select-Object -Unique)
foreach ($name in $selected) {
    $before = & auditpol.exe /get "/subcategory:$name" 2>$null
    if ($LASTEXITCODE -ne 0) {
        if ($Apply) { throw "Cannot read '$name'. Start from elevated PowerShell and verify the English subcategory name." }
        Write-Output "Cannot read '$name' under this account or locale."
    } else { $before | Select-String -SimpleMatch $name | ForEach-Object Line }
    $failure = if ($name -in 'Logon','Filtering Platform Connection') { ' and Failure' } else { '' }
    Write-Output "Proposed additional auditing for '$name': Success$failure."
}
if (-not $Apply) { return }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator PowerShell is required.' }
$computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
if ($computer.PartOfDomain -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Audit')) {
    throw 'This computer may have centrally managed audit policy. Use the authorized Windows administrator.'
}
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Back up audit policy, then add only the selected audit flags')) { return }
if ((Read-Host 'Type ENABLE APPROVED AUDIT to confirm local policy changes') -cne 'ENABLE APPROVED AUDIT') { return }
$directory = Join-Path $env:LOCALAPPDATA 'SECRUST\LanAgent'
if (-not (Test-Path -LiteralPath (Join-Path $directory 'config.json') -PathType Leaf)) {
    throw 'Enroll first so the full policy backup can be stored inside the protected agent directory.'
}
$backup = Join-Path $directory ('auditpolicy-before-' + [Guid]::NewGuid().ToString('N') + '.csv')
& auditpol.exe /backup "/file:$backup" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Audit policy snapshot failed. No settings were changed.' }
Write-Output "Original settings: $backup"
foreach ($name in $selected) {
    $flags = @('/set', "/subcategory:$name", '/success:enable')
    if ($name -in 'Logon','Filtering Platform Connection') { $flags += '/failure:enable' }
    & auditpol.exe @flags
    if ($LASTEXITCODE -ne 0) { throw "Failed at '$name'. Review the saved policy before any further changes." }
}
