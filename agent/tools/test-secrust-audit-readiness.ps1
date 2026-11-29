[CmdletBinding()]
param()

# Windows PowerShell and pwsh can report a native stderr line as a
# PowerShell error. Preserve the native exit code and classify it below.
$ErrorActionPreference = 'Continue'
$PSNativeCommandUseErrorActionPreference = $false
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
Write-Output ('Administrator token: {0}' -f $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))

$channels = @(
    'Security', 'System', 'Microsoft-Windows-PowerShell/Operational',
    'PowerShellCore/Operational', 'Microsoft-Windows-Windows Defender/Operational'
)
foreach ($channel in $channels) {
    try {
        $metadata = Get-WinEvent -ListLog $channel -ErrorAction Stop
        $readable = $false
        if ($metadata.IsEnabled) {
            try {
                & wevtutil.exe gli $channel 2>$null | Out-Null
                $readable = $LASTEXITCODE -eq 0
            } catch { }
        }
        [pscustomobject]@{Channel=$channel; Enabled=$metadata.IsEnabled; MetadataReadable=$readable; Status='Present'}
    } catch {
        $status = if ($_.Exception -is [UnauthorizedAccessException] -or $_.FullyQualifiedErrorId -like '*Unauthorized*') {
            'Permission denied'
        } elseif ($_.FullyQualifiedErrorId -like '*NoMatchingLogsFound*') {
            'Missing'
        } else { 'Unavailable' }
        [pscustomobject]@{Channel=$channel; Enabled=$null; MetadataReadable=$false; Status=$status}
    }
}

$auditPolicies = [ordered]@{
    'Logon'='9215'; 'Logoff'='9216'; 'Account Lockout'='9217'; 'Special Logon'='921B'
    'Process Creation'='922B'; 'Process Termination'='922C'; 'Plug and Play Events'='9248'
    'Filtering Platform Connection'='9226'; 'User Account Management'='9235'
    'Security Group Management'='9237'; 'Authorization Policy Change'='9231'
    'Security System Extension'='9211'; 'Audit Policy Change'='922F'; 'Other Object Access Events'='9227'
}
$auditpol = Join-Path ([Environment]::SystemDirectory) 'auditpol.exe'
foreach ($name in $auditPolicies.Keys) {
    $id = '{0CCE' + $auditPolicies[$name] + '-69AE-11D9-BED3-505054503030}'
    try {
        $result = @(& $auditpol /get "/subcategory:$id" /r 2>&1)
        $code = $LASTEXITCODE
        $diagnostic = $result -join "`n"
        if ($code -ne 0) {
            $status = switch -Regex ($diagnostic) {
                '0x0*(522|5)(?![0-9a-f])' { 'Permission denied'; break }
                '0x0*57(?![0-9a-f])' { 'Invalid or unsupported audit subcategory'; break }
                default { "Unavailable (auditpol exit $code)" }
            }
        } else {
            $row = $result | Where-Object { $_ -like "*$id*" } | Select-Object -First 1
            $value = if ($row -match ',\s*"?([0-3])"?\s*$') { $Matches[1] }
            $status = switch ($value) {
                '0' { 'Disabled' }; '1' { 'Success' }; '2' { 'Failure' }; '3' { 'Success and Failure' }
                default { 'Unavailable (unrecognized audit policy output)' }
            }
        }
        Write-Output "${name}: $status"
    } catch { Write-Output "${name}: auditpol could not be queried." }
}

foreach ($edition in 'Microsoft\Windows\PowerShell','Microsoft\PowerShellCore') {
    foreach ($scope in 'HKLM','HKCU') {
        $base = "${scope}:\Software\Policies\$edition"
        $settings = Get-ItemProperty -LiteralPath "$base\ScriptBlockLogging" -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue
        $modules = Get-ItemProperty -LiteralPath "$base\ModuleLogging" -Name EnableModuleLogging -ErrorAction SilentlyContinue
        [pscustomobject]@{Provider=$edition; Scope=$scope; ScriptBlockPolicy=$settings.EnableScriptBlockLogging; ModulePolicy=$modules.EnableModuleLogging}
    }
}
Write-Output 'This check read channel metadata and settings only. It made no changes and did not read event payloads.'
