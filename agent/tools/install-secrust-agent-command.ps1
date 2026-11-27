[CmdletBinding()]
param(
    # Optional override exists for isolated tests; normal installation always
    # uses the current user's all-hosts profile.
    [string] $ProfilePath = $PROFILE.CurrentUserAllHosts
)

$ErrorActionPreference = 'Stop'
$managerPath = Join-Path $PSScriptRoot 'secrust-agent.ps1'
if (-not (Test-Path -LiteralPath $managerPath -PathType Leaf)) { throw 'The Secrust agent manager script was not found.' }
$profilePath = $ProfilePath
if ([string]::IsNullOrWhiteSpace($profilePath)) { throw 'The current-user all-hosts PowerShell profile path is unavailable.' }
$profileDirectory = Split-Path -Parent $profilePath
if (-not (Test-Path -LiteralPath $profileDirectory)) { New-Item -ItemType Directory -Path $profileDirectory -Force | Out-Null }
if (-not (Test-Path -LiteralPath $profilePath)) { New-Item -ItemType File -Path $profilePath -Force | Out-Null }
$escapedPath = $managerPath.Replace("'", "''")
$block = @"
# SECRUST_AGENT_COMMAND_BEGIN
function secrust-agent { & '$escapedPath' @args }
# SECRUST_AGENT_COMMAND_END
"@
$existing = [string](Get-Content -LiteralPath $profilePath -Raw)
$pattern = '(?ms)^# SECRUST_AGENT_COMMAND_BEGIN\r?\n.*?^# SECRUST_AGENT_COMMAND_END(?:\r?\n|$)'
$existing = [regex]::Replace($existing, $pattern, '')

# Do not overwrite an unrelated, unmarked function with the same command name.
# Managed blocks are replaced above; an unmanaged definition is a clear conflict.
if ([regex]::IsMatch($existing, '(?im)^\s*function\s+secrust-agent\s*(?:\{|$)')) {
    throw 'An unmarked secrust-agent function already exists in this profile. Remove or rename that definition, then rerun the installer.'
}
$prefix = $existing.TrimEnd()
$newContent = if ($prefix.Length -gt 0) {
    $prefix + "`r`n`r`n" + $block.Trim() + "`r`n"
} else {
    $block.Trim() + "`r`n"
}
Set-Content -LiteralPath $profilePath -Value $newContent -Encoding UTF8
Write-Output 'Installed secrust-agent in the current-user, all-hosts PowerShell profile.'
Write-Output 'Open a new PowerShell window, then use: secrust-agent status'
