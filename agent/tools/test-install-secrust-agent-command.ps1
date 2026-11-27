$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot 'install-secrust-agent-command.ps1'
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('SecrustProfileInstallerTest-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot | Out-Null

function Install-To([string] $Path) {
    & $installer -ProfilePath $Path | Out-Null
}

try {
    $missingPath = Join-Path $tempRoot 'missing\Microsoft.PowerShell_profile.ps1'
    Install-To $missingPath
    if (-not (Test-Path -LiteralPath $missingPath -PathType Leaf)) { throw 'Missing-profile case did not create the profile.' }

    $emptyPath = Join-Path $tempRoot 'empty.ps1'
    [IO.File]::WriteAllText($emptyPath, '')
    Install-To $emptyPath
    $emptyContent = [IO.File]::ReadAllText($emptyPath)
    if ([regex]::Matches($emptyContent, '(?m)^function secrust-agent\b').Count -ne 1) { throw 'Empty-profile case did not install exactly one function.' }

    $unrelatedPath = Join-Path $tempRoot 'unrelated.ps1'
    $unrelated = '$global:secrustInstallerSentinel = "preserved"' + "`r`n" + 'Set-Alias -Name syntheticAlias -Value Get-Item' + "`r`n"
    [IO.File]::WriteAllText($unrelatedPath, $unrelated)
    Install-To $unrelatedPath
    $withUnrelated = [IO.File]::ReadAllText($unrelatedPath)
    if (-not $withUnrelated.StartsWith($unrelated)) { throw 'Existing unrelated profile content was changed.' }

    $managedPath = Join-Path $tempRoot 'managed.ps1'
    $oldBlock = @'
# SECRUST_AGENT_COMMAND_BEGIN
function secrust-agent { 'old manager path' }
# SECRUST_AGENT_COMMAND_END
'@
    [IO.File]::WriteAllText($managedPath, ('# existing profile text' + "`r`n" + $oldBlock + "`r`n"))
    Install-To $managedPath
    $firstInstall = [IO.File]::ReadAllText($managedPath)
    Install-To $managedPath
    $secondInstall = [IO.File]::ReadAllText($managedPath)
    if ($firstInstall -cne $secondInstall) { throw 'Repeated installation was not idempotent.' }
    if ([regex]::Matches($secondInstall, '(?m)^# SECRUST_AGENT_COMMAND_BEGIN$').Count -ne 1 -or
        [regex]::Matches($secondInstall, '(?m)^function secrust-agent\b').Count -ne 1) {
        throw 'Existing managed block was not replaced with exactly one command definition.'
    }
    if (-not $secondInstall.StartsWith('# existing profile text')) { throw 'Existing profile text before the managed block was lost.' }

    # Register the function from a disposable profile and verify PowerShell can resolve it.
    . $managedPath
    if (-not (Get-Command secrust-agent -CommandType Function -ErrorAction SilentlyContinue)) { throw 'Installed function cannot be resolved.' }
    if (-not (Get-Command Get-Item -ErrorAction SilentlyContinue)) { throw 'Command resolution check failed unexpectedly.' }
    Remove-Item Function:\secrust-agent -ErrorAction SilentlyContinue

    $source = Get-Content -LiteralPath $installer -Raw
    if ($source -notmatch '\$ProfilePath\s*=\s*\$PROFILE\.CurrentUserAllHosts') { throw 'Default target is not CurrentUserAllHosts.' }

    $tokens = $null
    $parseErrors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($installer, [ref] $tokens, [ref] $parseErrors) | Out-Null
    if ($parseErrors.Count) { throw ('Installer has PowerShell syntax errors: ' + ($parseErrors.Message -join '; ')) }
    Write-Output 'PASS: missing, empty, unrelated-content, existing-block, repeated-install, command-resolution, default-target, and syntax cases.'
} finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}
