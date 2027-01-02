#Requires -Version 7.0
<#
.SYNOPSIS
Optional Windows PowerShell wrapper for smoke.py in a Lingran portable archive.

.DESCRIPTION
Runs the cross-platform Python smoke script from the same archive folder. smoke.py is
the single source of truth for checksum, manifest, SBOM, license, native pin, packaged
help/config-template and StreamCore + TLS-TCP loopback verification; this wrapper only
forwards common switches to it. Python 3.10+ is required (the same requirement as
smoke.py). Unknown arguments are forwarded unchanged, so the wrapper never needs an
update when smoke.py gains a new option.

.PARAMETER Bundle
Extracted archive directory. Defaults to the folder containing this script.

.PARAMETER SkipLoopback
Forwarded as --skip-loopback (static checks, help/config-template checks only).

.PARAMETER SkipRun
Forwarded as --skip-run (static archive/format validation for cross-built bundles).

.PARAMETER KeepTemp
Forwarded as --keep-temp.

.PARAMETER AllowDirty
Forwarded as --allow-dirty (local non-redistributable build).

.PARAMETER ExpectedCommit
Forwarded as --expected-commit <sha>.

.PARAMETER Archive
Forwarded as --archive <path>.

.EXAMPLE
pwsh -NoProfile -File .\smoke.ps1
pwsh -NoProfile -File .\smoke.ps1 -SkipLoopback
#>
[CmdletBinding()]
param(
    [string]$Bundle,
    [switch]$SkipLoopback,
    [switch]$SkipRun,
    [switch]$KeepTemp,
    [switch]$AllowDirty,
    [string]$ExpectedCommit,
    [string]$Archive,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Remaining
)

$ErrorActionPreference = 'Stop'
$scriptDirectory = Split-Path -Parent $PSCommandPath
$smokeScript = Join-Path $scriptDirectory 'smoke.py'
if (-not (Test-Path -LiteralPath $smokeScript -PathType Leaf)) {
    throw "SMOKE FAILED: smoke.py was not found next to smoke.ps1 ($smokeScript)."
}

$pythonCommand = Get-Command python -ErrorAction SilentlyContinue
$pythonPrefix = @()
if ($null -eq $pythonCommand) {
    $pythonCommand = Get-Command py -ErrorAction SilentlyContinue
    if ($null -eq $pythonCommand) {
        throw 'SMOKE FAILED: Python 3.10+ is required to run smoke.py (the documented cross-platform verifier). Install Python or run smoke.py with an existing interpreter.'
    }
    $pythonPrefix = @('-3')
}

$forward = @()
if ($Bundle) { $forward += @('--bundle', $Bundle) }
if ($SkipRun) { $forward += '--skip-run' }
if ($SkipLoopback) { $forward += '--skip-loopback' }
if ($KeepTemp) { $forward += '--keep-temp' }
if ($AllowDirty) { $forward += '--allow-dirty' }
if ($ExpectedCommit) { $forward += @('--expected-commit', $ExpectedCommit) }
if ($Archive) { $forward += @('--archive', $Archive) }
if ($Remaining) { $forward += $Remaining }

& $pythonCommand.Source @pythonPrefix $smokeScript @forward
exit $LASTEXITCODE
