#Requires -Version 7.0
<#
.SYNOPSIS
Stops and removes the Tsubasa-Sharp ServerHost Windows service created by install-server-service.ps1.
.EXAMPLE
pwsh -NoProfile -File .\service\uninstall-server-service.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param([string]$ServiceName = 'tsubasa-sharp-server')

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not $IsWindows) { throw 'This helper supports Windows only.' }
if ($ServiceName -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$') {
    throw "ServiceName must be 1-256 characters of letters, digits, '.', '_' or '-' and start with a letter or digit."
}
if (-not $WhatIfPreference -and -not (Test-IsAdministrator)) {
    throw 'Administrator privileges are required to remove a Windows service. Re-run from an elevated PowerShell session or use -WhatIf to preview.'
}
$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $service) {
    Write-Output "Windows service '$ServiceName' is not installed."
    return
}
if ($PSCmdlet.ShouldProcess($ServiceName, 'Stop and delete Windows service')) {
    if ($service.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    }
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed with exit code $LASTEXITCODE." }
    Write-Output "Deleted Windows service '$ServiceName'."
}
