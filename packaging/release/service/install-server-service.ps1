#Requires -Version 7.0
<#
.SYNOPSIS
Installs TsubasaSharp.ServerHost from this portable archive as a Windows service.
.DESCRIPTION
Registers the archived server executable with the Service Control Manager (SCM) using the
host's --windows-service launcher mode, configures failure recovery, and starts the service.
The service runs as LocalSystem by default. The archive is referenced in place: keep the
extracted directory at the same path while the service is installed. This helper is unsigned
and is not a signed installer; review the command before running it elevated.
.EXAMPLE
pwsh -NoProfile -File .\service\install-server-service.ps1 -ConfigPath C:\ProgramData\TsubasaSharp\server.json -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$ServiceName = 'tsubasa-sharp-server',
    [Parameter(Mandatory)][string]$ConfigPath,
    [string]$BundleDirectory,
    [string]$LogPath,
    [switch]$AllowExternalCertificateFiles,
    [switch]$NoStart
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function ConvertTo-CommandLineToken {
    param([Parameter(Mandatory)][string]$Value)
    if ($Value -match '[\s"]') { return '"' + $Value + '"' }
    return $Value
}

if (-not $IsWindows) { throw 'This helper supports Windows only.' }
if ($ServiceName -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$') {
    throw "ServiceName must be 1-256 characters of letters, digits, '.', '_' or '-' and start with a letter or digit."
}
if (-not $BundleDirectory) { $BundleDirectory = Split-Path -Parent $PSScriptRoot }
$bundleFull = [System.IO.Path]::GetFullPath($BundleDirectory)
$configFull = [System.IO.Path]::GetFullPath($ConfigPath)
if ($bundleFull.Contains('"') -or $configFull.Contains('"')) { throw 'Paths must not contain a double quote.' }
$serverExe = Join-Path $bundleFull 'server/TsubasaSharp.ServerHost.exe'
if (-not (Test-Path -LiteralPath $serverExe -PathType Leaf)) { throw "ServerHost executable not found in bundle: $serverExe" }
if (-not (Test-Path -LiteralPath $configFull -PathType Leaf)) { throw "Server configuration file not found: $configFull" }
if (-not $LogPath) { $LogPath = Join-Path $env:ProgramData 'TsubasaSharp\logs\server-service.log' }
$logFull = [System.IO.Path]::GetFullPath($LogPath)
if ($logFull.Contains('"')) { throw 'LogPath must not contain a double quote.' }

$serviceArguments = @('--windows-service', $ServiceName, 'serve', '--config', $configFull, '--windows-service-log', $logFull)
if ($AllowExternalCertificateFiles) { $serviceArguments += '--allow-external-certificate-files' }
$binaryPath = (ConvertTo-CommandLineToken $serverExe) + ' ' + (($serviceArguments | ForEach-Object { ConvertTo-CommandLineToken $_ }) -join ' ')
Write-Output "Service name: $ServiceName"
Write-Output "Server executable: $serverExe"
Write-Output "Configuration file: $configFull"
Write-Output "Log file: $logFull"
Write-Output "Service command line: $binaryPath"

if (-not $WhatIfPreference -and -not (Test-IsAdministrator)) {
    throw 'Administrator privileges are required to install a Windows service. Re-run from an elevated PowerShell session or use -WhatIf to preview.'
}
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) { throw "Windows service '$ServiceName' already exists; uninstall it first." }

if ($PSCmdlet.ShouldProcess($ServiceName, "Create Windows service: $binaryPath")) {
    $logDirectory = Split-Path -Parent $logFull
    if ($logDirectory -and -not (Test-Path -LiteralPath $logDirectory -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $logDirectory | Out-Null
    }
    New-Service -Name $ServiceName -BinaryPathName $binaryPath -DisplayName "Tsubasa-Sharp ServerHost ($ServiceName)" -Description 'Tsubasa-Sharp ServerHost (HTTPS cover plus optional QUIC exit)' -StartupType Automatic | Out-Null
    & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe failure configuration failed with exit code $LASTEXITCODE; the service was created and can be removed with uninstall-server-service.ps1."
    }
    Write-Output "Created Windows service '$ServiceName' (StartupType Automatic, failure recovery enabled)."
}
if (-not $NoStart -and $PSCmdlet.ShouldProcess($ServiceName, 'Start Windows service')) {
    Start-Service -Name $ServiceName
    $service = Get-Service -Name $ServiceName
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while ($service.Status -ne 'Running' -and [DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 250
        $service.Refresh()
    }
    if ($service.Status -ne 'Running') {
        throw "Service '$ServiceName' did not reach Running (current: $($service.Status)). Inspect $logFull."
    }
    Write-Output "Started Windows service '$ServiceName' (Status: Running). Log file: $logFull"
}
