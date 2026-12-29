# Runs the repeatable local anti-detect probe acceptance test against the real composed ServerHost.
# Writes tmp/anti-detect/probe-report.json by default and fails if any frozen v0 observation changes.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $MsQuicNativeDll,
    [string] $ReportPath = 'tmp/anti-detect/probe-report.json',
    [string] $Configuration = 'Release',
    [string] $Dotnet = 'dotnet',
    [switch] $NoBuild
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
$dll = (Resolve-Path -LiteralPath (Join-Path (Get-Location) $MsQuicNativeDll) -ErrorAction SilentlyContinue)
if (-not $dll -and (Test-Path -LiteralPath $MsQuicNativeDll)) { $dll = (Resolve-Path -LiteralPath $MsQuicNativeDll) }
if (-not $dll) { throw "MsQuic native DLL not found: $MsQuicNativeDll" }
$resolvedReport = if ([System.IO.Path]::IsPathRooted($ReportPath)) { $ReportPath } else { Join-Path $root $ReportPath }
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $resolvedReport) | Out-Null

$env:TSUBASHARP_MSQUIC_INTEGRATION = '1'
$env:TSUBASHARP_ANTI_DETECT_PROBE_REPORT = $resolvedReport
$project = Join-Path $root 'tests/TsubasaSharp.ServerHost.Tests/TsubasaSharp.ServerHost.Tests.csproj'
$argsList = @('test', $project, '-c', $Configuration, "-p:MsQuicNativeDll=$($dll.Path)", '--nologo', '-v:minimal', '--filter', 'FullyQualifiedName~AntiDetectProbeAcceptanceNativeTests')
if ($NoBuild) { $argsList += '--no-build' }
& $Dotnet @argsList
$code = $LASTEXITCODE
if ($code -ne 0) { exit $code }
if (-not (Test-Path -LiteralPath $resolvedReport)) { throw "Probe test passed but did not write report: $resolvedReport" }
Write-Host "Anti-detect probe baseline report: $resolvedReport"
exit 0
