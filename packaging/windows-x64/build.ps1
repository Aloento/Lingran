#Requires -Version 7.0
<#
.SYNOPSIS
Compatibility entry point for the Windows x64 portable release archive.

.DESCRIPTION
Forwards to the cross-platform packaging/release/build.py builder with --rid win-x64. The
archive now contains the self-contained CLI, ServerHost and Desktop preview plus config
templates, licenses, manifest, SBOM, deterministic ZIP and SHA-256 sidecar.

The old -MsQuicPackage (official 2.6.5 NuGet package) and -MsQuicPath (identical msquic.dll)
inputs remain supported and are still pinned by native/msquic/manifest.json. New callers can
invoke packaging/release/build.py directly, which stages pinned MsQuic per RID automatically.
#>
[CmdletBinding()]
param(
    [string]$MsQuicPath,
    [string]$MsQuicPackage,
    [switch]$AllowDirty,
    [string]$DotNet,
    [string]$Python,
    [string]$OutputDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($MsQuicPath -and $MsQuicPackage) {
    throw 'Pass at most one of -MsQuicPath or -MsQuicPackage.'
}
if (-not $MsQuicPath -and -not $MsQuicPackage) {
    throw 'Pass -MsQuicPackage <Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg> or -MsQuicPath <msquic.dll>. For automatic pinned staging, call packaging/release/build.py --rid win-x64 directly.'
}

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
if (-not $OutputDir) { $OutputDir = Join-Path $repoRoot 'artifacts/windows-x64' }

$pythonExe = $null
if ($Python) {
    $pythonExe = $Python
} else {
    $command = Get-Command python -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $command) { $command = Get-Command python3 -ErrorAction SilentlyContinue | Select-Object -First 1 }
    if ($command) { $pythonExe = $command.Source }
}
if (-not $pythonExe) { throw 'Python 3.10+ is required. Pass -Python <path> or add it to PATH.' }
& $pythonExe -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'
if ($LASTEXITCODE -ne 0) { throw 'Python 3.10 or newer is required.' }

$temporaryNative = $null
try {
    $buildArgs = @(
        (Join-Path $PSScriptRoot '..\release\build.py'),
        '--rid', 'win-x64',
        '--output-dir', $OutputDir
    )
    if ($DotNet) { $buildArgs += @('--dotnet', $DotNet) }
    if ($AllowDirty) { $buildArgs += '--allow-dirty' }
    if ($MsQuicPackage) {
        if (-not (Test-Path -LiteralPath $MsQuicPackage -PathType Leaf)) { throw "MsQuic package not found: $MsQuicPackage" }
        $buildArgs += @('--archive', (Resolve-Path -LiteralPath $MsQuicPackage).Path)
    }
    else {
        if (-not (Test-Path -LiteralPath $MsQuicPath -PathType Leaf)) { throw "MsQuic DLL not found: $MsQuicPath" }
        $temporaryNative = Join-Path ([System.IO.Path]::GetTempPath()) ('tsubasa-native-input-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $temporaryNative | Out-Null
        Copy-Item -LiteralPath $MsQuicPath -Destination (Join-Path $temporaryNative 'msquic.dll') -Force
        $buildArgs += @('--native-dir', $temporaryNative)
    }
    & $pythonExe @buildArgs
    $exitCode = $LASTEXITCODE
}
finally {
    if ($temporaryNative -and (Test-Path -LiteralPath $temporaryNative -PathType Container)) {
        $full = (Resolve-Path -LiteralPath $temporaryNative).Path
        $tempBase = [System.IO.Path]::GetTempPath().TrimEnd('\') + '\'
        if ($full.StartsWith($tempBase, [StringComparison]::OrdinalIgnoreCase) -and (Split-Path -Leaf $full).StartsWith('tsubasa-native-input-')) {
            Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
if ($exitCode -ne 0) { exit $exitCode }
