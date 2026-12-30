# Generates fresh client captures with the managed U2 look stack and runs the approved H3/H4 oracle.
# Requires the pinned approved reports/evidence directories as inputs; exit code 0 means proof passed.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $OutDirectory,
    [Parameter(Mandatory = $true)]
    [string] $ReportsDirectory,
    [Parameter(Mandatory = $true)]
    [string] $EvidenceDirectory,
    [int] $Count = 6,
    [string] $LookName = 'localhost',
    [string] $Configuration = 'Release',
    [string] $Dotnet = 'dotnet',
    [switch] $NoBuild
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
$out = if ([System.IO.Path]::IsPathRooted($OutDirectory)) { $OutDirectory } else { Join-Path (Get-Location) $OutDirectory }
$reports = (Resolve-Path -LiteralPath $ReportsDirectory).Path
$evidence = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
$project = Join-Path $root 'src/TsubasaSharp.QuicLook.Probe/TsubasaSharp.QuicLook.Probe.csproj'
if (-not $NoBuild) {
    & $Dotnet build $project -c $Configuration --nologo -v:minimal
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
$dll = Join-Path $root "src/TsubasaSharp.QuicLook.Probe/bin/$Configuration/net11.0/TsubasaSharp.QuicLook.Probe.dll"
if (-not (Test-Path -LiteralPath $dll)) { throw "QuicLook probe DLL not found: $dll" }
& $Dotnet $dll m1-proof --out $out --count $Count --sni $LookName --reports $reports --evidence $evidence
exit $LASTEXITCODE