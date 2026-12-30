param(
    [Parameter(Mandatory)][string]$OutDirectory,
    [Parameter(Mandatory)][int]$Port,
    [Parameter(Mandatory)][string]$RootCertificatePem,
    [string]$LookName = 'localhost',
    [string]$HostAddress = '127.0.0.1',
    [int]$Count = 6,
    [string]$Configuration = 'Release',
    [string]$Dotnet = 'dotnet',
    [string]$ReportsDirectory = '',
    [string]$EvidenceDirectory = '',
    [switch]$NoBuild
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$probeProject = Join-Path $repo 'src/TsubasaSharp.QuicLook.Probe/TsubasaSharp.QuicLook.Probe.csproj'
$probeDll = Join-Path $repo "src/TsubasaSharp.QuicLook.Probe/bin/$Configuration/net11.0/TsubasaSharp.QuicLook.Probe.dll"
if (-not $NoBuild) {
    & $Dotnet build $probeProject -c $Configuration -v:minimal
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
if (-not (Test-Path -LiteralPath $probeDll)) { throw "Probe assembly not found: $probeDll" }
if (-not (Test-Path -LiteralPath $RootCertificatePem)) { throw "Trust root PEM not found: $RootCertificatePem" }
$outFull = [System.IO.Path]::GetFullPath($OutDirectory)
New-Item -ItemType Directory -Force -Path $outFull | Out-Null
if (($ReportsDirectory -and -not $EvidenceDirectory) -or ($EvidenceDirectory -and -not $ReportsDirectory)) { throw 'ReportsDirectory and EvidenceDirectory must be supplied together.' }
$probeArguments = @($probeDll, 'm2-proof', '--out', $outFull, '--host', $HostAddress, '--port', $Port, '--root', $RootCertificatePem, '--sni', $LookName, '--count', $Count)
if ($ReportsDirectory) {
    $probeArguments += @('--reports', [System.IO.Path]::GetFullPath($ReportsDirectory), '--evidence', [System.IO.Path]::GetFullPath($EvidenceDirectory))
}
& $Dotnet @probeArguments
exit $LASTEXITCODE