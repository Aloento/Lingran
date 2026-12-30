param(
    [Parameter(Mandatory)][string]$OutDirectory,
    [Parameter(Mandatory)][int]$Port,
    [Parameter(Mandatory)][string]$RootCertificatePem,
    [int]$ExitPort = 0,
    [string]$TokenFile = '',
    [string]$LookName = 'localhost',
    [string]$HostAddress = '127.0.0.1',
    [string]$Payload = 'tsubasa-anti-detect-look-echo',
    [int]$RequestCount = 120,
    [string]$Configuration = 'Release',
    [string]$Dotnet = 'dotnet',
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
if (($ExitPort -ne 0) -ne [bool]$TokenFile) { throw 'ExitPort and TokenFile must be supplied together for the authenticated tunnel probe.' }
if ($TokenFile -and -not (Test-Path -LiteralPath $TokenFile)) { throw "Token file not found: $TokenFile" }
$outFull = [System.IO.Path]::GetFullPath($OutDirectory)
New-Item -ItemType Directory -Force -Path $outFull | Out-Null
$coverReport = Join-Path $outFull 'cover.json'
& $Dotnet @($probeDll, 'm3-cover', '--host', $HostAddress, '--port', $Port, '--root', $RootCertificatePem, '--sni', $LookName, '--json-out', $coverReport) | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Error "HTTP/3 cover probe failed; see $coverReport"; exit $LASTEXITCODE }
if ($RequestCount -gt 0) {
    $requestsReport = Join-Path $outFull 'requests.json'
    & $Dotnet @($probeDll, 'm3-requests', '--host', $HostAddress, '--port', $Port, '--root', $RootCertificatePem, '--sni', $LookName, '--count', $RequestCount, '--json-out', $requestsReport) | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Error "HTTP/3 sequential-request probe failed; see $requestsReport"; exit $LASTEXITCODE }
}
if ($ExitPort -ne 0) {
    $tunnelReport = Join-Path $outFull 'tunnel.json'
    & $Dotnet @($probeDll, 'm3-tunnel', '--host', $HostAddress, '--port', $Port, '--root', $RootCertificatePem, '--sni', $LookName, '--exit-port', $ExitPort, '--token-file', $TokenFile, '--payload', $Payload, '--json-out', $tunnelReport) | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Error "HTTP/3 authenticated tunnel probe failed; see $tunnelReport"; exit $LASTEXITCODE }
}
Write-Output "HTTP/3 look probes passed: $outFull"
exit 0
