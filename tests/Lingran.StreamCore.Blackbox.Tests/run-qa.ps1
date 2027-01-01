param(
    [string]$Configuration = 'Release',
    [string]$ResultsDirectory = (Join-Path $PSScriptRoot 'artifacts\streamcore-qa'),
    [switch]$NoBuild,
    [string]$Filter = ''
)

$ErrorActionPreference = 'Stop'
$project = Join-Path $PSScriptRoot 'Lingran.StreamCore.Blackbox.Tests.csproj'
$dotnet = (Get-Command dotnet -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)
if (-not $dotnet) {
    $fallback = Join-Path $env:USERPROFILE '.dotnet\dotnet.exe'
    if (Test-Path $fallback) { $dotnet = $fallback }
}
if (-not $dotnet) {
    Write-Host 'dotnet SDK not found (PATH or %USERPROFILE%\.dotnet\dotnet.exe).' -ForegroundColor Red
    exit 1
}

if (-not $NoBuild) {
    & $dotnet build $project -c $Configuration --nologo
    if ($LASTEXITCODE -ne 0) {
        Write-Host "BUILD FAILED (exit $LASTEXITCODE)" -ForegroundColor Red
        exit 1
    }
}

New-Item -ItemType Directory -Force -Path $ResultsDirectory | Out-Null
$trxName = 'streamcore-qa.trx'
$trxPath = Join-Path $ResultsDirectory $trxName
if (Test-Path $trxPath) { Remove-Item -Force $trxPath }

$testArgs = @(
    'test', $project,
    '-c', $Configuration,
    '--no-build',
    '--nologo',
    '--logger', ('trx;LogFileName=' + $trxName),
    '--results-directory', $ResultsDirectory
)
if ($Filter) { $testArgs += @('--filter', $Filter) }
& $dotnet @testArgs
$runnerExit = $LASTEXITCODE

if (-not (Test-Path $trxPath)) {
    Write-Host "No TRX produced at $trxPath (runner exit $runnerExit)." -ForegroundColor Red
    exit 1
}

[xml]$trx = Get-Content -Raw $trxPath
$ns = New-Object System.Xml.XmlNamespaceManager($trx.NameTable)
$ns.AddNamespace('t', 'http://microsoft.com/schemas/VisualStudio/TeamTest/2010')

$names = @{}
foreach ($unit in $trx.SelectNodes('//t:UnitTest', $ns)) {
    $className = $unit.testMethod.className
    $methodName = $unit.testMethod.name
    $shortClass = ($className -split '\.')[-1]
    $names[$unit.id] = "$shortClass.$methodName"
}

$rows = New-Object System.Collections.Generic.List[object]
foreach ($result in $trx.SelectNodes('//t:UnitTestResult', $ns)) {
    $name = $names[$result.testId]
    if (-not $name) { $name = $result.testName }
    $outcome = $result.outcome
    $message = ''
    $errorNode = $result.SelectSingleNode('t:Output/t:ErrorInfo/t:Message', $ns)
    if ($errorNode) { $message = $errorNode.InnerText }
    $stackNode = $result.SelectSingleNode('t:Output/t:ErrorInfo/t:StackTrace', $ns)
    $stack = ''
    if ($stackNode) { $stack = $stackNode.InnerText }

    $status = 'FAILED'
    if ($outcome -eq 'Passed') {
        $status = 'PASS'
    } elseif ($outcome -eq 'Failed') {
        $combined = $message + [Environment]::NewLine + $stack
        if ($combined -match 'NotImplementedException' -or $combined -match 'implementation is in progress') {
            $status = 'BLOCKED'
        } else {
            $status = 'FAILED'
        }
    } elseif ($outcome -eq 'NotExecuted' -or $outcome -eq 'Inconclusive' -or $outcome -eq 'Pending') {
        $status = 'SKIPPED'
    } else {
        $status = 'FAILED'
    }

    $cleanMessage = ($message -split "\r?\n" | Select-Object -First 1)
    if ($cleanMessage.Length -gt 400) { $cleanMessage = $cleanMessage.Substring(0, 400) + '...' }
    $rows.Add([PSCustomObject]@{
        Test = $name
        Outcome = $outcome
        Status = $status
        Message = $cleanMessage
    })
}

$passed = @($rows | Where-Object { $_.Status -eq 'PASS' }).Count
$failed = @($rows | Where-Object { $_.Status -eq 'FAILED' }).Count
$blocked = @($rows | Where-Object { $_.Status -eq 'BLOCKED' }).Count
$skipped = @($rows | Where-Object { $_.Status -eq 'SKIPPED' }).Count

Write-Host ''
Write-Host '==== StreamCore blackbox QA summary ====' -ForegroundColor Cyan
$filterLabel = '(none)'
if ($Filter) { $filterLabel = $Filter }
Write-Host ("Configuration: " + $Configuration + "   Filter: " + $filterLabel)
Write-Host ("Tests: " + $rows.Count + "   PASS: " + $passed + "   FAILED: " + $failed + "   BLOCKED(engine NotImplementedException): " + $blocked + "   SKIPPED: " + $skipped)
if ($blocked -gt 0) {
    Write-Host 'BLOCKED is NOT a pass: the StreamCore engine/API is still a NotImplementedException skeleton for these tests.' -ForegroundColor Yellow
    Write-Host 'Blocked tests:'
    foreach ($row in ($rows | Where-Object { $_.Status -eq 'BLOCKED' } | Sort-Object Test)) {
        Write-Host ("  [BLOCKED] " + $row.Test)
    }
}
if ($failed -gt 0) {
    Write-Host 'Failed tests:' -ForegroundColor Red
    foreach ($row in ($rows | Where-Object { $_.Status -eq 'FAILED' } | Sort-Object Test)) {
        Write-Host ("  [FAILED] " + $row.Test)
        if ($row.Message) { Write-Host ("           " + $row.Message) }
    }
}
if ($skipped -gt 0) {
    Write-Host 'Skipped tests:' -ForegroundColor Yellow
    foreach ($row in ($rows | Where-Object { $_.Status -eq 'SKIPPED' } | Sort-Object Test)) {
        Write-Host ("  [SKIPPED] " + $row.Test)
    }
}

$summaryPath = Join-Path $ResultsDirectory 'streamcore-qa-summary.json'
$rows | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 $summaryPath
Write-Host ("TRX: " + $trxPath)
Write-Host ("Summary JSON: " + $summaryPath)

# Exit 0 only when every test passed (no skipped/blocked/failed).
if ($failed -gt 0 -or $skipped -gt 0 -or $passed -eq 0) { exit 1 }
if ($blocked -gt 0) { exit 2 }
exit 0
