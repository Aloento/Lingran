#Requires -Version 7.0
<#
.SYNOPSIS
Smoke-tests a built Tsubasa-Sharp Windows x64 portable release archive (v1.0.0).

.DESCRIPTION
Verifies manifest/SHA256SUMS/native pins, runs CLI and ServerHost help, runs CLI
check-config (including --check-secrets, which loads the app-local MsQuic 2.6.5
OpenSSL runtime through MsQuicHostRuntime.EnsureSupported), and (unless
-SkipLoopback) runs an end-to-end flow from the packaged tsubasa.exe loopback
SOCKS5 listener through the packaged ServerHost QUIC-STREAM/1 listener to a
temporary local TCP echo target using a synthetic CA and a token issued by the
packaged ServerHost token command. No external network or real credentials are used.

The loopback flow needs one active non-loopback IPv4 interface on this host because
loopback destinations are platform-protected and never rerouted by client policy;
the test uses that host address as the exit target and binds a local echo listener.
The client and server processes are terminated after the check; graceful Ctrl+C
shutdown is covered by the compiled native E2E tests, not by this script.

Exit code 0 on success, 1 on failure.
#>
[CmdletBinding()]
param(
    [string]$Bundle,
    [switch]$SkipLoopback,
    [switch]$KeepTemp,
    [Parameter(DontShow)][switch]$EchoServer,
    [Parameter(DontShow)][string]$EchoPortFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    throw "SMOKE FAILED: $Message"
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { Fail $Message }
}

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Read-TextOrEmpty([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    try {
        $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $stream = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        try {
            $reader = [System.IO.StreamReader]::new($stream, [System.Text.Encoding]::UTF8, $true)
            try { return $reader.ReadToEnd() } finally { $reader.Dispose() }
        }
        finally { $stream.Dispose() }
    }
    catch { return '' }
}

function ConvertTo-QuotedArgument([string]$Value) {
    if ($null -eq $Value -or $Value.Length -eq 0) { return '""' }
    if ($Value -notmatch '[\s"]') { return $Value }
    $escaped = $Value -replace '(\\*)"', '$1$1\"'
    if ($escaped -match '\\+$') { $escaped = $escaped + $escaped.Substring($escaped.Length - ($escaped.Length - $escaped.TrimEnd('\').Length)) }
    return '"' + $escaped + '"'
}

if ($EchoServer) {
    if (-not $EchoPortFile) { Fail 'EchoServer mode requires -EchoPortFile.' }
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, 0)
    $listener.Start()
    try {
        $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
        [System.IO.File]::WriteAllText($EchoPortFile, [string]$port, [System.Text.Encoding]::ASCII)
        $acceptTask = $listener.AcceptTcpClientAsync()
        if (-not $acceptTask.Wait(30000)) { Fail 'Echo helper timed out waiting for a connection.' }
        $client = $acceptTask.Result
        try {
            $stream = $client.GetStream()
            $stream.ReadTimeout = 30000
            $stream.WriteTimeout = 30000
            $buffer = [byte[]]::new(8192)
            while ($true) {
                $read = $stream.Read($buffer, 0, $buffer.Length)
                if ($read -le 0) { break }
                $stream.Write($buffer, 0, $read)
            }
            $stream.Flush()
        }
        finally { $client.Dispose() }
    }
    finally { $listener.Stop() }
    exit 0
}

if (-not $IsWindows) { Fail 'This smoke script targets Windows.' }

$bundleRoot = if ($Bundle) { (Resolve-Path -LiteralPath $Bundle).Path } else { (Resolve-Path -LiteralPath $PSScriptRoot).Path }
$manifestPath = Join-Path $bundleRoot 'manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { Fail "manifest.json not found in $bundleRoot. Pass -Bundle <bundle-dir>." }
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($manifest.runtimeIdentifier -ne 'win-x64') { Fail "unexpected runtime identifier: $($manifest.runtimeIdentifier)" }
$cliApp = @($manifest.applications | Where-Object { $_.id -eq 'cli' })
$serverApp = @($manifest.applications | Where-Object { $_.id -eq 'server' })
Assert-True ($cliApp.Count -eq 1) 'manifest does not describe exactly one cli application'
Assert-True ($serverApp.Count -eq 1) 'manifest does not describe exactly one server application'
$cliExe = Join-Path $bundleRoot ($cliApp[0].executable -replace '/', '\')
$serverExe = Join-Path $bundleRoot ($serverApp[0].executable -replace '/', '\')

$sumsPath = Join-Path $bundleRoot 'SHA256SUMS'
if (-not (Test-Path -LiteralPath $sumsPath -PathType Leaf)) { Fail 'SHA256SUMS not found.' }
$checksumLines = @(Get-Content -LiteralPath $sumsPath -Encoding UTF8 | Where-Object { $_.Length -gt 0 })
Assert-True ($checksumLines.Count -gt 0) 'SHA256SUMS is empty'
$listed = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($line in $checksumLines) {
    if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { Fail "malformed SHA256SUMS line: $line" }
    $expected = $Matches[1]
    $relative = $Matches[2]
    $target = Join-Path $bundleRoot ($relative -replace '/', '\')
    if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { Fail "file listed in SHA256SUMS is missing: $relative" }
    $actual = Get-Sha256 $target
    if ($actual -ne $expected) { Fail "SHA-256 mismatch for $relative" }
    if (-not $listed.Add($relative)) { Fail "duplicate SHA256SUMS entry: $relative" }
}
$allFiles = @(Get-ChildItem -LiteralPath $bundleRoot -Recurse -File | ForEach-Object {
    $_.FullName.Substring($bundleRoot.Length + 1).Replace([System.IO.Path]::DirectorySeparatorChar, '/')
})
foreach ($relative in $allFiles) {
    if ($relative -ne 'SHA256SUMS' -and -not $listed.Contains($relative)) { Fail "file is not covered by SHA256SUMS: $relative" }
}

$msquicHash = $manifest.native.msquic.sha256.ToLowerInvariant()
$wintunHash = $manifest.native.wintun.sha256.ToLowerInvariant()
foreach ($app in $manifest.applications) {
    $appDir = Join-Path $bundleRoot $app.id
    $exePath = Join-Path $bundleRoot ($app.executable -replace '/', '\')
    Assert-True (Test-Path -LiteralPath $exePath -PathType Leaf) "missing application executable: $($app.executable)"
    $msquicPath = Join-Path $appDir 'msquic.dll'
    $wintunPath = Join-Path $appDir 'wintun.dll'
    Assert-True (Test-Path -LiteralPath $msquicPath -PathType Leaf) "missing $($app.id)/msquic.dll"
    Assert-True (Test-Path -LiteralPath $wintunPath -PathType Leaf) "missing $($app.id)/wintun.dll"
    Assert-True ((Get-Sha256 $msquicPath) -eq $msquicHash) "app-local msquic.dll hash mismatch in $($app.id)"
    Assert-True ((Get-Sha256 $wintunPath) -eq $wintunHash) "app-local wintun.dll hash mismatch in $($app.id)"
    $info = (Get-Item -LiteralPath $msquicPath).VersionInfo
    Assert-True ($info.FileVersion -eq $manifest.native.msquic.fileVersion) "msquic.dll FileVersion mismatch in $($app.id)"
    Assert-True ($info.ProductVersion -eq $manifest.native.msquic.productVersion) "msquic.dll ProductVersion mismatch in $($app.id)"
}
Write-Host ("SMOKE PASS: manifest, native pins and SHA256SUMS verified ({0} checksum entries, {1} files)" -f $checksumLines.Count, $allFiles.Count)

function Invoke-Captured {
    param(
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [hashtable]$Environment = @{},
        [int]$TimeoutMilliseconds = 60000,
        [string]$WorkingDirectory
    )
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FilePath
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    foreach ($argument in $Arguments) { [void]$psi.ArgumentList.Add($argument) }
    foreach ($key in $Environment.Keys) { $psi.Environment[[string]$key] = [string]$Environment[$key] }
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $psi
    [void]$process.Start()
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit($TimeoutMilliseconds)) {
        try { $process.Kill($true) } catch { }
        Fail "command timed out after $TimeoutMilliseconds ms: $FilePath"
    }
    $process.WaitForExit()
    $standardOutput = $stdoutTask.GetAwaiter().GetResult()
    $standardError = $stderrTask.GetAwaiter().GetResult()
    $exitCode = $process.ExitCode
    $process.Dispose()
    return [pscustomobject]@{ ExitCode = $exitCode; StdOut = $standardOutput; StdErr = $standardError }
}

$cliHelp = Invoke-Captured -FilePath $cliExe -Arguments @('help')
Assert-True ($cliHelp.ExitCode -eq 0) "tsubasa help exit=$($cliHelp.ExitCode): $($cliHelp.StdErr)"
Assert-True ($cliHelp.StdOut.Contains('TsubasaSharp v1 client CLI')) 'tsubasa help missing banner'
Assert-True ($cliHelp.StdOut.Contains('tsubasa run --config')) 'tsubasa help missing run usage'
Assert-True ($cliHelp.StdOut.Contains('tsubasa check-config --config')) 'tsubasa help missing check-config usage'
$serverHelp = Invoke-Captured -FilePath $serverExe -Arguments @('--help')
Assert-True ($serverHelp.ExitCode -eq 0) "ServerHost --help exit=$($serverHelp.ExitCode): $($serverHelp.StdErr)"
Assert-True ($serverHelp.StdOut.Contains('TsubasaSharp.ServerHost serve --config')) 'ServerHost help missing serve usage'
Assert-True ($serverHelp.StdOut.Contains('QUIC-STREAM/1')) 'ServerHost help missing QUIC-STREAM/1 description'
Write-Host 'SMOKE PASS: packaged CLI help and ServerHost --help'

function New-SmokePki([string]$Directory, [string]$ServerName) {
    $rsaRoot = [System.Security.Cryptography.RSA]::Create(2048)
    $rsaLeaf = [System.Security.Cryptography.RSA]::Create(2048)
    try {
        $now = [DateTimeOffset]::UtcNow
        $rootRequest = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=tsubasa-smoke-synthetic-root', $rsaRoot,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $rootRequest.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $keyUsage = [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign -bor [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CrlSign
        $rootRequest.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new($keyUsage, $true))
        $root = $rootRequest.CreateSelfSigned($now.AddDays(-1), $now.AddDays(30))
        try {
            $leafRequest = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                ('CN=' + $ServerName), $rsaLeaf,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $leafRequest.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
            $leafUsage = [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature -bor [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyEncipherment
            $leafRequest.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new($leafUsage, $true))
            $oids = [System.Security.Cryptography.OidCollection]::new()
            [void]$oids.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
            $leafRequest.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false))
            $san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
            $san.AddDnsName($ServerName)
            $san.AddIpAddress([System.Net.IPAddress]::Loopback)
            $leafRequest.CertificateExtensions.Add($san.Build())
            $serial = [byte[]]::new(12)
            [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
            $serial[0] = [byte]($serial[0] -band 0x7F)
            $nonZero = $false
            foreach ($value in $serial) { if ($value -ne 0) { $nonZero = $true; break } }
            if (-not $nonZero) { $serial[11] = 1 }
            $publicLeaf = $leafRequest.Create($root, $now.AddHours(-1).UtcDateTime, $now.AddDays(20).UtcDateTime, $serial)
            try {
                $leaf = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($publicLeaf, $rsaLeaf)
                try {
                    $utf8 = [System.Text.UTF8Encoding]::new($false)
                    [System.IO.File]::WriteAllText((Join-Path $Directory 'trust.pem'), $root.ExportCertificatePem() + [Environment]::NewLine, $utf8)
                    $chain = $leaf.ExportCertificatePem().TrimEnd() + [Environment]::NewLine + $root.ExportCertificatePem() + [Environment]::NewLine
                    [System.IO.File]::WriteAllText((Join-Path $Directory 'server-cert.pem'), $chain, $utf8)
                    [System.IO.File]::WriteAllText((Join-Path $Directory 'server-key.pem'), $rsaLeaf.ExportPkcs8PrivateKeyPem() + [Environment]::NewLine, $utf8)
                }
                finally { $leaf.Dispose() }
            }
            finally { $publicLeaf.Dispose() }
        }
        finally { $root.Dispose() }
    }
    finally {
        $rsaRoot.Dispose()
        $rsaLeaf.Dispose()
    }
}

function Write-JsonFile([string]$Path, $Value) {
    $json = $Value | ConvertTo-Json -Depth 12
    [System.IO.File]::WriteAllText($Path, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}

function Wait-ForOutput {
    param(
        [System.Diagnostics.Process]$Process,
        [string]$Path,
        [string]$ErrPath,
        [string]$Needle,
        [string]$Label,
        [int]$TimeoutSeconds = 30
    )
    $limit = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([DateTime]::UtcNow -lt $limit) {
        $text = Read-TextOrEmpty $Path
        if ($text.Contains($Needle)) { return $text }
        if ($Process.HasExited) {
            $stdout = Read-TextOrEmpty $Path
            $stderr = Read-TextOrEmpty $ErrPath
            Fail "$Label exited with code $($Process.ExitCode) before output '$Needle'. stderr: $stderr stdout: $stdout"
        }
        Start-Sleep -Milliseconds 100
    }
    $stdout = Read-TextOrEmpty $Path
    $stderr = Read-TextOrEmpty $ErrPath
    Fail "Timed out waiting for $Label output '$Needle'. stderr: $stderr stdout: $stdout"
}

function Read-Exactly([System.Net.Sockets.NetworkStream]$Stream, [int]$Count) {
    $buffer = [byte[]]::new($Count)
    $offset = 0
    while ($offset -lt $Count) {
        $read = $Stream.Read($buffer, $offset, $Count - $offset)
        if ($read -le 0) { Fail 'Unexpected EOF while reading from the loopback SOCKS5 listener.' }
        $offset += $read
    }
    return $buffer
}

function Send-SocksEcho {
    param(
        [int]$Port,
        [System.Net.IPAddress]$TargetAddress,
        [int]$TargetPort,
        [byte[]]$Payload
    )
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $client.ReceiveTimeout = 20000
        $client.SendTimeout = 20000
        $client.NoDelay = $true
        $client.Connect([System.Net.IPAddress]::Loopback, $Port)
        $stream = $client.GetStream()
        $stream.ReadTimeout = 20000
        $stream.WriteTimeout = 20000
        $stream.Write([byte[]](5, 1, 0), 0, 3)
        $greeting = Read-Exactly $stream 2
        if ($greeting[0] -ne 5 -or $greeting[1] -ne 0) { Fail ("SOCKS5 greeting rejected (method={0})." -f $greeting[1]) }
        $request = [byte[]]::new(10)
        $request[0] = 5
        $request[1] = 1
        $request[2] = 0
        $request[3] = 1
        $addressBytes = $TargetAddress.GetAddressBytes()
        [Array]::Copy($addressBytes, 0, $request, 4, 4)
        $request[8] = [byte](($TargetPort -shr 8) -band 0xFF)
        $request[9] = [byte]($TargetPort -band 0xFF)
        $stream.Write($request, 0, $request.Length)
        $reply = Read-Exactly $stream 10
        if ($reply[0] -ne 5 -or $reply[1] -ne 0) { Fail ("SOCKS5 CONNECT rejected (reply={0})." -f $reply[1]) }
        $stream.Write($Payload, 0, $Payload.Length)
        $echoed = Read-Exactly $stream $Payload.Length
        $payloadHash = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($Payload))
        $echoHash = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($echoed))
        if ($payloadHash -ne $echoHash) { Fail 'Echo payload hash mismatch through the QUIC-STREAM/1 loopback path.' }
        $client.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send)
        $trailing = [byte[]]::new(256)
        $total = 0
        while ($true) {
            $read = $stream.Read($trailing, 0, $trailing.Length)
            if ($read -le 0) { break }
            $total += $read
        }
        if ($total -ne 0) { Fail "Unexpected $total trailing bytes after echo." }
    }
    finally { $client.Dispose() }
}

function Find-NonLoopbackIPv4 {
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
        if ($nic.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
        foreach ($unicast in $nic.GetIPProperties().UnicastAddresses) {
            if ($unicast.Address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { continue }
            if ([System.Net.IPAddress]::IsLoopback($unicast.Address)) { continue }
            $text = $unicast.Address.ToString()
            if ($text.StartsWith('169.254.')) { continue }
            return $unicast.Address
        }
    }
    return $null
}

$tempRoot = $null
$trackedProcesses = [System.Collections.Generic.List[System.Diagnostics.Process]]::new()
try {
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tsubasa-smoke-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempRoot | Out-Null

    $syntheticBytes = [byte[]]::new(32)
    for ($index = 0; $index -lt $syntheticBytes.Length; $index++) { $syntheticBytes[$index] = [byte]($index + 1) }
    $syntheticToken = [Convert]::ToBase64String($syntheticBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')

    New-SmokePki -Directory $tempRoot -ServerName 'localhost'

    $checkConfigPath = Join-Path $tempRoot 'client-check-config.json'
    $checkConfig = [ordered]@{
        version = 1
        localProxy = [ordered]@{ bind = '127.0.0.1'; port = 18081 }
        nodes = @([ordered]@{
            id = 'edge-a'
            name = 'Edge A'
            endpoint = 'https://edge-a.example.com:8443/ts1'
            serverName = 'edge-a.example.com'
            credential = [ordered]@{ kind = 'environment'; name = 'TSUBASA_SMOKE_TOKEN' }
        })
        pools = @([ordered]@{ id = 'primary'; members = @('edge-a'); selector = 'failover' })
        policy = [ordered]@{ defaultPool = 'primary' }
    }
    Write-JsonFile $checkConfigPath $checkConfig

    $plain = Invoke-Captured -FilePath $cliExe -Arguments @('check-config', '--config', $checkConfigPath) -WorkingDirectory $tempRoot
    Assert-True ($plain.ExitCode -eq 0) "CLI check-config failed exit=$($plain.ExitCode): $($plain.StdErr)"
    Assert-True ($plain.StdOut.Contains('check-config: accepted')) 'CLI check-config did not accept the configuration'
    Assert-True ($plain.StdOut.Contains('carrier: QUIC-STREAM/1')) 'CLI check-config did not report the QUIC-STREAM/1 carrier'
    $checked = Invoke-Captured -FilePath $cliExe -Arguments @('check-config', '--config', $checkConfigPath, '--check-secrets', '--trust-root', (Join-Path $tempRoot 'trust.pem')) -Environment @{ TSUBASA_SMOKE_TOKEN = $syntheticToken } -WorkingDirectory $tempRoot
    Assert-True ($checked.ExitCode -eq 0) "CLI check-config --check-secrets failed exit=$($checked.ExitCode): $($checked.StdErr)"
    Assert-True ($checked.StdOut.Contains('secrets: resolved') -and $checked.StdOut.Contains('composition: accepted')) 'CLI check-config --check-secrets did not compose the thin host'
    Assert-True (-not (($checked.StdOut + $checked.StdErr).Contains($syntheticToken))) 'CLI check-config output leaked a synthetic token'
    Write-Host 'SMOKE PASS: CLI check-config (plain and --check-secrets via app-local MsQuic 2.6.5 OpenSSL)'

    if (-not $SkipLoopback) {
        $targetAddress = Find-NonLoopbackIPv4
        if ($null -eq $targetAddress) {
            Fail 'the loopback flow test needs one active non-loopback IPv4 interface; rerun with -SkipLoopback if unavailable.'
        }

        $storeDir = Join-Path $tempRoot 'token-store'
        New-Item -ItemType Directory -Force -Path $storeDir | Out-Null
        $issued = Invoke-Captured -FilePath $serverExe -Arguments @('token', 'issue', '--store', $storeDir, '--label', 'smoke', '--lifetime-days', '1') -WorkingDirectory $tempRoot
        Assert-True ($issued.ExitCode -eq 0) "ServerHost token issue failed exit=$($issued.ExitCode): $($issued.StdErr)"
        $tokenMatch = [regex]::Match($issued.StdOut, '(?m)^token: (\S+)\s*$')
        Assert-True $tokenMatch.Success 'ServerHost token issue did not print a token'
        $issuedToken = $tokenMatch.Groups[1].Value
        Assert-True ($issuedToken.Length -ge 43) 'issued token is unexpectedly short'
        $issued = $null

        $echoPortFile = Join-Path $tempRoot 'echo-port.txt'
        $echoOutPath = Join-Path $tempRoot 'echo.out.txt'
        $echoErrPath = Join-Path $tempRoot 'echo.err.txt'
        $pwshPath = (Get-Process -Id $PID).Path
        $echoArgumentLine = (@('-NoProfile', '-NonInteractive', '-File', $PSCommandPath, '-EchoServer', '-EchoPortFile', $echoPortFile) | ForEach-Object { ConvertTo-QuotedArgument $_ }) -join ' '
        $echoProcess = Start-Process -FilePath $pwshPath -ArgumentList $echoArgumentLine -RedirectStandardOutput $echoOutPath -RedirectStandardError $echoErrPath -PassThru -WindowStyle Hidden
        $trackedProcesses.Add($echoProcess)
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        while (-not (Test-Path -LiteralPath $echoPortFile) -and [DateTime]::UtcNow -lt $deadline) {
            if ($echoProcess.HasExited) { Fail "echo helper exited before announcing its port: $(Read-TextOrEmpty $echoErrPath)" }
            Start-Sleep -Milliseconds 100
        }
        if (-not (Test-Path -LiteralPath $echoPortFile)) { Fail 'timed out waiting for the echo helper port' }
        $echoPort = [int]((Get-Content -LiteralPath $echoPortFile -Raw).Trim())

        $targetCidr = $targetAddress.ToString() + '/32'
        $serverConfigPath = Join-Path $tempRoot 'server.json'
        $serverConfig = [ordered]@{
            version = 1
            domains = @('localhost')
            listeners = @([ordered]@{ id = 'primary'; bind = '127.0.0.1'; port = 18443 })
            certificate = [ordered]@{
                kind = 'manualPem'
                certificate = [ordered]@{ path = (Join-Path $tempRoot 'server-cert.pem') }
                privateKey = [ordered]@{ path = (Join-Path $tempRoot 'server-key.pem') }
            }
            cover = [ordered]@{ mode = 'welcome'; welcome = [ordered]@{ brandName = 'Tsubasa Smoke' } }
            quicStream = [ordered]@{
                bind = '127.0.0.1'
                port = 4443
                tokenStoreDirectory = $storeDir
                allow = @([ordered]@{ cidr = $targetCidr; ports = @($echoPort) })
                congestionControl = 'cubic'
            }
        }
        Write-JsonFile $serverConfigPath $serverConfig

        $serverOutPath = Join-Path $tempRoot 'server.out.txt'
        $serverErrPath = Join-Path $tempRoot 'server.err.txt'
        $serverArgumentLine = (@('serve', '--config', $serverConfigPath, '--allow-external-certificate-files', '--ephemeral-ports-for-testing') | ForEach-Object { ConvertTo-QuotedArgument $_ }) -join ' '
        $serverProcess = Start-Process -FilePath $serverExe -ArgumentList $serverArgumentLine -RedirectStandardOutput $serverOutPath -RedirectStandardError $serverErrPath -PassThru -WindowStyle Hidden
        $trackedProcesses.Add($serverProcess)
        $serverStartup = Wait-ForOutput -Process $serverProcess -Path $serverOutPath -ErrPath $serverErrPath -Needle 'serve: listening' -Label 'ServerHost serve'
        $serverStartup = Wait-ForOutput -Process $serverProcess -Path $serverOutPath -ErrPath $serverErrPath -Needle 'quic-stream:' -Label 'ServerHost serve'
        Assert-True ($serverStartup.Contains('carrier: QUIC-STREAM/1')) 'ServerHost did not report the QUIC-STREAM/1 carrier'
        $portMatch = [regex]::Match($serverStartup, '(?m)^quic-stream:.*\bport=(\d+)\b')
        Assert-True $portMatch.Success 'could not parse the ServerHost QUIC-STREAM/1 port'
        $quicPort = [int]$portMatch.Groups[1].Value
        Assert-True ($quicPort -gt 0) 'ServerHost QUIC-STREAM/1 port is not positive'

        $probeListener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $probeListener.Start()
        $proxyPort = ([System.Net.IPEndPoint]$probeListener.LocalEndpoint).Port
        $probeListener.Stop()

        $clientConfigPath = Join-Path $tempRoot 'client-loopback.json'
        $clientConfig = [ordered]@{
            version = 1
            localProxy = [ordered]@{ bind = '127.0.0.1'; port = $proxyPort }
            nodes = @([ordered]@{
                id = 'edge-a'
                name = 'Edge A'
                endpoint = ('https://127.0.0.1:' + $quicPort + '/')
                serverName = 'localhost'
                credential = [ordered]@{ kind = 'environment'; name = 'TSUBASA_SMOKE_TOKEN' }
            })
            pools = @([ordered]@{ id = 'primary'; members = @('edge-a'); selector = 'failover' })
            policy = [ordered]@{
                defaultPool = 'primary'
                rulesVersion = 1
                rules = @([ordered]@{
                    id = 'smoke-explicit-route'
                    match = [ordered]@{ destinationCidr = @($targetCidr); destinationPorts = @($echoPort); transport = 'tcp' }
                    action = 'route'
                    pool = 'primary'
                })
            }
            quicStream = [ordered]@{
                streamReceiveWindowBytes = 16777216
                streamReceiveBufferBytes = 65536
                connectionFlowControlWindowBytes = 67108864
                congestionControl = 'cubic'
            }
        }
        Write-JsonFile $clientConfigPath $clientConfig

        $clientOutPath = Join-Path $tempRoot 'client.out.txt'
        $clientErrPath = Join-Path $tempRoot 'client.err.txt'
        $clientArgumentLine = (@('run', '--config', $clientConfigPath, '--trust-root', (Join-Path $tempRoot 'trust.pem')) | ForEach-Object { ConvertTo-QuotedArgument $_ }) -join ' '
        $previousToken = $env:TSUBASA_SMOKE_TOKEN
        try {
            $env:TSUBASA_SMOKE_TOKEN = $issuedToken
            $clientProcess = Start-Process -FilePath $cliExe -ArgumentList $clientArgumentLine -RedirectStandardOutput $clientOutPath -RedirectStandardError $clientErrPath -PassThru -WindowStyle Hidden
        }
        finally {
            if ($null -eq $previousToken) { Remove-Item Env:TSUBASA_SMOKE_TOKEN -ErrorAction SilentlyContinue }
            else { $env:TSUBASA_SMOKE_TOKEN = $previousToken }
        }
        $trackedProcesses.Add($clientProcess)

        $listeningNeedle = 'run: listening on 127.0.0.1:' + $proxyPort
        $null = Wait-ForOutput -Process $clientProcess -Path $clientOutPath -ErrPath $clientErrPath -Needle $listeningNeedle -Label 'tsubasa run'

        $payload = [byte[]]::new(8193)
        for ($index = 0; $index -lt $payload.Length; $index++) { $payload[$index] = [byte]((($index * 31) + 7) % 251) }
        $flowCompleted = $false
        $lastFlowError = $null
        $flowDeadline = [DateTime]::UtcNow.AddSeconds(25)
        while ([DateTime]::UtcNow -lt $flowDeadline) {
            if ($clientProcess.HasExited) { Fail ("tsubasa run exited before the flow. stderr: " + (Read-TextOrEmpty $clientErrPath) + ' stdout: ' + (Read-TextOrEmpty $clientOutPath)) }
            if ($serverProcess.HasExited) { Fail ("ServerHost exited before the flow. stderr: " + (Read-TextOrEmpty $serverErrPath) + ' stdout: ' + (Read-TextOrEmpty $serverOutPath)) }
            try {
                Send-SocksEcho -Port $proxyPort -TargetAddress $targetAddress -TargetPort $echoPort -Payload $payload
                $flowCompleted = $true
                break
            }
            catch {
                $lastFlowError = $_.Exception.Message
                if ($lastFlowError.StartsWith('SMOKE FAILED:')) { throw }
                Start-Sleep -Milliseconds 150
            }
        }
        if (-not $flowCompleted) { Fail ("SOCKS/QUIC flow did not complete: " + $lastFlowError) }

        $clientText = Wait-ForOutput -Process $clientProcess -Path $clientOutPath -ErrPath $clientErrPath -Needle 'exit: edge-a state=Connected carrier=QUIC-STREAM/1' -Label 'tsubasa run exit state' -TimeoutSeconds 10
        Assert-True ($clientText.Contains('carrier: QUIC-STREAM/1')) 'client did not report the QUIC-STREAM/1 carrier'
        Assert-True (-not $clientProcess.HasExited) 'client exited after the flow.'
        Assert-True (-not $serverProcess.HasExited) 'ServerHost exited after the flow.'
        if (-not $echoProcess.WaitForExit(10000)) { Fail 'echo helper did not exit after the flow.' }
        Assert-True ($echoProcess.ExitCode -eq 0) "echo helper exit=$($echoProcess.ExitCode)"

        $clientOutput = Read-TextOrEmpty $clientOutPath
        $clientError = Read-TextOrEmpty $clientErrPath
        $serverOutput = Read-TextOrEmpty $serverOutPath
        $serverError = Read-TextOrEmpty $serverErrPath
        $allOutput = $clientOutput + $clientError + $serverOutput + $serverError
        Assert-True (-not $allOutput.Contains($issuedToken)) 'issued token leaked into client/server output'
        Assert-True (-not $allOutput.Contains($syntheticToken)) 'synthetic token leaked into client/server output'
        Assert-True ($clientError.Trim().Length -eq 0) ('unexpected client stderr: ' + $clientError)
        $unexpectedServerLines = @($serverError -split '\r?\n' | Where-Object {
            $_.Trim().Length -gt 0 -and $_ -notmatch 'WARNING: The certificate chain is not trusted by the operating system\. Browsers and active probes will reject it unless the issuing CA is explicitly trusted\. It is not counted as public trust or anti-detection readiness\.$'
        })
        Assert-True ($unexpectedServerLines.Count -eq 0) ('unexpected server stderr: ' + $serverError)
        Write-Host 'SMOKE PASS: packaged CLI loopback SOCKS5 -> QUIC-STREAM/1 -> ServerHost -> TCP echo (8193 bytes, exact echo, clean close)'
        Write-Host 'SMOKE PASS: token not present in client/server output'
    }
    else {
        Write-Host 'SMOKE SKIP: loopback flow skipped by -SkipLoopback; help/config checks still ran'
    }

    Write-Host ('SMOKE PASS: bundle verified: ' + $bundleRoot)
}
finally {
    for ($index = $trackedProcesses.Count - 1; $index -ge 0; $index--) {
        $process = $trackedProcesses[$index]
        try {
            if (-not $process.HasExited) {
                Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
                [void]$process.WaitForExit(5000)
            }
        }
        catch { }
    }
    if ($tempRoot -and -not $KeepTemp -and (Test-Path -LiteralPath $tempRoot)) {
        try {
            $fullTemp = (Resolve-Path -LiteralPath $tempRoot).Path
            $tempBase = [System.IO.Path]::GetTempPath().TrimEnd('\') + '\'
            if ($fullTemp.StartsWith($tempBase, [StringComparison]::OrdinalIgnoreCase) -and (Split-Path -Leaf $fullTemp).StartsWith('tsubasa-smoke-')) {
                Remove-Item -LiteralPath $fullTemp -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        catch { }
    }
    elseif ($tempRoot -and $KeepTemp) {
        Write-Host ('SMOKE NOTE: retained temporary directory: ' + $tempRoot)
    }
}
