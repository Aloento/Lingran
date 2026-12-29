#Requires -Version 7.0
<#
.SYNOPSIS
Builds the reproducible Windows x64 reference bundle (self-contained CLI + ServerHost).

.DESCRIPTION
Publishes TsubasaSharp.Cli and TsubasaSharp.ServerHost for win-x64, places the pinned
MsQuic 2.6.5 OpenSSL msquic.dll (operator-supplied, never committed) and the committed
Wintun 0.14.1 wintun.dll app-locally, then generates manifest.json, sbom.cdx.json,
SHA256SUMS, a deterministic ZIP and its .sha256 sidecar.

The staged DLL is validated against release-inputs.json; wrong versions, architecture,
size or hash are rejected before anything is published. Output is written only under
artifacts/windows-x64/ (ignored by git).
#>
[CmdletBinding()]
param(
    [string]$MsQuicPath,
    [string]$MsQuicPackage,
    [switch]$AllowDirty,
    [string]$DotNet,
    [string]$Python
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-PinnedFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Parameter(Mandatory)][long]$ExpectedBytes,
        [Parameter(Mandatory)][string]$Label
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label not found: $Path"
    }
    $file = Get-Item -LiteralPath $Path
    if ($file.Length -ne $ExpectedBytes) {
        throw "$Label size mismatch: expected $ExpectedBytes bytes, got $($file.Length)."
    }
    $actual = Get-Sha256 $Path
    if ($actual -ne $ExpectedSha256.ToLowerInvariant()) {
        throw "$Label SHA-256 mismatch: expected $($ExpectedSha256.ToLowerInvariant()), got $actual."
    }
}

function Get-PeMachine([string]$Path) {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "Not a PE file: $Path"
    }
    $offset = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($offset -lt 0 -or $offset + 6 -gt $bytes.Length) {
        throw "Invalid PE header offset: $Path"
    }
    if ($bytes[$offset] -ne 0x50 -or $bytes[$offset + 1] -ne 0x45 -or $bytes[$offset + 2] -ne 0 -or $bytes[$offset + 3] -ne 0) {
        throw "Invalid PE signature: $Path"
    }
    $machine = [BitConverter]::ToUInt16($bytes, $offset + 4)
    return ('0x{0:X4}' -f $machine)
}

function Resolve-Executable {
    param(
        [string]$Explicit,
        [string[]]$Names,
        [string[]]$Fallbacks,
        [string]$Label
    )
    if ($Explicit) {
        if (Test-Path -LiteralPath $Explicit -PathType Leaf) {
            return (Resolve-Path -LiteralPath $Explicit).Path
        }
        throw "$Label executable not found: $Explicit"
    }
    $candidates = @()
    foreach ($name in $Names) {
        $command = Get-Command $name -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($command -and $command.Source) { $candidates += $command.Source }
    }
    $candidates += $Fallbacks
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    throw "$Label executable not found. Pass -$Label <path> or add it to PATH."
}

function Remove-OwnedDirectory([string]$Path, [string]$WithinRoot) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetFullPath($WithinRoot).TrimEnd([System.IO.Path]::DirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar
    if (-not $full.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove unexpected path outside script-owned output root: $full"
    }
    if ($full -eq $root.TrimEnd([System.IO.Path]::DirectorySeparatorChar)) {
        throw "Refusing to remove the output root itself: $full"
    }
    Remove-Item -LiteralPath $full -Recurse -Force
}

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$inputsPath = Join-Path $PSScriptRoot 'release-inputs.json'
$inputs = Get-Content -LiteralPath $inputsPath -Raw -Encoding UTF8 | ConvertFrom-Json

$release = $inputs.release
$msquicPin = $inputs.native.msquic
$wintunPin = $inputs.native.wintun
$bundleName = "$($release.name)-$($release.version)-$($release.runtimeIdentifier)"
$outputRoot = Join-Path $repoRoot 'artifacts/windows-x64'
$workRoot = Join-Path $outputRoot '.work'
$stageBundle = Join-Path $workRoot $bundleName
$bundleDir = Join-Path $outputRoot $bundleName
$zipPath = Join-Path $outputRoot ($bundleName + '.zip')
$workZipPath = Join-Path $workRoot ($bundleName + '.zip')

if ($MsQuicPath -and $MsQuicPackage) {
    throw 'Pass exactly one of -MsQuicPath (msquic.dll) or -MsQuicPackage (Microsoft.Native.Quic.MsQuic.OpenSSL .nupkg), not both.'
}
if (-not $MsQuicPath -and -not $MsQuicPackage) {
    throw 'MsQuic 2.6.5 OpenSSL x64 is operator-supplied and not committed. Pass -MsQuicPackage <Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg> or -MsQuicPath <msquic.dll>.'
}

# Version pin must agree with the repository build property.
$props = Get-Content -LiteralPath (Join-Path $repoRoot 'Directory.Build.props') -Raw -Encoding UTF8
$versionMatch = [regex]::Match($props, '<Version>([^<]+)</Version>')
if (-not $versionMatch.Success -or $versionMatch.Groups[1].Value -ne $release.version) {
    throw "release-inputs.json version '$($release.version)' does not match Directory.Build.props <Version>."
}

$dotnet = Resolve-Executable -Explicit $DotNet -Names @('dotnet') -Fallbacks @(
    $(if ($env:DOTNET_ROOT) { Join-Path $env:DOTNET_ROOT 'dotnet.exe' } else { '' }),
    $(if ($env:USERPROFILE) { Join-Path $env:USERPROFILE '.dotnet\dotnet.exe' } else { '' })
) -Label 'DotNet'
$sdkOutput = (& $dotnet --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw "dotnet --version failed with exit code $LASTEXITCODE" }
if ($sdkOutput -ne $release.dotnetSdk) {
    throw "dotnet SDK mismatch: expected $($release.dotnetSdk) (global.json pin), got '$sdkOutput'. Select the pinned SDK with -DotNet."
}

$pythonExe = Resolve-Executable -Explicit $Python -Names @('python', 'python3') -Fallbacks @() -Label 'Python'
& $pythonExe -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'
if ($LASTEXITCODE -ne 0) { throw 'Python 3.10 or newer is required to assemble the manifest and SBOM.' }

& git -C $repoRoot rev-parse --verify HEAD *> $null
if ($LASTEXITCODE -ne 0) { throw 'git is required to record the source commit.' }
$commit = (& git -C $repoRoot rev-parse --verify HEAD | Out-String).Trim()
$statusText = (& git -C $repoRoot status --porcelain --untracked-files=no | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw 'git status failed.' }
$dirty = $statusText.Length -gt 0
if ($dirty -and -not $AllowDirty) {
    throw 'Tracked files have uncommitted changes. Commit first so the manifest records a clean source commit, or pass -AllowDirty for a local non-redistributable test build.'
}

New-Item -ItemType Directory -Force -Path $outputRoot | Out-Null
Remove-OwnedDirectory -Path $workRoot -WithinRoot $outputRoot
New-Item -ItemType Directory -Force -Path $stageBundle | Out-Null

$succeeded = $false
try {
    Write-Host "==> Validating pinned native inputs"
    if ($MsQuicPackage) {
        $packagePath = (Resolve-Path -LiteralPath $MsQuicPackage).Path
        Assert-PinnedFile -Path $packagePath -ExpectedSha256 $msquicPin.nuget.packageSha256 -ExpectedBytes $msquicPin.nuget.packageBytes -Label 'MsQuic NuGet package'
        $extractedRoot = Join-Path $workRoot 'input'
        New-Item -ItemType Directory -Force -Path $extractedRoot | Out-Null
        $msquicDll = Join-Path $extractedRoot 'msquic.dll'
        $archive = [System.IO.Compression.ZipFile]::OpenRead($packagePath)
        try {
            $entry = $archive.GetEntry($msquicPin.nuget.member)
            if ($null -eq $entry) { throw "MsQuic package does not contain $($msquicPin.nuget.member)." }
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $msquicDll, $true)
        }
        finally {
            $archive.Dispose()
        }
    }
    else {
        if (-not (Test-Path -LiteralPath $MsQuicPath -PathType Leaf)) { throw "MsQuic DLL not found: $MsQuicPath" }
        $msquicDll = (Resolve-Path -LiteralPath $MsQuicPath).Path
    }

    Assert-PinnedFile -Path $msquicDll -ExpectedSha256 $msquicPin.sha256 -ExpectedBytes $msquicPin.bytes -Label 'MsQuic 2.6.5 OpenSSL x64 DLL'
    $msquicInfo = (Get-Item -LiteralPath $msquicDll).VersionInfo
    if ($msquicInfo.FileVersion -ne $msquicPin.fileVersion) {
        throw "MsQuic FileVersion mismatch: expected $($msquicPin.fileVersion), got '$($msquicInfo.FileVersion)'."
    }
    if ($msquicInfo.ProductVersion -ne $msquicPin.productVersion) {
        throw "MsQuic ProductVersion mismatch: expected $($msquicPin.productVersion), got '$($msquicInfo.ProductVersion)'."
    }
    $msquicMachine = Get-PeMachine $msquicDll
    if ($msquicMachine -ne $msquicPin.peMachine) {
        throw "MsQuic PE machine mismatch: expected $($msquicPin.peMachine), got $msquicMachine."
    }

    $wintunDll = Join-Path $repoRoot $wintunPin.repositoryPath
    Assert-PinnedFile -Path $wintunDll -ExpectedSha256 $wintunPin.sha256 -ExpectedBytes $wintunPin.bytes -Label 'Wintun 0.14.1 win-x64 DLL'
    $wintunMachine = Get-PeMachine $wintunDll
    if ($wintunMachine -ne $wintunPin.peMachine) {
        throw "Wintun PE machine mismatch: expected $($wintunPin.peMachine), got $wintunMachine."
    }

    foreach ($item in @($inputs.bundleLicenses) + @($inputs.bundleDocs)) {
        $sourcePath = Join-Path $repoRoot $item.source
        if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
            throw "Missing bundle input: $sourcePath"
        }
    }

    foreach ($app in $inputs.applications) {
        Write-Host "==> Publishing $($app.id) ($($release.configuration), $($release.runtimeIdentifier), self-contained)"
        $projectPath = Join-Path $repoRoot $app.project
        $appOut = Join-Path $stageBundle $app.id
        $artifactsPath = Join-Path $workRoot ("artifacts-" + $app.id)
        New-Item -ItemType Directory -Force -Path $appOut, $artifactsPath | Out-Null

        $publishArgs = @(
            'publish', $projectPath,
            '-c', $release.configuration,
            '-r', $release.runtimeIdentifier,
            '--self-contained', $(if ($release.selfContained) { 'true' } else { 'false' }),
            '--artifacts-path', $artifactsPath,
            '--disable-build-servers',
            '--nologo',
            '-p:PublishReadyToRun=false',
            '-p:DebugType=None',
            '-p:DebugSymbols=false',
            '-p:ErrorOnDuplicatePublishOutputFiles=false',
            '-o', $appOut
        )
        Write-Host ('    dotnet ' + ($publishArgs -join ' '))
        & $dotnet @publishArgs
        if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed for $($app.id) with exit code $LASTEXITCODE." }

        $executablePath = Join-Path $appOut $app.executable
        if (-not (Test-Path -LiteralPath $executablePath -PathType Leaf)) { throw "Publish did not produce $executablePath." }
        $depsPath = Join-Path $appOut $app.depsFile
        if (-not (Test-Path -LiteralPath $depsPath -PathType Leaf)) { throw "Publish did not produce $depsPath." }
        if ($app.id -eq 'cli' -and -not (Test-Path -LiteralPath (Join-Path $appOut 'TsubasaSharp.RuleSets.Tool.dll') -PathType Leaf)) {
            throw 'The CLI publish must carry TsubasaSharp.RuleSets.Tool.dll (runtime dependency of RuleSets.Feed).'
        }

        # The SDK collects RuleSets.Tool outputs for both the RID and non-RID builds when the
        # ErrorOnDuplicatePublishOutputFiles switch is used. The managed Tool.dll is required by
        # RuleSets.Feed at runtime; its unused helper apphost/runtimeconfig/deps files are not.
        foreach ($pruned in @('TsubasaSharp.RuleSets.Tool.exe', 'TsubasaSharp.RuleSets.Tool.deps.json', 'TsubasaSharp.RuleSets.Tool.runtimeconfig.json')) {
            $prunedPath = Join-Path $appOut $pruned
            if (Test-Path -LiteralPath $prunedPath -PathType Leaf) { Remove-Item -LiteralPath $prunedPath -Force }
        }
        Get-ChildItem -LiteralPath $appOut -File -Filter '*.pdb' | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force }

        Copy-Item -LiteralPath $msquicDll -Destination (Join-Path $appOut $msquicPin.file) -Force
        Copy-Item -LiteralPath $wintunDll -Destination (Join-Path $appOut $wintunPin.file) -Force
        Assert-PinnedFile -Path (Join-Path $appOut $msquicPin.file) -ExpectedSha256 $msquicPin.sha256 -ExpectedBytes $msquicPin.bytes -Label "Staged $($app.id)/$($msquicPin.file)"
        Assert-PinnedFile -Path (Join-Path $appOut $wintunPin.file) -ExpectedSha256 $wintunPin.sha256 -ExpectedBytes $wintunPin.bytes -Label "Staged $($app.id)/$($wintunPin.file)"
    }

    foreach ($item in $inputs.bundleLicenses) {
        $destination = Join-Path $stageBundle $item.target
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destination) | Out-Null
        Copy-Item -LiteralPath (Join-Path $repoRoot $item.source) -Destination $destination -Force
    }
    foreach ($item in $inputs.bundleDocs) {
        $destination = Join-Path $stageBundle $item.target
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destination) | Out-Null
        Copy-Item -LiteralPath (Join-Path $repoRoot $item.source) -Destination $destination -Force
    }

    Write-Host '==> Assembling manifest, SBOM, SHA256SUMS and deterministic ZIP'
    $assembleArgs = @(
        (Join-Path $PSScriptRoot 'assemble.py'),
        '--bundle', $stageBundle,
        '--inputs', $inputsPath,
        '--repo-root', $repoRoot,
        '--output-zip', $workZipPath,
        '--source-commit', $commit,
        '--sdk-version', $sdkOutput
    )
    if ($dirty) { $assembleArgs += '--source-dirty' }
    & $pythonExe @assembleArgs
    if ($LASTEXITCODE -ne 0) { throw "assemble.py failed with exit code $LASTEXITCODE." }

    # Replace previous outputs only after the new bundle and archive are fully assembled.
    # The previous outputs are moved aside inside .work and restored if installing the new
    # ones fails, so a failed finalize does not leave a half-replaced deliverable.
    $backupRoot = Join-Path $workRoot 'previous'
    New-Item -ItemType Directory -Force -Path $backupRoot | Out-Null
    $finalFiles = @($zipPath, ($zipPath + '.sha256'))
    $hadBundle = Test-Path -LiteralPath $bundleDir -PathType Container
    if ($hadBundle) {
        Move-Item -LiteralPath $bundleDir -Destination (Join-Path $backupRoot $bundleName)
    }
    $backedUpFiles = [System.Collections.Generic.List[string]]::new()
    foreach ($finalFile in $finalFiles) {
        if (Test-Path -LiteralPath $finalFile -PathType Leaf) {
            Move-Item -LiteralPath $finalFile -Destination (Join-Path $backupRoot (Split-Path -Leaf $finalFile))
            $backedUpFiles.Add($finalFile)
        }
    }
    try {
        Move-Item -LiteralPath $stageBundle -Destination $bundleDir
        Move-Item -LiteralPath $workZipPath -Destination $zipPath
        Move-Item -LiteralPath ($workZipPath + '.sha256') -Destination ($zipPath + '.sha256')
    }
    catch {
        if (Test-Path -LiteralPath $bundleDir -PathType Container) {
            Remove-OwnedDirectory -Path $bundleDir -WithinRoot $outputRoot
        }
        foreach ($finalFile in $finalFiles) {
            if (Test-Path -LiteralPath $finalFile -PathType Leaf) {
                Remove-Item -LiteralPath $finalFile -Force
            }
        }
        $backupBundle = Join-Path $backupRoot $bundleName
        if ($hadBundle -and (Test-Path -LiteralPath $backupBundle -PathType Container)) {
            Move-Item -LiteralPath $backupBundle -Destination $bundleDir
        }
        foreach ($finalFile in $backedUpFiles) {
            $backupFile = Join-Path $backupRoot (Split-Path -Leaf $finalFile)
            if (Test-Path -LiteralPath $backupFile -PathType Leaf) {
                Move-Item -LiteralPath $backupFile -Destination $finalFile
            }
        }
        throw
    }
    $succeeded = $true
}
finally {
    if ($succeeded) {
        Remove-OwnedDirectory -Path $workRoot -WithinRoot $outputRoot
    }
    elseif (Test-Path -LiteralPath $workRoot) {
        Write-Warning "Build failed; retained the script-owned staging directory for inspection: $workRoot (previous bundle and ZIP, if any, were left untouched)"
    }
}

$zipHash = Get-Sha256 $zipPath
$smokePath = Join-Path $PSScriptRoot 'smoke.ps1'
Write-Host ''
Write-Host 'Windows x64 reference bundle built:'
Write-Host "  source_commit: $commit (dirty=$($dirty.ToString().ToLowerInvariant()))"
Write-Host "  bundle_dir:    $bundleDir"
Write-Host "  zip:           $zipPath"
Write-Host "  zip_sha256:    $zipHash"
Write-Host "  manifest:      $(Join-Path $bundleDir 'manifest.json')"
Write-Host "  manifest_sha256: $((Get-Sha256 (Join-Path $bundleDir 'manifest.json')))"
Write-Host "  sbom:          $(Join-Path $bundleDir 'sbom.cdx.json')"
Write-Host "  sbom_sha256:   $((Get-Sha256 (Join-Path $bundleDir 'sbom.cdx.json')))"
Write-Host "  checksums:     $(Join-Path $bundleDir 'SHA256SUMS')"
Write-Host ('  smoke:         pwsh -NoProfile -File "' + $smokePath + '" -Bundle "' + $bundleDir + '"')
