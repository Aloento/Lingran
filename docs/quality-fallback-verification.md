# Quality-triggered fallback verification

This note records how the opt-in `quicStream.qualityFallback` monitor is verified without changing the
default StreamCoreV1 -> T1 behavior, and the one probe that needs an already-elevated Administrator
terminal (for example the lead's persistent `pty-1`) on Windows.

## 1. Local, non-elevated automated coverage

Run from the worktree root with the repo SDK:

```powershell
dotnet test tests/Lingran.ClientHost.Tests/Lingran.ClientHost.Tests.csproj -c Release --filter "FullyQualifiedName~Quality"
dotnet test tests/Lingran.Config.Tests/Lingran.Config.Tests.csproj -c Release --filter "FullyQualifiedName~QualityFallback"
dotnet test tests/Lingran.TlsTcp.Tests/Lingran.TlsTcp.Tests.csproj -c Release --filter "FullyQualifiedName~HighLossFallbackSmokeTests"
dotnet test tests/Lingran.Desktop.Tests/Lingran.Desktop.Tests.csproj -c Release --filter "FullyQualifiedName~CarrierSettingsDocumentTests"
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj -c Release --filter "FullyQualifiedName~WinDivertCaptureProbeTests"
```

Expected: 16 / 17 / 1 / 22 / 1 passed. The WinDivert probe is inert (passes without opening a handle)
unless `LINGRAN_FASTTCP_WINDIVERT_PROBE=1`. The other suites use only in-process fakes and synthetic
telemetry except the existing state-driven high-loss smoke, which injects carrier state and shapes no
packets. Coverage:

- `ClientHostQualityMonitorTests`: inclusive loss/delivery/goodput thresholds, consecutive active windows,
  EWMA values, idle windows, missing/invalid/throwing telemetry, counter resets/backward clock, trial-only
  recovery, policy mapping and validation, aggregation of real `StreamCoreSessionStats` fields.
- `ClientHostQualityFallbackCompositeTests`: explicit opt-in three-tier StreamCore -> FastTCP raw -> T1
  transitions driven through the `IClientHostQualityTelemetry` seam, fail-closed with no DIRECT path when
  all lower tiers are unhealthy, default (no policy) never switching on measured loss, old flows never
  migrated or disposed by a switch, cooldown, failed-trial backoff (doubling) and sustained healthy trial.
- `QualityFallbackClientConfigTests`: omitted block unchanged and not serialized, opt-in roundtrip/defaults,
  three-tier opt-in unchanged, option-not-allowed and out-of-range diagnostics with stable paths.
- `CarrierSettingsDocumentTests.TryEdit_PreservesOptInQualityFallbackBlockVerbatim`: the desktop carrier
  editor keeps the block when it rewrites unrelated carrier settings.

## 2. Elevated WinDivert capture probe (run in `pty-1`)

Prerequisite: an operator-supplied official WinDivert 2.2.2 directory containing `WinDivert.dll` and
`WinDivert64.sys`. The provider validates the official hashes and driver signature by default. No agent
attempts UAC or system prompts; this must run in a terminal that is already elevated.

```powershell
$env:LINGRAN_FASTTCP_WINDIVERT_PROBE = '1'
$env:LINGRAN_FASTTCP_WINDIVERT_DLL_DIR = 'C:\path\to\official\WinDivert-2.2.2-Windows'
$env:LINGRAN_FASTTCP_WINDIVERT_EVIDENCE = 'C:\Codes\Lingran-wt\quality-fallback\artifacts\quality-fallback\windivert-capture.json'
& 'C:\Users\Aloento\.dotnet\dotnet.exe' test 'C:\Codes\Lingran-wt\quality-fallback\tests\Lingran.FastTcp.Tests\Lingran.FastTcp.Tests.csproj' -c Release --nologo --filter 'FullyQualifiedName~WinDivertCaptureProbeTests' --logger 'console;verbosity=normal'
```

Expected: 1 passed. The JSON evidence at `artifacts/quality-fallback/windivert-capture.json` (or the path
in `LINGRAN_FASTTCP_WINDIVERT_EVIDENCE`; default `%TEMP%\lingran-fasttcp-windivert-evidence.json`) contains
`kind: lingran-fasttcp-windivert-capture-probe`, `elevated: true`, the WinDivert DLL directory, the UDP
filter with the ephemeral loopback port, `udpSocketDatagrams: 5`, `capturedPackets >= 1` and up to five
sample metadata entries showing `ipVersion: 4`, `outbound` and `loopback` flags with packet lengths.
A failure message `... requires an elevated Administrator process` means the terminal is not elevated;
`WinDivert.dll was not found` or a hash/signature error means the directory is not the official 2.2.2 supply.

This probe proves the real WinDivert kernel capture path loads, captures real IPv4/UDP packets and emits
structured evidence on this host. It does not itself inject packet loss.

## 3. Real high-loss path (manual, lab network)

The repository has no built-in packet-loss shaper and this track does not modify host firewall or QoS rules.
To exercise the real loss trigger end to end, use an isolated lab path with UDP loss (for example an
appliance/WAN emulator or a dedicated test link) and a server started with the matching StreamCore, T1 and
raw FastTCP listeners. Use a minimal config with an **explicit** opt-in block (replace every placeholder;
keep the admission key only in the environment variable named by `admissionKeyEnv`):

```json
"quicStream": {
  "profile": "streamCoreV1",
  "tcpFallback": true,
  "fastTcpFallback": true,
  "fastTcpRaw": {
    "coverBaseUri": "https://node.example.com/",
    "localAddress": "<client-raw-ip>",
    "serverAddress": "<server-raw-ip>",
    "serverPort": 9443,
    "winDivertDllPath": "C:\\path\\to\\official\\WinDivert-2.2.2-Windows",
    "winDivertFilter": "outbound and ip",
    "admissionKeyEnv": "LINGRAN_FASTTCP_ADMISSION_KEY"
  },
  "qualityFallback": {
    "windowMs": 1000,
    "lossThreshold": 0.10,
    "minGoodputMbps": 2.0,
    "minDeliveryMbps": 1.0,
    "ewmaAlpha": 0.35,
    "degradedWindows": 3,
    "healthyWindows": 3,
    "initialCooldownSeconds": 30,
    "cooldownBackoffMultiplier": 2.0,
    "maxCooldownSeconds": 300
  }
}
```

Start the client with the existing elevated `run` command and this config/trust root. With sustained UDP
loss >= 10% and delivered goodput <= 2 Mbps (or reported delivery <= 1 Mbps) for three active seconds, the
observable composite snapshot should report `QualityFailoverCount >= 1`, `QualityLastReason =
primary_quality_degraded` and new flows on `FastTcpRaw`; flows opened before the trigger stay on their
original carrier with no replay. Restoring UDP quality should leave recovery gated by the cooldown and three
healthy trial windows before new flows return to StreamCore. With FastTCP raw also unreachable, the next
demotion must land on T1; when T1 is unreachable too the host must be Unavailable/Faulted with no DIRECT path.
