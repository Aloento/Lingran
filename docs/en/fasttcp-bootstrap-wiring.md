# FastTCP bootstrap front door and client wiring

Scope: current main `e5dfbe80` (originally wired on `v1/agent/anti-detect-p0` based on `v1/agent/t2-integrated`). This page records the wiring that has landed, reproducible tests and remaining boundaries; it is not a statistical claim that anti-detection beats Tsubasa.

## Implemented

| Layer | Entry point | Behaviour |
| :--- | :--- | :--- |
| Server public profile | `FakeTcpAppearancePublicProfile.CreateServerOptions/CreateClientOptions/CreateProtocolConfig` | Enforces a real cover backend, OS TCP template, no custom SYN option, TLS record look, symbol 1408 (1396 when TCP timestamps are enabled) |
| Server front door | `ServerHostCommandLine` `--fasttcp-bootstrap-port/--fasttcp-bootstrap-key-env/--fasttcp-bootstrap-token-store` | Adds `POST /api/fasttcp/bootstrap` to the real Kestrel HTTPS cover listener without changing certificate/site responses to ordinary browser probes |
| Authority and endpoint | `FakeTcpBootstrapTokenAuthority` + `FastTcpBootstrapEndpoint` | 43-character one-time token bound to client IP and target port, default TTL 30 s (1–300 s), default rate limit 8/min per IP; never persisted, only an HMAC digest is stored |
| Transport | `FakeTcpBootstrapHttpClient` + `FakeTcpBootstrapWire` | TLS 1.3 + Bearer by default to fetch the token; the token is sent only as a 47-byte fixed frame in the first appearance payload, never in a TCP option or URL |
| Client host | `ClientHostOptions.FastTcpBootstrap`, `IClientHostFastTcpCarrier` | `StartAsync` first fetches the token, hands `ClientHostFastTcpBootstrapContext` to each carrier's `ConfigureFastTcpAsync`, and only starts all exits after every configuration succeeds |

## Server CLI

### Zero-configuration automatic bootstrap (raw default)

Enabling the raw FastTCP listener no longer requires manually configuring a bootstrap port, bootstrap HMAC key or short-lived token: `ServerHostPlanBuilder` automatically mounts `POST /api/fasttcp/bootstrap` on the same real Kestrel Cover TLS 1.3 front door, binds the token targetPort to `quicStream.port`, and reuses the existing long-lived Bearer credential store in `quicStream.tokenStoreDirectory` for Bearer validation. Operators only keep the existing long-lived Bearer credential file (matching the client plan secret) and explicit raw listener flags; the short-lived bootstrap token is fetched automatically by the client over HTTPS and is never written to configuration or logs. Without an explicit bootstrap HMAC key the server process generates a random 256-bit in-process authority key; restarts or multiple instances make old short-lived tokens fail closed into the real cover.

```text
set LINGRAN_FASTTCP_RAW_KEY=<base64|base64url|hex, >=16 bytes, same on both ends>
lingran-server check-config --config server.json --fasttcp-raw-linux-tun tun0 --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
lingran-server serve --config server.json --fasttcp-raw-linux-tun tun0 --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
```

Automatic-mode output is `fasttcp-bootstrap: targetPort=<port> path=/api/fasttcp/bootstrap tls=TLS 1.3 bearerStore=configured auto=true`. Automatic mode requires `quicStream.tokenStoreDirectory` to exist (existing fail-closed rule, no directory creation) and to be a shared `JsonFileBearerTokenStore`; `--tls12-compatibility` and missing/broken token stores are still rejected. `ServerHostPlanBuilder` carries the normalized options back into `ServerHost.Options`, and `StreamCoreServerHost` starts the raw listener from the same options.

### Explicit flags (backward compatible)

```text
# Environment variable holds base64 / base64url / hex, at least 32 bytes; optional hex: or base64: prefix
set LINGRAN_FASTTCP_BOOTSTRAP_KEY=<redacted>
lingran-server check-config --config server.json --fasttcp-bootstrap-port 18443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY --fasttcp-bootstrap-token-store C:/state/bearer-tokens
lingran-server serve --config server.json --fasttcp-bootstrap-port 18443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY --fasttcp-bootstrap-token-store C:/state/bearer-tokens
```

- `check-config` only validates configuration and environment variables and binds no ports; output shows only `tls=TLS 1.3` and `bearerStore=in-memory|shared` and prints no keys or environment variable names.
- In explicit mode `--fasttcp-bootstrap-port` and `--fasttcp-bootstrap-key-env` must still appear as a pair; `--fasttcp-bootstrap-token-store` may be omitted in explicit mode (in-memory Bearer store by default, tests/single-process prototypes only; production should give a shared store explicitly). An explicit `--fasttcp-bootstrap-port` used to mount the front door independently must still match the raw `quicStream.port`.
- The front door rejects `--tls12-compatibility`; `ServerHostFastTcpBootstrapOptions.AllowTls12CompatibilityForTesting` exists only for embedded tests on TLS 1.2 fallback hosts to verify 'cover normal, bootstrap 403/empty response'; the bootstrap endpoint still fails closed for TLS 1.2 and Early-Data.
- Ordinary GET / and other cover paths never reach the bootstrap handler; unregistered paths keep the original cover behaviour.
- The exact bootstrap path, when the Bearer is missing or wrong, returns false without writing response headers (no enumerable 401/WWW-Authenticate) and the same real cover site answers as usual; anonymous active probes to that path are therefore indistinguishable from any unregistered path. Valid Bearer + wrong method still yields 405+Allow+no-store; valid Bearer + correct POST yields 200 JSON. The TLS 1.3-only transport policy rejects TLS 1.2/Early-Data before authentication; a 403 difference is visible only when TLS 1.2 test compatibility fallback is explicitly enabled (production raw configuration rejects that fallback).

## Privilege and multi-instance boundaries

- Automatic mode only uses the existing long-lived Bearer credential store in `quicStream.tokenStoreDirectory`; a missing, unreadable or non-shared `JsonFileBearerTokenStore` directory fails before startup and is never created automatically.
- Without an explicit bootstrap HMAC key each server process generates a random authority key: short-lived tokens are not shared across instances/restarts, and once an old token is invalid the flow falls into the real cover as unauthenticated (fail closed). Multi-instance bootstrap requires explicitly configuring the same key env; long-lived Bearer credentials are coordinated by the shared token store.
- Short-lived tokens live only in process memory (at most 4096 entries, per-process per-second/per-minute per-IP rate limits), are never persisted, and plaintext is returned once by the HTTPS front door while the server stores only an HMAC digest.

## Client API and raw carrier

```csharp
var bootstrap = new ClientHostFastTcpBootstrapOptions
{
    CoverBaseUri = new Uri("https://cover.example/"),
    BearerToken = bearer,                    // HTTPS request only; never enters the FastTCP appearance payload
    TargetPort = 18443,
    LocalAddress = localAddress,
    ServerEndPoint = new IPEndPoint(serverAddress, 18443),
    AdmissionKey = admissionKey,
};
var host = ClientHost.Create(plan, policy, exits, secrets, new ClientHostOptions { FastTcpBootstrap = bootstrap });
await host.StartAsync();
```

`IClientHostFastTcpCarrier` extends `IClientHostDirectTcpExit` with `ConfigureFastTcpAsync(context, ct)`. `context.AppearanceOptions` comes from the public profile and already carries `BootstrapToken`; the carrier must use it in the real TCP carrier through `FakeTcpAppearanceClient` and must not drop it or replay it to other ports/addresses.

- Any direct exit not implementing the carrier interface throws `client_host.fasttcp_carrier_unsupported` before any HTTP request.
- Failure to fetch the token over HTTPS throws `client_host.fasttcp_bootstrap_failed` and configures/starts no exit.
- Carrier configuration rejection throws `client_host.fasttcp_carrier_configure_failed` and starts no exit.
- Cancellation propagates `OperationCanceledException` from `StartAsync` using the caller token and starts no exit.
- The client raw carrier is implemented as `FastTcpRawExitSession` (next section); CLI/Desktop `fastTcpRaw` configuration parsing and host injection are in 'Client CLI / Desktop configuration'.

## Raw packet opt-in (server listener + client exit)

The real IP packet path is not the default transport and must be explicitly enabled; it does not change the default T1/UDP fallback. The server listener reuses `quicStream.bind/port`, so all of the following must hold:

- `quicStream.profile = "streamCoreV1"` and `quicStream.tcpFallback = false` (the raw listener and kernel T1 listener cannot share one TCP port).
- An explicit `--fasttcp-bootstrap-port` must equal `quicStream.port`; zero-configuration automatic mode binds `quicStream.port` directly. `UseEphemeralPortsForTesting` cannot be used (raw needs concrete listen ports).
- Existing TLS 1.3 certificates, the TcpExit target allowlist and the Bearer token store remain effective; `--tls12-compatibility` is mutually exclusive with raw (test embedding may only use `AllowTls12CompatibilityForTesting`).
- `FastTcpAppearanceServerOptions` follows the public profile: real Kestrel cover backend, OS TCP template, no custom SYN option, record look on, symbol 1408 (1396 with TCP timestamps). Unauthenticated, wrongly authenticated, replayed and wrong-port flows are byte-transparently proxied to this process's cover Kestrel BoundPort without creating a StreamCore session.

Server option (C#): `ServerHostOptions.FastTcpRaw = new ServerHostFastTcpRawOptions { Device = new FastTcpRawDeviceOptions { LinuxTunInterface = "tun0" }, AdmissionKey = key, Authority = bootstrapAuthority }`. When `FastTcpBootstrap` is unset `ServerHostPlanBuilder` auto-mounts the front door (using `quicStream.tokenStoreDirectory`); when set it must share the same `Authority` and `TargetPort == quicStream.port`. `Device.Open()` only runs in `StartAsync`; `check-config` opens no native provider and touches no files/devices. Linux uses `/dev/net/tun` (`LinuxTunPacketProvider`, root/CAP_NET_ADMIN required); Windows uses operator-supplied WinDivert 2.2.2 (`--fasttcp-raw-windivert-dir` names the DLL directory/file, `--fasttcp-raw-windivert-filter` gives the filter expression; never embedded or downloaded automatically).

```text
# Default zero-configuration bootstrap: only a raw AdmissionKey env is needed (base64/base64url/hex, >=16B, identical on both ends)
set LINGRAN_FASTTCP_RAW_KEY=<redacted>
lingran-server check-config --config server.json --fasttcp-raw-linux-tun tun0 --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
lingran-server serve --config server.json --fasttcp-raw-linux-tun tun0 --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
# Explicit mode (optional): additionally pass --fasttcp-bootstrap-port 4443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY
# (bootstrap >= 32B); without --fasttcp-bootstrap-token-store explicit mode uses an in-memory Bearer store
# On Windows replace the raw flags with:
#   --fasttcp-raw-windivert-dir C:/opt/windivert --fasttcp-raw-windivert-filter "tcp and tcp.DstPort == 4443" --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
```

Error codes: `host.fasttcp_raw_options_invalid` (configuration/combination validation failure, `check-config` exit 1, diagnostic path `$.fastTcpRaw`), `host.fasttcp_raw_runtime_unavailable` (native provider unavailable/no permission/missing WinDivert supply), `host.fasttcp_raw_start_failed` (listener start and cleanup failure). CLI composition errors exit 2; output is `fasttcp-raw: device=linux-tun interface=<if>` or `device=windivert supply=operator-provided filter=explicit` plus `cover=real-kestrel tls=TLS 1.3 recordLook=on mtu=... maxSessions=... protocolProfile=default|lossy-wan`, printing no key, env name or WinDivert path.

`--fasttcp-raw-protocol-profile default|lossy-wan` (C#: `ServerHostFastTcpRawOptions.ProtocolProfile`) is an explicit opt-in protocol profile. `default` keeps existing defaults (Fate, initial rate 50 Mbps, mid-loss base parity capped at 3, partial parity scaling off, congestion-aware parity off, startup rate guard 0, ignore congested loss baseline off); `lossy-wan` is a candidate measured on high-loss/high-RTT links: BBR, initial 100 Mbps, adaptive failure target 0.02, initial loss estimate 0.05, EWMA alpha 0.10, mid-loss base parity capped at 20 (no more than base protocol `AdaptiveMaxBaseParityRows`), and explicitly enables `AdaptivePartialBlockParityScaling=true`, `AdaptiveParitySuppressCongestionExpansion=false`, `BbrStartupRateGuardMbps=0`, `BbrIgnoreCongestedLossBaseline=true`; BBR automatically uses the short hybrid repair retry timeout when `LossBaseline>=0.01`, with no extra switch. `lossy-wan` conflicts with brutal base rate control or non-bbr `--streamcore-rate-control` are rejected; the client configuration must select the same `protocolProfile`. The `default` path keeps those four fields from the base protocol verbatim.

> Path boundary (updated 2027-01-02): the product `default` raw path remains the original direct path (`FastTcpRawExitSession`'s `StreamCoreTcpFlow` / `FastTcpRawServerRuntime`'s `SessionProcessor`), without mux or adaptive flow window, with field-by-field behaviour unchanged. With explicit `lossyWan` (server `ProtocolProfile=LossyWan`), both ends hand the TLS 1.3 + TS1Q-admitted `StreamCoreTlsSession` to the shared TunnelCore mux: client `TunnelClientSession.CreateAdmitted` → `OpenFlowAsync`, server `TunnelSessionServer.TryStartAdmittedSession`; the mux uses `TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile` with a 4 MiB receive window, `AdaptiveFlowWindow=true`, 1 MiB minimum, 2x BDP and 35 Mbps upgrade threshold. Both ends must use the same `lossyWan` profile (wire-incompatible with the old/direct `lossyWan` peer; it is rejected or cannot open flows); a `default` peer does not parse mux frames. Multiple flows share that mux session, while each flow's TcpExit authorizer/connector and allowlist continue to execute from the server configuration.

Server runtime chain: `FastTcpRawDeviceOptions.Open()` → `NativePacketProviderFastTcpDevice` (keeps all 8 native metadata fields) → `FastTcpRawListener` → `FakeTcpStreamCoreServer`/Appearance → TLS 1.3 (ALPN `ts1-streamcore/1`)+TS1Q → existing `StreamCoreServerHost.SessionProcessor` + `TcpExitProtocol` allowlist/connector (`default`); `lossyWan` hands off to `TunnelSessionServer.TryStartAdmittedSession`, where the shared mux's authorizer/connector/allowlist handles each flow. Background pumps receive/send in batches; unauthenticated flows are byte-transparently proxied to the real Kestrel cover.

Client raw exit (C# API): `FastTcpRawExitSession` implements `IClientHostDirectTcpExit`, `IClientHostDirectExitEndpoint`, `IClientHostFastTcpCarrier`, `CarrierKind = ClientCarrierKind.FastTcpRaw`. Composition example:

```csharp
var bootstrap = new ClientHostFastTcpBootstrapOptions
{
    CoverBaseUri = new Uri("https://cover.example/"), BearerToken = bearer, TargetPort = 4443,
    LocalAddress = clientAddress, ServerEndPoint = serverEndPoint, AdmissionKey = admissionKey,
};
var rawExit = new FastTcpRawExitSession(nodeId, new FastTcpRawExitOptions
{
    NodeId = nodeId, ServerName = "cover.example", TrustRoots = [rootCertificate],
    Device = new FastTcpRawDeviceOptions { LinuxTunInterface = "tun0" }, // or WinDivertDllPath/WinDivertFilter
    TlsBackend = StreamCoreTlsBackend.Auto, // choose Portable when testing Win10 without native TLS1.3
});
var exits = new[] { new ClientHostExit(nodeId, rawExit) };
var host = ClientHost.Create(plan, policy, exits, secrets, new ClientHostOptions { FastTcpBootstrap = bootstrap });
await host.StartAsync();
```

- `ConfigureFastTcpAsync` keeps `BootstrapOptions` and accepts the initial appearance options; `StartAsync` only opens the configured raw device (missing device/bad parameters fail closed as `Unavailable` and do not fall to UDP/TCP).
- Each policy-allowed TCP flow opens an independent appearance TCP + record-look + TLS 1.3 + TS1Q session; the first flow uses the ClientHost initial token and later flows request fresh one-time tokens from the same `BootstrapOptions` in real time (`ConnectWithBootstrapTokenAsync`) without replaying across flows; standalone usage without `BootstrapOptions` carries only the initial token (single-flow only). `default` sends the TcpExit open + byte stream directly on that session; `lossyWan` creates a shared TunnelCore mux on that session and calls `OpenFlowAsync`, returning a wrapper around `TunnelFlow` that releases the mux/TLS session together on disposal.
- `ProtocolConfig` uses `CreateSessionProtocolConfig` to pick the symbol budget from MTU/record-look geometry; TLS 1.3 has no 0-RTT, Bearer only crosses the HTTPS front door and TS1Q inside TLS, and the bootstrap token only enters the first appearance payload.
- `FastTcpRawExitOptions.ProtocolProfile` corresponds to client `fastTcpRaw.protocolProfile`: `default` keeps existing defaults (Fate, 50 Mbps, mid-loss 3, partial scaling off, congestion-aware parity off, startup guard 0, ignore congested loss baseline off) and stays direct without mux; `lossyWan` explicitly enables BBR, initial 100 Mbps, failure target 0.02, initial loss estimate 0.05, EWMA 0.10, mid-loss cap 20, and sets `AdaptivePartialBlockParityScaling=true`, `AdaptiveParitySuppressCongestionExpansion=false`, `BbrStartupRateGuardMbps=0`, `BbrIgnoreCongestedLossBaseline=true`; the BBR short repair retry applies automatically when LossBaseline≥1%. `lossyWan` also enables the shared TunnelCore mux + adaptive flow window (see the path boundary above); it is not just protocol-field stacking. Non-default profiles cannot be combined with a custom `ProtocolConfigFactory`.

## Raw regression entry points

```powershell
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj --filter 'FullyQualifiedName~FastTcpRawPacketTests|FullyQualifiedName~FastTcpRawDeviceFactoryTests|FullyQualifiedName~FakeTcpAppearanceRedTeamTests|FullyQualifiedName~FakeTcpBootstrapTokenTests'
dotnet test tests/Lingran.ServerHost.Tests/Lingran.ServerHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpRawServerHostTests|FullyQualifiedName~FastTcpRawCommandLineTests'
dotnet test tests/Lingran.ClientHost.Tests/Lingran.ClientHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpRawExitSessionTests'
```

- `FastTcpRawServerHostTests` starts a real ServerHost/Kestrel/authority with an in-memory packet device (no root): `default` TLS1.3+TS1Q+TcpExit echo 9000B, then replays the same token flow which falls into the real cover without increasing session count; it also adds a `lossyWan` real product client/server two-ended case (two independent flows, each with a fresh token, 64 KiB+echo exact, mux path and allowlist enforced); it additionally verifies automatic front-door mounting when no explicit bootstrap options exist (reusing the configured Bearer store), rejection of missing bootstrap/shared authority, and early rejection of wrong profile/fallback/port before binding.
- `FastTcpRawExitSessionTests` uses real Portable TLS1.3/TS1Q and an in-memory device: two consecutive flows fetch and consume distinct tokens (Redeemed=2, Accepted=2, cover=0), plus fail closed without configure/bad options.
- `FakeTcpAppearanceRedTeamTests` covers 64-slot pending/per-IP 8-slot and half-open expiry, cover-proxy 256 out-of-order/512 unacknowledged segment limits (excess sends RST and frees), malformed TLS record length/type/plaintext TS/wrong bootstrap token byte-transparently falling into the real cover, static HTTP error paths and scans for no software watermark/no option 253.

### Client CLI / Desktop configuration

CLI and Desktop share one client configuration (`Lingran.Config.ClientQuicStreamConfig.FastTcpRaw`); omitting `fastTcpRaw` keeps the original UDP/T1 behaviour unchanged. When present without `fastTcpFallback` it is raw-only: `profile: streamCoreV1` and `tcpFallback: false` are both required, and only a single node is supported (multiple nodes fail closed at composition with `fasttcp.raw.client.single_node_required`). The Desktop Settings structured carrier editor exposes these non-secret fields, an explicit Enable FastTCP raw toggle and raw-only/three-tier/kill-switch mode selector, plus localized validation hints; Dashboard/Network/Tools/Settings show the configured plan and observed fallback tier. The UI edits only the JSON `quicStream` block (preserving unrelated sections) and shows `admissionKeyEnv` as the environment variable name only; it never displays or edits the admission-key value, and ConfigValidator/runtime gates remain authoritative.

```json
{
  "quicStream": {
    "profile": "streamCoreV1",
    "tcpFallback": false,
    "tlsBackend": "auto",
    "fastTcpRaw": {
      "coverBaseUri": "https://cover.example/",
      "localAddress": "10.77.0.1",
      "serverAddress": "10.77.0.2",
      "linuxTunInterface": "tun0",
      "winDivertDllPath": "C:/opt/windivert",
      "winDivertFilter": "tcp and tcp.DstPort == 4443",
      "validateOfficialWinDivertSupply": true,
      "winDivertQueueCapacity": 1024,
      "receiveBatchSize": 32,
      "pollMilliseconds": 50,
      "admissionKeyEnv": "LINGRAN_FASTTCP_RAW_KEY",
      "bootstrapPath": "/api/fasttcp/bootstrap",
      "mtuBytes": 1500,
      "enableTcpTimestamps": false,
      "protocolProfile": "default"
    }
  }
}
```

- `serverAddress` is the FastTCP server IP literal; its port comes from that node endpoint's port in the client plan; `coverBaseUri` is the real Kestrel HTTPS front-door address (usually 443, may differ from the FastTCP port); `localAddress`/`serverAddress` must share an address family.
- `protocolProfile` may be omitted (default `default`) or set to `lossyWan`; `lossyWan` requires the server to pass `--fasttcp-raw-protocol-profile lossy-wan` (or C# `ProtocolProfile` the same), enabling the BBR/adaptive FEC/partial scaling/ignore-congested-loss-baseline/BBR short retry timeout described above, and routing both ends through the shared TunnelCore mux + `AdaptiveFlowWindow` adaptive flow window. Peers not upgraded together cannot mix the old direct `lossyWan` and the mux version. Unknown values yield `invalid_enum`. Default-profile behaviour and the direct path are unchanged.
- `admissionKeyEnv` is an environment variable name (never the key): CLI reads the process environment, Desktop prefers `DesktopRuntimeLoadOptions.SecretEnvironment` and otherwise the process environment; the value may be base64/base64url/hex and must decode to at least 16 bytes, identical on both ends. Missing/short/bad format yields `cli.fasttcp_raw_admission_key_invalid` without printing the value.
- The long-lived Bearer comes from the plan node secret (shared with the TS1Q/front-door Bearer token store); HTTPS bootstrap token requests only reach the front door and never enter logs.
- Linux requires at least `linuxTunInterface`; Windows requires both `winDivertDllPath` and `winDivertFilter` (one configuration may keep fields for both platforms; platform-specific validation checks only the current OS at composition). `validateOfficialWinDivertSupply` defaults to true.
- Composition only validates configuration/credentials/plan and constructs `FastTcpRawExitSession` without opening a device or making network requests; `ClientHost.StartAsync` fetches the first token and opens the raw device; provider/permission/supply failures fail closed and do not fall back to UDP or T1.

CLI example (`check-config --check-secrets` is offline composition only; an actual `run` needs root/CAP_NET_ADMIN or Administrator):

```text
set LINGRAN_FASTTCP_RAW_KEY=<redacted>
lingran check-config --config client.json --check-secrets --trust-root root.pem
lingran run --config client.json --trust-root root.pem
```

Stable error codes: `fasttcp.raw.client.single_node_required`, `fasttcp.raw.client.admission_key_invalid`, `fasttcp.raw.client.device_invalid` (current platform lacks TUN interface name / WinDivert path or filter / invalid batch parameters; never opens a device), `fasttcp.raw.client.bootstrap_invalid` (bad cover URI/address/key/port); the CLI entry adds `cli.fasttcp_raw_admission_key_invalid` for missing/short keys. `CarrierKind` is `ClientCarrierKind.FastTcpRaw`, displayed as `fasttcp-raw` / `FastTCP raw` in Desktop/CLI; configuration diagnostics and ordinary output never show keys, tokens or WinDivert paths.

- Current gap: real Linux TUN/WinDivert packet paths and netns/tc-netem measurements are validated together by t2-perf A1 windows (this task took no A1 window); cover concurrency/fuzz/timeouts are covered by FastTcpAppearance tests, but long-term production traffic statistics remain to be collected.

## Privilege and multi-instance boundaries

- **Key privileges**: in automatic mode the bootstrap HMAC key is randomly generated in-process, never persisted or output; explicit mode may supply it via an environment variable (>=32B), never written to configuration output or logs. The long-lived Bearer directory (automatic mode uses `quicStream.tokenStoreDirectory`, explicit mode may use `--fasttcp-bootstrap-token-store`) keeps `JsonFileBearerTokenStore` private-file-permission checks.
- **Short-lived tokens are not persisted**: `FakeTcpBootstrapTokenAuthority` issuance/one-time/replay/rate-limit state is in-process; a restart invalidates unused tokens (fail closed). `ServerHostCommandLine` constructs a new in-memory authority per serve (random key in automatic mode; explicit mode derives an HMAC authority from `--fasttcp-bootstrap-key-env`, but token state stays in-process).
- **Multiple instances**: a shared Bearer store lets several ServerHost instances see the same long-lived Bearers; short-lived bootstrap tokens and rate-limit tables are not shared. Deployments with multiple instances/load balancers must use session affinity by client IP and target port or implement a shared authority above (none exists yet); otherwise issuance and redemption may land on different instances and fall into cover, or each instance rate-limits independently.
- **Persistence/audit**: encrypted persistence, cross-process revocation or audit logs for short-lived tokens are not implemented; only single-instance TTL, one-time anti-replay and IP/port binding are supported.
- **Security boundary not relaxed**: TLS 1.3 only, no 0-RTT, Bearer/TS1Q authentication remain; failures, expiry, wrong IP/port, replay, missing token or non-StreamCore follow-up payloads all transparently fall into the real cover backend without creating a StreamCore session.

## Main integration note

Current main adds an explicitly opt-in third carrier and a dedicated raw server port: `fastTcpFallback=true` with `tcpFallback` enabled composes StreamCoreV1 → FastTCP → T1 (`fastTcpRaw.serverPort` and `--fasttcp-raw-port` / `fastTcpRaw.Port` keep raw off the kernel T1 port; the bootstrap target follows the raw port). `fastTcpFallback=false` is the kill switch that skips the raw block and keeps the ordinary StreamCoreV1/T1 composition; omitted preserves the legacy raw-only semantics described above. Defaults remain StreamCoreV1 → T1; the three-tier mode is not a default.

## Regression entry points

```powershell
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj --filter 'FullyQualifiedName~FakeTcpAppearance|FullyQualifiedName~FakeTcpBootstrap'  # includes FakeTcpAppearanceRedTeamTests
dotnet test tests/Lingran.ServerHost.Tests/Lingran.ServerHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpBootstrapFrontDoorHostTests'
dotnet test tests/Lingran.ClientHost.Tests/Lingran.ClientHost.Tests.csproj --filter 'FullyQualifiedName~ClientHostFastTcpBootstrapTests'
```

Audit reports and raw findings live outside the repository at `tmp/v1.0.0-run/anti-detect-audit-report.md`.

## Pre-freeze verification record (2027-01-02)

- **Frozen candidate:** `v1/agent/anti-detect-p0@bb97e508` (test-only synchronization commits `c47cdc64`, `d9c1beab`, `bb97e508`; product code unchanged). The existing final min3 package remains `anti-detect-p0-a1-min3-package.tar.gz` (18,680,648 bytes, SHA-256 `985ccf3164075d088e249fe3b14e8c967946d5d54d6e6610eb383204b9d374a7`; `Lingran.FastTcp.Tests.dll` SHA-256 `31912c77436f7698cb3a2540e3d9e8b900657ff29023bea86637ca8c558cb7c1`; 169 tests). No rebuild was performed.
- **Recorded A1 final run:** 2027-01-02 04:52:09–04:54:03 UTC, GO→`CLEANUP_OK` about 2m18s (≤3 min cap): full FastTcp 169/169 and 20/20 stress iterations of the three previously synchronized targets; `run-summary.txt` reports `STRESS_PASS=20 STRESS_FAIL=0`/`FULL_RC=0`; the results archive SHA-256 `cbdfe8ef3df88fb8aced1675cad012a613cb68e1694dd3c85c02e200a5fa8a05` and extracted logs matched `SHA256SUMS`. Logs record prestate `OWN_PRE_ABSENT`, no leftover processes/netns changes and cleanup limited to own `anti-detect-p0-min3-20270102*` paths. These are recorded logs, not a run independently re-executed by the anti-final audit.
- **Local pre-freeze regression (Windows, `v1/agent/anti-final@e5dfbe80`, no A1 contact):** FastTcp 169/169, plus 20/20 local iterations of the same three-target filter; Cover 248 passed/6 skipped; TlsTcp 84/84; StreamCore.Security 90/90; Auth 82/82; StreamCore 177/177; StreamCore.Carrier 60/60; ClientHost FastTcp/bootstrap filter 11/11; CLI FastTcpRaw/CliHttp3 filter 4 passed/3 skipped. ServerHost selected filter: 19 passed/2 skipped/1 failed; the failure is the pre-existing Windows 10 portable TLS 1.3 baseline (`StreamCore_udp_malformed_probes...`, `handshake_failure (40)`), already reproduced on unmodified main `92bc6f96`. ServerHostHttp3Native: 0 passed/18 skipped. Earlier min1/min2 red runs (168/169 each) were test-synchronization failures, fixed without product changes and retained as history.
- **Still not established:** public/long-capture statistical superiority, routed red-team matrix, real WinDivert/TUN privileged capture, ARM64 parity, a controlled same-field Tsubasa comparison, lead-approved frozen gate manifest, human custodian, independent R1/R2 protocol and sealed blind holdout. No original C1 gate run or ci-small run exists; no gate or superiority pass is claimed.

## Compatibility with the C1 manifest example (2027-01-02)

- `eng/anti-detect-c1/campaign-manifest.example.json` already uses the current `cli/lingran run --config ... --trust-root ...` launch shape, names the `StreamCoreV1/T1` S2 config, points to paired ci-small pages, and remains explicitly `non_gate` / `NOT_A_GATE` with no gate/approval fields. The focused NON-GATE planning regression passes; no manifest-example change is required for this audit. No frozen historical evidence or approval was edited.
