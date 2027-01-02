# FastTCP bootstrap front door and client wiring

Branch: `v1/agent/anti-detect-wiring` (based on `v1/agent/t2-integrated`). This page records currently landed wiring, reproducible tests and unfinished boundaries; it is not a statistical conclusion that "anti-detection beats Tsubasa".

## Implemented

| Layer | Entry | Behavior |
| :--- | :--- | :--- |
| Server public profile | `FakeTcpAppearancePublicProfile.CreateServerOptions/CreateClientOptions/CreateProtocolConfig` | Enforces a real cover backend, OS TCP template, no custom SYN option, TLS record look, symbol 1408 (1396 when TCP timestamp is enabled) |
| Server front door | `ServerHostCommandLine` `--fasttcp-bootstrap-port/--fasttcp-bootstrap-key-env/--fasttcp-bootstrap-token-store` | Adds `POST /api/fasttcp/bootstrap` on the real Kestrel HTTPS cover listener without changing ordinary browser-probe certificate/site responses |
| Authority and endpoint | `FakeTcpBootstrapTokenAuthority` + `FastTcpBootstrapEndpoint` | 43-character one-time token bound to client IP and target port, default TTL 30 s (1-300 s), per-IP rate limit default 8/min; not persisted, only HMAC digest kept |
| Transport | `FakeTcpBootstrapHttpClient` + `FakeTcpBootstrapWire` | Default TLS 1.3 + Bearer to fetch token; token is sent only as a fixed 47-byte frame in the first appearance payload, never in a TCP option or URL |
| Client host | `ClientHostOptions.FastTcpBootstrap`, `IClientHostFastTcpCarrier` | `StartAsync` fetches token first, then passes `ClientHostFastTcpBootstrapContext` to each carrier's `ConfigureFastTcpAsync`; exits start only after all succeed |

## Server CLI

```text
# Environment value: base64 / base64url / hex, at least 32 bytes; hex: or base64: prefix allowed
set LINGRAN_FASTTCP_BOOTSTRAP_KEY=<redacted>
lingran-server check-config --config server.json --fasttcp-bootstrap-port 18443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY --fasttcp-bootstrap-token-store C:/state/bearer-tokens
lingran-server serve --config server.json --fasttcp-bootstrap-port 18443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY --fasttcp-bootstrap-token-store C:/state/bearer-tokens
```

- `check-config` only validates config and environment variables, does not listen on a port; output only shows `tls=TLS 1.3` and `bearerStore=in-memory|shared`, never printing keys or env variable names.
- `--fasttcp-bootstrap-port` must appear paired with `--fasttcp-bootstrap-key-env`; `--fasttcp-bootstrap-token-store` may be omitted (default in-memory Bearer store), but requires the port and key when present.
- The front door refuses to combine with `--tls12-compatibility`. `ServerHostFastTcpBootstrapOptions.AllowTls12CompatibilityForTesting` is only for embedded tests on a TLS 1.2 fallback host to verify "cover normal, bootstrap 403/empty response"; the bootstrap endpoint still fails closed for TLS 1.2 and Early-Data.
- Ordinary GET / and other cover paths do not go through the bootstrap handler; unregistered paths keep original cover behavior.

## Client API and raw carrier

```csharp
var bootstrap = new ClientHostFastTcpBootstrapOptions
{
    CoverBaseUri = new Uri("https://cover.example/"),
    BearerToken = bearer,                    // HTTPS request only, never enters FastTCP appearance payload
    TargetPort = 18443,
    LocalAddress = localAddress,
    ServerEndPoint = new IPEndPoint(serverAddress, 18443),
    AdmissionKey = admissionKey,
    // Optional: explicit trust roots (e.g. certificate loaded by CLI --trust-root). Empty keeps system validation.
    TrustRoots = trustRoots,
};
var host = ClientHost.Create(plan, policy, exits, secrets, new ClientHostOptions { FastTcpBootstrap = bootstrap });
await host.StartAsync();
```

### Certificate validation for bootstrap HTTPS

- `FakeTcpBootstrapHttpClient` constructs `SocketsHttpHandler` by default, allows only TLS 1.3, disables redirect/cookie/compression, and requires `CoverBaseUri` to be HTTPS.
- A self-signed/private-CA cover front door can configure explicit trust roots via `ClientHostFastTcpBootstrapOptions.TrustRoots` (up to 64 `X509Certificate2`) or the optional `trustRoots` parameter of `FakeTcpBootstrapHttpClient`. When non-empty roots are passed, the built-in handler replaces the system trust store with `X509Chain` `CustomRootTrust`, while also requiring: leaf SAN matches `CoverBaseUri` host/IP (IPv6 unbracketed), certificate valid at `VerificationTime`, chain builds successfully, EKU contains serverAuth (`1.3.6.1.5.5.7.3.1`; missing EKU is still enforced by chain ApplicationPolicy), and platform-reported `RemoteCertificateNotAvailable`/`RemoteCertificateNameMismatch` do not occur. Without roots, original system trust validation remains; default security is not lowered.
- `TrustRoots` only affects the built-in TLS handler: when `HttpHandler` is explicitly injected together with non-empty `TrustRoots`, `Validate()`/constructor rejects it with `ArgumentException`; the injected handler is responsible for validation.
- `FastTcpRawClientHostComposer.Bind/CreateHost` passes configured trust roots (CLI `--trust-root` load result) to both raw StreamCore TLS and bootstrap options; when `FastTcpRawExitSession` reacquires a bootstrap token per flow it reuses the same `BootstrapOptions`, so per-flow token fetches use the same trust roots. CLI already parses raw outbound config and uses this composition; other hosts (Desktop/embedded composition) apply whatever trust roots they pass.

`IClientHostFastTcpCarrier` inherits `IClientHostDirectTcpExit` and adds `ConfigureFastTcpAsync(context, ct)`. `context.AppearanceOptions` comes from the public profile with `BootstrapToken` already set; the carrier must use it in the real TCP carrier to call `FakeTcpAppearanceClient`, and must not discard or replay it to another port/address.

- If any direct exit does not implement the carrier interface: throw `client_host.fasttcp_carrier_unsupported` before sending any HTTP request.
- HTTPS token fetch failure: throw `client_host.fasttcp_bootstrap_failed`, configure or start no exit.
- Carrier rejects configuration: throw `client_host.fasttcp_carrier_configure_failed`, start no exit.
- Cancellation: `StartAsync` propagates `OperationCanceledException` with the caller token and starts no exit.
- The client raw carrier is implemented as `FastTcpRawExitSession` (see next section); CLI has parsed `quicStream.fastTcpRaw` outbound config and injects `ClientHostExit` through the composer above, with bootstrap HTTPS and raw TLS sharing the `--trust-root` roots; other hosts follow their own composition code.

## Raw packet opt-in (server listener + client exit)

The real IP packet path is not the default transport; it must be explicitly enabled and does not change default T1/UDP fallback. The server listener reuses `quicStream.bind/port`, so all of the following must hold:

- `quicStream.profile = "streamCoreV1"` and `quicStream.tcpFallback = false` (raw listener and kernel T1 listener cannot share the same TCP port).
- `quicStream.port` equals `--fasttcp-bootstrap-port`; `UseEphemeralPortsForTesting` cannot be used (raw needs a concrete listening port).
- Existing TLS 1.3 certificate, TcpExit target allowlist and Bearer token store continue to apply; `--tls12-compatibility` is mutually exclusive with raw (only test embedding may use `AllowTls12CompatibilityForTesting`).
- `FastTcpAppearanceServerOptions` uses the public profile: real Kestrel cover backend, OS TCP template, no custom SYN option, record look enabled, symbol 1408 (1396 with TCP timestamp). Unauthenticated, wrong-auth, replay and wrong-port streams are forwarded byte-for-byte to this process's Cover Kestrel BoundPort without creating a StreamCore session.

Server option (C#): `ServerHostOptions.FastTcpRaw = new ServerHostFastTcpRawOptions { Device = new FastTcpRawDeviceOptions { LinuxTunInterface = "tun0" }, AdmissionKey = key, Authority = bootstrapAuthority }`. `Device.Open()` runs only in `StartAsync`; `check-config` does not open a native provider or touch files/devices. Linux uses `/dev/net/tun` (`LinuxTunPacketProvider`, requires root/CAP_NET_ADMIN); Windows uses operator-supplied WinDivert 2.2.2 (`--fasttcp-raw-windivert-dir` points to DLL directory/file, `--fasttcp-raw-windivert-filter` sets the filter expression; not embedded, never auto-downloaded).

```text
# Both env values: base64 / base64url / hex; bootstrap >= 32B, raw AdmissionKey >= 16B (identical at both ends)
set LINGRAN_FASTTCP_BOOTSTRAP_KEY=<redacted>
set LINGRAN_FASTTCP_RAW_KEY=<redacted>
lingran-server check-config --config server.json --fasttcp-bootstrap-port 4443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY --fasttcp-raw-linux-tun tun0 --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
lingran-server serve --config server.json --fasttcp-bootstrap-port 4443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY --fasttcp-raw-linux-tun tun0 --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
# On Windows replace raw arguments with:
#   --fasttcp-raw-windivert-dir C:/opt/windivert --fasttcp-raw-windivert-filter "tcp and tcp.DstPort == 4443" --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
```

Error codes: `host.fasttcp_raw_options_invalid` (config/composition validation failure, `check-config` exit 1, diagnostic path `$.fastTcpRaw`), `host.fasttcp_raw_runtime_unavailable` (native provider unavailable/no permission/missing WinDivert supply), `host.fasttcp_raw_start_failed` (listener start and cleanup failure). CLI composition errors exit 2; output `fasttcp-raw: device=linux-tun interface=<if>` or `device=windivert supply=operator-provided filter=explicit` and `cover=real-kestrel tls=TLS 1.3 recordLook=on mtu=... maxSessions=... protocolProfile=default|lossy-wan`, never printing key, env names or WinDivert path.

`--fasttcp-raw-protocol-profile default|lossy-wan` (C#: `ServerHostFastTcpRawOptions.ProtocolProfile`) is an explicit opt-in protocol profile. `default` keeps existing defaults (Fate, initial rate 50 Mbps, mid-loss base parity cap 3, partial parity scaling off, congestion-aware parity off, startup rate guard 0, ignore-congested-loss baseline off); `lossy-wan` is a candidate measured for high-loss/high-RTT links: BBR, initial 100 Mbps, adaptive target failure rate 0.02, initial loss estimate 0.05, EWMA alpha 0.10, mid-loss base parity cap 20 (not exceeding base protocol's `AdaptiveMaxBaseParityRows`), and explicitly enables `AdaptivePartialBlockParityScaling=true`, `AdaptiveParitySuppressCongestionExpansion=false`, `BbrStartupRateGuardMbps=0`, `BbrIgnoreCongestedLossBaseline=true`; BBR automatically uses short hybrid repair retry timeout when `LossBaseline>=0.01`, no extra switch needed. `lossy-wan` conflicts with brutal base rate control or a non-bbr `--streamcore-rate-control` and is rejected; client config must choose the same `protocolProfile`. The `default` path preserves the four base-protocol values field by field.

> Path boundary (updated 2027-01-02): `default` product raw keeps the original direct path (`FastTcpRawExitSession`'s `StreamCoreTcpFlow` / `FastTcpRawServerRuntime`'s `SessionProcessor`), without mux or adaptive flow window, field-by-field behavior unchanged. When `lossyWan` is explicitly selected (server `ProtocolProfile=LossyWan`), each raw exit lazily establishes and reuses one long-lived admitted `TunnelClientSession`: the client performs bootstrap/TLS 1.3 + TS1Q + `TunnelClientSession.CreateAdmitted` only on the first flow (or a new flow after shared-session failure), later concurrent flows only call `OpenFlowAsync`; the server hands the TLS 1.3 + TS1Q-passed `StreamCoreTlsSession` to `TunnelSessionServer.TryStartAdmittedSession`, and the same admitted session carries multiple flows. Mux uses `TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile`'s 4 MiB receive window, `AdaptiveFlowWindow=true`, minimum 1 MiB, 2x BDP, upgrade threshold 35 Mbps. Both ends must use the same `lossyWan` profile (wire-incompatible with older/direct `lossyWan` peers; rejected or unable to open flows); `default` peers do not parse mux frames. Single-flow TcpExit authorizer/connector and allowlist continue to be enforced by server config.

Server run chain: `FastTcpRawDeviceOptions.Open()` -> `NativePacketProviderFastTcpDevice` (keeps all 8 native metadata fields) -> `FastTcpRawListener` -> `FakeTcpStreamCoreServer`/Appearance -> TLS 1.3 (ALPN `ts1-streamcore/1`)+TS1Q -> existing `StreamCoreServerHost.SessionProcessor` + `TcpExitProtocol` allowlist/connector (`default`); `lossyWan` hands off to `TunnelSessionServer.TryStartAdmittedSession`, where the shared mux's authorizer/connector/allowlist handles each flow. Background pumps batch receive/send; unauthenticated streams are proxied byte-for-byte through the real Kestrel cover.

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
    TlsBackend = StreamCoreTlsBackend.Auto, // choose Portable for Win10 tests without native TLS1.3
});
var exits = new[] { new ClientHostExit(nodeId, rawExit) };
var host = ClientHost.Create(plan, policy, exits, secrets, new ClientHostOptions { FastTcpBootstrap = bootstrap });
await host.StartAsync();
```

- `ConfigureFastTcpAsync` keeps `BootstrapOptions` and receives initial appearance options; `StartAsync` only opens the configured raw device (missing device/parameter errors fail closed as `Unavailable`, never falling back to UDP/TCP).
- `default`: each policy-allowed TCP flow creates an independent appearance TCP + record-look + TLS 1.3 + TS1Q session; the first flow uses the ClientHost initial token, later flows request fresh one-time tokens in real time through the same `BootstrapOptions` (`ConnectWithBootstrapTokenAsync`), never replaying across flows; standalone use without `BootstrapOptions` carries only the initial token (suitable for single flow only). `default` sends TcpExit open + byte stream directly on that session, keeping existing direct-compat semantics. `lossyWan`: each raw exit lazily establishes and reuses one admitted `TunnelClientSession`; the first flow (or a new flow after shared-session failure) performs at most one bootstrap/token, Appearance, TLS 1.3, TS1Q and `CreateAdmitted`, later flows only call `OpenFlowAsync`, not rerunning bootstrap/TLS/TS1Q/FEC/HARQ/BBR cold start. A single flow's `DisposeAsync` closes only that `TunnelFlow`, not the shared session; exit `CloseAsync`/`DisposeAsync` closes the shared `TunnelClientSession`, carrier and raw device. When the shared session fails, a new flow rebuilds at most once under the session gate's bounded concurrency (taking only one new bootstrap token), old flows keep error isolation; security/admission failure mapping and fail-closed State behavior remain unchanged.
- `ProtocolConfig` automatically selects symbol budget by MTU/record-look geometry via `CreateSessionProtocolConfig`; TLS 1.3 has no 0-RTT, Bearer only travels through HTTPS front door and TLS-inner TS1Q, bootstrap token only enters the first appearance payload.
- `FastTcpRawExitOptions.ProtocolProfile` corresponds to client `fastTcpRaw.protocolProfile`: `default` keeps existing defaults (Fate, 50 Mbps, mid-loss 3, partial scaling off, congestion-aware parity off, startup guard 0, ignore-congested-loss baseline off), direct without mux; `lossyWan` explicitly enables BBR, initial 100 Mbps, failure target 0.02, initial loss estimate 0.05, EWMA 0.10, mid-loss cap 20, and sets `AdaptivePartialBlockParityScaling=true`, `AdaptiveParitySuppressCongestionExpansion=false`, `BbrStartupRateGuardMbps=0`, `BbrIgnoreCongestedLossBaseline=true`; BBR short repair retry activates automatically at LossBaseline>=1%. `lossyWan` also enables shared TunnelCore mux + adaptive flow window (see previous section), not merely protocol fields. Non-default profiles cannot be combined with a custom `ProtocolConfigFactory`.

## Raw regression entry

```powershell
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj --filter 'FullyQualifiedName~FastTcpRawPacketTests|FullyQualifiedName~FastTcpRawDeviceFactoryTests'
dotnet test tests/Lingran.ServerHost.Tests/Lingran.ServerHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpRawServerHostTests|FullyQualifiedName~FastTcpRawCommandLineTests'
dotnet test tests/Lingran.ClientHost.Tests/Lingran.ClientHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpRawExitSessionTests'
```

- `FastTcpRawServerHostTests` uses an in-memory packet device (no root) to start real ServerHost/Kestrel/authority: `default` TLS1.3+TS1Q+TcpExit echo 9000B, then replays a same-token stream to fall to real cover with session count unchanged; `lossyWan` product client/server dual-end case opens 4 concurrent flows and asserts bootstrap/HTTP/Redeemed=1, Appearance and runtime each accept only 1 session, `tunnel.AcceptedSessions=1`/`tunnel.ActiveSessions=1`/`tunnel.FlowsOpened=4`, 512 KiB per flow + echo exact and allowlist enforced; also verifies missing bootstrap/authority, wrong profile/fallback/port rejected before bind.
- `FastTcpRawExitSessionTests` uses real Portable TLS1.3/TS1Q and in-memory device: `default` two direct flows acquire and consume different tokens (Redeemed=2, Accepted=2, cover=0); `lossyWan` 4 concurrent flows share one admitted session (HTTP/Redeemed/Appearance/Tunnel Accepted=1, FlowsOpened=4), each sends/receives correctly, single-flow Dispose does not affect other flows, exit Dispose cleans shared session/carrier/device, new flows concurrently rebuild once after shared-session failure with old flows isolated, and a rejected single flow keeps shared session and maps Denied; TS1Q admission rejection maps Denied/Faulted; also covers no-configure/bad-options fail closed.
### Client CLI / Desktop configuration

CLI and Desktop use the same client configuration (`Lingran.Config.ClientQuicStreamConfig.FastTcpRaw`); omitting `fastTcpRaw` keeps original UDP/T1 behavior completely. When present it is raw-only: must also write `profile: streamCoreV1` and `tcpFallback: false`, and currently only a single node is supported (multiple nodes fail closed at composition with `fasttcp.raw.client.single_node_required`).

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

- `serverAddress` is the FastTCP service IP literal; the port is the client plan node endpoint's port; `coverBaseUri` is the real Kestrel HTTPS front-door address (usually 443, may differ from the FastTCP port); `localAddress`/`serverAddress` must be the same address family.
- `protocolProfile` may be omitted (default `default`) or set to `lossyWan`; when `lossyWan`, the server must add `--fasttcp-raw-protocol-profile lossy-wan` (or set the same C# `ProtocolProfile`), enabling BBR/adaptive FEC/partial scaling/ignore-congested-loss baseline/BBR short retry timeout described above, and both ends use shared TunnelCore mux + `AdaptiveFlowWindow`. Unsync'd ends cannot mix `lossyWan` direct and mux versions. Unknown values yield `invalid_enum`. Default profile behavior and direct path unchanged.
- `admissionKeyEnv` is the environment variable name (not the key): CLI reads from process environment; Desktop prefers `DesktopRuntimeLoadOptions.SecretEnvironment`, otherwise process environment; value may be base64/base64url/hex, at least 16 bytes after decoding, identical at both ends. Missing/short/malformed yields `cli.fasttcp_raw_admission_key_invalid`, never printing the original value.
- Long-term Bearer comes from the plan node secret (shared with TS1Q/front door through the same Bearer token store); HTTPS bootstrap token requests only carry it to the front door, never into logs.
- Linux requires at least `linuxTunInterface`; Windows requires both `winDivertDllPath` and `winDivertFilter` (one config may carry fields for both platforms; platform-specific validation checks only the current OS at composition). `validateOfficialWinDivertSupply` defaults to true.
- Composition only validates config/credentials/plan and constructs `FastTcpRawExitSession`, without opening devices or making network requests; `ClientHost.StartAsync` then fetches the first token and opens the raw device; provider/permission/supply failure exits fail closed without UDP or T1 fallback.

CLI example (`check-config --check-secrets` is offline composition only; actual `run` needs root/CAP_NET_ADMIN or Administrator):

```text
set LINGRAN_FASTTCP_RAW_KEY=<redacted>
lingran check-config --config client.json --check-secrets --trust-root root.pem
lingran run --config client.json --trust-root root.pem
```

Stable error codes: `fasttcp.raw.client.single_node_required`, `fasttcp.raw.client.admission_key_invalid`, `fasttcp.raw.client.device_invalid` (current platform missing TUN interface name / missing WinDivert path or filter / invalid batch parameters; never opens the device), `fasttcp.raw.client.bootstrap_invalid` (invalid cover URI/address/key/port); CLI entry additionally gives `cli.fasttcp_raw_admission_key_invalid` for missing/short key. `CarrierKind` is `ClientCarrierKind.FastTcpRaw`; Desktop/CLI status shows `fasttcp-raw` / `FastTCP raw`; config diagnostics and ordinary output never display key, token or WinDivert path.

- **Real product raw TUN experiment fixture**: `Lingran.FastTcp.Experiment` adds `product-raw-selftest`, `product-raw-tun`, `product-raw-matrix`. The fixture does not bypass product entry: server starts real `StreamCoreServerHost`, Kestrel cover/bootstrap HTTPS, Bearer token store and `FastTcpRawServerRuntime`; client uses `ClientHostFastTcpBootstrap.AcquireAsync` and `FastTcpRawExitSession`, opens 4 flows concurrently on one exit reusing one admitted TunnelCore session, both ends explicitly choose `lossyWan` (shared TunnelCore mux/AdaptiveFlowWindow), data path goes through Linux TUN with own netns/veth/tc-netem. Results verify `bootstrapAccepted=bootstrapRedeemed=bootstrapHttpRequests=runtimeAcceptedSessions=appearanceAcceptedSessions=tunnelAcceptedSessions=1`, `flowsOpened=flows`, preserving original single-flow report fields. It is a lab-network measurement, not WAN/WinDivert evidence.
- **`product-raw-matrix` in-netns prerequisites**: the fixture sets `net.ipv4.ip_nonlocal_bind=1` in both self-created namespaces (virtual raw endpoints are not assigned to interfaces and are taken over by the TUN app), and adds SNAT in the client netns matching only cover target port 19443 (maps HTTPS bootstrap source address to virtual raw source IP 10.77.0.1), so one-time token source-IP/target-port binding matches subsequent appearance packets; global sysctl or host netfilter is not modified. All rules are removed with the self-created namespaces.
- Current gap: offline C# tests prove `lossyWan` product raw path shares one admitted session across 4 concurrent flows; the fixed A1 4-flow 5%/120ms retest has not run, so pre-fix 60.43 Mbps / p95 694 ms / HARQ 35125 must not be used as post-fix performance. Default/config remain `default`, not enabling `lossyWan`; real WinDivert packet path has not been measured, and direct-harness comparisons or lab-network results must not pose as WAN.

## Permissions and multi-instance boundaries

- **Key permissions**: server authority key is supplied via environment variable, not written to config output or logs; shared `--fasttcp-bootstrap-token-store` directory's Bearer token persistence keeps `JsonFileBearerTokenStore` private-file permission checks.
- **Short-lived tokens are not persisted**: `FakeTcpBootstrapTokenAuthority` issuance/one-time/replay/rate-limit state is in-process; restart invalidates unused tokens (fail closed). Current `ServerHostCommandLine` constructs a fresh in-memory authority on every serve.
- **Multiple instances**: shared Bearer store lets several ServerHost instances see the same long-term Bearers; short-lived bootstrap tokens and rate-limit tables are not shared. Multi-instance/load-balanced deployment must use session affinity by client IP and target port, or implement a shared authority above (currently none); otherwise issuance and redemption landing on different instances fail and fall to cover, or per-instance rate limits apply independently.
- **Persistence/audit**: encrypted persistence, cross-process revocation or audit logging for short-lived tokens are not implemented; only in-single-instance TTL, one-time anti-replay, IP/port binding are supported.
- **Security boundary not relaxed**: TLS 1.3 only, no 0-RTT, Bearer/TS1Q authentication kept; failure, expiry, wrong IP/port, replay, missing token or non-StreamCore subsequent payloads all forward to real cover backend without creating a StreamCore session.

## Mainline integration notes

Current main adds an explicit opt-in third carrier and independent raw server port: when `fastTcpFallback=true` and `tcpFallback` is enabled, compose StreamCoreV1 -> FastTCP -> T1 (`fastTcpRaw.serverPort` and `--fasttcp-raw-port` / `fastTcpRaw.Port` keep raw off the kernel T1 port, bootstrap target port follows raw port). `fastTcpFallback=false` is a kill switch: skip raw block and keep ordinary StreamCoreV1/T1 composition; omission keeps the older raw-only semantics above. Default remains StreamCoreV1 -> T1; three-tier mode is not default.

## High-loss handshake hardening (2027-01-02)

lossyWan product smoke observation: at 10-20% bidirectional loss multiple cookie handshakes fail before admission with `The StreamCore cookie handshake failed.` / `StreamCore handshake timed out.`, with non-monotonic success. Fixes keep default ports, config structure and all authentication checks unchanged:

- **Bootstrap token retransmission (client):** `FakeTcpAppearanceClient` keeps the encoded 47-byte bootstrap token record and retransmits the exact same TCP sequence range at `SynRetryMs` intervals, total sends not exceeding `MaxSynAttempts` (default 200 ms / 5 times, i.e. 0-800 ms); stops on transport close, release or receiving any peer application datagram. Pure ACK does not stop retransmission (cover proxy also ACKs), so lost tokens recover without prematurely accepting or elevating any flow.
- **Gap tolerance before/after token acceptance (server):** in `FakeTcpAppearanceServer.HandlePendingPacket`, a pending flow not yet accepted for token only replies cumulative ACK for the expected sequence to segments ahead of the sequence; it does not redeem, reject, elevate or send to cover. A lost first token thus becomes a retransmittable gap rather than falling into a cover dead end. After a one-time token is redeemed, a sequence-ahead StreamCore-looking segment is elevated to an appearance session so a lost first Hello can retry; ahead non-StreamCore segments are ignored (neither elevated nor sent to cover), and trailing duplicate tokens get cumulative ACK. Late duplicate token records entering accepted-session transport are consumed directly by `FakeTcpStreamCoreServer`, not entering the TLS byte stream, and do not prematurely close the Accept replay window. Token HMAC/one-time/IP/port checks, StreamCore cookie HMAC, TLS 1.3/ALPN/TS1Q checks and appearance sequence/look mask are all still enforced; forged cookies and malformed Hello are dropped and never complete `AcceptAsync` (see `FakeTcpBootstrapGapSecurityTests`).
- **Cookie deadline derived from existing options:** `StreamCoreTlsSecurity.ResolveHandshakeOptions` uses explicit `StreamCoreTlsClientOptions.HandshakeOptions` as-is; when empty it derives the cookie handshake budget from `HandshakeTimeout` (clamped 10 ms..120 s, 25 ms before outer deadline; retransmit interval `HandshakeTimeout/4` clamped 5..50 ms). Default 10 s now gives 9975 ms / 50 ms instead of the old fixed 2 s / 50 ms. The outer cancellation token still constrains the whole operation; silent transports fail closed within the configured deadline.
- **Pre-authentication FEC protection (follow-up fix):** `StreamSender` keeps complete base parity rows for partial blocks until it receives the first HMAC-verified authenticated REPORT, not merely until local `EnableReportAuthentication` is called. When installing local keys, final TLS/TS1Q/nonce tail bytes may still be in the byte ring or tail buffer; if a block is sealed with scaled parity (1 parity row + 1 data packet) based on post-enable state, loss of both packets permanently deadlocks the handshake (peer already enabled and pumping REPORT, this side still rejects as pre-key). Only a valid authenticated REPORT proves the peer also installed the shared key and requested HARQ is available, lifting protection; tampered, untagged or rejected REPORTs do not lift it. Partial parity scaling for normal traffic remains opt-in; no REPORT frame is built or sent before authentication.

Validation (local Windows, no A1 contact): new pure-C# deterministic lossy tests `FakeTcpBootstrapHandshakeLossTests` (16 cases: lost first token, lost first StreamCore Hello, 9-case 10/15/20% bidirectional loss + 5 ms delay seed matrix, no-token pre-auth control, permanent token loss bounded failure) and `FakeTcpBootstrapGapSecurityTests` (2 negative controls), plus `HandshakeDeadlineResolutionTests` (8 cases) and pre-auth/gated parity regressions in `ByteStreamAndTailTests` (including `EnableReportAuthentication_KeepsFullBaseParityForUnsealedPreAuthTail` covering tail already in pending buffer or still in write queue, and `ReportAuthenticationGatedSender_ResumesPartialParityScalingOnlyAfterAuthenticatedReport` covering tampered and valid authenticated REPORT). Before the cookie fix, all 12 original lossy cases failed with cookie timeout (12/12); after the final pre-auth parity fix, full `Lingran.FastTcp.Tests` passed 187/187 three consecutive times (43 s, 42 s, 42 s under 30 s protocol deadlines), `Lingran.StreamCore.Tests` 180/180, `Lingran.StreamCore.Security.Tests` 98/98. Recommend scheduling A1 TUN/netem high-loss smoke (10-20% loss, 20/120 ms delay) to retest the real product raw path.

## Regression entry

```powershell
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj --filter 'FullyQualifiedName~FakeTcpAppearance|FullyQualifiedName~FakeTcpBootstrap'
dotnet test tests/Lingran.ServerHost.Tests/Lingran.ServerHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpBootstrapFrontDoorHostTests'
dotnet test tests/Lingran.ClientHost.Tests/Lingran.ClientHost.Tests.csproj --filter 'FullyQualifiedName~ClientHostFastTcpBootstrapTests'
```

Audit report and raw findings are outside the repository at `tmp/v1.0.0-run/anti-detect-audit-report.md`.
