# TsubasaSharp.H3Client

This library exposes a production-composable, client-side TS1 carrier over standard HTTP/3 Datagrams. It implements the existing `ITs1CarrierFactory` / `ITs1CarrierConnection` seam used by `Ts1SessionRuntime`. The network endpoint is a small Go helper process in [`../TsubasaSharp.H3Client.Helper`](../TsubasaSharp.H3Client.Helper/README.md); the helper uses `quic-go` for TLS 1.3, QUIC v1 and HTTP/3. The CLI selects this carrier only with explicit `--carrier h3`; HTTP/2 is the default and configuration files cannot select a carrier. Applications may also compose it explicitly; see [`TsubasaSharp.Cli`](../TsubasaSharp.Cli/README.md).

## Public API and direct use

```csharp
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.H3Client;

var options = new H3ClientOptions
{
    Endpoint = new Uri("https://127.0.0.1:443/api/stream"),
    ServerName = "localhost", // optional; defaults to Endpoint.IdnHost
    BearerToken = operatorSuppliedToken,
    TrustRoots = [X509CertificateLoader.LoadCertificateFromFile("operator-trust-root.pem")],
    HelperExecutablePath = Path.GetFullPath("h3-client"), // .exe on Windows
    MaxPacketSize = 1200,
    QuicInitialPacketSize = 1280,
};

var factory = new H3ClientCarrierFactory(options);
// Pass the factory to a Ts1SessionRuntime together with an explicit ITs1AuthenticationGate,
// or use H3ClientHostComposer to build the gate, factory and ClientHost exits together.
```

`H3ClientCarrierFactory(options)` validates locally and launches no process. `IsHealthyAsync` does not probe the network. `ConnectAsync` starts one helper, performs one HTTP/3 connection attempt and returns an opaque carrier connection only after the helper reports a validated TLS 1.3/ALPN `h3`/QUIC v1, datagram-capable, extended-CONNECT-ready lane. Admission failures are raised as `Ts1CarrierConnectException` with `AuthenticationFailed` or `SecurityPolicy` (fatal to the existing session runtime); transient startup/transport failures are `Unavailable`. The public runtime enforces the carrier's `Ts1CarrierSecurityEvidence.Tls13Authenticated` claim.

`H3ClientOptions` validates the endpoint (absolute HTTPS; no userinfo, query or fragment), server name, bearer form, explicit trust roots, helper executable path and timeout ranges. Required values include `BearerToken`, `HelperExecutablePath` (fully qualified path to the built helper), and one to 64 `TrustRoots`. `ToString()` is redacted. `MaxPacketSize` defaults to 1200 (accepted 64..2048); `QuicInitialPacketSize` defaults to 1280 (accepted 1200..1452); the static `GetDatagramPayloadCapability(initialPacketSize)` returns `initialPacketSize - 40`. Shipping the helper binary with an application, and provisioning its path and trust roots, remain caller/operator responsibilities.

## Protocol and trust properties

- Certificate trust is exactly the operator-supplied root list. The helper builds an `x509.CertPool` from those PEM roots and validates the configured server name; there is no system-root fallback, insecure-skip option or plaintext fallback. TLS 1.3 is required, ALPN is only `h3`, and the server name defaults to the endpoint host. A configured `ServerName` is an explicit SNI and hostname-validation target, not just an assertion.
- QUIC version 1 is forced. The helper enables datagrams (RFC 9221 SETTINGS `0x33` / RFC 9297), requires the server's datagram and extended-CONNECT support, and opens one extended CONNECT request with `:protocol ts1`. Only HTTP/3 status 200 is accepted. There are no draft codepoints, 0-RTT, session tickets, resumption attempts or alternate transport/ALPN paths.
- The standard HTTP `Authorization: Bearer ...` header is built by the helper from the value sent by .NET over its private stdin pipe. It is never an argument or environment value, and is not logged or persisted. The helper's stdout is protocol-only; its stderr is drained and discarded. The bearer value also exists as a .NET `string` in the options object for that object's lifetime (immutable managed strings cannot be zeroed); keep options and bindings short-lived and do not log them.
- Parent/helper IPC is not the lane's authorization and is not a public wire format. The parent generates a fresh 256-bit per-launch key and sends it in the first HELLO on stdin; every subsequent frame in both directions carries an HMAC-SHA256 tag and bounded length. Bad tags, oversized frames, malformed control data and unexpected frames fail closed. This integrity check is over private pipes and does not create an OS identity boundary or encrypt memory: a same-user local principal able to read the pipe, memory or replace the helper is inside the local trust boundary. The actual lane remains protected by TLS 1.3 and the standard bearer admitted by the server.
- Helper-to-.NET DATA payloads are byte-for-byte opaque TS1 datagrams; the helper does not parse, retry or reorder TS1 records. TS1 owns reliability. HTTP Datagrams are unreliable: this carrier does not retransmit, duplicate, reorder or promise delivery of any accepted packet.

The Go helper buffers outbound packets in one bounded 4,096-entry queue drained by a single stdout writer goroutine. When that queue is full it drops the newest datagram and counts it; the count is reported only in the terminal CLOSED detail when relevant. Shutdown stops receive, drains the queue and then emits CLOSED. This bounded queue does not make delivery reliable or lossless: TS1 owns reliability, and high retransmission remains a performance limit. The .NET helper session wraps its private stdin and stdout pipes in bounded 64 KiB BufferedStreams to amortize small reads; framing, per-frame HMAC verification, payload bounds and per-frame outbound flushes are unchanged.

## Bounds, capabilities and lifecycle

`maxPacketSize` is the maximum opaque datagram accepted in either direction. The helper reports its fixed safe HTTP Datagram payload capability; with quic-go v0.67.0 path MTU discovery is disabled, and the cap is `QuicInitialPacketSize - 40` (default 1240 bytes for initial 1280). An `H3ClientOptions` whose `MaxPacketSize` exceeds the cap for its initial packet size is refused with `H3ClientConfigurationException` code `datagram_capability_mismatch`, before starting a helper. This is a conservative fixed bound, not path-MTU discovery: the path and peer must support it, and the remote edge must be configured for an admitting limit.

An outbound packet outside 8..`MaxPacketSize` is rejected by `SendPacketAsync` with `ArgumentOutOfRangeException`; an inbound datagram larger than `MaxPacketSize` or than the reported negotiated capability is a protocol fault. The helper never truncates a datagram and does not silently drop a `DatagramTooLargeError` send: it terminates with an error. Outbound buffering is bounded by one reservation plus a one-item handoff channel; `GetTxAllowanceBytes()` and `WaitForTxAllowanceAsync(...)` express that reservation, and a successful send consumes it. Loss or reordering by the network is not observable as a local error and is left to TS1.

`ConnectAsync` observes cancellation and bounds startup, handshake and settings negotiation (defaults 10s, 5s, 5s). Per-connection idle/keepalive defaults are 30s/15s. `DisposeAsync` is terminal: it aborts the carrier, closes helper stdin for cooperative shutdown, waits up to `ShutdownTimeoutMs` (default 2s), kills the process if needed, waits for exit and disposes the helper. Carrier closure reports peer close, local close, protocol failure, authentication failure or transport failure; native HTTP/3 closure codes and protocol faults cannot trigger a silent transport fallback.

## Composition and verification

Use [`TsubasaSharp.ClientHost.H3`](../TsubasaSharp.ClientHost.H3/README.md) for the plan-aware composition API: one credential-bound factory, explicit gate and `ClientHostExit` per configured node, plus `CreateHost` wiring. It performs no network I/O while binding. The separate test-only `TsubasaSharp.H3Bridge.IntegrationHost` is never referenced by production projects.

`tests/TsubasaSharp.H3Client.Tests` contains options and authenticated-framing unit tests that always run, plus eight opt-in integration facts. The integration path starts the real compiled Go helper, the real Go `h3-edge`, the test-only .NET H3Bridge host with the real TS1 server runtime, and the production `Ts1SessionRuntime` composed through `H3ClientHostComposer.Bind`. It uses loopback, synthetic CA/certificates and synthetic tokens only. It exercises valid-bearer reliable flow echo/reset/close, wrong/missing/expired/revoked bearer refusal, closure of an established lane after revocation, exact datagram boundary 1240 accepted and 1241 rejected without truncation or silent drop, bad trust root/hostname security failure, helper process exit, edge lane-slot and UDP-port release, and startup timeout/premature-exit handling. Run it with the helper's `integration.sh`; without the opt-in environment, the eight facts are reported as skipped and normal unit tests still run.

```sh
# From src/TsubasaSharp.H3Client.Helper
./integration.sh
```

These are integration evidence on a loopback test setup, not performance, active-directory or security qualification; they do not cover a real network, deployment trust store, production edge configuration or MTU discovery. The CLI's explicit-only `--carrier h3` selection, inability to choose a carrier from configuration files, manual helper provisioning and the local-IPC residual trust described above are current limitations.
