# TsubasaSharp.MsQuic.Hosting — opt-in direct MsQuic hosts

This project wires the existing pure-C# direct MsQuic TS1 carrier into the real
`ClientHost` and `ServerHost` compositions with TLS 1.3 certificate validation, a bounded
bearer admission preamble, and the existing TS1 session/flow runtime. It is **opt-in only**:
the default CLI and configuration remain HTTP/2 and are not changed by this project. Nothing
here is a production security or performance qualification, and no native binaries are committed.

The project is part of the solution but is not wired into the CLI or configuration.
No ordinary HTTP/3 or WebTransport cover is needed for this carrier:
TS1 frames travel directly on one QUIC bidirectional byte stream. The normal ServerHost cover
service still starts on its own listener; the direct carrier uses a separate explicit
`MsQuicSessionServer`.

## What it adds

- **Client side** — `MsQuicClientHostComposer.CreateHost(plan, policySnapshot, secrets,
  MsQuicClientHostOptions, ClientHostOptions?)` returns a real `ClientHost`. It forces
  `RuntimeOptions.PreferredCarrier = Ts1CarrierKind.QuicNative` on a copied options object
  and refuses host options that explicitly prefer another carrier. `Bind` / `BindExits` expose
  the validated per-node bindings for review and tests.
- **Server side** — `MsQuicServerHost.StartAsync(ServerConfig, MsQuicServerOptions,
  ServerHostOptions?)` starts the real `ServerHost` and a direct `MsQuicSessionServer`.
  `DirectEndPoint`, `DirectServer`, `Host`, and the direct server's accepted/denied/active
  session counters are public. A lower-level `MsQuicSessionServer.StartAsync` is also public.
- **Carrier seam** — each authenticated connection is handed to the product
  `Ts1ServerSession` through `MsQuicTs1Carrier.CreateReliableStream`. The existing
  `ITs1CarrierConnection` / `Ts1Session` / `Ts1Flow` / `Ts1FrameCodec` code is unchanged.
- **Server certificate** — the wrapper obtains caller-owned clones of the current cover
  certificate from the new
  `CoverServer.TryCopyCurrentServerCertificate(out leaf, out chain, out context)` accessor.
  The direct listener is TLS 1.3-only and uses the same server identity as the cover host.

## Security path and authentication-before-TS1

1. Both sides call `MsQuicHostRuntime.EnsureSupported()` before composing or starting a
   listener. It accepts only the already-loadable official **MsQuic 2.6.5** runtime with
   `UsesSchannel == false` and `IsSupported == true`. A missing/unloadable native library is
   `MsQuicHostRuntimeException` code `msquic_host.runtime_unavailable`; a different version
   or Schannel build is `msquic_host.runtime_unsupported`. There is no automatic fallback to
   HTTP/2, HTTP/3, another native library, or another carrier.
2. Client TLS is `SslProtocols.Tls13` with SNI/validation name `ServerName` and ALPN
   `ts1-msquic-direct/1`. The validation callback checks `leaf.MatchesHostname(ServerName)`
   (the runtime's standard certificate-hostname matching, including standard wildcard SAN
   patterns) and builds an `X509Chain` with `CustomRootTrust` and only the caller-supplied
   `TrustRoots`. It adds serverAuth (OID 1.3.6.1.5.5.7.3.1) to
   `ChainPolicy.ApplicationPolicy`; the platform chain's EKU handling, including certificates
   without an EKU extension, remains authoritative. It ignores the platform chain result and
   rejects any supplied
   `SslPolicyErrors` other than `RemoteCertificateChainErrors` (in particular a hostname
   mismatch is rejected). No certificate pin or platform-root fallback is used.
   Revocation checking is **not performed** (`X509RevocationMode.NoCheck`).
3. After the handshake, the client opens the first bidirectional QUIC stream and sends one
   bounded admission frame: `TS1Q` magic, version 1, one reserved zero byte, a big-endian
   `u16` token length, and a canonical 1..43-byte bearer token. Header = 8 bytes; maximum
   frame = 51 bytes. The server reads exactly that frame using `AuthenticationTimeout`
   (default 10 seconds, including waiting for the stream and writing the response).
4. The server calls the existing real `BearerTokenService.AuthenticateAsync(token, ...)`.
   Only after it succeeds does it write and await the complete one-byte `Accepted` response.
   Only after that write completes does it create the carrier and call `Ts1ServerSession.Create`
   (starting the carrier receive loop and session timer), then invoke the caller's `Handler`
   and permit TS1 flows. A rejected/invalid token gets a `Rejected` response and QUIC close
   0x1001; a malformed admission or timeout gets close 0x1003. No TS1 payload, flow, session,
   or server handler is created before authentication and the Accepted response write succeed.
5. Tokens are never logged. `MsQuicAuthenticationGate` rechecks the bound credential
   (missing / disposed / expired) before every connect; `ToString` output redacts it. The
   client's real `ClientHost` authentication gate is installed in its exit.
6. Resource budgets are separate from teardown. Up to N = `MaxConcurrentSessions` (default 4;
   allowed 1..1024) connections may occupy active admission slots through authentication and
   the handler; the active slot is released as soon as the handler finishes. At most N
   connections may execute teardown concurrently. The accept loop stops launching accepts when
   2N teardown waiters exist, when active slots are full and no teardown slot is free, or when
   both conditions apply; `ListenBacklog` is set to N. Up to N active handlers can complete
   during an already-started accept, so the hard waiter bound is 3N (linear in N). A race that
   lands beyond the active bound is counted once as denied and closed with 0x1002.
   Handler failure closes 0x1005 and server shutdown closes 0x1004. The handler's completion
   never waits for its own teardown; a stalled peer teardown therefore does not hold the
   admission capacity needed by a fresh authenticated session.
7. Backpressure comes from the existing TS1 flow windows and QUIC stream flow control; one
   framed TS1 packet is written at a time through `Ts1FrameCodec` (default Mps 16384,
   configurable 64..65535 on both sides). There is no unbounded application queue in this
   project. Client host connection and relay limits remain those of the existing
   `ClientHostOptions`.
8. All configured timeouts must be positive and at most 30 days. `AuthenticationTimeout` and
   client handshake timeouts are applied through cancellable operations. `ShutdownTimeout`
   (default 10 seconds) bounds the caller's `MsQuicSessionServer.DisposeAsync` /
   `MsQuicServerHost.DisposeAsync` wait for listener stop and owned connection tasks. If any
   task is still outstanding at the deadline, disposal throws `TimeoutException` with the
   admission, waiter and tracked-task counts rather than claiming that cleanup completed.
   A teardown slot stays owned until its connection's native shutdown/dispose actually
   completes, so late finish cannot grow state without bound. `DisposeAsync` publishes one
   shared task before starting cleanup and returns that same task to concurrent and later
   callers; every call re-observes the original `TimeoutException` even if background cleanup
   has since finished. A failed disposal never turns into a later reported success.
9. **Native shutdown escalation.** Meziantou.Framework.MsQuic 1.0.4 has no public connection
   abort API or native handle, and its `CloseAsync` always sends shutdown flag NONE. With a
   peer that withholds ACKs, MsQuic's native timer uses three PTOs that include the peer's
   `max_ack_delay` (allowed up to 16383 ms), which can delay the fallback for roughly 49 s.
   After the wrapper has started `CloseAsync`, `MsQuicSilentShutdown.TryEscalate` therefore
   reads the pinned wrapper's private `_handle` field, pins it with `DangerousAddRef`, and
   reads `ConnectionShutdown` (entry index 17) from the API table exposed by that connection's
   private `_api` object (`MsQuicApi.Table`). That table belongs to the exact wrapper-owned
   native MsQuic instance that allocated the handle: there is no independent
   `NativeLibrary.TryLoad` or export resolution, so a system library with the same soname on
   Linux/macOS cannot supply the entrypoint for another instance's handle. The call uses the
   native SILENT flag (1). This is a narrow pinned-internals bridge, not a public/stable API;
   package or runtime upgrades need review. The pointer-table lookup is performed once through
   `MsQuicSharedInitialization`: concurrent first callers all wait for that one operation and
   receive its final cached result (including null or an exception); no caller can observe an
   early half-published state and take the fallback. If the pinned reflection shape is
   unavailable, the normal close path is left in place and escalation is counted as a fallback.
   Internal counters `SilentEscalations` and `SilentEscalationFallbacks` are asserted by the
   live tests.

## Minimal client shape

```csharp
using TsubasaSharp.ClientHost;
using TsubasaSharp.Session;
using TsubasaSharp.MsQuic.Hosting;

// plan contains a direct node endpoint https://<host>:<port>/ and optional ServerName.
// secrets comes from the existing ClientHost secret loader. trustRoot is the explicit root.
var directOptions = new MsQuicClientHostOptions
{
    TrustRoots = [trustRoot],
    MaxPacketSize = 16384,
    HandshakeTimeout = TimeSpan.FromSeconds(15),
    IdleTimeout = TimeSpan.FromSeconds(120),
};

ClientHost host = MsQuicClientHostComposer.CreateHost(
    plan, policySnapshot, secrets, directOptions, existingClientHostOptions);
await host.StartAsync(ct);
// The real ClientHost/EntryServer remains the local proxy. Its carrier is
// Ts1CarrierKind.QuicNative; there is no HTTP/2 fallback.
```

`MsQuicClientHostOptions.TrustRoots` must be non-empty; endpoints must be absolute HTTPS
with no userinfo/query/fragment; `ServerName` is checked as a hostname. Binding errors are
`MsQuicHostBindingException` with stable codes under `client_host.msquic.*`. After startup,
a wrong bearer token or a wrong TLS server name surfaces as a `ClientHostStartException`
with code `client_host.authentication_or_security_fault` and leaves the host `Faulted` with
no local proxy endpoint. A successful start exposes `Ts1CarrierKind.QuicNative` on the exit.

## Minimal server shape

```csharp
using TsubasaSharp.Auth;
using TsubasaSharp.MsQuic.Hosting;

var direct = new MsQuicServerOptions
{
    ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
    Authenticator = new BearerTokenService(tokenStore),
    Handler = async (Ts1Session session, CancellationToken ct) =>
    {
        // After authentication: accept TS1 reliable-bytes flows and run your exit logic.
        // The real TcpExitProtocol can be used at this seam (see tests for an echoing
        // synthetic handler); no production exit is registered by this project.
        while (!ct.IsCancellationRequested)
        {
            foreach (var pending in session.PendingAcceptFlows) { /* accept + handle */ }
            await Task.Delay(5, ct);
        }
    },
};

await using MsQuicServerHost directHost = await MsQuicServerHost.StartAsync(
    serverConfig, direct, new ServerHostOptions { /* operator settings */ }, ct);
// directHost.DirectEndPoint is the direct QUIC listener; directHost.Host is the real ServerHost.
```

`MsQuicServerOptions.Validate()` requires the listener endpoint, authenticator, handler,
and a `ServerCertificate` leaf with private key (except the wrapper fills the certificate
from the cover snapshot before validating the direct listener), valid sizes/timeouts, and
1..1024 sessions. `ServerCertificateContext` is optional: when omitted the QUIC stack builds
the server context from the leaf. The wrapper clones the cover snapshot's certificate, chain
and context; they are owned by the wrapper and disposed on shutdown. All server timeouts must
be greater than zero and at most 30 days; `ShutdownTimeout` defaults to 10 seconds.
The accepted connection also sets the wrapper `StreamDisposeTimeout` to one quarter of
`ShutdownTimeout` (2.5 s by default). Otherwise the wrapper's default 10 s stream-dispose
wait can consume the whole server shutdown budget before the connection-close/SILENT
path is reached when a peer stops acknowledging stream shutdown.

`Handler` is awaited before teardown and runs after bearer authentication. This project is a
composition seam, not an exit implementation: it does not itself provide a TCP/UDP exit,
policy selection, CLI flags, or config schema. The integration test handler speaks the
existing `TcpExitProtocol` request/response framing and echoes bytes for a synthetic
documentation address; the production data path is still the existing ClientHost EntryServer,
TS1 session/flow runtime and MsQuic carrier.

## Bounds, teardown and limitations

- Reliable-stream only in this host composition. The lower-level carrier's datagram mode is tested in
  `TsubasaSharp.MsQuic.Tests` but is **not** wired into these hosts. No UDP exit semantics
  are provided here.
- Default CLI/config are unchanged (HTTP/2). Opt-in requires code calling this project
  explicitly; it is not selected by the CLI or configuration.
- The direct listener is not hot-reloaded when `ServerHost.ReloadCertificateAsync` changes
  the cover certificate. Dispose and recreate the `MsQuicServerHost` to pick up a new
  certificate.
- Client host composition accepts policies from the caller and delegates to real
  `ClientHost.Create`. Existing ClientHost policies still apply. The only forced runtime
  preference is `QuicNative`.
- The runtime gate checks the library already selected by the wrapper. If a process has
  already loaded 2.5.12, the gate refuses it; start a new process with 2.6.5 resolvable first.
- No revocation checking; synthetic tests use self-contained ECDSA roots. No real node
  endpoints, production keys, or credentials are used by the tests.
- This host composition has no lossy wide-area performance measurements. Windows same-process
  loopback numbers from the carrier prototype are descriptive only and do not qualify throughput.
- This project is not security-certified or a production-readiness claim.

## Runtime requirement and Linux ARM64 note

The carrier is pinned to **MsQuic 2.6.5, OpenSSL build**, never 2.5.12. No `msquic.dll` or
`.so` is committed. On Windows, use a self-contained win-x64 app and place the official
`Microsoft.Native.Quic.MsQuic.OpenSSL` 2.6.5 `msquic.dll` next to it (the wrapper probes the
shared runtime directory before the application directory, so a framework-dependent build can
otherwise load 2.5.12). The binary used for the Windows integration run below is 4,196,136 bytes,
SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`.

Linux ARM64 assessment (not executed here): the 2.6.5 NuGet package above contains only
Windows native DLLs, but Microsoft's Ubuntu 24.04 package feed publishes official
`libmsquic` 2.6.5 for both amd64 and arm64
(`pool/main/libm/libmsquic/libmsquic_2.6.5_arm64.deb`, 2,769,026 bytes, SHA-256
`88ae3c3087cdc6774b5eeea30471d79a21beaf94347d15b44192b7c1174d48ab`, dependencies
`libssl3t64`, `libnuma1`). Meziantou.Framework.MsQuic 1.0.4 on Linux probes
`libmsquic.so.2` then `libmsquic.so` (AssemblyDirectory / dynamic-linker search paths).
The SILENT escalation does not depend on that search: it uses the API table of the wrapper
instance that owns the connection, so it cannot resolve a second, different native library.
The host code is pure C# and has no Windows-only API in its carrier path, but **Linux
ARM64 has not been run or verified**. A fresh-process smoke test there must confirm the gate
reports 2.6.5, `UsesSchannel == false`, loads the official library, and passes the host
tests; Windows loopback performance must not be extrapolated.

## Tests

`tests/TsubasaSharp.MsQuic.Hosting.Tests` contains:

 - 23 ungated unit tests for runtime-evaluation rules, client binding error codes, strict
  certificate validator (valid rooted hostname, wrong host, supplied name mismatch), host
  option copying/preference refusal, server option validation (including the 30-day timeout
  ceiling and `ShutdownTimeout`), and credential gate behavior. They also cover the shared
  one-time initialization helper (one factory call, concurrent first callers wait, cached
  success and the same cached exception for all callers), API-table pointer reader validation,
  and the pinned wrapper reflection shape (`_handle` safe handle, `_api`, pointer `Table`).
- 5 env-gated native loopback integration tests (skipped unless
  `TSUBASHARP_MSQUIC_INTEGRATION=1` and a DLL is supplied):
  1. starts the real `ServerHost` + direct `MsQuicSessionServer` and a real `ClientHost`,
     performs strict TLS 1.3, real bearer admission and `QuicNative` session setup over one
     QUIC connection; reads the SOCKS5 local proxy, destination 203.0.113.10:443, sends
     1,048,833 deterministic bytes, half-closes, and requires an exact byte match from the
     server handler (which parses `TcpExitProtocol` and echoes 1 MiB + 257 bytes); then
     checks accepted/active/denied counters, clean `StopAsync`/`DisposeAsync`, session
     closure and zero server handler errors;
  2. with the same live server, a wrong bearer token and a wrong TLS server name each fail
     with `ClientHostStartException` code `client_host.authentication_or_security_fault` and
     `Faulted` state, with no handler call, no accepted session and no TS1 flow;
  3. a raw MsQuic client authenticates while an internal gate holds the Accepted response
     write; the test requires zero accepted sessions, zero handler calls and no created
     session before the gate is released, then reads Accepted and observes session creation;
  4. with `MaxConcurrentSessions=1`, an internal close gate pins the first teardown slot
     after its handler finishes. A second real ClientHost must start, connect and echo
     through its SOCKS5 proxy while the old teardown is still pinned. After its handler ends
     one run waits in the bounded teardown queue; `DisposeAsync` with a 5 s
     `ShutdownTimeout` must throw `TimeoutException` with the outstanding counts, then all
     owned runs/tasks must drain after the gate is released;
  5. with a live connected peer, server `DisposeAsync` must finish within the test bound
     and report `SilentEscalations >= 1` with zero `SilentEscalationFallbacks`, proving the
     connection-owned `_api.Table` lookup resolves and invokes the shared entrypoint.

The ordering and teardown gates are internal test-only hooks on `MsQuicSessionServer`
(`BeforeAcceptedResponse`, `CloseConnectionInterceptor`), not public API. They make the
ordering and bounded-teardown properties deterministic without pretending this Windows
loopback test is a hostile non-ACK peer.

Commands (from the repository root; prefix with `DOTNET_ROOT`/`PATH` for your dotnet install):

```powershell
# ungated: unit tests pass, native integration tests are honestly skipped
dotnet test tests/TsubasaSharp.MsQuic.Hosting.Tests/TsubasaSharp.MsQuic.Hosting.Tests.csproj -c Release -v minimal

# Windows x64 native run (self-contained + DLL copied to output by the test project)
$env:TSUBASHARP_MSQUIC_INTEGRATION = "1"
dotnet test tests/TsubasaSharp.MsQuic.Hosting.Tests/TsubasaSharp.MsQuic.Hosting.Tests.csproj -c Release `
  -p:MsQuicNativeDll=C:/path/to/msquic.dll -v minimal
```

The last gated run used the 2.6.5 DLL SHA-256 above: **29 passed, 0 failed, 0 skipped**
(24 unit + 5 native integration) on Windows 10 x64, .NET 11.0.1. Ungated runs report the
24 validated unit tests plus five skipped native tests. The gated test project adds a
self-contained win-x64 runtime so the shared framework's 2.5.12 cannot win. The skipped/ungated
result is expected and not a pass claim for the native path.

The gated tests have not been run on Linux/ARM64, do not run a real non-ACK peer experiment,
do not assert live max-session eviction or authentication-timeout expiry (those bounds are
implemented and validated at the option/binding level or a deterministic seam), and do not
constitute production load or security testing. The cold shared-initialization race is covered
deterministically through the same helper used by `MsQuicSilentShutdown`; a native end-to-end
race of concurrent first escalations and Linux/macOS resolution were not executed. The SILENT
refactor path is pinned to the
tested Meziantou wrapper 1.0.4 and MsQuic 2.6.5; changing either requires revalidating the
private `_handle`/`_api` fields, the pointer `Table` property, and the API-table index and
rerunning the gated test.

## Attribution and licenses

This project references `TsubasaSharp.MsQuic` and directly references the pinned
`Meziantou.Framework.MsQuic` 1.0.4 package. Same third-party components as that project:
Meziantou.Framework.MsQuic 1.0.4 (MIT, Copyright Gérald Barré) and the official MsQuic 2.6.5
OpenSSL runtime (Microsoft, MIT, plus bundled OpenSSL/third-party notices). See
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) and the verbatim license copies in
[`../TsubasaSharp.MsQuic/LICENSES/`](../TsubasaSharp.MsQuic/LICENSES/). The runtime
DLL is supplied by the operator, is not committed, and is not redistributed by this project.
