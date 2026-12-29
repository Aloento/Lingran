# TsubasaSharp.V1.MsQuic.Hosting — opt-in direct MsQuic hosts (candidate)

This review candidate wires the existing pure-C# direct MsQuic TS1 carrier into the real
`ClientHost` and `ServerHost` compositions with TLS 1.3 certificate validation, a bounded
bearer admission preamble, and the existing TS1 session/flow runtime. It is **opt-in only**:
the default CLI and configuration remain HTTP/2 and are not changed by this project. Nothing
here is a production security or performance gate, and no native binaries are committed.

It is not registered in the root solution (root owns registration) and has not been wired into
the CLI/configuration. No ordinary HTTP/3 or WebTransport cover is needed for this carrier:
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
   `ts1-msquic-direct/1`. The validation callback builds an `X509Chain` with
   `CustomRootTrust` and only the caller-supplied `TrustRoots`, requires the serverAuth EKU,
   and requires an exact hostname match. It ignores the platform chain result and rejects any
   supplied `SslPolicyErrors` other than `RemoteCertificateChainErrors` (in particular a
   hostname mismatch is rejected). No certificate pin or platform-root fallback is used.
   Revocation checking is **not performed** (`X509RevocationMode.NoCheck`).
3. After the handshake, the client opens the first bidirectional QUIC stream and sends one
   bounded admission frame: `TS1Q` magic, version 1, one reserved zero byte, a big-endian
   `u16` token length, and a canonical 1..43-byte bearer token. Header = 8 bytes; maximum
   frame = 51 bytes. The server reads exactly that frame using `AuthenticationTimeout`
   (default 10 seconds, including waiting for the stream and writing the response).
4. The server calls the existing real `BearerTokenService.AuthenticateAsync(token, ...)`.
   Only after it succeeds does it call `Ts1ServerSession.Create` and then write the one-byte
   `Accepted` response; only then is the caller's `Handler` invoked and can TS1 flows be
   admitted. A rejected/invalid token gets a `Rejected` response and QUIC close 0x1001;
   a malformed admission or timeout gets close 0x1003. No TS1 payload, flow, or server handler
   is admitted before authentication succeeds.
5. Tokens are never logged. `MsQuicAuthenticationGate` rechecks the bound credential
   (missing / disposed / expired) before every connect; `ToString` output redacts it. The
   client's real `ClientHost` authentication gate is installed in its exit.
6. A connection occupies one of `MaxConcurrentSessions` slots (default 4; allowed 1..1024)
   from accept through authentication and the handler; over-capacity connections are closed
   with 0x1002. Handler failure closes 0x1005 and server shutdown closes 0x1004.
   The server cancels and joins the accept loop and connections on dispose, with bounded
   service/shutdown waits (2–5 seconds per phase).
7. Backpressure comes from the existing TS1 flow windows and QUIC stream flow control; one
   framed TS1 packet is written at a time through `Ts1FrameCodec` (default Mps 16384,
   configurable 64..65535 on both sides). There is no unbounded application queue in this
   project. Client host connection and relay limits remain those of the existing
   `ClientHostOptions`.

## Minimal client shape

```csharp
using TsubasaSharp.ClientHost;
using TsubasaSharp.Session;
using TsubasaSharp.V1.MsQuic.Hosting;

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
using TsubasaSharp.V1.MsQuic.Hosting;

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
certificate with private key (except the wrapper fills the certificate from the cover snapshot
before validating the direct listener), valid sizes/timeouts, and 1..1024 sessions. The
`MsQuicSessionServer` direct API requires the caller to supply `ServerCertificate` and
`ServerCertificateContext`. The wrapper clones the cover snapshot's certificate, chain and
context; they are owned by the wrapper and disposed on shutdown.

`Handler` is awaited before teardown and runs after bearer authentication. This project is a
composition seam, not an exit implementation: it does not itself provide a TCP/UDP exit,
policy selection, CLI flags, or config schema. The integration test handler speaks the
existing `TcpExitProtocol` request/response framing and echoes bytes for a synthetic
documentation address; the production data path is still the existing ClientHost EntryServer,
TS1 session/flow runtime and MsQuic carrier.

## Bounds, teardown and limitations

- Reliable-stream only in this host slice. The lower-level carrier's datagram mode is tested in
  `TsubasaSharp.V1.MsQuic.Tests` but is **not** wired into these hosts. No UDP exit semantics
  are provided here.
- Default CLI/config are unchanged (HTTP/2). Opt-in requires code calling this project
  explicitly; it is not registered in the root solution or CLI.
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
- The accepted host slice has no A1/lossy-netem measurements. Windows same-process loopback
  numbers from the carrier prototype are descriptive only and are not a production speed gate.
- No claim of production readiness or security certification; root must review and register.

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
The host code is pure C# and has no Windows-only API in its carrier path, but **Linux
ARM64 has not been run or verified**. A fresh-process smoke test there must confirm the gate
reports 2.6.5, `UsesSchannel == false`, loads the official library, and passes the host
tests; Windows loopback performance must not be extrapolated.

## Tests

`tests/TsubasaSharp.V1.MsQuic.Hosting.Tests` contains:

- 19 ungated unit tests for runtime-evaluation rules, client binding error codes, strict
  certificate validator (valid rooted hostname, wrong host, supplied name mismatch), host
  option copying/preference refusal, server option validation, and credential gate behavior.
- 2 env-gated native loopback integration tests (skipped unless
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
     `Faulted` state, with no handler call, no accepted session and no TS1 flow.

Commands (from the repository root; prefix with `DOTNET_ROOT`/`PATH` for your dotnet install):

```powershell
# ungated: unit tests pass, native integration tests are honestly skipped
dotnet test tests/TsubasaSharp.V1.MsQuic.Hosting.Tests/TsubasaSharp.V1.MsQuic.Hosting.Tests.csproj -c Release -v minimal

# Windows x64 native run (self-contained + DLL copied to output by the test project)
$env:TSUBASHARP_MSQUIC_INTEGRATION = "1"
dotnet test tests/TsubasaSharp.V1.MsQuic.Hosting.Tests/TsubasaSharp.V1.MsQuic.Hosting.Tests.csproj -c Release `
  -p:MsQuicNativeDll=C:/path/to/msquic.dll -v minimal
```

The last gated run used the 2.6.5 DLL SHA-256 above: **21 passed, 0 failed, 0 skipped**
(19 unit + 2 native integration) on Windows 10 x64, .NET 11.0.1. Ungated runs report the
validated unit count plus two skipped native tests. The gated test project adds a self-contained
win-x64 runtime so the shared framework's 2.5.12 cannot win. The skipped/ungated result is
expected and not a pass claim for the native path.

The gated tests have not been run on Linux/ARM64, do not assert live max-session eviction or
authentication-timeout expiry (those bounds are implemented and validated at the option/binding
level), and do not constitute production load or security testing.

## Attribution and licenses

This project references `TsubasaSharp.V1.MsQuic` and directly references the pinned
`Meziantou.Framework.MsQuic` 1.0.4 package. Same third-party components as that project:
Meziantou.Framework.MsQuic 1.0.4 (MIT, Copyright Gérald Barré) and the official MsQuic 2.6.5
OpenSSL runtime (Microsoft, MIT, plus bundled OpenSSL/third-party notices). See
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) and the verbatim license copies in
[`../TsubasaSharp.V1.MsQuic/LICENSES/`](../TsubasaSharp.V1.MsQuic/LICENSES/). The runtime
DLL is supplied by the operator, is not committed, and is not redistributed by this candidate.
