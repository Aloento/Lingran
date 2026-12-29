# TsubasaSharp.ClientHost.Http2

**Composes the TsubasaSharp client host with the owned-handler TLS 1.3 HTTP/2 carrier.**

`TsubasaSharp.ClientHost.Http2` maps a validated client plan to one `ClientHostExit` per node. Each exit contains exactly one `HttpLaneCarrierFactory` and one explicit `ITs1AuthenticationGate`. The composer does not add a transport fallback, enable h2c, accept a caller-supplied `HttpClient`, or perform network I/O while composing.

> [!NOTE]
> HTTP/2 over TLS 1.3 is the carrier used by this ordinary composition and the CLI; HTTP/3 is not implemented. The separate experimental opt-in `TsubasaSharp.MsQuic.Hosting` library composes a direct native-QUIC ClientHost from explicit code and is not selected by configuration or the CLI.

An experimental grouped HTTP/2 path is exposed by `BindBonded`, `BindBondedExits` and `CreateHostBonded`: each node uses two, four or eight independent owned-handler lanes and one shared credential-bound gate. Binding performs no network I/O and the default single-lane API is unchanged. All child connections must prove TLS 1.3, authentication and no 0-RTT. Grouped overloads accept a validated `BondCarrierOptions` policy and forward it without clamping (defaults: 8192 packets / 16 MiB inbound window, up to 65536 packets / 64 MiB; strict `GapExpiryMs = 0` and no retirement by default). Opt-in gap expiry and transport-only lane retirement follow the policy; auth/protocol faults remain terminal, the last lane closes the whole bond, and there is no fallback to a single lane or reconnection. The integer-window compatibility overload retains its original interface and defaults.

## Overview

This module is local wiring, not carrier qualification. It does not establish that a remote server, certificate chain, TLS 1.3 handshake, or authentication policy satisfies a deployment's requirements. Those need separate integration verification against a controlled endpoint.

## Capabilities

- Binds one exit per plan node, in plan order, using a single owned-handler HTTP/2 factory per node.
- Maps endpoints and validates lane paths without silent normalization of unsafe input.
- Binds each node to its own credential and creates a per-node authentication gate.
- Preserves explicit caller-owned trust roots and secret ownership rules.
- Provides `Bind`, `BindExits`, and `CreateHost` entry points; none opens a connection.

## Usage

```csharp
using TsubasaSharp.ClientHost;
using TsubasaSharp.ClientHost.Http2;
using TsubasaSharp.Policy;

ClientHostPlan plan = /* validated existing client host plan */;
ClientHostSecrets secrets = (await ClientHostSecretLoader.ResolveAsync(plan, resolver)).GetSecretsOrThrow();
CompiledPolicySnapshot policySnapshot = /* compiled by the existing policy APIs */;

var options = new HttpLaneClientHostOptions
{
    LanePath = HttpLaneClientHostOptions.DefaultLanePath, // "/api/stream"
    MaxPacketSize = 16384,
    OutboundQueueCapacity = 256,
    TimeProvider = TimeProvider.System,
};

await using ClientHost host = HttpLaneClientHostComposer.CreateHost(
    plan, policySnapshot, secrets, options);
```

| API | Result |
| --- | --- |
| `HttpLaneClientHostComposer.Bind(plan, secrets, options)` | All node bindings in plan order. Each exposes the mapped `Endpoint`, `HttpLaneCarrierFactory`, node-bound `HttpLaneAuthenticationGate`, `ClientHostExit`, and validated sizes. |
| `HttpLaneClientHostComposer.BindExits(plan, secrets, options)` | The same exits as `IReadOnlyList<ClientHostExit>`, one per plan node. |
| `HttpLaneClientHostComposer.CreateHost(plan, policySnapshot, secrets, options, hostOptions = null)` | Validates and binds, then calls `ClientHost.Create`. No connection is opened. On success, the host becomes the owner of `secrets`. |

`Bind`, `BindExits`, and the helper part of `CreateHost` never dispose caller-owned `ClientHostSecrets`. After `Bind` or `BindExits`, keep the secrets alive for as long as the gates or resulting host may run. Disposing the secrets invalidates the gates. Preserve the returned bindings or exits; no global registry holds them. A factory can be reused by the runtime for multiple connection attempts, and each attempt is preceded by the same node gate.

### Options

`HttpLaneClientHostOptions` carries only settings that map directly to the carrier:

| Option | Default | Notes |
| --- | --- | --- |
| `LanePath` | `/api/stream` | Canonical absolute path; see endpoint mapping below. |
| `MaxPacketSize` | `16384` | Accepted range `64..65535`. |
| `OutboundQueueCapacity` | `256` | Accepted range `1..1024`. |
| `MaxWriteBatchBytes` | `262144` | Largest coalesced request write; must fit at least one complete encoded frame (`MaxPacketSize + 5` bytes; 16,389 at the default) and at most 16 MiB. |
| `InitialHttp2StreamWindowSize` | `16777216` | Per-stream HTTP/2 receive window for each owned client handler; at least 65,535 bytes. The .NET 11 runtime caps this at 16 MiB unless the operator sets `DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_FLOWCONTROL_MAXSTREAMWINDOWSIZE=33554432` before runtime initialization; an explicit 32 MiB value is then accepted. |
| `TimeProvider` | `TimeProvider.System` | Used for time-based checks during binding. |
| `TrustRoots` | `null` | `null` uses normal platform certificate validation; otherwise a non-empty list of at most 64 explicit `X509Certificate2` trust anchors. |

The composer copies the tuning values and trust-root list into each owned factory. These defaults are forwarded to the real client host: the owned handler uses a 16 MiB per-stream receive window (64 MiB connection window), the bounded queue holds 256 frames and immediately available frames are coalesced into 256 KiB pooled writes. The 16 MiB client default is also the .NET 11 runtime's default ceiling for `SocketsHttpHandler.InitialHttp2StreamWindowSize`: an explicit larger option is rejected by the handler setter with `ArgumentOutOfRangeException` unless the operator sets `DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_FLOWCONTROL_MAXSTREAMWINDOWSIZE=33554432` before runtime initialization. That environment setting is process-wide and raises the ceiling (including dynamic window growth) for every `SocketsHttpHandler` HTTP/2 stream; the composer never changes it. Cloning for a connection and disposal belong to the HTTP lane client. The options still require HTTPS, HTTP/2, TLS 1.3, and endpoint hostname validation. There are no callback, supplied-client, plaintext, transport-selection, or fallback options. The composer always sets `AllowInsecureLoopback = false` and creates the factory with its owned HTTPS handler.

## Endpoint and server-name mapping

A node endpoint must be an absolute HTTPS URI with a host and a port in `1..65535`. Relative, missing-host, non-HTTPS, and unrepresentable endpoints are rejected locally. Userinfo, a query, a fragment, backslashes, control characters, dot segments (literal or percent-encoded), and encoded path separators are rejected rather than discarded or normalized. A bare trailing `?` or `#` is also a query or fragment and is rejected. These checks inspect the URI's original and decoded paths before constructing the mapped URI.

The endpoint path is kept. Its trailing `/` run is trimmed for joining, then the decoded lane path is percent-encoded per segment and appended. A root endpoint therefore receives the lane path. Host, explicit or default port, and IPv6 literal form are preserved. For example, `https://[2001:db8::1]:8443/edge/` with lane path `/api/stream` maps to `https://[2001:db8::1]:8443/edge/api/stream`.

The lane path must start with one `/`, must not begin with `//`, must not contain an empty interior segment, and must be canonical: no percent escapes, `.` or `..` segments, backslashes, whitespace, control characters, query, or fragment. Non-ASCII characters are valid and are percent-encoded. The lane path and the combined decoded path are each limited to 2048 characters. Invalid lane paths use `client_host.http2.invalid_lane_path`; unsupported endpoint paths use `client_host.http2.endpoint_path_unsupported`.

`ClientHostNode.ServerName` is a host assertion, not an SNI or certificate-target override. The owned handler validates the certificate against the URI host. A null server name needs no assertion. A configured name must match the endpoint host after case folding, trailing-dot normalization, IDN ASCII conversion, or IP address comparison (IPv6 brackets are optional). A differing or invalid server name is rejected with `client_host.http2.server_name_unsupported`. Setting a matching name does not change the handler's certificate validation.

## Credential binding and refusal

`Bind` looks up each node's own credential with `ClientHostSecrets.TryGetCredential(node.Id, ...)`; no other node's credential is substituted. It checks that every node has a non-null credential, that the credential is not disposed, and that `Ts1Credential.IsExpired` is false for one time-provider snapshot taken at bind time. It also requires the secrets collection count to equal the number of plan nodes. Missing, disposed, expired, count-mismatched, or duplicate-node-id failures use stable codes in `HttpLaneBindingErrorCodes`.

The carrier factory is constructed with `BearerToken = credential.RevealToken()`. That reveal happens once per node. `HttpLaneNodeBinding.ToString()`, `HttpLaneAuthenticationGate.ToString()`, and `HttpLaneClientHostOptions.ToString()` are redacted diagnostics and never include token material.

`HttpLaneAuthenticationGate.AuthorizeAsync` is the explicit per-node gate. On every call it re-reads `node.Id` from the same secrets collection and requires the exact credential instance captured at bind time, then checks disposal and expiry against the configured `TimeProvider`. A missing, replaced, disposed, or expired credential throws a fixed-message `HttpLaneBindingException` with a safe error code; it never includes token text. Cancellation is observed first. The session runtime invokes this gate after its health check and before `HttpLaneCarrierFactory.ConnectAsync`, so a refusal happens before that connection attempt and faults the runtime without a carrier fallback.

Gate checks are point-in-time. They do not lock the credential against concurrent disposal or against expiry passing after `AuthorizeAsync` returns and during `ConnectAsync`. An already established connection is not interrupted by expiry or disposal. The gate is a credential-presence and freshness precondition, not a complete authentication policy.

### Plaintext-string limits

The carrier API accepts `BearerToken` as a `string`, and `Ts1Credential.RevealToken()` returns a new immutable `string`. The carrier factory retains that value in its options copy for its lifetime; .NET string contents cannot be zeroed. The helper adds no second token field, but it cannot erase the revealed token or the credential's own secret storage. Disposing the caller's credential zeroes the credential's owned secret, not an already revealed carrier string, its reference, or an in-flight connection. Minimize binding and host lifetimes and never log token values or diagnostics that could contain them.

## Verification and current status

```bash
dotnet test tests/TsubasaSharp.ClientHost.Http2.Tests/TsubasaSharp.ClientHost.Http2.Tests.csproj -c Release --nologo --verbosity minimal
```

The suite uses synthetic credentials, reserved documentation hostnames, and no sockets. It covers single- and multiple-node composition, factory and owned-handler wiring, mapped endpoints, packet, queue, write-batch and receive-window options, one factory per exit, gate-to-node and credential binding, explicit trust-root propagation and snapshotting, default and boundary sizes, endpoint traversal rejection, non-HTTPS, userinfo, query and fragment rejection, server-name mismatch and matching including IPv6 and IDN, missing, disposed, expired and post-bind-expiry refusal, duplicate ids, null arguments, secret count mismatch, token absence from exception and diagnostics, and preservation of caller-owned secrets. `CreateHost` is exercised with the existing host and a compiled policy to confirm the composed exits are accepted and ownership transfers on success.

These are local composition tests only. No TCP or HTTP request is made, so they do not establish TLS 1.3 interoperability, certificate or hostname validation, server-side admission, or h2c behavior. A controlled TLS 1.3 endpoint, an actual handshake with certificate validation, and the server-side HTTP lane remain separate integration checks.

## Related documentation

- [TsubasaSharp.ClientHost](../TsubasaSharp.ClientHost/README.md) — host composition and runtime health.
- [TsubasaSharp.Config](../TsubasaSharp.Config/README.md) — validated client configuration.
- [Security model](../../docs/en/security.md) and [current status](../../docs/en/status.md).
