# TsubasaSharp.V1.ClientHost.Http2

Safe composition between a validated `TsubasaSharp.V1.ClientHost` plan and the existing owned-handler
HTTPS HTTP/2 lane carrier. It supplies one `ClientHostExit` per plan node containing exactly one
`HttpLaneCarrierFactory` and one explicit `ITs1AuthenticationGate`. It does not create a transport
fallback, enable h2c, accept a caller-supplied `HttpClient`, or perform network I/O while composing.

This is local wiring, not carrier or gate qualification. It does not establish that a remote server,
certificate chain, TLS 1.3 handshake, or authentication policy satisfies a deployment's hard gate.

## Usage

```csharp
using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.ClientHost.Http2;
using TsubasaSharp.V1.Policy;

ClientHostPlan plan = /* validated existing client host plan */;
ClientHostSecrets secrets = (await ClientHostSecretLoader.ResolveAsync(plan, resolver)).GetSecretsOrThrow();
CompiledPolicySnapshot policySnapshot = /* compiled by the existing policy APIs */;

var options = new HttpLaneClientHostOptions
{
    LanePath = HttpLaneClientHostOptions.DefaultLanePath, // "/api/stream"
    MaxPacketSize = 16384,
    OutboundQueueCapacity = 32,
    TimeProvider = TimeProvider.System,
};

await using ClientHost host = HttpLaneClientHostComposer.CreateHost(
    plan, policySnapshot, secrets, options);
```

Three composition entry points are available:

| API | Result |
| --- | --- |
| `HttpLaneClientHostComposer.Bind(plan, secrets, options)` | All node bindings in plan order. Each exposes the mapped `Endpoint`, the `HttpLaneCarrierFactory`, the node-bound `HttpLaneAuthenticationGate`, the `ClientHostExit`, and the validated sizes. |
| `HttpLaneClientHostComposer.BindExits(plan, secrets, options)` | The same exits as `IReadOnlyList<ClientHostExit>`, one per plan node. |
| `HttpLaneClientHostComposer.CreateHost(plan, policySnapshot, secrets, options, hostOptions = null)` | Validates and binds, then calls the existing `ClientHost.Create`. No connection is opened. On success, the existing host contract makes the host the owner of `secrets`. |

`Bind`, `BindExits`, and the helper part of `CreateHost` never dispose caller-owned `ClientHostSecrets`.
After `Bind` or `BindExits`, keep the secrets alive for as long as the gates or resulting host may run.
Disposing the secrets invalidates the gates. The caller must also preserve the returned bindings or
exits; no global registry holds them. A factory can be reused by the runtime for multiple connection
attempts; each attempt is preceded by the same node gate.

`HttpLaneClientHostOptions` carries only settings that map directly to the existing carrier APIs:
`LanePath` (default `/api/stream`), `MaxPacketSize` (default 16384, accepted 64..65535),
`OutboundQueueCapacity` (default 32, accepted 1..1024), `TimeProvider` (default
`TimeProvider.System`), and optional `TrustRoots`. `TrustRoots` is `null` for normal platform certificate
validation, or a non-empty list of at most 64 explicit `X509Certificate2` trust anchors for the owned
transport. The composer copies the list into each owned factory; cloning for a connection and disposal
belong to the HTTP lane client. The option still requires HTTPS, HTTP/2, TLS 1.3 and endpoint hostname
validation and cannot assert a different trust policy on a caller-supplied `HttpClient` (the composer
always uses the owned handler). Invalid sizes are rejected by the existing frame-codec and factory option
validation. There are no callback, supplied-client, plaintext, transport-selection, or fallback options.
The composer always sets `AllowInsecureLoopback = false` and creates the factory with its owned HTTPS
handler and no `HttpClient` argument.

## Endpoint and server-name mapping

A node endpoint must be an absolute HTTPS URI with a host and a port in 1..65535. Relative, missing-host,
non-HTTPS, and unrepresentable endpoints are rejected locally. Userinfo, a query, a fragment, backslashes,
control characters, dot segments (literal or percent-encoded), and encoded path separators are rejected
rather than discarded or normalized. A bare trailing `?` or `#` is also a query or fragment and is rejected.
These checks inspect the URI's original path as well as its decoded path before constructing the mapped
URI.

The existing endpoint path is kept. Its trailing `/` run is trimmed for joining, then the decoded lane
path is percent-encoded per segment and appended. A root endpoint therefore receives the lane path. Host,
explicit port, default port, and IPv6 literal form are preserved. For example,
`https://[2001:db8::1]:8443/edge/` with lane path `/api/stream` maps to
`https://[2001:db8::1]:8443/edge/api/stream`.

The lane path must start with one `/`, must not begin with `//`, must not contain an empty interior
segment, and must be canonical: no percent escapes, `.` or `..` segments, backslashes, whitespace, control
characters, query, or fragment. Non-ASCII characters are valid and are percent-encoded. The combined
decoded path is limited to 2048 characters, as is the lane path. Invalid lane paths use error code
`client_host.http2.invalid_lane_path`; unsupported endpoint paths use
`client_host.http2.endpoint_path_unsupported`.

`ClientHostNode.ServerName` is treated as a host assertion, not as an SNI or certificate-target override:
the owned handler has no such override and validates the certificate against the URI host. A null server
name needs no assertion. A configured name must match the endpoint host after case folding, trailing-dot
normalization, IDN ASCII conversion, or IP address comparison (IPv6 brackets are optional). A differing
or invalid server name is rejected with `client_host.http2.server_name_unsupported`. Setting a matching
name does not change the handler's certificate validation.

## Credential binding and refusal

`Bind` looks up each node's own credential with `ClientHostSecrets.TryGetCredential(node.Id, ...)`; no
other node's credential is substituted. It checks that every node has a non-null credential, that the
credential is not disposed, and that `Ts1Credential.IsExpired` is false for one time-provider snapshot
taken at bind time. It also requires the secrets collection count to equal the number of plan nodes.
Missing, disposed, expired, count-mismatched, or duplicate-node-id failures use the stable error codes in
`HttpLaneBindingErrorCodes`.

The existing carrier factory is constructed with `BearerToken = credential.RevealToken()`. That reveal
happens once per node. The helper does not store or format the token in a binding, option description, or
exception. `HttpLaneNodeBinding.ToString()`, `HttpLaneAuthenticationGate.ToString()`, and
`HttpLaneClientHostOptions.ToString()` are redacted diagnostics and never include token material.

`HttpLaneAuthenticationGate.AuthorizeAsync` is the explicit per-node gate. On every call it re-reads
`node.Id` from the same secrets collection and requires the exact credential instance captured at bind
time, then checks disposal and expiry against the configured `TimeProvider`. A missing, replaced,
disposed, or expired credential throws a fixed-message `HttpLaneBindingException` with a safe error code;
it never includes token text. Cancellation is observed first. The session runtime invokes this gate after
its health check and before `HttpLaneCarrierFactory.ConnectAsync`; therefore a refusal happens before that
connection attempt and faults the runtime without a carrier fallback.

The gate checks are point-in-time. They do not lock the credential against concurrent disposal, or
against the expiry boundary passing after `AuthorizeAsync` returns and during `ConnectAsync`. An already
established connection is not interrupted by expiry or disposal. The gate is a credential-presence and
freshness precondition, not a complete authentication policy.

### Plaintext-string limits

The existing carrier API accepts `BearerToken` as a `string`, and `Ts1Credential.RevealToken()` returns
a new immutable `string`. The carrier factory retains that value in its options copy for its lifetime;
.NET string contents cannot be zeroed. The helper adds no second token field of its own, but it cannot
erase the revealed token or the credential's own secret storage. Disposing the caller's credential zeroes
the credential's owned secret, not an already revealed carrier string, its string reference, or an
in-flight connection. Callers should minimize the lifetime of bindings and hosts and must not log token
values or diagnostics that could contain them.

## Verification and limits

No new third-party package reference was added; the Release test project uses the existing test SDK and
xunit versions. It uses synthetic
credentials, reserved documentation hostnames, and no sockets:

```text
dotnet test tests/TsubasaSharp.V1.ClientHost.Http2.Tests/TsubasaSharp.V1.ClientHost.Http2.Tests.csproj -c Release --nologo --verbosity minimal
```

The 78 tests cover single and multiple node composition (factory type, owned handler, mapped endpoint,
packet and queue options, one factory per exit, gate bound to the same node and credential, explicit
trust-root propagation and snapshotting), default and
boundary sizes, endpoint mapping and traversal rejection, non-HTTPS and userinfo/query/fragment rejection,
ServerName mismatch and matching including IPv6 and IDN, missing/disposed/expired and post-bind expiry
refusal, duplicate ids, null arguments, secret count mismatch, synthetic token absence from exception and
diagnostic text, and preservation of caller-owned secrets. `CreateHost` is exercised with the existing
host and a compiled policy to confirm the composed exits are accepted and the host takes ownership on
success.

These are local composition tests only. No TCP or HTTP request is made, so they are not TLS 1.3
interoperability evidence, a certificate or hostname-validation test, a server-side admission test, or an
h2c result. They do not prove that the HTTP/2 lane carrier or this gate is accepted by the deployment's
hard gates. A trusted controlled TLS 1.3 endpoint, an actual handshake with certificate validation, and
the server-side HTTP lane are separate integration gates.
