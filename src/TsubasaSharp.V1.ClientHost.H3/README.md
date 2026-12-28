# TsubasaSharp.V1.ClientHost.H3

Safe composition between a validated `TsubasaSharp.V1.ClientHost` plan and the owned standard-HTTP/3 datagram carrier in [`TsubasaSharp.V1.H3Client`](../TsubasaSharp.V1.H3Client/README.md). It supplies one `ClientHostExit` per plan node containing exactly one `H3ClientCarrierFactory` and one explicit `ITs1AuthenticationGate`. It creates no alternate transport, accepts no caller-supplied network implementation, and performs no network I/O, helper launch or session start while binding.

This is local composition, not carrier or security qualification. The production projects do not reference the test-only `H3Bridge.IntegrationHost`. The CLI uses this composer only with explicit `--carrier h3`; HTTP/2 is the default and configuration files cannot select a carrier. Applications may also call it explicitly; see [`TsubasaSharp.V1.Cli`](../TsubasaSharp.V1.Cli/README.md).

## Usage

```csharp
using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.ClientHost.H3;
using TsubasaSharp.V1.Policy;
using TsubasaSharp.V1.Session;

ClientHostPlan plan = /* existing validated client host plan */;
ClientHostSecrets secrets = (await ClientHostSecretLoader.ResolveAsync(plan, resolver)).GetSecretsOrThrow();

var options = new H3ClientHostOptions
{
    LanePath = H3ClientHostOptions.DefaultLanePath, // "/api/stream"
    HelperExecutablePath = Path.GetFullPath("h3-client"), // .exe on Windows
    TrustRoots = [operatorTrustAnchor],                    // required explicit X509Certificate2 roots
    MaxPacketSize = 1200,
    QuicInitialPacketSize = 1280,
    TimeProvider = TimeProvider.System,
};

IReadOnlyList<H3ClientNodeBinding> bindings = H3ClientHostComposer.Bind(plan, secrets, options);
H3ClientNodeBinding binding = bindings[0];
var runtime = new Ts1SessionRuntime(
    binding.Exit.CarrierFactories,
    binding.Exit.AuthenticationGate,
    new Ts1SessionRuntimeOptions { PreferredCarrier = Ts1CarrierKind.QuicHttp3 });

// Or create exits for ClientHost.Create:
IReadOnlyList<ClientHostExit> exits = H3ClientHostComposer.BindExits(plan, secrets, options);
// ClientHost host = H3ClientHostComposer.CreateHost(plan, policySnapshot, secrets, options);
```

Three entry points are available:

| API | Result |
| --- | --- |
| `H3ClientHostComposer.Bind(plan, secrets, options)` | All node bindings in plan order. Each exposes the mapped `Endpoint`, hostname `ServerName`, the `H3ClientCarrierFactory`, the node-bound `H3ClientAuthenticationGate`, the `ClientHostExit`, and the validated packet sizes/capability. |
| `H3ClientHostComposer.BindExits(plan, secrets, options)` | The same exits as `IReadOnlyList<ClientHostExit>`, one per plan node. |
| `H3ClientHostComposer.CreateHost(plan, policySnapshot, secrets, options, hostOptions = null)` | Validates and binds, then calls the existing `ClientHost.Create`. No connection is opened. On success the existing host contract makes the host the owner of `secrets`. |

`Bind`, `BindExits`, and the helper part of `CreateHost` never dispose caller-owned `ClientHostSecrets`. After `Bind` or `BindExits`, keep the secrets alive as long as the gates or host may run; disposing them invalidates its gates. Preserve the returned bindings or exits: there is no global registry. A factory can be reused for multiple connection attempts; the node gate is called before each attempt. `CreateHost` transfers secrets ownership under the normal `ClientHost` contract only on success.

## Options and endpoint mapping

`H3ClientHostOptions` carries `LanePath` (default `/api/stream`), `HelperExecutablePath`, `MaxPacketSize` (default 1200), `QuicInitialPacketSize` (default 1280), `TrustRoots`, `TimeProvider`, and startup/shutdown/handshake/idle/keep-alive/settings timeouts mirroring `H3ClientOptions`. `TrustRoots` is required: a null/empty list or an invalid certificate fails with `H3ClientConfigurationException`; there is no platform-root or insecure-loopback mode. Timeouts and sizes obey the carrier's typed validation, including the `MaxPacketSize <= QuicInitialPacketSize - 40` datagram capability rule; see the H3Client README. `ToString()` is redacted and options do not reveal credentials.

A node endpoint must be an absolute, representable HTTPS URI with a host and port 1..65535. Userinfo, query, fragment, backslashes, control characters, dot segments (literal or percent-decoded) and encoded path separators are rejected rather than normalized. The existing endpoint path is kept with its trailing slash run trimmed; the canonical lane path is encoded per segment and appended. The lane path must start with `/`, not `//`, have no empty interior segment, and contain no `%`, `?`, `#`, backslash, whitespace, control characters, or `.`/`..` segments. Non-ASCII path text is valid and percent-encoded. The combined decoded path is limited to 2048 characters. The HTTP/3 mapper validates own/raw/escaped forms more strictly than a simple URI join.

Unlike the HTTP/2 composer, `H3ClientHostOptions` accepts a node `ServerName` as an explicit SNI and hostname-validation target. A null value defaults to the mapped endpoint host. The helper validates against that name; this composer does not require it to match the endpoint host, so operators must set a name covered by the server certificate. It never disables certificate verification.

## Credential binding and refusal

`Bind` looks up each node's credential with `ClientHostSecrets.TryGetCredential(node.Id, ...)`; no other node's credential is substituted. It checks that every node has a non-null credential, that it is not disposed, and that `IsExpired(now)` is false for one configured `TimeProvider` snapshot. It also requires the secrets count to equal the number of plan nodes. Missing, disposed, expired, count-mismatched, duplicate-node-id, path and endpoint failures use the stable codes in `H3ClientBindingErrorCodes`; option/path/size failures use the existing typed argument/configuration exceptions.

The factory receives `BearerToken = credential.RevealToken()` once per node, as in the owned HTTP/2 composition. Neither binding, exception message nor option description formats the token. Diagnostics are redacted. .NET string values cannot be zeroed: see the H3Client README on plaintext-string lifetime.

`H3ClientAuthenticationGate.AuthorizeAsync` is the explicit per-node gate. On each call it re-reads the node id from the same secrets collection and requires the exact credential instance captured at bind time, then checks disposal and expiry using the configured `TimeProvider`. A missing, replaced, disposed or expired credential throws a fixed-message `H3ClientBindingException` with a safe code. Cancellation is observed first. The session runtime calls this gate after its health check and before `ConnectAsync`, so refusal faults the runtime without trying a fallback carrier.

The gate checks point-in-time presence and freshness. They do not lock the credential against concurrent disposal or expiry passing between `AuthorizeAsync` returning and `ConnectAsync`; an already established connection is not interrupted by .NET-side expiry/disposal. The HTTP/3 server's own admission and revalidation policy governs an established lane; TS1 runtime handles the resulting closure.

## Verification and limits

The Release test project [`tests/TsubasaSharp.V1.H3Client.Tests`](../../tests/TsubasaSharp.V1.H3Client.Tests) runs unit tests without network or processes, and seven opt-in loopback facts when started by the helper's `integration.sh`. Those facts use `H3ClientHostComposer.Bind`, its real credential gate, the real Go helper and `h3-edge`, the real .NET TS1 server runtime in the test-only integration host, and the production public `Ts1SessionRuntime`. They exercise a valid bearer opening a real TS1 session with reliable flow echo/reset/close, wrong/missing/expired/revoked bearer refusal, established-lane revocation, bad trust root/hostname failure, datagram boundary behaviour, helper/process/port/slot cleanup and startup failure handling. See the H3Client README for details and the exact command.

Those are loopback integration facts with synthetic certificates and tokens, not a performance, active-directory or security qualification. Explicit endpoint wiring, manual helper deployment, local-IPC residual trust and fixed (non-PMTU-discovery) datagram bounds remain deployment obligations. CLI selection is explicit-only (`--carrier h3`); HTTP/2 is the default and configuration files cannot choose this carrier.
