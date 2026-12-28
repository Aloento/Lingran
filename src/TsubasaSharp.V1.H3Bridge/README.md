# TsubasaSharp.V1.H3Bridge

Loopback-only .NET bridge components for the Go v1 h3-edge. It has two independent parts: an HTTP/2
cleartext (h2c) Bearer introspection endpoint for the edge to call, and a loopback TCP listener
for authenticated fabric lanes that a TS1 session runtime will consume. Both require per-launch
local trust. The project uses .NET cryptography for local HMAC authentication and one-time
capabilities, but provides no TLS termination, public listener, token policy of its own, local-hop
encryption, or OS process isolation.

## Per-launch local trust

Both local hops use the same 256-bit random key K. The launcher generates it once per launch and
supplies the raw key or its canonical unpadded base64url text (43 characters, 32 non-zero bytes) to
each process. `H3LocalTrust.FromBase64Url` and the span constructor validate this form; invalid or
all-zero keys are rejected. The Go edge reads the text from `H3_EDGE_LOCAL_TRUST_KEY`, with no
default or command-line flag. The key must not be put in argv, checked-in files or logs.

```csharp
byte[] key = H3LocalTrust.GenerateKey();
var trust = new H3LocalTrust(key);
// Give H3LocalTrust.EncodeBase64Url(key) to the local h3-edge process through
// H3_EDGE_LOCAL_TRUST_KEY. Other local bridge components use the same key.
```

Proofs are HMAC-SHA256 with separate ASCII labels for every introspection and fabric step. They
bind the configured HTTP path, fresh 32-byte nonces, authorization value digest, response body
digest, or lane capability as applicable; comparisons are constant-time. See
[PROTOCOL.md](../TsubasaSharp.V1.Edge.H3/PROTOCOL.md) section 5 for the exact inputs. The key
authenticates the loopback endpoints to each other; it does not encrypt either link and is not an
OS-authenticated process identity. Any local principal that can read the key or environment,
access either process's memory or debugger, or replace a process is inside the trust boundary.
`H3LocalTrust` retains a copy in managed memory for its lifetime; it has no dispose/zeroization
step and does not rotate the key. The h2c bearer field is still visible to local traffic capture.

## Loopback Bearer introspection

`BearerIntrospectionServer(tokens, trust, options)` hosts POST on one exact path (default
`/introspect`) at an IPv4 loopback port. Each admission or open-lane check performs a signed two-request exchange on one
HTTP/2 prior-knowledge connection:

1. The edge sends `X-Tsubasa-Local-Phase: challenge`, a random `X-Tsubasa-Local-Nonce` and a
   keyed `X-Tsubasa-Local-Proof`, with no `Authorization` header. The server verifies the proof
   and returns an empty 200 with a fresh `X-Tsubasa-Local-Server-Nonce` and reply proof. The
   pending challenge is tied to the Kestrel connection, limited to one outstanding challenge per
   connection, and expires after 5 seconds (4096 pending challenges process-wide).
2. The edge verifies the server proof before it sends the Bearer field. It then posts either
   `X-Tsubasa-Local-Phase: authenticate` for a new lane or `X-Tsubasa-Local-Phase: revalidate`
   for an already-open lane, with the opaque `Authorization` value, the challenge nonces,
   a fresh nonce and a proof binding the value's SHA-256 digest under the phase-specific domain. A request reaching proof
   verification consumes its pending challenge, even if that proof is wrong. The server checks
   the local proof first, then delegates the credential to the existing `BearerTokenService`
   authentication handler. Revocation, expiry and store semantics stay in `TsubasaSharp.V1.Auth`.

A successful 200 has `Content-Type: application/json`, `Cache-Control: no-store` and a
`X-Tsubasa-Local-Proof` over the exact body and both request nonces. The authenticated device id
is `sub`, the token record id is `jti`, and `fabricCapability` is a random 32-byte single-use
capability encoded as base64url. An `authenticate` success is exactly:

```json
{"active":true,"sub":"<authenticated subject>","jti":"<token record id>","fabricCapability":"<base64url capability>"}
```

A `revalidate` success proves the same token is still active without issuing another capability.
Its proof uses the separate `tsubasa-h3/local/introspect/revalidate/response/v1` domain, and its
body has exactly three fields:

```json
{"active":true,"sub":"<authenticated subject>","jti":"<token record id>"}
```

The request proof also has its own `tsubasa-h3/local/introspect/revalidate/v1` domain. Authenticate
and revalidate proofs are not interchangeable; a wrong-domain proof is rejected with empty 400
and consumes the pending challenge at proof verification. Revoked, rotated-away, expired or
unknown tokens return the same empty 401 for revalidate, token-service exceptions empty 503, and
no capability is reserved or issued. This endpoint does not run a background poller; the Go edge
retains the bearer per active token group in memory and polls at its configured interval, then
closes all lanes for the token when revalidation rejects it. See edge PROTOCOL.md section 5.4.

The capability is bound to that subject and token id, expires after 30 seconds by default (1
second to 5 minutes is configurable), and is removed atomically when redeemed by the fabric
listener. At most 1024 unredeemed capabilities exist per `H3LocalTrust`; issuing beyond the
capacity fails closed. Capacities are pruned during operations. The capability is not the bearer
token and is never logged by these components.

After a valid local proof and a single `Authorization` field have passed the local preconditions,
every credential rejected by the token service gets the same empty 401 with no challenge, reason
or server banner. Token-store or authentication exceptions return an empty 503. Invalid local
proofs, malformed/missing/duplicate local fields, an unknown/replayed/expired challenge or an
invalid capability response give an empty 400/503 as appropriate **before** the token service is
called; the server does not issue a signed failure. Wrong path or a non-loopback remote is 404;
non-POST is 400. No failure response contains the credential, proof or challenge body. Requests
must arrive over HTTP/2 on loopback; there is no proxy or public binding.

```csharp
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.H3Bridge;

var tokens = new BearerTokenService(store, timeProvider, options);
var trust = H3LocalTrust.FromBase64Url(
    Environment.GetEnvironmentVariable(H3LocalTrust.EnvKey)
    ?? throw new InvalidOperationException("A per-launch local trust key is required."));
await using var introspection = new BearerIntrospectionServer(tokens, trust,
    new BearerIntrospectionServerOptions { Port = 0, Path = "/introspect" });
await introspection.StartAsync();
Uri endpoint = introspection.Endpoint!;
```

The Go process needs the same key text. Generation and environment delivery are launcher/operator
responsibilities; never substitute a checked-in demo key. Defaults: port 0 (ephemeral),
`/introspect`, 32 concurrent HTTP/2 connections, 64 streams per connection, 5 second
request-header timeout, 30 second idle keep-alive timeout. Request bodies are not part of this
contract. The endpoint is intended only for the same-host edge process.

## Loopback fabric listener

`FabricListener(handler, trust, options)` binds IPv4 `127.0.0.1` only. Every accepted connection
must complete this keyed handshake before any lane handler is invoked:

1. The edge sends HELLO (type `4`): 32-byte client nonce followed by its 32-byte keyed proof. The
   listener verifies it and replies CHALLENGE (type `5`): 32-byte server nonce followed by its
   proof over both nonces.
2. The edge verifies the CHALLENGE before sending anything further. It then sends exactly one OPEN
   (type `1`) whose payload is a raw 32-byte capability followed by the v1 JSON record, 33 to 1056
   bytes total. The JSON has exactly five fields: `version`, `laneId`, `subject`, `tokenId` and
   `maxDatagramPayload`; it never contains a Bearer value. The listener parses and validates the
   JSON, then atomically redeems the capability only if it is unexpired, unused and bound to
   those exact `subject`/`tokenId` values. Failure closes the connection without invoking the
   handler.
3. Only then are DATA (`2`) and CLOSE (`3`) accepted. Every frame has an 8-byte big-endian header:
   version `1`, type, two zero reserved bytes and a 32-bit payload length. `laneId` is 32 lowercase
   hex characters; identities are 1-128 printable ASCII characters; `maxDatagramPayload` is
   1-2048. Unknown JSON fields, wrong versions/types/lengths, malformed identities, unexpected
   HELLO/CHALLENGE/OPEN frames or oversized DATA close/fault the lane.

The HELLO/CHALLENGE proofs establish mutual key possession and freshness but do not sign the
OPEN bytes. The one-time capability is the authorization for that OPEN. A principal that knows K
is already trusted for both local hops; an unauthenticated loopback peer cannot mint a capability
or get the edge to send its Bearer field because the edge verifies the server first. The channel
is authenticated and integrity-checked, not encrypted. The configured open timeout bounds the
handshake and OPEN before a handler starts. No request payload or identity is logged.

```csharp
var listener = new FabricListener(new MyLaneHandler(), trust, new FabricListenerOptions
{
    Port = 0,
    MaxConcurrentLanes = 64,
    OpenTimeout = TimeSpan.FromSeconds(3),
});
await listener.StartAsync();

sealed class MyLaneHandler : IFabricLaneHandler
{
    public async ValueTask HandleLaneAsync(OpenedLane lane, CancellationToken cancellationToken)
    {
        while (await lane.ReceiveAsync(cancellationToken) is { } payload)
        {
            await lane.SendAsync(payload, cancellationToken);
        }
    }
}
```

`OpenedLane` exposes `LaneId`, `Subject`, `TokenId`, `MaxDatagramPayload` and a never-faulting
`Completion` task. `ReceiveAsync` returns ordered payloads and `null` after peer/local close, and
throws `FabricProtocolException` or `FabricLaneClosedException` on a terminal fault. Caller
cancellation only cancels that wait. `SendAsync` validates a non-empty payload no larger than the
lane maximum, serializes senders, and rejects queued sends once a peer CLOSE is processed;
cancellation after a write starts aborts the lane. `CloseAsync` is terminal and idempotent. The
handler must not retain a lane after it returns: the listener closes and disposes it. Handler
exceptions close only that lane and are not reported to the remote peer.

Defaults: port 0, 64 concurrent accepted connections (including incomplete handshakes/OPENs), 3
second open timeout, backlog 128. Connections above the limit are closed immediately. `StopAsync`
stops accepting, cancels handler tokens, closes lanes and waits for the accept loop and every
accepted connection to finish; `DisposeAsync` is final. Stop releases the listening port.

### TS1 session-runtime seam

An integration adapter outside this assembly (the opt-in ServerHost H3 path supplies one) registers an `IFabricLaneHandler` and pump each
`OpenedLane.ReceiveAsync` result into the session-runtime observer/connection contract (for
example, the separately developed `ITs1CarrierConnection` / `ITs1CarrierObserver`).
`OpenedLane.SendAsync` maps to the adapter send operation and `Completion`/exception state maps to
one terminal closure. This project does not reference `TsubasaSharp.V1.Session` and contains no
TS1 handshake, session or datagram security logic.

This is intentionally only the transport seam. No TS1 Flow is wired here. The session-runtime
carrier contract at the time of writing accepts only TLS 1.3 verified evidence for production and
has no fabric carrier kind. A fabric lane is a locally authenticated loopback hop without TLS, so
an adapter must not claim `VerifiedTls13` evidence. Adding an honest fabric evidence/kind (or an
explicit local-trust gate) is required in session-runtime integration work before this lane can
be treated as production TS1 transport. This bridge itself supplies no client-side connection factory or TS1 runtime. ServerHost can compose it only through an explicit configured `h3` section or `ServerHostOptions.H3`; that bounded opt-in path is not production qualification.

## Tests

From the repository root:

```text
dotnet test tests/TsubasaSharp.V1.H3Bridge.Tests/TsubasaSharp.V1.H3Bridge.Tests.csproj
```

Tests use synthetic token records, ephemeral trust keys and synthetic fabric frames only.
`H3LocalTrustTests` covers key parsing, proof vectors and expiry/capacity/single-use rules.
`BearerIntrospectionServerTests` uses a real Kestrel h2c server and HttpClient over IPv4
loopback, including wrong-key, tampered-challenge, replay, one-time capability and failure-response
coverage. It also checks the signed revalidate three-field response without a capability, uniform
401 for revoked/rotated/expired/unknown tokens, and that authenticate/revalidate proof domains
are separate and consume challenges. `FabricListenerTests` uses a real `FabricListener` and loopback TcpClient peers for
handshake, missing/wrong/replayed/other-subject capability, concurrency and shutdown cases. No
external network or real credentials are used.

The separate test-only [integration host](../../tests/TsubasaSharp.V1.H3Bridge.IntegrationHost/Program.cs)
composes these real bridge components with the Auth library and prints synthetic, ephemeral
connection data on a private pipe. From `src/TsubasaSharp.V1.Edge.H3`, `./integration.sh` builds
that host and runs the Go real HTTP/3 client test tagged `integration`, exercising ordinary
proxying, unknown-Bearer rejection, signed introspection, capability redemption, datagrams and
clean closure across both languages. It also has a test that uses a private control pipe to call
the real token service's revoke, rotate and short-lived issue operations while real HTTP/3 lanes
are open, observing lane closure, denial of old admissions and successful new-token lanes. See the edge README for the exact command and environment.

## Known gaps

- This is a local-authentication fallback, not OS-protected IPC. Q-009 is not fully closed: a
  same-user local principal with the key/environment, process memory/debug access or launcher
  influence remains inside the trust boundary. Loopback hops are plaintext, and key rotation and
  secure erasure are not implemented.
- Capabilities and challenges are in-process state: no persistence, cross-process sharing or
  distributed replay cache exists. Run one bridge process per trust key and key epoch.
- This library includes no admission policy, rate limiting or metrics. The integration host is test-only and must not be deployed as a service; the explicit ServerHost H3 composition remains a bounded development slice, not production qualification.
- Open-lane revocation is detected by the Go edge polling this endpoint, not by a push message from the token service. The local endpoint always performs the current token-store check, but a closed or single validation can still have an already-admitted datagram in flight, and serialized introspection load can delay detection beyond one interval. The Go edge drops its reference to a group's retained bearer when the last lane leaves, but Go strings are immutable and are not explicitly zeroized; the .NET library contains no standalone revocation dispatcher or background poller.
- No TLS or public listener is implemented; the HTTP introspection listener is h2c on loopback.
- ServerHost supplies bounded TS1 runtime integration for this bridge through its opt-in H3 path. Broader host integration, production admission policy and production qualification remain open.
