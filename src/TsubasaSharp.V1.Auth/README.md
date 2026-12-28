# TsubasaSharp.V1.Auth

Independent v1 authentication library for ASP.NET Core / Kestrel. It implements opaque HTTP Bearer credentials
(RFC 6750) and their lifecycle: issuance, expiry, rotation, per-token and per-device revocation. It does not
reference the legacy protocol or transport projects and defines no wire protocol of its own.

## Security properties

- **256-bit secrets from the OS CSPRNG**: `RandomNumberGenerator.GetBytes(32)`, encoded as 43 canonical
  unpadded Base64url characters (RFC 4648 section 5). Only this exact shape is accepted; padding, standard
  Base64 characters, whitespace and non-canonical trailing bits are rejected.
- **Digest-only storage**: the persistent record (`BearerTokenRecord`) contains the SHA-256 digest of the
  encoded token, never the token. `IssuedBearerToken.RevealSecret()` returns the plaintext once at issuance;
  `ToString()` redacts it and `Dispose()` zeroes the in-memory byte buffer.
- **Lifecycle**: expiry is exclusive (invalid at and after `ExpiresAt`, UTC instants, no clock skew), one
  active token per device, rotation atomically revokes the old token and issues a successor with the same
  `DeviceId`, revocation is immediate for new requests because every request reads the store and no negative-result cache exists.
- **Post-commit invalidation notifications**: `InMemoryBearerTokenStore` and `JsonFileBearerTokenStore`
  implement the optional `IBearerTokenInvalidationSource`. After a successful revocation, device revocation or
  rotation commits, they synchronously publish a `BearerTokenInvalidation` containing only the token id, device
  id, reason and recorded timestamp — no token secret or digest. Publication happens outside the store lock or
  file lease; failed or no-op mutations publish nothing. A subscriber runs on the mutating caller's thread and
  must return promptly without throwing or blocking. Subscriber exceptions are isolated: they cannot change the
  successful store result or prevent other subscribers from being called. Notifications are in-process only and
  are not a durable queue or a cross-process signal.
- **Constant-time digest comparison**: authentication hashes the presented token, scans the whole store
  snapshot without an early exit and compares digests with `CryptographicOperations.FixedTimeEquals`.
  Overall request timing still depends on the store implementation and snapshot size; the library does not
  claim globally constant-time execution or ship a timing benchmark.
- **Uniform remote failures**: missing, malformed, unknown, expired, revoked and rotated credentials all
  produce the same empty `401` with `WWW-Authenticate: Bearer` (plus an optional configured realm) and
  `Cache-Control: no-store`. Failure reasons exist only in-process for administration. Unknown routes remain
  404 and anonymous routes remain reachable without credentials.
- **Narrow input surface**: only a single `Authorization: Bearer` header with a strict token is accepted;
  query-string, form, cookie and other-header tokens are ignored. Header arguments are bounded, labels are
  1-128 non-control characters, and lifetimes are bounded by configuration.
- **No token logging**: the library writes no logs containing credentials, headers, digests or failure reasons;
  challenge bodies and headers never echo credentials or failure details.
- **Store failures fail closed**: if the token store throws while authenticating, the handler logs only the
  exception type at Error level and returns the same generic 401 as any invalid credential. Exception messages,
  tokens, digests and failure reasons are not logged or returned. Request cancellation is rethrown.

## Host integration

```csharp
using System.Security.Claims;
using TsubasaSharp.V1.Auth;

var builder = WebApplication.CreateBuilder(args);
// Register a durable IBearerTokenStore here before the extension in production.
builder.Services.AddOpaqueBearerToken(); // in-memory store + BearerTokenService + "Bearer" scheme
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/api/device", (ClaimsPrincipal user) => Results.Ok(new { name = user.Identity?.Name }))
    .RequireAuthorization();

var tokens = app.Services.GetRequiredService<BearerTokenService>();
using IssuedBearerToken issued = await tokens.IssueAsync("My phone");
string secret = issued.RevealSecret(); // deliver to the client once; never persist or log this value
```

`AddOpaqueBearerToken()` registers the default `InMemoryBearerTokenStore`, a `TimeProvider` (if absent), a
`BearerTokenService`, and the `Bearer` authentication scheme as the default scheme. Existing registrations for
the store, `TimeProvider`, `BearerTokenService` or `BearerTokenServiceOptions` are preserved. Register a custom
`BearerTokenServiceOptions` singleton before calling it to change lifetime defaults; register a custom
`IBearerTokenStore` (such as `JsonFileBearerTokenStore`, below) before it for durable persistence. If the host
already configures authentication, register the service and store itself and call `AddOpaqueBearerToken()` on
its `AuthenticationBuilder`; that overload does not change the default scheme.

The handler adds claims: `ClaimTypes.NameIdentifier` (device id), `ClaimTypes.Name` (label),
`bearer_token_id`, `bearer_device_id` and `bearer_device_label`. `BearerTokenAuthenticationOptions.Realm`
optionally adds `realm="..."` to the challenge (printable ASCII, no quotes or backslashes, at most 128 characters).
For an already-authenticated credential, `BearerTokenService.GetActiveAsync(Guid tokenId, CancellationToken)`
re-reads the current store snapshot and returns a `BearerTokenDescriptor` only while the record exists, is
structurally valid, is neither revoked nor rotated, and the configured clock is within its issue-to-expiry window.
A missing, empty-id, revoked, expired or future-issued record returns `null`; store failures propagate, so a caller
enforcing a credential lease must fail closed. This lookup needs no token secret and does not authenticate a new
request. The bundled stores' invalidation event can wake an active owner immediately; combine it with a bounded
`GetActiveAsync` interval to cover custom stores, deletion, clock expiry, and changes committed by another process
or store instance. The .NET HTTP/2 lane does this automatically (see `TsubasaSharp.V1.HttpLane`); this library
ships no background scheduler or cross-process notification transport.

Register the transport guard in front of a pipeline dedicated to authenticated routes:

```csharp
app.UseOpaqueBearerTokenTransportGuard(); // empty 403 unless HTTPS + TLS 1.3; empty 425 on Early-Data
app.UseAuthentication();
app.UseAuthorization();
```

The guard is an application-layer check, not a TLS or QUIC configuration switch. See the transport section
below before relying on it. Its checks run before authentication and apply to every request that reaches it.

## Durable single-host store

`JsonFileBearerTokenStore` is the bundled durable `IBearerTokenStore` for one host using a local filesystem.
Give it a dedicated directory that is not served to clients and that you back up with the host's credential data:

```csharp
using TsubasaSharp.V1.Auth;

string storeDirectory = Path.Combine(builder.Environment.ContentRootPath, "data", "bearer-tokens");
builder.Services.AddSingleton<IBearerTokenStore>(_ => new JsonFileBearerTokenStore(storeDirectory));
builder.Services.AddOpaqueBearerToken();
```

The directory is created if missing and tightened to owner-only access (mode 0700 on Unix; on Windows a
protected ACL for the current user, built-in Administrators and LocalSystem). An existing snapshot is tightened
to 0600 or an equivalent protected ACL at construction. Do not share the directory with unrelated files or put
it under a client-served static path.

- Files: `bearer-tokens.json` (schema version 1, digest-only records) and `bearer-tokens.lock` (empty lock file).
  The snapshot is created on the first successful mutation.
- Every operation takes an in-process gate and an exclusive OS file lock (`FileShare.None` plus a byte-range lock
  where supported), then reloads the snapshot from disk. Committed changes made by other store instances or
  processes on the same host are therefore visible immediately; there is no in-memory cache.
- Mutations validate the snapshot, write a uniquely named temporary file in the same directory, flush it to disk
  with `Flush(flushToDisk: true)`, then rename it over `bearer-tokens.json`. A failure before the rename leaves
  the previous snapshot intact and deletes the temporary file. Directory-entry durability is not separately
  fsynced; filesystem, storage-device and backup guarantees remain the host's responsibility.
- Malformed JSON, unknown fields, unsupported schema versions, duplicate token ids or digests, multiple active
  tokens for one device and other invariant violations throw `BearerTokenStoreCorruptException` on every
  operation. The store never clears, repairs or overwrites a corrupt snapshot. Treat this as an operational
  failure: alert, then restore a known-good backup or repair the file explicitly. Never fall back to an empty
  store.
- `JsonFileBearerTokenStoreOptions.LockTimeout` (default 10 seconds) bounds waiting for the exclusive lock.
  Timeout throws `TimeoutException` without changing the snapshot.
- Scope limits: one host, local filesystem, trusted parent directory. Multi-host active/active access, shared or
  network filesystems and cross-platform file locking are not supported. Windows and Linux take `FileStream.Lock`
  in addition to `FileShare.None`; macOS skips `FileStream.Lock` (unsupported there) and relies on the advisory
  `FileShare.None` lock. This store is not a database: throughput is bounded by serialized file I/O and a full
  snapshot rewrite per mutation.
- The snapshot contains token digests and device metadata, never plaintext tokens. Protect backups accordingly.
  Permissions and ACLs do not protect against an attacker who already runs as the host user or an administrator.

## Cover preprocessor front door

`BearerTokenFrontDoor` adapts the standard ASP.NET Core `Bearer` scheme to host dispatch loops that do not use
endpoint routing, including the Cover server's `CoverRequestPreprocessor` hook (`CoverServerOptions.Preprocessor`).
It owns only the exact paths and methods registered in its immutable route table. Unregistered paths return
`false` without changing the response, so Cover and other anonymous routes are unaffected.

```csharp
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Cover;

BearerTokenFrontDoor frontDoor = BearerTokenFrontDoor.Create(app.Services, routes =>
{
    routes.AddGet("/api/session", static context =>
        context.Response.WriteAsync("protected"));
});

CoverServerOptions coverOptions = new() { Preprocessor = frontDoor.HandleAsync };
```

For a registered exact path, `HandleAsync` first applies the transport policy (TLS 1.3 without `Early-Data`),
then authenticates the single bearer header and invokes the route handler. Every credential failure produces
the same empty 401 challenge; authentication happens before the method check, so unauthenticated probes cannot
distinguish methods. An authenticated request with an unregistered method receives an empty, no-store 405 with
`Allow`. Paths are capped at 1024 characters, methods must be uppercase ASCII tokens, and duplicate
path-and-method entries are rejected at construction. The front door can be used directly as a middleware
dispatcher or assigned to `CoverServerOptions.Preprocessor`; it requires the bearer authentication scheme in DI.
The front-door transport checks do not cover paths handled by the host's own Cover logic; apply the host's
transport policy to any other sensitive routes.

## Local administration API

`BearerTokenLocalAdminApi` (middleware helper: `UseOpaqueBearerTokenLocalAdmin`) is an optional management
surface for issuing, listing, rotating, revoking and device-revoking tokens. It uses an administrative key that
is independent of every data-plane bearer token. Supply a canonical 43-character Base64url key representing
256 random bits (`BearerTokenAdminKey.FromBase64Url`), generated once with a CSPRNG and held by the host at
runtime from an OS secret store or protected environment; the library never generates, persists or returns
the key. Never commit it, reuse a data-plane token as it, or expose it to clients. The key is kept as a digest
and checked with `CryptographicOperations.FixedTimeEquals`; its string form is redacted.

Place the middleware on a separate listener bound to loopback only, before authentication and endpoints, and
never on the public Cover/data listener or behind a reverse proxy:

```csharp
app.UseOpaqueBearerTokenLocalAdmin(adminKey); // adminKey comes from protected host configuration
```

Only the real TCP peer address (`Connection.RemoteIpAddress`) is considered; forwarded headers are ignored.
Non-loopback callers receive an empty 404 before key verification for every path under `/v1/admin`. Every
missing, malformed or wrong administrative key receives an identical empty, no-store 401 with
`WWW-Authenticate: Bearer`. A local reverse proxy could make remote callers appear loopback, so do not put
this API behind one. Routes:

| Method and path | Purpose |
| --- | --- |
| `GET /v1/admin/tokens` | List token metadata; never returns digests or secrets. |
| `POST /v1/admin/tokens` | Issue from `{"label":"...","lifetimeSeconds":N}`; `lifetimeSeconds` is optional. Returns 201 with `token` (shown once) and `descriptor`. |
| `POST /v1/admin/tokens/{tokenId}/rotate` | Rotate with an empty body, `{}` or `{"lifetimeSeconds":N}`. Returns 200 with the new `token` and `descriptor`. |
| `DELETE /v1/admin/tokens/{tokenId}` | Revoke one token; returns `{"revoked":0}` or `{"revoked":1}`. |
| `POST /v1/admin/devices/{deviceId}/revoke` | Revoke every unrevoked token for the device; returns `{"revoked":N}`. |

Request bodies are limited to 4096 bytes (413 if larger, including unknown-length bodies) and non-empty bodies
must be `application/json` (415 otherwise). JSON is strict: duplicate properties, unknown properties, trailing
commas, comments, excessive depth or wrong value types are rejected with 400 `invalid_request`. Rotation of an
unknown, expired, revoked or already-rotated token returns 404 `not_found`; losing a concurrent rotation race
returns 409 `conflict`. Errors use the body `{"error":"code"}`. All admin responses carry `Cache-Control: no-store`;
JSON responses also carry `X-Content-Type-Options: nosniff`. Route and method errors are returned only after
successful key verification. An unexpected store failure returns 500 `server_error` and logs only the exception
type, never the exception message, administrative key or token. The returned `token` in issue/rotate responses
is the only time the secret is available; the API never logs it. There is no built-in rate limiting; the loopback
boundary and independent key are the protection for this local administration surface.

## Transport requirements (host responsibility)

This library provides authentication only, not transport security. The host MUST terminate TLS 1.3 on every
listener that serves authenticated routes, and MUST disable or reject TLS 1.3 / QUIC 0-RTT early data for
token-bearing requests, session establishment, and configuration or credential changes. Bearer tokens are
replayable by anyone who steals them; this basic mode is not a proof of possession. mTLS or DPoP, if required,
belong in separate standard layers.

For Kestrel over TLS, configure the HTTPS listener to allow only TLS 1.3, for example by setting
`HttpsConnectionAdapterOptions.SslProtocols = SslProtocols.Tls13` in the listener's `UseHttps` callback.
`UseOpaqueBearerTokenTransportGuard()` and the front door additionally reject any request carrying the
`Early-Data` header with an empty 425 and require the negotiated `ITlsHandshakeFeature.Protocol` to be TLS 1.3
(otherwise an empty 403), before authentication or route work. This application-layer guard is defense in
depth: it cannot detect or disable 0-RTT that a server stack has accepted without sending an `Early-Data`
indication, and it does not change Kestrel or QUIC configuration. No supported public switch for disabling
0-RTT was identified in the inspected .NET 11 Kestrel/QUIC option types. The host and QUIC stack owner must
verify that 0-RTT is disabled for HTTP/3 and for any other transport used by these routes, using a stack that
provides such control; if it cannot, those routes MUST NOT be served over that transport. HTTP/3 and QUIC
behavior are not verified by this library's tests.

## Persistence contract

`IBearerTokenStore` is the persistence boundary. Records contain only `TokenId`, `DeviceId`, `Label`,
`BearerTokenDigest`, timestamps and revocation metadata. Implementations must store only those records, must be
safe for concurrent callers, and must make `TryIssueAsync`, `TryRevokeAsync`, `TryRevokeDeviceAsync` and
`TryRotateAsync` atomic (for example a transaction or a lock); a durable store must persist before returning
success. `TryRotateAsync` must verify that the current token is active, not expired at the rotation instant,
belongs to the same device as the replacement, and that the replacement has a new token id and an unused digest.
`InMemoryBearerTokenStore` is thread-safe but process-local and not durable; it is intended for tests and
single-process prototypes. `JsonFileBearerTokenStore` is the bundled durable single-host implementation
described above. `IBearerTokenInvalidationSource` is an optional fast-path notification interface, not part of
the required store contract: a custom store need not implement it and can still be queried through
`GetActiveAsync` on a bounded interval. The bundled event cannot observe another process or independent store
instance writing the JSON file. `BearerTokenDigest` has a JSON converter and serializes as 64 hexadecimal characters.

## Defaults and limits

- Default lifetime: 30 days. Maximum lifetime: 90 days by default; both are configurable, with a hard ceiling
  of 3650 days. Token ids are GUIDs; a rotation issues a new token id and keeps the device id.
- Labels: 1-128 UTF-16 characters, not blank, no control characters.
- Authorization header: at most 1024 characters, scheme `Bearer` compared case-insensitively, one or more
  ASCII spaces before the token, token exactly 43 Base64url characters. HTTP parsers trim optional whitespace
  around header values before the handler sees them.
- No clock skew is allowed. Clock and store consistency errors fail closed.

## Non-goals and current gaps

No TLS/ACME/certificate handling, no rate limiter, no audit log or metrics, no OAuth 2.0/OIDC/DPoP/mTLS, no
token import/export UI, no multi-host or network-filesystem store, and no automatic backup or rotation
scheduling are included. Server-secret storage, listener configuration and host-level 0-RTT configuration
remain integration work. The local admin API is optional and has no rate limiter; it must remain loopback-only
and independently keyed. Transport guard behavior is verified with an application-layer TLS 1.3 feature double
and with real TLS 1.2 rejection; a native TLS 1.3 handshake could not be exercised on the Windows 10 test host
that lacks Schannel TLS 1.3 support. Bearer credentials are intentionally not encrypted at rest beyond the
standard SHA-256 digest required by the design.

## Tests

From the repository root:

```text
dotnet test tests/TsubasaSharp.V1.Auth.Tests/TsubasaSharp.V1.Auth.Tests.csproj
```

The suite covers token format and randomness smoke checks, digest-only records, expiry boundaries, rotation,
revocation, concurrent issue/rotate/revoke, in-memory and JSON round-trip persistence contracts, and end-to-end
Kestrel requests over loopback with real HTTP 401/200/403 responses. Invalidation coverage includes committed
revoke, device-revoke and rotate event identities/reasons/timestamps, no event for a failed/no-op mutation,
isolated faulty subscribers, publication after the JSON file lease is released and visibility to an independent
store instance, and `GetActiveAsync` returning only currently active records. For `JsonFileBearerTokenStore` it also
covers restart and cross-instance visibility, concurrent issue/rotate/revoke across store instances, lock
timeout, corrupt and invariant-violating snapshots failing closed, injected and real commit failures preserving
the previous snapshot, and owner-only directory and file permissions. Store tests use isolated directories under
the system temporary directory and remove them on cleanup.

Additional v2 coverage includes fail-closed store errors with type-only logging, transport-guard rejections
(real TLS 1.2 rejection, synthetic TLS 1.3 feature acceptance, `Early-Data` 425), the Cover
`CoverRequestPreprocessor` contract and front-door routing/method/concurrency behavior, and the local admin
API's independent key, loopback enforcement, uniform 401 challenges, lifecycle, strict bounded JSON, store
failure handling, log redaction and concurrent atomic issuance/rotation/revocation.
