# Lingran.Auth

**Opaque bearer authentication for ASP.NET Core endpoints, with digest-only storage and active revalidation.**

`Lingran.Auth` issues, verifies, rotates and revokes private opaque bearer tokens for an application's own authenticated endpoints. It follows RFC 6750 bearer presentation, stores only SHA-256 digests, and provides in-memory or JSON-file persistence, a Cover front-door adapter, a transport guard and an opt-in loopback admin API.

> [!IMPORTANT]
> **Current status — an in-application credential library, not an identity provider.** There is no OAuth/OIDC flow, password login, MFA, DPoP, mTLS or production IAM. The host must configure HTTPS with TLS 1.3 and disable early data; the guard is defense in depth. The admin API is a loopback-local control surface, not a remote management interface.

## At a glance

| | |
| --- | --- |
| Scheme | `Bearer`, opaque token per RFC 6750 |
| Secret | 256-bit OS random value, canonical unpadded base64url, 43 characters |
| Stored form | SHA-256 digest only, 64 hexadecimal characters in JSON |
| Lifetime | 30 days default, 90 days default maximum, 3,650-day hard ceiling |
| Rotation | Atomic: the old token is revoked and a successor is issued for the same device |
| Revocation | Per token or per device; immediate for newly verified requests |
| Built-in stores | `InMemoryBearerTokenStore`, `JsonFileBearerTokenStore` |
| Long-lived links | Post-commit invalidation notification plus bounded `GetActiveAsync` polling |
| Host adapters | ASP.NET Core authentication handler, Cover `Preprocessor` front door, loopback admin API |

## Capabilities

- **Token issuance and verification.** Cryptographically random opaque secrets, constant-shape validation and SHA-256 digest storage. Existing tokens are never parsed as structured data.
- **Rotation and revocation.** `RotateAsync` atomically replaces an active token for the same device; `RevokeAsync` and `RevokeDeviceAsync` end access for a token or every token of a device.
- **Durable state.** `JsonFileBearerTokenStore` keeps only digest records, reloads from disk on every operation, serializes writers and fails closed on corruption or unexpected file contents.
- **Continued authorization.** Built-in stores publish in-process invalidation notifications after a commit, and every store can be asked to re-check a token with `GetActiveAsync`.
- **HTTP integration.** `AddOpaqueBearerToken()` registers the default authentication scheme and claims mapping. A transport guard rejects non-TLS 1.3 requests and `Early-Data`; a front door applies the same policy to exact Cover routes.
- **Local administration.** An optional loopback-only API lists token metadata, issues, rotates and revokes tokens, and never displays a token twice.

## Quick start

```csharp
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Lingran.Auth;

var builder = WebApplication.CreateBuilder(args);

// Optional: keep token digests in a private directory instead of process memory.
builder.Services.AddSingleton<IBearerTokenStore>(_ => new JsonFileBearerTokenStore("/var/lib/example/tokens"));
builder.Services.AddSingleton(new BearerTokenServiceOptions
{
    DefaultLifetime = TimeSpan.FromDays(30),
    MaximumLifetime = TimeSpan.FromDays(90),
});
builder.Services.AddOpaqueBearerToken();
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseOpaqueBearerTokenTransportGuard(); // before authentication; rejects non-TLS 1.3 and Early-Data
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/api/session", (ClaimsPrincipal user) =>
    Results.Ok(new { deviceId = user.FindFirstValue(ClaimTypes.NameIdentifier) }))
   .RequireAuthorization();

var tokens = app.Services.GetRequiredService<BearerTokenService>();
using IssuedBearerToken issued = await tokens.IssueAsync("My phone");
string secret = issued.RevealSecret(); // show once; never log it
```

`AddOpaqueBearerToken()` registers the default `Bearer` scheme, `BearerTokenService`, `TimeProvider.System` if none is registered, and an in-memory store if no `IBearerTokenStore` is present. It preserves existing registrations: register a custom store, `BearerTokenServiceOptions` or `TimeProvider` before calling it. If the host already configures authentication, use the `AddOpaqueBearerToken(this AuthenticationBuilder, ...)` overload; it adds the scheme without changing which scheme is the default.

## Token format and lifecycle

| Item | Contract |
| --- | --- |
| Entropy | 32 random bytes from the operating-system CSPRNG (256 bits) |
| Text form | Canonical unpadded base64url, exactly 43 characters; padding, standard base64, whitespace and non-canonical trailing bits are rejected |
| Stored value | SHA-256 digest; `BearerTokenDigest` serializes as 64 lowercase hex characters |
| Expiry | Exclusive: a token is expired at and after `ExpiresAt`; all times are UTC; no clock skew is allowed |
| Device | One active token per `DeviceId`; rotation reuses the device and atomically revokes the predecessor |
| Metadata | `TokenId`, `DeviceId`, `Label`, `IssuedAt`, `ExpiresAt`, optional `RevokedAt` and `ReplacedByTokenId` |
| Defaults | 30-day default lifetime, 90-day configurable maximum; the implementation enforces a 3,650-day ceiling |

`BearerTokenService` exposes `IssueAsync(label, lifetime?)`, `AuthenticateAsync(token?)`, `GetActiveAsync(tokenId)`, `RotateAsync(tokenId, lifetime?)`, `RevokeAsync(tokenId)`, `RevokeDeviceAsync(deviceId)` and `ListAsync()`.

- `IssuedBearerToken.RevealSecret()` returns the ephemeral permission value. Call it only to deliver the token, then dispose the object; `Dispose()` zeroes its secret buffer and `ToString()` is redacted. A token is never recoverable from the store.
- `RotateAsync` issues a new token with a fresh id and digest only if the old record is active and unexpired; it leaves the old record revoked with `ReplacedByTokenId` set.
- `AuthenticateAsync` returns a `BearerTokenAuthenticationResult` with an identity or a `BearerTokenFailureReason`. Only a single syntactically valid `Authorization: Bearer <token>` header is considered; query strings, form values, cookies and other headers are ignored.
- Labels are 1–128 non-blank UTF-16 characters with no control characters. The authorization header is limited to 1,024 characters, the scheme is matched case-insensitively, one or more ASCII spaces are accepted before the token, and the token must be exactly 43 characters.

### Claims

A successful authentication produces these claims, which hosts may authorize against:

| Claim | Value |
| --- | --- |
| `ClaimTypes.NameIdentifier` | Device id |
| `ClaimTypes.Name` | Token label |
| `bearer_token_id` | Token record id |
| `bearer_device_id` | Device id |
| `bearer_device_label` | Label |

## Challenge and error behaviour

Missing, malformed, unknown, expired, revoked and rotated-away credentials receive the same empty `401` response with `WWW-Authenticate: Bearer` (plus a realm only when configured) and `Cache-Control: no-store`. There are no detailed failure reasons in the response, and no token value is logged. Unknown routes return `404`; routes that do not require authentication are unaffected.

`BearerTokenAuthenticationOptions.Realm` may add a realm to the challenge. It must be printable ASCII without quotes or backslashes and at most 128 characters. The default `PropagateStoreFailures = false` maps an unexpected store exception to that same generic challenge. Set it to `true` only on a local introspection endpoint that catches the exception and returns `503`, where distinguishing a storage outage is intentional.

Failures verifying a digest use `CryptographicOperations.FixedTimeEquals` across the whole candidate snapshot. This is a per-verification property, not a claim that the library is constant-time end to end.

## Continued authorization and revalidation

An opaque bearer token is checked against the store on every authentication; there is no negative cache. Authentication alone is a point-in-time decision. A host that keeps a long-lived resource after authentication must re-check the credential.

- `BearerTokenService.GetActiveAsync(tokenId, cancellationToken)` reloads from the store and returns a descriptor only if the record exists, is not revoked, is within its issue-to-expiry window and still names the same device. Missing, expired, revoked or rotated records return `null`; store exceptions propagate. It needs no secret and does not authenticate a new request.
- Both built-in stores implement `IBearerTokenInvalidationSource`. After a local revoke, device revoke or rotation commits, they publish a `BearerTokenInvalidation` containing the token id, device id, reason and timestamp. Notifications are synchronous and in-process, fire outside the store lock, and isolate subscriber exceptions. They are not persisted or delivered to other processes.
- Combine the notification with a bounded revalidation poll (for example every second). Polling also observes record deletion and changes committed by another process; the bound is the poll interval plus store latency.
- Store failures fail closed. A host callback that ignores cancellation can delay cleanup after invalidation.

The legacy HTTP-lane host that previously consumed both mechanisms was removed in v1. The helpers remain public for hosts that keep long-lived resources after admission; current carrier admissions (StreamCoreV1, T1/TLS-TCP and explicit HTTP/3 cover) check bearer tokens on each admission against the store. A matching invalidation should close the affected resource, never extend its authorization.

## Transport guard and TLS requirements

Call `app.UseOpaqueBearerTokenTransportGuard()` before authentication and authorization:

```csharp
app.UseOpaqueBearerTokenTransportGuard();
app.UseAuthentication();
app.UseAuthorization();
```

The guard applies to every request on that pipeline and returns an empty response before authentication when:

| Condition | Response |
| --- | --- |
| No HTTPS, or the negotiated TLS protocol is not TLS 1.3 | `403 Forbidden` |
| TLS `Early-Data` request header is present | `425 Too Early` |

Rejections are empty and carry `Cache-Control: no-store`. A TLS 1.3 handshake that accepts 0-RTT sessions can still deliver early data without the `Early-Data` header; the guard cannot detect that. **The host must disable or reject TLS/QUIC 0-RTT on every listener reaching these routes.** No supported Kestrel switch for this was identified by the library, so deployment configuration and review are required.

## Durable JSON file store

`JsonFileBearerTokenStore(stateDirectory)` persists digest records in two files: `bearer-tokens.json` (schema version 1) and `bearer-tokens.lock`. The directory is private library state and must not be served to clients or shared with other applications.

- The directory is created and tightened to the current user only: Unix mode `0700`; Windows a protected DACL for the current user, Administrators and LocalSystem. Snapshot files are tightened to owner-only access (Unix `0600`).
- Every operation takes an in-process gate and an exclusive OS file lock (`FileShare.None`, plus a byte-range lock where supported), reloads from disk, performs one atomic transition and writes a unique temporary file which is flushed with `flushToDisk: true` and renamed. There is no in-memory cache and no stale read. Directory-entry durability after rename is not fsynced.
- Corruption, unknown fields or versions, duplicate ids, duplicate digests, or more than one active token per device raise `BearerTokenStoreCorruptException` on every operation. The store never repairs or overwrites such a file.
- `JsonFileBearerTokenStoreOptions.LockTimeout` defaults to 10 seconds; failing to acquire the lock raises `TimeoutException`.
- Supported deployment: one host process, a local file system and a trusted parent directory. Network or shared file systems and multi-host writers are unsupported. Windows and Linux use `FileStream.Lock`; macOS relies on `FileShare.None` alone. Operations are serialized rather than concurrent.
- Only digests are stored. Back up the directory as sensitive state; it is not encrypted at rest by this library.

`InMemoryBearerTokenStore` is process-local, thread-safe and appropriate for single-process prototypes and tests. State disappears when the process ends.

## Cover front door

`BearerTokenFrontDoor` composes authentication into a site that has no endpoint-routing stack, such as Cover. It handles only exact registered path/method pairs:

```csharp
using Lingran.Auth;
using Lingran.Cover;

BearerTokenFrontDoor frontDoor = BearerTokenFrontDoor.Create(
    app.Services,
    routes => routes.AddGet("/api/session", sessionHandler));

var cover = new CoverServer(new CoverServerOptions
{
    // certificates, listeners and site mode...
    Preprocessor = frontDoor.HandleAsync,
});
```

For a registered route the door applies the TLS 1.3 and `Early-Data` checks, authenticates the bearer header, runs the handler and supplies uniform errors. A missing, invalid or revoked token gets the Auth challenge before any method check; an authenticated request with the wrong method gets `405` with `Allow` and `Cache-Control: no-store`; valid requests run the handler. Unregistered path/method pairs return `false` without touching the response. Route paths are limited to 1,024 characters, methods are uppercase ASCII and duplicate pairs are rejected at construction.

The front door requires the bearer scheme in the service provider (`AddOpaqueBearerToken()`); it does not challenge Cover's own site routes. It also does not replace the host's transport guard on other endpoints.

## Loopback admin API

`BearerTokenLocalAdminApi` is an opt-in administrative surface for a single operator or local tool. Generate a fresh 256-bit admin key outside the library, encode it as canonical unpadded base64url (43 characters) and create it with `BearerTokenAdminKey.FromBase64Url`:

```csharp
BearerTokenAdminKey adminKey = BearerTokenAdminKey.FromBase64Url(operatorSuppliedKey);
app.UseOpaqueBearerTokenLocalAdmin(adminKey); // mount on a separate loopback-only listener before auth/endpoints
```

Mount it only on a dedicated Kestrel listener bound to loopback, before authentication and endpoints, with no other routes. Do not expose it publicly, publish it through a reverse proxy or put the admin key in configuration that is served to clients. The library holds only a digest of the key, compares with `FixedTimeEquals`, and its `ToString()` is redacted. It never generates, persists or returns the key.

The remote address check uses the real `Connection.RemoteIpAddress` and ignores forwarding headers. A non-loopback peer gets an empty `404` for every `/v1/admin` path before the key is checked. A missing or wrong key gets a uniform empty `401` with `WWW-Authenticate: Bearer` and `Cache-Control: no-store`. Admin routes are evaluated only after that check.

| Method and path | Request | Success response |
| --- | --- | --- |
| `GET /v1/admin/tokens` | — | `200`, token descriptors only (never secrets) |
| `POST /v1/admin/tokens` | JSON `{"label":"...","lifetimeSeconds":N}` (lifetime optional) | `201`, new token shown once plus descriptor |
| `POST /v1/admin/tokens/{tokenId}/rotate` | empty, `{}`, or optional `lifetimeSeconds` | `200`, replacement token shown once |
| `DELETE /v1/admin/tokens/{tokenId}` | — | `200` `{"revoked":0\|1}` |
| `POST /v1/admin/devices/{deviceId}/revoke` | — | `200` `{"revoked":N}` |

Request bodies are limited to 4,096 bytes (`413`); non-empty bodies must be `application/json` (`415`) and strict JSON (`400 invalid_request`). Unknown tokens or devices give `404 not_found`; a concurrent state change gives `409 conflict`. Error bodies are `{"error":"<stable code>"}`, with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Unexpected store failures return `500 server_error` and log only the exception type. Route and method errors occur only after key verification. There is no rate limiting; restrict and monitor the loopback host accordingly.

## Persistence contract

Custom stores implement `IBearerTokenStore` for token records (token id, device id, label, digest, issued/expiry timestamps and revocation/replacement metadata):

| Operation | Required atomic behavior |
| --- | --- |
| `TryIssueAsync` | Insert a new token only if its id and digest are unused and the device has no other active token |
| `TryRevokeAsync` | Mark an active token revoked once; report whether this call changed state |
| `TryRevokeDeviceAsync` | Revoke all active tokens for the device and return the changed count |
| `TryRotateAsync` | Verify the old token is active and unexpired; atomically revoke it and insert a new id/digest for the same device |

The store is called on every authentication. It may optionally implement `IBearerTokenInvalidationSource` to notify the process of committed changes; hosts that use long-lived authorization should not rely on that optimization alone. `BearerTokenDigest` is serialized as 64 hex characters. A custom store must return consistent snapshots and report corruption rather than guessing.

## Security and boundaries

- The library is an opaque-token mechanism for an application origin, not a full IAM platform: no OAuth/OIDC, password or MFA flow, DPoP, mTLS, token introspection endpoint, audit log or metrics. It does not manage TLS certificates or ACME.
- There is no built-in rate limiter for the admin API or authentication endpoint, no automatic rotation scheduler, no token import/export UI and no backup automation. The host owns policy, scheduling, monitoring and retention.
- The JSON store is deliberately digest-only but is still sensitive state and not encrypted at rest. Store corruption is terminal until an operator inspects it.
- The in-memory store and invalidation events are per process. Cross-process state changes become visible through a fresh store read, bounded by the host's revalidation interval.
- The transport guard and `BearerTokenFrontDoor` reject non-TLS 1.3 and `Early-Data`, but only the listener owner can disable 0-RTT admission.

## Verification

```sh
dotnet test tests/Lingran.Auth.Tests/Lingran.Auth.Tests.csproj -c Release
```

The suite covers token format and entropy bounds, digest-only persistence, expiry boundary, rotation and revocation, atomic store concurrency, file locking and corruption, HTTP challenge and claims behaviour, invalidation notifications, the Cover front door, the loopback admin API and transport-guard status codes. Tests use loopback, synthetic records and generated keys, with no real credentials.

On the recorded Windows 10 host the operating system TLS stack lacks TLS 1.3, so a native TLS 1.3 handshake through Kestrel was not exercised there. The transport guard's protocol branch is unit-tested with a TLS handshake feature; real TLS 1.3 admission must be validated on a capable host before relying on it for a deployment.

## Related documentation

- [Lingran.Cover](../Lingran.Cover/README.md) — HTTPS listener and `Preprocessor` seam.
- [Lingran.QuicStreams](../Lingran.QuicStreams/README.md) — explicit HTTP/3 cover exit and current host composition/session helpers; the former QUIC-STREAM/1 thin carrier is removed.
- [Security model](../../docs/en/security.md) — repository-wide trust boundaries.
- [Module reference](../../docs/en/modules.md) — all modules at a glance.
