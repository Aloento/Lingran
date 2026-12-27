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
  `DeviceId`, revocation is immediate because every request reads the store and no negative-result cache exists.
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
`IBearerTokenStore` before it for durable persistence. If the host already configures authentication, register
the service and store itself and call `AddOpaqueBearerToken()` on its `AuthenticationBuilder`; that overload
does not change the default scheme.

The handler adds claims: `ClaimTypes.NameIdentifier` (device id), `ClaimTypes.Name` (label),
`bearer_token_id`, `bearer_device_id` and `bearer_device_label`. `BearerTokenAuthenticationOptions.Realm`
optionally adds `realm="..."` to the challenge (printable ASCII, no quotes or backslashes, at most 128 characters).

## Transport requirements (host responsibility)

This library provides authentication only, not transport security. The host MUST terminate TLS 1.3 on every
listener that serves authenticated routes, and MUST disable or reject TLS 1.3 / QUIC 0-RTT early data for
token-bearing requests, session establishment, and configuration or credential changes. The handler cannot
detect or disable early data in Kestrel or an alternative HTTP/3 stack. If the selected stack cannot disable
or reject 0-RTT, it MUST NOT carry these routes. Bearer tokens are replayable by anyone who steals them; this
basic mode is not a proof of possession. mTLS or DPoP, if required, belong in separate standard layers.

## Persistence contract

`IBearerTokenStore` is the persistence boundary. Records contain only `TokenId`, `DeviceId`, `Label`,
`BearerTokenDigest`, timestamps and revocation metadata. Implementations must store only those records, must be
safe for concurrent callers, and must make `TryIssueAsync`, `TryRevokeAsync`, `TryRevokeDeviceAsync` and
`TryRotateAsync` atomic (for example a transaction or a lock); a durable store must persist before returning
success. `TryRotateAsync` must verify that the current token is active, not expired at the rotation instant,
belongs to the same device as the replacement, and that the replacement has a new token id and an unused digest.
`InMemoryBearerTokenStore` is thread-safe but process-local and not durable; it is intended for tests and
single-process prototypes. `BearerTokenDigest` has a JSON converter and serializes as 64 hexadecimal characters.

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
token import/export UI, and no production durable store are included. A durable store, server-secret storage and
host-level 0-RTT configuration remain integration work. Bearer credentials are intentionally not encrypted at
rest beyond the standard SHA-256 digest required by the design.

## Tests

From the repository root:

```text
dotnet test tests/TsubasaSharp.V1.Auth.Tests/TsubasaSharp.V1.Auth.Tests.csproj
```

The suite covers token format and randomness smoke checks, digest-only records, expiry boundaries, rotation,
revocation, concurrent issue/rotate/revoke, in-memory and JSON round-trip persistence contracts, corrupt-record
fail-closed behavior, and end-to-end Kestrel requests over loopback with real HTTP 401/200/403 responses.
