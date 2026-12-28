# TsubasaSharp.Acme

**ACME v2 certificate operations for a host that keeps control of listeners, domains and installation.**

`TsubasaSharp.Acme` is an isolated implementation of ACME v2 (RFC 8555) certificate operations: account and order handling, HTTP-01 / DNS-01 / TLS-ALPN-01 challenge models, manual TXT resume across processes, automatic DNS-01 provisioning, durable state, a resumable order workflow and a renewal runner. The core library has no web-server dependency. The optional `TsubasaSharp.Acme.Hosting` project adds ASP.NET Core adapters for challenge listeners and hot certificate selection.

> [!IMPORTANT]
> **Current status — experimental, explicit integration only.** Issuance is never automatic. No public CA, live DNS provider, public domain or production certificate has been verified. Tests use an in-memory mock CA, a fake Cloudflare HTTP handler and, when opt-in variables are set, throwaway Pebble v2.10.3 and challtestsrv processes on loopback. Do not point this library at a real CA, domain or DNS zone without explicit operator approval and a staging test.

## At a glance

| | |
| --- | --- |
| Role | ACME v2 client, challenge solvers, durable order and renewal workflow |
| Key type | ES256 (P-256), generated locally |
| Challenges | HTTP-01, DNS-01, TLS-ALPN-01 |
| Activation | Explicit host configuration and lifecycle APIs only |
| Result | Certificate bundles validated and installed through host callbacks |
| Host integration | `TsubasaSharp.ServerHost` opt-in ACME features or a custom host |

## Capabilities

- **ACME client.** `AcmeClient` covers the directory, account, order, authorization, challenge, finalize and certificate-download steps of RFC 8555, using ES256 JWS requests, a per-client nonce gate and `badNonce` recovery.
- **Challenge models and solvers.** HTTP-01 and TLS-ALPN-01 artifacts, a manual DNS-01 solver that survives process restart, and an automatic DNS-01 provider solver with explicit TXT cleanup.
- **Durable state.** File-backed account-key, pending-order, certificate and renewal-state stores with owner-only permissions, atomic writes and fail-closed parsing.
- **Resumable workflow.** `AcmePersistentOrderRunner` keeps at most one in-flight order, supports operator-confirmed DNS-01 resume and preserves the previous certificate when a step fails.
- **Renewal.** `AcmePersistentRenewalRunner` combines renewal windows, retry backoff, optional durable state and an optional local file lease. The host owns the loop and alerting.
- **Domain ownership.** `AcmeDomainOwnershipRegistry` provides process-local, all-or-nothing claims so two managers cannot be wired to overlapping names.
- **Hosting adapters.** Optional Kestrel HTTP-01 and TLS-ALPN-01 responders, SNI certificate selection and a bounded hot-reloading HTTPS endpoint.

## How it works

```mermaid
flowchart TD
    H["Host configuration and lifecycle"] --> W["Order workflow and renewal runner"]
    W --> C["AcmeClient: RFC 8555 with ES256 JWS"]
    C --> S["Challenge solver"]
    S --> A["HTTP-01, TLS-ALPN-01, or DNS-01 TXT record"]
    C --> V["Certificate chain validation with trusted roots"]
    V --> I["ITlsCertificateInstaller"]
    I --> O["TlsCertificateHolder and Cover certificate source"]
```

A host chooses every input: the CA directory URL, account registration, allowed challenge types, listeners, domain ownership, state directory and install callback. `AcmeCertificateManager.ObtainAsync(domains, allowedChallengeTypes)` runs a one-shot in-memory flow for callers that do not need persisted state. For process restarts and manual TXT records, use `AcmePersistentOrderRunner`.

`TsubasaSharp.ServerHost` can compose this library behind explicit ACME settings and lifecycle APIs. `TsubasaSharp.Cover` consumes the resulting certificate source; it does not run ACME itself.

## Build and test

```sh
dotnet test tests/TsubasaSharp.Acme.Tests/TsubasaSharp.Acme.Tests.csproj -c Release
```

Without the opt-in variables, the Pebble tests are skipped and all other tests run offline against the mock CA and fake handlers. The opt-in tests need separately downloaded Windows Pebble v2.10.3 binaries under an ignored `tmp` directory:

```sh
export TSUBASA_PEBBLE_EXE=/path/to/pebble.exe
export TSUBASA_CHALLTESTSRV_EXE=/path/to/pebble-challtestsrv.exe
dotnet test tests/TsubasaSharp.Acme.Tests/TsubasaSharp.Acme.Tests.csproj -c Release
```

These tests start `pebble-challtestsrv` and `pebble` as child processes on loopback ephemeral ports, generate a throwaway TLS certificate for Pebble's HTTPS endpoint and pin that throwaway root in-process only. All child processes and their runtime directory are removed on disposal. They never contact a public CA or resolver.

## ACME client and account

`AcmeClient` is constructed from `AcmeClientOptions`: `DirectoryUrl`, `AccountKey`, `Transport` (for example `HttpClientAcmeTransport` around an `HttpClient`) plus optional `Waiter`, `TimeProvider`, `Logger`, `Retry`, `Polling`, `JitterSource`, `RequestTimeout`, `UserAgent` and `MaxBadNonceRetries`.

- `GetDirectoryAsync` reads and caches the directory. Requests are JWS (ES256); a `badNonce` problem is retried with the fresh `Replay-Nonce` supplied by the CA.
- `CreateAccountAsync(AcmeAccountRegistration)` sends the terms-of-service flag. `ContactEmail` is optional and `TermsOfServiceAgreed` defaults to `false`; set it only after the user explicitly agrees. Existing accounts return the same account URL.
- `NewOrderAsync`, `GetOrderAsync`, `GetAuthorizationAsync`, `TriggerChallengeAsync`, `FinalizeAsync`, `DownloadCertificateAsync`, `PollAuthorizationAsync` and `PollOrderAsync` expose the RFC 8555 steps. Polling honours `Retry-After`, then the configured polling options and backoff.
- HTTP 429/503 and ACME `rateLimited` / `serverInternal` problems can be retried according to `AcmeRetryOptions` (`MaxRetryAfterRetries`, `BaseDelay`, `MaxDelay`, `JitterFraction`). `Retry-After` is a lower bound; exponential backoff is jittered and clamped to `MaxDelay`.
- Protocol errors surface as `AcmeProtocolException` with the parsed ACME `Problem` and optional `RetryAfter`. `IAcmeTransport` and `IAcmeWaiter` are replaceable for isolated tests or custom HTTP stacks.

## Challenges

| Challenge | Wildcards | What the project provides |
| --- | --- | --- |
| HTTP-01 | No | `Http01ChallengeResponse`, `AcmeChallengeRegistry`, `Http01RegistryChallengeSolver`, read-only `IHttp01ChallengeSource`, and the optional `AcmeHttp01Server` |
| DNS-01 | Yes | `Dns01ChallengeRecord`, `ManualDns01ChallengeSolver`, `Dns01ProviderChallengeSolver` with `IDns01Provider`, and the Cloudflare adapter |
| TLS-ALPN-01 | No | `AcmeTlsAlpn01` validation-certificate generation, `AcmeChallengeRegistry`, `TlsAlpn01RegistryChallengeSolver`, read-only `ITlsAlpn01CertificateSource`, and the optional `AcmeTlsAlpn01Server` |

Wildcard names require DNS-01. Other challenge types are rejected for wildcards before any CA call.

### HTTP-01

`AcmeChallengeRegistry` is a thread-safe, expiring, in-memory store of currently provisioned challenge artifacts. Entries are removed when the provisioning handle is disposed or when they expire (authorization expiry, capped by the registry entry lifetime, default one hour). It performs no networking.

```csharp
AcmeChallengeRegistry challenges = new();
IAcmeChallengeSolver[] solvers = [new Http01RegistryChallengeSolver(challenges)];

// In the host HTTP pipeline, before authentication and fallback routes:
app.Use(async (context, next) =>
{
    if (challenges.TryGetResponse(
            context.Request.Method,
            context.Request.Path.Value ?? string.Empty,
            out Http01ChallengeResponse? response))
    {
        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = response.ContentType;
        context.Response.Headers.CacheControl = "no-store";
        await context.Response.WriteAsync(response.Body, context.RequestAborted);
        return;
    }

    await next(context);
});
```

`AcmeHttp01Server(registry, listenAddress = loopback)` in the Hosting project implements the same read-only response path: `StartAsync()` binds Kestrel on the supplied IP and ephemeral port and `Endpoints` reports it. Only `GET`/`HEAD` requests for the exact active path `/.well-known/acme-challenge/{token}` receive the key authorization (`200`, `text/plain`, no-store). Other paths return `404`; other methods return `405` with `Allow: GET, HEAD`; nothing is logged. The server does not configure firewalls, port 80 or a reverse proxy. Making it reachable on the validation port is the operator's deployment decision.

### TLS-ALPN-01

`ITlsAlpn01CertificateSource.TryGetValidationCertificate(serverName, out certificate)` returns a registry-owned, borrowed validation certificate for the normalized SNI name. The caller must not dispose it.

`AcmeTlsAlpn01Server(registry, listenAddress = loopback)` is a standalone minimal responder using `TcpListener` and `SslStream`. It listens on the supplied IP and an ephemeral TCP port, negotiates only ALPN `acme-tls/1`, selects the short-lived validation certificate by SNI, closes after the handshake and serves no application data. The certificate uses the critical `1.3.6.1.5.5.7.1.31` OID and the SHA-256 key authorization. An unknown SNI or a client that does not offer `acme-tls/1` fails the handshake; a normal HTTPS listener that negotiates only `http/1.1` / `h2` does not satisfy TLS-ALPN-01. The responder does not bind port 443 or configure forwarding.

`AcmeTlsAlpn01ServerOptions` bounds the listener: 32 concurrent in-progress handshakes by default (`MaxConcurrentHandshakes`), 4 from one source address (`MaxConnectionsPerSource`) and a 10-second handshake deadline (`HandshakeTimeout`). The global limit is the hard resource bound; the per-source quota is a fairness guard, not an authentication boundary. A transient accept `SocketException` retries with backoff from 50 ms doubling to 2 s; other unexpected accept failures fault the run and allow restart. `Metrics` exposes coarse counters only, with no SNI, certificate or peer identity. There is no load benchmark or public-port exposure test.

### Manual DNS-01 (operator-confirmed, across processes)

Use `ManualDns01ChallengeSolver(IManualDnsPrompt)` with `AcmePersistentOrderRunner` and `allowedChallengeTypes: [AcmeChallengeType.Dns01]`:

1. `BeginAsync(domains, allowed)` stores the pending order, its certificate private key and one TXT plan per authorization. It returns `AcmeOrderWorkflowStatus.AwaitingManualDns` with `ManualDnsRequests` and contacts no validation service.
2. The operator publishes every requested TXT record (`RecordName`, `RecordValue`). Apex and wildcard authorizations share a record name with different values, so publish all returned records.
3. From the same or a new process, build the workflow over the same state directory and call `ResumeAsync()`. It triggers validation, polls authorizations, finalizes, validates the chain, saves the certificate and calls the installer. When an authorization validates, or a pending order is discarded, the prompt receives `TxtRecordCanBeRemovedAsync` for each plan. The library never edits DNS for manual plans; the operator removes the records.
4. On TXT validation failure the workflow returns retryable `challenge_failed`, notifies cleanup, discards the pending order and leaves the previous certificate active. Start a new order once the records are corrected.

`DiscardPendingOrderAsync()` notifies cleanup and removes the pending order without touching the installed certificate. A prompt used only for later resume should record cleanup notifications instead of blocking for input.

### Automatic DNS-01 and Cloudflare

`Dns01ProviderChallengeSolver(provider, Dns01PropagationOptions, logger, waiter)` finds the zone, creates the TXT record, polls `GetTxtRecordsAsync` for the exact record name and value (TTL defaults to 60 s; polling defaults to 24 attempts every 5 s) and always calls `DeleteTxtRecordAsync` when the provisioning scope is disposed. Cleanup failures are logged and never mask the original error. `WaitForRecord = false` skips visibility polling for providers that make records visible immediately.

`IDns01Provider` has four operations — `FindZoneAsync`, `CreateTxtRecordAsync`, `GetTxtRecordsAsync`, `DeleteTxtRecordAsync` — and is replaceable. Provider failures are classified: `DnsProviderConfigurationException` becomes non-retryable `challenge_provisioning_not_configured`; `DnsProviderException.Retryable` is preserved in `challenge_provisioning_failed`.

```csharp
using HttpClient http = new();
ICloudflareCredentialProvider credentials = new EnvironmentCloudflareCredentialProvider(); // TSUBASA_CLOUDFLARE_API_TOKEN
CloudflareDns01Provider provider = new(http, credentials);
IAcmeChallengeSolver dns = new Dns01ProviderChallengeSolver(
    provider,
    new Dns01PropagationOptions { PollInterval = TimeSpan.FromSeconds(5), MaxPolls = 24, RecordTtl = TimeSpan.FromSeconds(60) },
    logger);
```

The Cloudflare adapter uses `CloudflareDns01ProviderOptions`: default API base `https://api.cloudflare.com/client/v4/`, 15-second per-request timeout, 2 retries for 429/503/timeouts/transport failures with `Retry-After`, 1 s base / 30 s maximum jittered delay, page size 50, at most 50 pages, and bounded diagnostics of 4 entries × 200 characters. It matches the longest zone suffix, creates quoted TXT content, lists records with pagination and exact case-insensitive name matching, and treats a missing record (404 or API code 81044) as already deleted. Unrelated zones, oversized result sets and malformed responses are errors, never silent truncation. Tokens are read per call and never logged.

> [!WARNING]
> The Cloudflare adapter has only been exercised against fake `HttpMessageHandler` instances, including one that mirrors synthetic TXT records into local `challtestsrv` for a Pebble-validated apex and wildcard order. It has not been checked against the live Cloudflare API. Do not use it on real zones without operator approval and a staging test.

## State directory

`FileAccountKeyStore(stateDirectory)`, `FilePendingOrderStore(stateDirectory)` and `FileCertificateStore(stateDirectory)` share one directory:

| File | Contents | Writer |
| --- | --- | --- |
| `account-key.json` | ES256 account private key (PKCS#8 base64), algorithm and public JWK thumbprint | `FileAccountKeyStore.GetOrCreateAsync` |
| `pending-order.json` | The single in-flight order: URLs, account-key thumbprint, domains, allowed challenges, pending certificate key, manual TXT plans, timestamps and status | `AcmePersistentOrderRunner` |
| `certificate.json` | Last installed chain (PEM), private key (PKCS#8 base64), SANs, validity, order id and issue time | `AcmePersistentOrderRunner` after validation and before install |
| `renewal-state.json` | Versioned renewal metadata: domain set, failure count, next attempt, last attempt/success/failure, outcome and sanitized error stage/code | `FileRenewalStateStore.SaveAsync` |
| `account-key.lock` | Short-lived exclusive lock while generating the account key | `FileAccountKeyStore` |
| `renewal.lock` | Persistent empty advisory lock held for one renewal pass | `FileRenewalLeaseProvider` |
| `.<name>.<guid>.tmp` | Write staging file, renamed over the target and removed on failure | file stores |

- **Permissions.** The directory must be private to the current user. On Windows its DACL must be protected and grant access only to the current user (inherited or wider ACEs are rejected with `AcmeStateSecurityException`); on Unix the directory must be `0700` and new files are `0600`. `AcmeSecureFile.EnsurePrivateDirectory` creates new directories that way and rejects insecure existing ones. Windows ACL behavior is what the test environment verifies; Unix behavior exists but was not the tested platform.
- **Atomic writes.** Each update is written to a fresh temporary file in the same directory, flushed to disk, then renamed. Failure leaves the previous target intact. A corrupt, unsupported-version or insecure existing file raises `AcmeStateException` / `AcmeStateSecurityException` and is never silently overwritten; delete it explicitly after inspection to recover.
- **No encryption at rest.** Private keys are plaintext JSON inside the private directory. Backups, directory ACLs and disk encryption are the host's responsibility.
- **Single writer.** Only account-key creation and optional renewal passes have cross-process locks. Pending-order and certificate stores have no cross-process locking: allow only one workflow pass per state directory. `AcmePersistentRenewalRunner` always holds an in-process gate; with `leaseProvider` (for example `new FileRenewalLeaseProvider(stateDirectory)`) it also holds `renewal.lock`, so a second runner on the same directory returns `AlreadyRunning` without changing state. The lease covers only that runner, not an operator's concurrent `ResumeAsync` or another order runner. Lease behavior was tested on Windows only.
- **Renewal state.** `FileRenewalStateStore` uses the same permissions, atomic writes and fail-closed parsing (unknown JSON members are rejected). State is loaded per pass and saved before returning, so retry delays survive a fresh runner. State for a different configured domain set is treated as absent.

## Persistent order workflow

`AcmePersistentOrderRunner(client, registration, challengeSolvers, orderStore, certificateStore, installer, trustedRoots, logger, timeProvider)`.

- `BeginAsync(domains, allowedChallengeTypes)` starts an order only when none is pending; otherwise it returns `PendingOrderExists` without creating another. Automatic solvers run to completion; manual DNS-01 plans are persisted and the call returns `AwaitingManualDns`.
- `ResumeAsync()` loads the pending order, checks it belongs to the configured account key, reuses or validates existing challenges, finalizes if needed, downloads, validates and installs. With no pending order it returns `NoPendingOrder`.
- `DiscardPendingOrderAsync()` notifies deferred cleanup, deletes the pending order and reports whether one existed. The active certificate is untouched.
- `trustedRoots` is `null` to use the operating system trust store, or a pinned `X509Certificate2Collection`. The chain is validated at the injected `TimeProvider` time, including expiry, key match, SAN coverage and EKU; revocation is not checked.

### Failure behaviour

| Situation | Pending order | Stored certificate | Active certificate |
| --- | --- | --- | --- |
| Challenge / authorization / order terminal failure | cleanup notified, then deleted | unchanged | unchanged |
| Transient CA/network/finalize failure | retained for `ResumeAsync` | unchanged | unchanged |
| Certificate download / validation failure | retained; resume or discard | unchanged | unchanged |
| Installer rejects, throws or is cancelled | retained; previous record restored if overwritten | restored to previous value | unchanged |
| Success | deleted after installer succeeds | new record saved before install | new bundle installed |

`AcmeOrderWorkflowResult.Failure` is an `AcmeFailure` with `Stage` (Planning, Account, Order, Authorization, Challenge, Finalize, Download, Validation, Install), `Code`, `Retryable`, optional `RetryAfter` and ACME problem details.

### Installing the certificate

Implement `ITlsCertificateInstaller.InstallAsync(TlsCertificateBundle certificate, CancellationToken)` and return `CertificateInstallResult.Success()` or `CertificateInstallResult.Rejected("reason")`; `Installed` is the success flag. If installation throws or is rejected, the workflow rolls the certificate store back and returns `install_rejected` / `install_error`; the old certificate stays active.

`TlsCertificateHolder` provides the atomic in-process reference swap (`Current`, `Generation`, `CertificateInstalled`). `InstallAsync` swaps `Current` and increments `Generation`; retired bundles stay until the holder is disposed. `AcmeCertificateSelector.ForHolder(holder)` reads `holder.Current` on every call and returns the leaf only if its bundle covers the SNI name (or when there is no SNI name); otherwise the handshake fails. `UseAcmeCertificate(holder)` configures Kestrel HTTPS with that selector and no fixed certificate. New handshakes see the latest installed bundle without restarting the listener; established TLS connections are unaffected until they close.

`AcmeHttpsEndpoint.StartAsync(IPAddress listenAddress, int port, TlsCertificateHolder holder)` is a minimal Kestrel endpoint that demonstrates replacement on a caller-chosen IP and port, including port `0` (`Endpoints` reports the bound address). It answers `GET`/`HEAD /` with `ok`, otherwise `404`, disables request logging and binds only the supplied address. It does not configure VPN routing, firewalls, HTTP/3 or QUIC or wire itself into a server.

## Renewal runner

`AcmePersistentRenewalRunner(workflow, orderStore, certificateStore, domains, allowedChallengeTypes, retryOptions = null, timeProvider = null, logger = null, jitterSource = null, renewBeforeFraction = 1/3, stateStore = null, leaseProvider = null)`.

- **Renewal window.** `RenewalSchedule.GetRenewalStart(notBefore, notAfter, renewBeforeFraction = 1/3)` = `notAfter - lifetime/3`. With no stored certificate or mismatched domains the runner starts an order.
- **Outcomes.** `RunOnceAsync()` returns `NotDue`, `Installed`, `FailedRetained` (retryable; old certificate kept; `RetryDelay` and `NextAttemptAt` set), `FailedNonRetryable` (host must alert), `AwaitingManualDns` (host shows TXT and calls `workflow.ResumeAsync()`), `PendingOrderExists`, or `AlreadyRunning`.
- **Backoff.** After a retryable failure the runner returns `NotDue` until `NextAttemptAt`; it does not call the CA earlier. The delay is `AcmeRetryPolicy.ComputeDelay(consecutiveFailures, failure.RetryAfter, jitter)`: `Retry-After` is honoured with upward-only jitter; otherwise exponential backoff with jitter clamps at `MaxDelay`. Success resets failures and the gate.
- **Durability and lease.** With `stateStore` (for example `new FileRenewalStateStore(stateDirectory)`) the runner loads state at the start of each pass and saves failure count, `NextAttemptAt`, last attempt/success/failure time, outcome and sanitized error before returning. A fresh runner over the same directory observes the remaining backoff. With `leaseProvider` a pass requires the cross-process `renewal.lock`; otherwise it returns `AlreadyRunning` without changing state.
- **Resume.** If a retryable attempt left a pending automatic-stage order, the next pass resumes it. After an operator publishes manual TXT and calls `workflow.ResumeAsync()`, a later `RunOnceAsync` sees the fresh certificate and reports `NotDue`.
- **No timer.** The consuming host owns the loop (for example a `PeriodicTimer` calling `RunOnceAsync`) and decides how to alert on `FailedNonRetryable`, `AwaitingManualDns` and `NextAttemptAt`. `TsubasaSharp.ServerHost` supplies such a loop, persisted renewal state and a per-pass local file lease.

## Domain ownership

`AcmeDomainOwnershipRegistry` is a process-local arbiter for declaring which component may manage a certificate domain (`acme` versus `manual`). The host must claim every domain before wiring a manager or renewal runner; claims are not persisted. `Claim(ownerId, domains)` is all-or-nothing, `Register(ownerId, domains)` releases claims on disposal, and `TryGetOwner` / `IsOwnedBy` / `AssertOwnedBy` inspect state. A wildcard claim such as `*.example.com` overlaps its direct children but not the apex or deeper names; different owners cannot hold overlapping scopes.

`AcmeCertificateManager` and `AcmePersistentOrderRunner` accept optional trailing `ownershipRegistry` and `ownershipOwnerId` parameters (supply both or neither). Before any account or CA call they require every requested domain to be owned by that id; a missing or different owner produces a non-retryable `Planning` failure with `domain_ownership_conflict`. The registry is not connected to Cover's manual certificate manager; that integration and startup ownership assignment remain host work.

## Logging and privacy

Pass an `IAcmeLogger` (default `NullAcmeLogger`). The library logs fixed event names and certificate/domain/order identifiers, never private keys, PKCS#8/PEM text, tokens, JWT payloads or raw state JSON. `AcmeAccountKey`, `TlsCertificateBundle`, `AcmePendingOrder` and `AcmeStoredCertificate` return redacted text from `ToString()`. The Cloudflare token comes from `ICloudflareCredentialProvider` (default environment variable `TSUBASA_CLOUDFLARE_API_TOKEN`) at call time and is placed only in the `Authorization` header; it is never written to state or logs. Custom loggers must not add request/response bodies or Authorization headers.

## Verification

Default tests cover the RFC 8555 flow against a mock CA (multi-SAN HTTP-01, account reuse and terms, TLS-ALPN-01 artifact validation, nonce retry, `Retry-After`, 503 backoff, polling timeout, finalize failure keeping the old certificate, untrusted-root rejection unless pinned); challenge models and registry behavior; manual DNS wait/resume/decline and apex + wildcard records; provider solver visibility polling, timeout and cleanup; Cloudflare fake-handler behavior; file-store permissions, concurrency, corruption refusal, rollback and round-trip; persistence of manual TXT plans and cross-process resume; installer rollback; renewal scheduling, backoff and durable lease; domain ownership; and hosting adapters over loopback Kestrel, including real TLS-ALPN-01 handshakes and hot certificate replacement.

Opt-in Pebble v2.10.3 tests use a throwaway local CA and `challtestsrv` on loopback for HTTP-01, DNS-01 apex + wildcard through the Cloudflare adapter boundary, TLS-ALPN-01, persisted manual DNS resume with fresh instances, and renewal while the CA is unavailable. They never contact a public CA or resolver.

**Not tested or not present:** public CA issuance, live Cloudflare or public DNS changes, load or rate-limit benchmarking of the TLS-ALPN listener, public-port reachability through firewalls, NAT or proxies, installing a test root into an operating-system trust store, encryption at rest, Unix file-lock/ACL behavior on the tested Windows host, distributed leases, account-key rollover, external account binding, revocation or OCSP/ARI, RSA keys, CNAME delegation, DNSSEC, concurrent orders, a built-in timer, timed disposal of retired bundles, persistence of ownership, VPN data-plane configuration or a production deployment.

## Integration checklist

1. Add project references to `TsubasaSharp.Acme` and, for the responders, `TsubasaSharp.Acme.Hosting`.
2. Decide which component owns each domain, claim it in `AcmeDomainOwnershipRegistry` and pass the registry and owner id to the manager or order runner.
3. Supply an `ITlsCertificateInstaller` that installs into a `TlsCertificateHolder` (or another hot-swap seam) and keeps the previous certificate on rejection. For Kestrel, call `listenOptions.UseAcmeCertificate(holder)` with a caller-chosen IP and port.
4. Register `AcmeChallengeRegistry`; use `AcmeHttp01Server`, `AcmeTlsAlpn01Server` or the middleware seam. Expose validation only after operator approval, and never present TLS-ALPN validation certificates as normal HTTPS certificates.
5. Own the scheduler loop that calls `RunOnceAsync()`. Configure `FileRenewalStateStore` and `FileRenewalLeaseProvider` on the same private directory, surface manual TXT plans and `FailedNonRetryable`, and do not run concurrent operator workflows against that directory.
6. Treat state files as secrets. Inspect failures before deleting a fail-closed store. Configure a real CA or live DNS provider only after explicit operator approval and staging validation; use `trustedRoots: null` for a publicly trusted CA and pin roots only in isolated tests.

## Related documentation

- [TsubasaSharp.Cover](../TsubasaSharp.Cover/README.md) — certificate-source seam and HTTPS listeners.
- [TsubasaSharp.ServerHost](../TsubasaSharp.ServerHost/README.md) — opt-in ACME lifecycle composition.
- [TsubasaSharp.Auth](../TsubasaSharp.Auth/README.md) — opaque bearer authentication and transport rules.
- [Development and testing](../../docs/en/development.md) — repository-wide requirements and checks.
