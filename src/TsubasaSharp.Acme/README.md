# TsubasaSharp.Acme

Isolated ACME v2 (RFC 8555) certificate-operations prototype: account and order handling, HTTP-01 / TLS-ALPN-01 / DNS-01 challenge models, manual TXT resume across processes, automatic DNS-01 provisioning, durable state stores, a resumable order workflow and a renewal runner. It is a plain .NET library with no dependency on a web-server package.

> **Status: experimental, not connected to the server.** Nothing in this project binds a listener, starts a scheduler, or calls a certificate authority by itself. All automated tests run against an in-memory mock CA and a fake Cloudflare HTTP handler. No real CA, Cloudflare account, DNS record, or production certificate was used or verified. Do not use this project to request certificates or change DNS without explicit operator authorization.

## Safety model

- Account and certificate private keys are ES256 (P-256) keys generated locally and never sent to the CA. The only key material transmitted is the public JWK / public key inside a CSR.
- `AcmeAccountKey`, `TlsCertificateBundle`, `AcmePendingOrder` and `AcmeStoredCertificate` print redacted text from `ToString()`. Log messages use fixed event names and human-readable descriptions; they never include PEM, PKCS#8, JSON state, JWTs, API tokens or account thumbprint secrets.
- The Cloudflare API token comes from `ICloudflareCredentialProvider` (default: environment variable `TSUBASA_CLOUDFLARE_API_TOKEN`) at call time and is only placed in the `Authorization` header. It is never written to state files or logs.
- Persisted files contain private keys in plaintext JSON and rely on operating-system file permissions (see [State directory](#state-directory)). They are not encrypted at rest.
- A failed issuance or renewal never replaces the last good certificate. See [Failure behaviour](#failure-behaviour).

## Project layout

| File | Responsibility |
| --- | --- |
| `AcmeAccountKey.cs`, `AcmeJson.cs` | ES256 account key, JWK / JWK thumbprint, RFC 7638 key authorization helpers, JSON helpers |
| `AcmeClient.cs`, `AcmeModels.cs` | Minimal RFC 8555 client: directory, account, orders, authorizations, challenges, finalize, certificate download; nonce handling; `IAcmeTransport` |
| `AcmeChallenges.cs` | HTTP-01, DNS-01 and TLS-ALPN-01 models, key authorization, validation-certificate generation |
| `AcmeChallengeSolvers.cs` | `IAcmeChallengeSolver`, `IAcmeDeferredChallengeSolver`, manual DNS-01 solver, in-memory test solvers are in the test project |
| `AcmeListenerAdapters.cs` | `AcmeChallengeRegistry` plus read-only HTTP-01 / TLS-ALPN-01 sources and solver adapters for host web servers |
| `Dns01Provider.cs` | Replaceable `IDns01Provider` seam and `Dns01ProviderChallengeSolver` (create, wait for visibility, always clean up) |
| `CloudflareDns01Provider.cs` | Cloudflare DNS API v4 adapter using plain `HttpClient` (no vendor SDK) |
| `AcmeRetry.cs`, `AcmeRenewal.cs` | `AcmeRetryPolicy` (Retry-After, exponential backoff with jitter), `RenewalSchedule` |
| `AcmeCertificates.cs` | Certificate key/CSR, `CertificateBundleValidator`, `TlsCertificateBundle`, `ITlsCertificateInstaller`, `TlsCertificateHolder` |
| `AcmeCertificateManager.cs` | One-shot orchestration helper for callers that do not need persisted state |
| `AcmeSecretStores.cs`, `FileSecretStores.cs` | Persisted-state models and interfaces (`IAccountKeyStore`, `IOrderStore`, `ICertificateStore`) and secure file implementations |
| `AcmePersistentRunner.cs` | `AcmePersistentOrderRunner` (resumable order workflow) and `AcmePersistentRenewalRunner` (renewal scheduling and retry gate) |
| `AcmeLogging.cs` | `IAcmeLogger`, `NullAcmeLogger`, `RecordingLogger` (test helper is in tests where needed) |

Test project: `tests/TsubasaSharp.Acme.Tests` (in-memory `MockAcmeServer`, test doubles, and xUnit tests).

## Build and test

```bash
export DOTNET_ROOT=/c/Users/Aloento/.dotnet
export PATH=$DOTNET_ROOT:$PATH
dotnet test tests/TsubasaSharp.Acme.Tests/TsubasaSharp.Acme.Tests.csproj -c Release
dotnet test tests/TsubasaSharp.Acme.Tests/TsubasaSharp.Acme.Tests.csproj -c Debug
```

The test project references the library directly. Neither project is listed in the repository solution; callers must add the project reference themselves. Tests never open a network socket: the mock CA is an `HttpMessageHandler` served at `https://acme.example.com/acme`, and the Cloudflare tests use a fake handler. Temporary test state is written below the test output directory (`bin/<Configuration>/net11.0/acme-test-state`).

## ACME client and account

`AcmeClient` is constructed from `AcmeClientOptions`: `DirectoryUrl`, `AccountKey`, `Transport` (for example `HttpClientAcmeTransport` around your `HttpClient`), plus optional `Waiter`, `TimeProvider`, `Logger`, `Retry`, `Polling`, `JitterSource`, `RequestTimeout`, `UserAgent`, `MaxBadNonceRetries`.

- `GetDirectoryAsync` reads the directory and caches it. Requests use JWS (ES256) with a per-client nonce gate; a `badNonce` problem is retried with the fresh `Replay-Nonce` supplied by the CA.
- `CreateAccountAsync(AcmeAccountRegistration)` sends the terms-of-service agreement flag; `ContactEmail` is optional. Existing accounts return the same account URL. The default `TermsOfServiceAgreed` is `false`; set it only after obtaining explicit user agreement.
- `NewOrderAsync`, `GetOrderAsync`, `GetAuthorizationAsync`, `TriggerChallengeAsync`, `FinalizeAsync`, `DownloadCertificateAsync`, `PollAuthorizationAsync`, `PollOrderAsync` expose the RFC 8555 steps. `Poll*` honour `Retry-After`, then polling options with backoff.
- HTTP 429/503, ACME `rateLimited` and `serverInternal` problems can be retried inside the client according to `AcmeRetryOptions` (`MaxRetryAfterRetries`, `BaseDelay`, `MaxDelay`, `JitterFraction`). `Retry-After` (delta seconds or HTTP date) is a lower bound; exponential backoff is jittered and clamped to `MaxDelay`.
- Protocols errors surface as `AcmeProtocolException` with the parsed ACME `Problem` and `RetryAfter`. `IAcmeTransport` and `IAcmeWaiter` are replaceable for isolated tests or custom HTTP stacks.

`AcmeCertificateManager.ObtainAsync(domains, allowedChallengeTypes)` is a one-shot in-memory flow (order, solvers, finalize, validation, install callback). For process restarts and manual TXT confirmation use `AcmePersistentOrderRunner` instead.

## Challenges

| Challenge | Wildcard | What exists in this project |
| --- | --- | --- |
| HTTP-01 | no | `Http01ChallengeResponse`, `AcmeChallengeRegistry`, `Http01RegistryChallengeSolver`; read-only `IHttp01ChallengeSource` for a host HTTP server |
| DNS-01 | yes | `Dns01ChallengeRecord`, `ManualDns01ChallengeSolver` (persisted plans), `Dns01ProviderChallengeSolver` with `IDns01Provider`, `CloudflareDns01Provider`; automatic cleanup |
| TLS-ALPN-01 | no | `AcmeTlsAlpn01` validation-certificate generator (`acme-tls/1`, critical OID `1.3.6.1.5.5.7.1.31`, SHA-256 key authorization), `AcmeChallengeRegistry`, `TlsAlpn01RegistryChallengeSolver`; read-only `ITlsAlpn01CertificateSource` |

Wildcard names require DNS-01. All other challenge types are rejected for wildcards before any CA call.

### Host binding for HTTP-01

`AcmeChallengeRegistry` is a thread-safe, expiring, in-memory store of currently provisioned challenge artifacts. Entries are removed when the solver's provisioning handle is disposed or when they expire (authorization expiry, capped by the registry entry lifetime, default one hour). It does no networking.

```csharp
AcmeChallengeRegistry challenges = new();

// Pass these solvers to AcmeCertificateManager or AcmePersistentOrderRunner:
IAcmeChallengeSolver[] solvers = [new Http01RegistryChallengeSolver(challenges)];

// In the host's HTTP pipeline, before authentication and fallback routes:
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

This is binding guidance only: no Kestrel middleware or server pipeline was added or tested in this project. Only `GET` requests with the exact path `/.well-known/acme-challenge/{token}` from `Http01ChallengeResponse` are answered; pass the path without the query string.

### Host binding for TLS-ALPN-01

`ITlsAlpn01CertificateSource.TryGetValidationCertificate(serverName, out certificate)` returns a registry-owned, borrowed validation certificate for the normalized SNI name. The caller must not dispose it.

A future host binding must negotiate the ALPN protocol `acme-tls/1` on the public TLS listener and present the returned certificate (which carries the critical validation extension) only for that ALPN protocol. A standard HTTPS listener that negotiates only `http/1.1` / `h2` does not satisfy TLS-ALPN-01. **No TLS-ALPN-01 listener or ALPN negotiation is implemented or tested here**; only the in-memory registry and a mock-CA handshake-less artifact check are tested.

### Manual DNS-01 (operator confirms, across processes)

Use `ManualDns01ChallengeSolver(IManualDnsPrompt prompt)` with `AcmePersistentOrderRunner` and `allowedChallengeTypes: [AcmeChallengeType.Dns01]`:

1. `BeginAsync(domains, allowed)` stores the pending order (including the order's certificate private key and one TXT plan per authorization) and returns `AcmeOrderWorkflowStatus.AwaitingManualDns` with `ManualDnsRequests`. It does not contact validation or ask the prompt.
2. The operator publishes every requested TXT record (`RecordName`, `RecordValue`, for example `_acme-challenge.example.com`). Apex and wildcard authorizations use the same record name with different values, so publish all records returned.
3. In the same or a new process, build the workflow over the same state directory and call `ResumeAsync()`. It triggers validation for the stored plans, polls authorizations, finalizes, validates the chain, saves the certificate and calls the installer. When an authorization validates (or a pending order is discarded), the solver's prompt receives `TxtRecordCanBeRemovedAsync` for each plan. An operator still has to remove the manual TXT records; the library never edits DNS for manual plans.
4. If TXT validation fails, a retryable `challenge_failed` is returned, the pending order is discarded after cleanup notification and the previous certificate stays active. Start a new order when the records are corrected.

The prompt is the host's UI/CLI responsibility. A prompt used only for a later resume should record cleanup notifications instead of blocking for input. `DiscardPendingOrderAsync()` notifies cleanup and removes the pending order without touching the installed certificate.

### Automatic DNS-01 and Cloudflare

`Dns01ProviderChallengeSolver(provider, Dns01PropagationOptions, logger, waiter)` finds the zone, creates the TXT record, polls `GetTxtRecordsAsync` for the exact record name and value (TTL defaults to 60 seconds; polling defaults to 24 attempts every 5 seconds) and always calls `DeleteTxtRecordAsync` in the provisioning scope's `DisposeAsync` on success, failure or cancellation. Cleanup failures are logged and never mask the original error. `WaitForRecord = false` skips visibility polling for providers that make records visible immediately.

`IDns01Provider` has four operations: `FindZoneAsync`, `CreateTxtRecordAsync`, `GetTxtRecordsAsync`, `DeleteTxtRecordAsync`; implementations are replaceable. Provider failures are classified: `DnsProviderConfigurationException` becomes non-retryable `challenge_provisioning_not_configured`; `DnsProviderException.Retryable` is preserved in `challenge_provisioning_failed`.

```csharp
using HttpClient http = new();
ICloudflareCredentialProvider credentials = new EnvironmentCloudflareCredentialProvider(); // TSUBASA_CLOUDFLARE_API_TOKEN
CloudflareDns01Provider provider = new(http, credentials);
IAcmeChallengeSolver dns = new Dns01ProviderChallengeSolver(
    provider,
    new Dns01PropagationOptions { PollInterval = TimeSpan.FromSeconds(5), MaxPolls = 24, RecordTtl = TimeSpan.FromSeconds(60) },
    logger);
```

The Cloudflare adapter uses `CloudflareDns01ProviderOptions` (default API base `https://api.cloudflare.com/client/v4/`, 15-second per-request timeout, 2 retries for 429/503/timeouts/transport failures with `Retry-After`, base 1 s / max 30 s jittered delay, page size 50, at most 50 pages, bounded diagnostics of 4 entries x 200 characters). It finds the longest matching zone suffix, creates TXT records with quoted content, lists records with pagination and exact-name/case-insensitive matching, and treats a missing record (404 or API code 81044) as already deleted. Zone names outside the requested suffix, oversized result sets and malformed responses are errors, not silent truncation. Tokens are read per call and never logged.

**Limitations:** this adapter has only been exercised against a fake `HttpMessageHandler` in tests. It has not been checked against the live Cloudflare API. Do not use it on real zones without operator approval and a staging test.

## State directory

`FileAccountKeyStore(stateDirectory)` and `FilePendingOrderStore(stateDirectory)` / `FileCertificateStore(stateDirectory)` share one directory:

| File | Contents | Writer |
| --- | --- | --- |
| `account-key.json` | ES256 account private key (PKCS#8 base64), algorithm and public JWK thumbprint | `FileAccountKeyStore.GetOrCreateAsync` |
| `pending-order.json` | The single in-flight order: order/authorization URLs, account-key thumbprint, domains, allowed challenge types, pending certificate private key (PKCS#8 base64), manual TXT plans, timestamps, status | `AcmePersistentOrderRunner` |
| `certificate.json` | Last successfully installed certificate chain (PEM), its private key (PKCS#8 base64), SAN domains, validity times, order id, issue time | `AcmePersistentOrderRunner` after validation, before calling the installer |
| `account-key.lock` | Short-lived exclusive lock file used while generating the account key | `FileAccountKeyStore` |
| `.<name>.<guid>.tmp` | Write staging file, renamed over the target; removed on failure | file stores |

- **Permissions.** The directory must be private to the current user. On Windows its DACL must be protected and grant access only to the current user (inherited or wider ACEs are rejected with `AcmeStateSecurityException`); on Unix the directory mode must be `0700` and new files are `0600`. `AcmeSecureFile.EnsurePrivateDirectory` creates new directories that way (staging directory + rename on Windows) and rejects existing insecure ones. On Windows the test environment verifies ACLs, not Unix semantics; Unix code exists but was not the tested platform here.
- **Atomic writes.** Each state update is written to a fresh temporary file in the same directory, flushed to disk, then renamed over the target. A failure leaves the previous target intact. A corrupt, unsupported-version or insecure existing file is reported (`AcmeStateException` / `AcmeStateSecurityException`) and is never silently overwritten; delete it explicitly after inspection to recover.
- **Account key.** `GetOrCreateAsync(factory)` holds an exclusive file lock plus an in-process gate so concurrent callers in the same host (and competing processes using this store) generate exactly one key. Loading a corrupt key fails; it does not regenerate. The caller owns and disposes returned keys.
- **No encryption at rest.** The files hold private keys in plaintext JSON inside the private directory. Backups, directory ACLs and disk encryption are the host's responsibility.
- **Single writer.** Only the account-key creation has a cross-process lock. Pending-order and certificate stores have no cross-process locking: the host must ensure only one workflow / renewal pass uses a given state directory at a time. `AcmePersistentRenewalRunner` guards only against concurrent calls in the same process (`AlreadyRunning`).

## Persistent order workflow

`AcmePersistentOrderRunner(client, registration, challengeSolvers, orderStore, certificateStore, installer, trustedRoots, logger, timeProvider)`.

- `BeginAsync(domains, allowedChallengeTypes)` starts an order only when no pending order exists; otherwise it returns `PendingOrderExists` without creating another order. Automatic solvers (HTTP-01, TLS-ALPN-01, provider DNS-01) run to completion; manual DNS-01 plans are persisted and the call returns `AwaitingManualDns`.
- `ResumeAsync()` loads the pending order, checks that it belongs to the configured account key, reuses or validates existing challenges, finalizes if needed, downloads, validates and installs. With no pending order it returns `NoPendingOrder`.
- `DiscardPendingOrderAsync()` notifies deferred cleanup, deletes the pending order and returns whether one existed. The active certificate is untouched.
- `trustedRoots` is `null` to use the operating system trust store, or a pinned `X509Certificate2Collection` (tests use the mock CA root). The chain is validated at the injected `TimeProvider` time, including expiry, key match, SAN coverage and EKU; revocation is not checked.

### Failure behaviour

| Situation | Pending order | Stored certificate | Active certificate |
| --- | --- | --- | --- |
| Challenge / authorization / order terminal failure | cleanup notified, then deleted | unchanged | unchanged |
| Transient CA/network/finalize failure | retained for `ResumeAsync` | unchanged | unchanged |
| Certificate download/validation failure | retained; use `ResumeAsync` or `DiscardPendingOrderAsync` | unchanged | unchanged |
| Installer rejects, throws or is cancelled | retained (previous record restored if it was overwritten) | restored to previous value | unchanged |
| Success | deleted after the installer succeeds | new record saved before install | new bundle installed |

`AcmeOrderWorkflowResult.Failure` is an `AcmeFailure` with `Stage` (Planning, Account, Order, Authorization, Challenge, Finalize, Download, Validation, Install), `Code`, `Retryable`, optional `RetryAfter` and ACME problem details.

### Installing the certificate

Implement `ITlsCertificateInstaller.InstallAsync(TlsCertificateBundle certificate, CancellationToken)` and return `CertificateInstallResult.Success()` or `CertificateInstallResult.Rejected("reason")` (`Installed` is the success flag). A `TlsCertificateHolder` is provided for atomic in-process reference swaps (`Current`, `Generation`, `CertificateInstalled`, disposal of retired bundles only when the holder is disposed); it is not bound to any server. A host that installs into a TLS stack should swap the active certificate in the callback and reject on failure. If installation throws or is rejected, the workflow rolls the certificate store back to its previous value and returns `install_rejected` / `install_error`. No Kestrel callbacks are wired here.

## Renewal runner

`AcmePersistentRenewalRunner(workflow, orderStore, certificateStore, domains, allowedChallengeTypes, retryOptions, timeProvider, logger, jitterSource, renewBeforeFraction)` is the renewal scheduling abstraction. `RunOnceAsync()` is cheap when nothing is due and returns `AcmePersistentRenewalOutcome` (`Action`, `NextAttemptAt`, `RetryDelay`, `Workflow`, `Message`, `ConsecutiveFailures`).

- **Renewal window.** `RenewalSchedule.GetRenewalStart(notBefore, notAfter, renewBeforeFraction = 1/3)` = `notAfter - lifetime/3`; `Evaluate` returns whether renewal is due and the next window. With no stored certificate, or stored domains that do not match the configured domains, the runner starts an order (initial issuance / replacement).
- **Actions.** `NotDue` (with `NextAttemptAt`), `Installed`, `FailedRetained` (retryable; old certificate kept; `RetryDelay` and `NextAttemptAt` set), `FailedNonRetryable` (`NextAttemptAt = null`; host must alert), `AwaitingManualDns` (host must show TXT and call `workflow.ResumeAsync()`), `PendingOrderExists` (manual TXT pending; never auto-validated), `AlreadyRunning` (another pass in this process).
- **Backoff gate.** After a retryable failure the runner returns `NotDue` with the remaining `RetryDelay` until `NextAttemptAt`; it does not call the CA again earlier. The delay is `AcmeRetryPolicy.ComputeDelay(consecutiveFailures, failure.RetryAfter, jitter)`: `Retry-After` is honoured with upward-only jitter (`[retryAfter, retryAfter * (1 + fraction)]`); otherwise exponential backoff with jitter clamped to `MaxDelay`. Success resets failures and the gate.
- **Resuming.** If a retryable attempt left an automatic-stage pending order, the pass at `NextAttemptAt` resumes that order instead of creating a new one. After an operator publishes manual TXT and explicitly calls `workflow.ResumeAsync()`, a later `RunOnceAsync` sees the fresh certificate and reports `NotDue` with the next window.
- **No built-in timer.** The host owns the loop (for example a `PeriodicTimer` calling `RunOnceAsync`) and decides how to alert on `FailedNonRetryable`, `AwaitingManualDns` and `NextAttemptAt`.
- **Known gaps.** The backoff gate and failure counter live in the runner instance, not in persisted state: after a process restart the next `RunOnceAsync` may resume a pending order immediately rather than waiting the remaining backoff. Only one runner per state directory should be active; the in-process gate does not coordinate other processes.

## Logging

Pass an `IAcmeLogger` implementation (default `NullAcmeLogger`). Messages are expected to be safe for operator logs: the library logs fixed event names and certificate/domain/order identifiers, never private keys, PKCS#8/PEM text, tokens, JWT payloads or raw state JSON. Tests inspect log output to verify that none of the generated private-key material appears. Custom loggers should not add request/response bodies or Authorization headers.

## Testing coverage

The suite has 103 tests and passed in Debug and Release on the engineering host:

- RFC 8555 flow against the mock CA: multi-SAN HTTP-01, account reuse and terms agreement, TLS-ALPN-01 artifact validation, nonce retry, rate-limit `Retry-After`, 503 backoff, polling timeout, finalize failure keeping the old certificate, untrusted-root rejection unless pinned.
- Challenge models and key authorization, manual DNS wait/resume/decline/wrong TXT, apex + wildcard records, registry expiry/replacement/disposal and mock-CA end-to-end HTTP-01 / TLS-ALPN-01 lookups, automatic DNS provider solver visibility polling/timeout/cleanup and Cloudflare fake-handler tests (pagination, errors, token not logged, timeout, 429/503).
- File stores: permissions/ACL checks, concurrent account-key creation, corruption refusal, atomic save rollback, certificate bundle round-trip; persistence of manual TXT plans and cross-process `ResumeAsync`; installer rejection/exception rollback; renewal scheduling, retry gating, Retry-After, exponential jitter, manual DNS awaiting an operator; log hygiene.

Not tested or not present: any live CA/ACME network call, live DNS/Cloudflare provisioning, a Kestrel or other real HTTP/TLS listener, TLS-ALPN ALPN listener integration, real certificate installation into a server, encryption of state files, multi-host storage, account key rollover, external account binding, revocation, OCSP/ARI, RSA/other key types, DNS CNAME delegation or DNSSEC propagation checks, concurrent orders, or a background scheduler.

## Integration checklist

1. Add the project references to the host solution (the root solution is intentionally not edited by the ACME prototype).
2. Provide `ITlsCertificateInstaller` backed by the server's TLS configuration; keep the old certificate on rejection/exception (the workflow also preserves the previous stored state).
3. Register `AcmeChallengeRegistry` and add the HTTP-01 read-only route before fallbacks; implement and test TLS-ALPN-01 ALPN negotiation separately before enabling it.
4. Own the scheduling loop calling `AcmePersistentRenewalRunner.RunOnceAsync()` and surface manual TXT requests, cleanup notifications and `FailedNonRetryable` alerts to the operator.
5. Choose a private state directory and ensure only one workflow/renewal pass uses it at a time.
6. Only configure a real CA or live DNS provider after explicit operator approval and staging validation; use `trustedRoots: null` for a publicly trusted CA or pin an isolated test CA's root in tests.
