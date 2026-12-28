# TsubasaSharp.Acme

Isolated ACME v2 (RFC 8555) certificate-operations prototype: account and order handling, HTTP-01 / TLS-ALPN-01 / DNS-01 challenge models, manual TXT resume across processes, automatic DNS-01 provisioning, durable state stores, a resumable order workflow and a renewal runner. The core `TsubasaSharp.Acme` library has no web-server dependency; the optional `TsubasaSharp.Acme.Hosting` project adds ASP.NET Core adapters for the challenge listeners and for hot certificate selection.

> **Status: experimental. V1.ServerHost now composes this library behind explicit ACME configuration and lifecycle APIs; TsubasaSharp.V1.Cover still consumes the host-owned certificate source.** Nothing activates itself: the host chooses listeners, scheduling, domain ownership and certificate install callbacks from validated configuration. Default tests run against an in-memory mock CA and a fake Cloudflare HTTP handler. Five opt-in tests start a throwaway Pebble v2.10.3 test CA and challtestsrv on loopback only. No public CA, Cloudflare account, public DNS record, or production certificate was used or verified. Do not request real certificates or change real DNS without explicit operator authorization.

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
| `AcmeDomainOwnership.cs` | Process-local `AcmeDomainOwnershipRegistry`: one declared owner per domain, including overlapping wildcard scopes |
| `AcmeRenewalDurability.cs` | Versioned renewal metadata, `IAcmeRenewalStateStore`, `IAcmeRenewalLeaseProvider`, `FileRenewalStateStore`, `FileRenewalLeaseProvider` |
| `AcmeLogging.cs` | `IAcmeLogger`, `NullAcmeLogger`, `RecordingLogger` (test helper is in tests where needed) |
| `../TsubasaSharp.Acme.Hosting/AcmeHttp01Server.cs`, `AcmeTlsAlpn01Server.cs` | Optional Kestrel HTTP-01 responder and bounded TcpListener/SslStream TLS-ALPN-01 (`acme-tls/1`) responder (`AcmeTlsAlpn01ServerOptions`, `AcmeTlsAlpn01ServerMetrics`) |
| `../TsubasaSharp.Acme.Hosting/AcmeCertificateSelector.cs`, `AcmeTlsEndpoint.cs` | Kestrel SNI selector, `UseAcmeCertificate(holder)` and a minimal hot-reloading HTTPS endpoint on a caller-chosen IP and port |

Test project: `tests/TsubasaSharp.Acme.Tests` (in-memory `MockAcmeServer`, test doubles, hosting tests, opt-in Pebble tests and xUnit tests).

## Build and test

```bash
dotnet test tests/TsubasaSharp.Acme.Tests/TsubasaSharp.Acme.Tests.csproj -c Release
dotnet test tests/TsubasaSharp.Acme.Tests/TsubasaSharp.Acme.Tests.csproj -c Debug
```

The core library, hosting adapters and test project are included in the repository solution; the test project references `TsubasaSharp.Acme.Hosting` directly. Consuming hosts must add the project references they need. Without the variables below, the five Pebble tests are reported as skipped. The mock CA is an `HttpMessageHandler` served at `https://acme.example.com/acme`, the Cloudflare tests use a fake handler, and only the hosting tests open loopback ephemeral Kestrel/TCP sockets (no external network). Temporary test state is written below the test output directory (`bin/<Configuration>/net11.0/acme-test-state`).

Opt-in integration tests need Windows Pebble v2.10.3 release binaries downloaded separately under the ignored `tmp` area (they are test tooling only, not a product or NuGet dependency):

```bash
export TSUBASA_PEBBLE_EXE=/path/to/pebble.exe
export TSUBASA_CHALLTESTSRV_EXE=/path/to/pebble-challtestsrv.exe
dotnet test tests/TsubasaSharp.Acme.Tests/TsubasaSharp.Acme.Tests.csproj -c Release
```

These tests start `pebble-challtestsrv` (local DNS and TXT management) and `pebble` as child processes on loopback ephemeral ports, generate a throwaway TLS certificate for Pebble's own HTTPS endpoint, and pin the throwaway root only for the test. `PEBBLE_VA_NOSLEEP=1` and `PEBBLE_WFE_NONCEREJECT=0` reduce nondeterministic delays. All child processes are terminated and their runtime directory removed on disposal. They never contact a public CA or resolver.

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
| HTTP-01 | no | `Http01ChallengeResponse`, `AcmeChallengeRegistry`, `Http01RegistryChallengeSolver`; read-only `IHttp01ChallengeSource`; `AcmeHttp01Server` in the optional Hosting project |
| DNS-01 | yes | `Dns01ChallengeRecord`, `ManualDns01ChallengeSolver` (persisted plans), `Dns01ProviderChallengeSolver` with `IDns01Provider`, `CloudflareDns01Provider`; automatic cleanup |
| TLS-ALPN-01 | no | `AcmeTlsAlpn01` validation-certificate generator (`acme-tls/1`, critical OID `1.3.6.1.5.5.7.1.31`, SHA-256 key authorization), `AcmeChallengeRegistry`, `TlsAlpn01RegistryChallengeSolver`, read-only `ITlsAlpn01CertificateSource`; `AcmeTlsAlpn01Server` in the optional Hosting project |

Wildcard names require DNS-01. All other challenge types are rejected for wildcards before any CA call.

### HTTP-01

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

The middleware above is the seam for an existing host application and was not itself added to the server. The optional Hosting project implements the same read-only response path as `AcmeHttp01Server(registry, listenAddress = loopback)`: `StartAsync()` binds Kestrel on the supplied IP and an ephemeral port; read `Endpoints` to discover it. Only `GET`/`HEAD` requests with the exact active path `/.well-known/acme-challenge/{token}` receive the key authorization (`200`, `text/plain`, no-store); other paths return `404`, non-`GET`/`HEAD` methods return `405` with `Allow: GET, HEAD`, and nothing is logged. `StopAsync()`/`DisposeAsync()` release the listener. The server does not configure firewalls, a public port 80 or a reverse proxy; exposing it at the validation port is the operator's deployment decision.

### TLS-ALPN-01

`ITlsAlpn01CertificateSource.TryGetValidationCertificate(serverName, out certificate)` returns a registry-owned, borrowed validation certificate for the normalized SNI name. The caller must not dispose it.

`AcmeTlsAlpn01Server(registry, listenAddress = loopback)` is a standalone minimal responder: it listens on the supplied IP and an ephemeral TCP port, negotiates only ALPN `acme-tls/1` using `TcpListener` + `SslStream` (Kestrel cannot negotiate this protocol), selects the short-lived validation certificate for the SNI name from the registry, closes after the handshake and serves no application data. Unknown SNI or a client that does not offer `acme-tls/1` fails the handshake. A standard HTTPS listener that negotiates only `http/1.1` / `h2` does not satisfy TLS-ALPN-01. The responder does not bind port 443 or configure forwarding; real validation requires the host to make it reachable at port 443 for the identifier. Tests cover real loopback ALPN handshakes and a Pebble-validated issuance.

**Bounded listener.** `AcmeTlsAlpn01Server` admits at most 32 in-progress handshakes by default (`AcmeTlsAlpn01ServerOptions.MaxConcurrentHandshakes`) and at most 4 from one source address (`MaxConnectionsPerSource`); each admitted handshake has a 10-second deadline (`HandshakeTimeout`). Connections over either limit are closed immediately after accept without starting a handler or task. The global limit is the hard resource bound; the per-source quota is a fairness guard only and is not an authentication boundary. A `SocketException` from accept while the run is not stopping is treated as transient: it increments `AcceptTransientErrors`, backs off from 50 ms doubling to 2 s (`InitialAcceptErrorBackoff`, `MaxAcceptErrorBackoff`) and retries until the listener is stopped. Any other unexpected accept failure increments `FatalAcceptErrors`, detaches the run, stops the listener and sets `IsRunning` false and `Endpoint` null. `StopAsync()` / `DisposeAsync()` cancel the accept wait or backoff, cancel and drain all handshakes, dispose the listener and complete cleanup. `StartAsync()` waits for a previous run's cleanup and can restart after a fatal accept error. `Metrics` exposes coarse connection counters only, with no SNI, certificate or peer identity. Tests inject accept failures and use real loopback connections to cover backoff, restart, saturation, timeout, cancellation and slot release; there is no load benchmark or public-port exposure test.

### Manual DNS-01 (operator confirms, across processes)

Use `ManualDns01ChallengeSolver(IManualDnsPrompt prompt)` with `AcmePersistentOrderRunner` and `allowedChallengeTypes: [AcmeChallengeType.Dns01]`:

1. `BeginAsync(domains, allowed)` stores the pending order (including the order's certificate private key and one TXT plan per authorization) and returns `AcmeOrderWorkflowStatus.AwaitingManualDns` with `ManualDnsRequests`. It does not contact validation or ask the prompt.
2. The operator publishes every requested TXT record (`RecordName`, `RecordValue`, for example `_acme-challenge.example.com`). Apex and wildcard authorizations use the same record name with different values, so publish all records returned.
3. In the same or a new process, build the workflow over the same state directory and call `ResumeAsync()`. It triggers validation for the stored plans, polls authorizations, finalizes, validates the chain, saves the certificate and calls the installer. When an authorization validates (or a pending order is discarded), the solver's prompt receives `TxtRecordCanBeRemovedAsync` for each plan. An operator still has to remove the manual TXT records; the library never edits DNS for manual plans.
4. If TXT validation fails, a retryable `challenge_failed` is returned, the pending order is discarded after cleanup notification and the previous certificate stays active. Start a new order when the records are corrected.

The prompt is the host's UI/CLI responsibility. A prompt used only for a later resume should record cleanup notifications instead of blocking for input. `DiscardPendingOrderAsync()` notifies cleanup and removes the pending order without touching the installed certificate. The opt-in Pebble test starts with one set of store objects, publishes the persisted TXT values into local `challtestsrv`, then resumes with fresh account-key, workflow, client and holder instances; it verifies the same pending order completes, the certificate is stored and installed, and both cleanup notifications are raised.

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

**Limitations:** this adapter has only been exercised against fake `HttpMessageHandler` instances in tests, including one that mirrors synthetic TXT records into local `challtestsrv` so Pebble validates an apex + wildcard order. It has not been checked against the live Cloudflare API. Do not use it on real zones without operator approval and a staging test.

## State directory

`FileAccountKeyStore(stateDirectory)` and `FilePendingOrderStore(stateDirectory)` / `FileCertificateStore(stateDirectory)` share one directory:

| File | Contents | Writer |
| --- | --- | --- |
| `account-key.json` | ES256 account private key (PKCS#8 base64), algorithm and public JWK thumbprint | `FileAccountKeyStore.GetOrCreateAsync` |
| `pending-order.json` | The single in-flight order: order/authorization URLs, account-key thumbprint, domains, allowed challenge types, pending certificate private key (PKCS#8 base64), manual TXT plans, timestamps, status | `AcmePersistentOrderRunner` |
| `certificate.json` | Last successfully installed certificate chain (PEM), its private key (PKCS#8 base64), SAN domains, validity times, order id, issue time | `AcmePersistentOrderRunner` after validation, before calling the installer |
| `renewal-state.json` | Versioned renewal metadata: domain set, consecutive failures, next attempt, last attempt/success/failure times, last outcome, last error stage and sanitized code (no message, key or token) | `FileRenewalStateStore.SaveAsync`, driven by `AcmePersistentRenewalRunner` when configured |
| `account-key.lock` | Short-lived exclusive lock file used while generating the account key | `FileAccountKeyStore` |
| `renewal.lock` | Persistent, empty advisory lock target held with an exclusive `FileStream` (`FileShare.None`) for the duration of one renewal pass; intentionally not deleted | `FileRenewalLeaseProvider` |
| `.<name>.<guid>.tmp` | Write staging file, renamed over the target; removed on failure | file stores |

- **Permissions.** The directory must be private to the current user. On Windows its DACL must be protected and grant access only to the current user (inherited or wider ACEs are rejected with `AcmeStateSecurityException`); on Unix the directory mode must be `0700` and new files are `0600`. `AcmeSecureFile.EnsurePrivateDirectory` creates new directories that way (staging directory + rename on Windows) and rejects existing insecure ones. On Windows the test environment verifies ACLs, not Unix semantics; Unix code exists but was not the tested platform here.
- **Atomic writes.** Each state update is written to a fresh temporary file in the same directory, flushed to disk, then renamed over the target. A failure leaves the previous target intact. A corrupt, unsupported-version or insecure existing file is reported (`AcmeStateException` / `AcmeStateSecurityException`) and is never silently overwritten; delete it explicitly after inspection to recover.
- **Renewal state.** `FileRenewalStateStore` uses the same permissions, atomic-write and fail-closed parsing rules (unknown JSON members are rejected). It is loaded on each pass and saved with only metadata before the runner returns, so retry delays and failure counts survive a fresh runner/workflow. State for a different configured domain set is treated as absent. It is advisory metadata, not a certificate or order store; it is not a substitute for the host's scheduler and is not encrypted beyond the directory/file protection above.
- **Account key.** `GetOrCreateAsync(factory)` holds an exclusive file lock plus an in-process gate so concurrent callers in the same host (and competing processes using this store) generate exactly one key. Loading a corrupt key fails; it does not regenerate. The caller owns and disposes returned keys.
- **No encryption at rest.** The files hold private keys in plaintext JSON inside the private directory. Backups, directory ACLs and disk encryption are the host's responsibility.
- **Single writer.** Account-key creation and optional renewal passes have cross-process locks. Pending-order and certificate stores have no cross-process locking: the host must ensure only one workflow pass uses a given state directory at a time. `AcmePersistentRenewalRunner` always holds an in-process gate; when constructed with `leaseProvider` (for example `new FileRenewalLeaseProvider(stateDirectory)`) it also holds `renewal.lock` for the duration of each pass, so a second runner in another process using the same directory returns `AlreadyRunning` without changing state or the certificate. The lease covers only this runner: it does not serialize an operator's concurrent `ResumeAsync`, another order runner, or the workflow started by a one-shot manager. Lease behavior under Unix file locking was not tested on this host.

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

Implement `ITlsCertificateInstaller.InstallAsync(TlsCertificateBundle certificate, CancellationToken)` and return `CertificateInstallResult.Success()` or `CertificateInstallResult.Rejected("reason")` (`Installed` is the success flag). If installation throws or is rejected, the workflow rolls the certificate store back to its previous value and returns `install_rejected` / `install_error`; the old certificate stays active.

A `TlsCertificateHolder` provides the atomic in-process reference swap for an installer callback (`Current`, `Generation`, `CertificateInstalled`). `InstallAsync` swaps `Current` and increments `Generation`; retired bundles are kept until the holder is disposed (there is no timed grace eviction), so repeated renewals retain old bundles until holder disposal. `AcmeCertificateSelector.ForHolder(holder)` reads `holder.Current` on every call and returns the leaf only if its domain bundle covers the SNI name (or when there is no SNI name); otherwise the handshake fails instead of presenting an unrelated certificate. The Hosting project exposes `listenOptions.UseAcmeCertificate(holder)`, which configures Kestrel HTTPS with this selector and no fixed certificate. Each new handshake sees the latest installed bundle without restarting the listener; already established TLS connections are unaffected until they close.

`AcmeHttpsEndpoint.StartAsync(IPAddress listenAddress, int port, TlsCertificateHolder holder)` is a minimal self-contained Kestrel endpoint that demonstrates replacement on a caller-chosen IP and port, including port `0` for an ephemeral port (`Endpoints` reports the bound address). It answers `GET`/`HEAD /` with `ok` over HTTPS, returns `404` otherwise, disables request logging and binds only the supplied address. It can be used to serve a dedicated VPN/administrative TLS port; it does not configure VPN routing, firewalls, HTTP/3 or QUIC, and it is not wired to any server. The host must still supply the installer callback (for example, install into the holder and return success) and decide how ownership, listening policy and errors are handled.

## Renewal runner

`AcmePersistentRenewalRunner(workflow, orderStore, certificateStore, domains, allowedChallengeTypes, retryOptions = null, timeProvider = null, logger = null, jitterSource = null, renewBeforeFraction = 1/3, stateStore = null, leaseProvider = null)` is the renewal scheduling abstraction. `RunOnceAsync()` is cheap when nothing is due and returns `AcmePersistentRenewalOutcome` (`Action`, `NextAttemptAt`, `RetryDelay`, `Workflow`, `Message`, `ConsecutiveFailures`).

- **Renewal window.** `RenewalSchedule.GetRenewalStart(notBefore, notAfter, renewBeforeFraction = 1/3)` = `notAfter - lifetime/3`; `Evaluate` returns whether renewal is due and the next window. With no stored certificate, or stored domains that do not match the configured domains, the runner starts an order (initial issuance / replacement).
- **Actions.** `NotDue` (with `NextAttemptAt`), `Installed`, `FailedRetained` (retryable; old certificate kept; `RetryDelay` and `NextAttemptAt` set), `FailedNonRetryable` (`NextAttemptAt = null`; host must alert), `AwaitingManualDns` (host must show TXT and call `workflow.ResumeAsync()`), `PendingOrderExists` (manual TXT pending; never auto-validated), `AlreadyRunning` (another pass in this process or the optional external lease is held).
- **Backoff gate.** After a retryable failure the runner returns `NotDue` with the remaining `RetryDelay` until `NextAttemptAt`; it does not call the CA again earlier. The delay is `AcmeRetryPolicy.ComputeDelay(consecutiveFailures, failure.RetryAfter, jitter)`: `Retry-After` is honoured with upward-only jitter (`[retryAfter, retryAfter * (1 + fraction)]`); otherwise exponential backoff with jitter clamped to `MaxDelay`. Success resets failures and the gate.
- **Durable gate and lease.** With `stateStore` (for example `new FileRenewalStateStore(stateDirectory)`) the runner loads state at the start of a pass and saves the resulting failure count, `NextAttemptAt`, last attempt/success/failure time, last outcome and sanitized last error stage/code before returning. A fresh runner, workflow and store instances over the same directory therefore observe the remaining backoff and do not contact the CA before `NextAttemptAt`; after a successful retry the reset and next renewal window are durable. State for a different domain set is ignored. With `leaseProvider` (for example `new FileRenewalLeaseProvider(stateDirectory)`) a pass also requires the cross-process `renewal.lock` lease; if it is unavailable the outcome is `AlreadyRunning` and no state, order or certificate is changed. Both parameters are optional and trailing; omitting them preserves the earlier in-memory behavior.
- **Resuming.** If a retryable attempt left an automatic-stage pending order, the pass at `NextAttemptAt` resumes that order instead of creating a new one. After an operator publishes manual TXT and explicitly calls `workflow.ResumeAsync()`, a later `RunOnceAsync` sees the fresh certificate and reports `NotDue` with the next window.
- **No built-in timer in this library.** A consuming host owns the loop (for example a `PeriodicTimer` calling `RunOnceAsync`) and decides how to alert on `FailedNonRetryable`, `AwaitingManualDns` and `NextAttemptAt`. `TsubasaSharp.V1.ServerHost` supplies such a background loop and persists renewal state and a per-pass local file lease.
- **Known gaps.** Without `stateStore`/`leaseProvider` the gate is only in memory and single-process. Even with them, pending-order and certificate files remain single-writer files and the lease only coordinates renewal-runner passes, so do not concurrently run an operator workflow pass or another order runner against the same directory. The lease is a local filesystem lock, not a distributed lease (and was tested on Windows only). A fresh runner state is only as durable as the supplied store's filesystem; corruption fails closed. The rate-limit `Retry-After` and jitter paths are verified with the mock CA; the Pebble integration verifies real CA unavailability retention and cross-instance backoff rather than forcing Pebble's rate limiter.

## Domain ownership

`AcmeDomainOwnershipRegistry` is a process-local arbiter for declaring which component may manage a certificate domain, for example `acme` versus `manual`. The host must claim every domain before wiring a manager or renewal runner; claims are not persisted and the registry does not change any host configuration. `Claim(ownerId, domains)` is all-or-nothing, `Register(ownerId, domains)` releases its claims on disposal, and `TryGetOwner` / `IsOwnedBy` / `AssertOwnedBy` inspect the current state. A wildcard claim such as `*.example.com` overlaps its direct children (for example `www.example.com`) but not the apex or deeper names; different owners cannot hold overlapping scopes. The same owner can extend its set.

`AcmeCertificateManager` and `AcmePersistentOrderRunner` accept optional trailing `ownershipRegistry` and `ownershipOwnerId` constructor parameters (supply both or neither). Before any account or CA call they require every requested normalized domain to be owned by that id; a missing or different owner produces a non-retryable `Planning` failure with code `domain_ownership_conflict`. The registry is not connected to TsubasaSharp.V1.Cover or its existing manual certificate manager: that integration and startup configuration ownership assignment remain host work.

## Logging

Pass an `IAcmeLogger` implementation (default `NullAcmeLogger`). Messages are expected to be safe for operator logs: the library logs fixed event names and certificate/domain/order identifiers, never private keys, PKCS#8/PEM text, tokens, JWT payloads or raw state JSON. Tests inspect log output to verify that none of the generated private-key material appears. Custom loggers should not add request/response bodies or Authorization headers.

## Testing coverage

The suite has 132 tests: 127 default tests and 5 opt-in Pebble tests. Without the Pebble environment variables the 5 opt-in tests are skipped; the 127 default tests pass in `Release` and `Debug`. With those variables pointed at local Pebble v2.10.3 binaries, all 132 tests pass in both configurations; only the throwaway loopback CA issues certificates.

- RFC 8555 flow against the mock CA: multi-SAN HTTP-01, account reuse and terms agreement, TLS-ALPN-01 artifact validation, nonce retry, rate-limit `Retry-After`, 503 backoff, polling timeout, finalize failure keeping the old certificate, untrusted-root rejection unless pinned.
- Challenge models and key authorization, manual DNS wait/resume/decline/wrong TXT, apex + wildcard records, registry expiry/replacement/disposal and mock-CA end-to-end HTTP-01 / TLS-ALPN-01 lookups, automatic DNS provider solver visibility polling/timeout/cleanup and Cloudflare fake-handler tests (pagination, errors, token not logged, timeout, 429/503).
- File stores: permissions/ACL checks, concurrent account-key creation, corruption refusal, atomic save rollback, certificate bundle round-trip; persistence of manual TXT plans and cross-process `ResumeAsync`; installer rejection/exception rollback; renewal scheduling, retry gating, Retry-After, exponential jitter, manual DNS awaiting an operator; log hygiene.
- Bridge and hosting tests: domain ownership claims/conflict planning failure; renewal metadata store round-trip, failed parse fail-closed, exclusive lease across two providers, rate-limit backoff surviving fresh runner/workflow/store instances, external lease refusal and recovery; selector and wildcard coverage; real loopback Kestrel HTTP-01 listener responses; real loopback TLS-ALPN-01 handshake accepting only `acme-tls/1` for a registered SNI; Kestrel HTTPS on an arbitrary ephemeral port hot-swapping a new certificate for new handshakes while an established connection keeps its old certificate.
- TLS-ALPN-01 responder hardening tests use a fault-injection accept delegate and real loopback sockets: transient accept errors back off exponentially and then serve; unexpected accept errors fault the run, clear `IsRunning`/`Endpoint` and allow restart; stop during error backoff cancels without a fatal count; global and per-source saturation reject without starting handlers and recover after connections release; handshake timeout frees slots; `StopAsync`/`DisposeAsync` cancel stalled handshakes within seconds; invalid limits are rejected.
- Opt-in Pebble v2.10.3 tests, each using a throwaway local CA and `challtestsrv` on loopback: HTTP-01 order/challenge/finalize/download/install; DNS-01 apex + wildcard through the Cloudflare adapter boundary against a synthetic API handler that mirrors TXT into local `challtestsrv` and cleans it up; TLS-ALPN-01 validation of the presented `acme-tls/1` certificate; persisted manual DNS order resumed with fresh workflow/store/holder instances after publishing TXT, installing and requesting cleanup; renewal with the CA shut down retaining the old certificate and persisted backoff surviving a fresh runner instance (which returns `NotDue`).

Not tested or not present: any public CA, live Cloudflare or public DNS change; load or rate-limit benchmarking of the TLS-ALPN listener, spoofed/resolved source-address distribution, or exposing it on a public port; proof that public ports 80/443 are reachable through firewalls, NAT or a reverse proxy (Pebble reaches only loopback ephemeral listeners here); installing a test CA root into an operating-system trust store (it is pinned in-process only); encryption of state files; Unix file-lock/ACL behavior on this host (Windows tests only); multi-host or distributed leases; account key rollover; external account binding; revocation or OCSP/ARI; RSA/other key types; DNS CNAME delegation or DNSSEC propagation checks; concurrent orders; a built-in scheduler/timer in this library; Kestrel HTTP/3/QUIC hot reload; timed disposal of retired certificate bundles; persistence of domain ownership; VPN data-plane configuration; or a production deployment. `TsubasaSharp.V1.ServerHost` composes the renewal runner with a background loop and Cover; its loopback tests cover HTTP-01, TLS-ALPN-01 (including local Pebble), manual DNS-01 across host restarts and Cloudflare DNS-01 through a fake API. The Cloudflare adapter has no live credentials and was not exercised against real Cloudflare.

## Integration checklist

1. Add project references to `TsubasaSharp.Acme` and, when using the hosting adapters, `TsubasaSharp.Acme.Hosting` in the host project. The core library, hosting adapters and test project are included in the repository solution.
2. Decide which component owns each domain (ACME or the manual certificate stack), claim it in `AcmeDomainOwnershipRegistry`, and pass the registry and owner id to the manager/order runner. Do not let a second manager manage the same name; integration with the existing manual certificate stack is not supplied.
3. Provide `ITlsCertificateInstaller` that installs into `TlsCertificateHolder` or another hot-swap seam; keep the previous certificate on rejection/exception. For Kestrel, call `listenOptions.UseAcmeCertificate(holder)` with a caller-chosen IP/port, or use `AcmeHttpsEndpoint` only as the minimal dedicated-endpoint pattern. Confirm VPN/admin routing and renewal behavior outside this prototype.
4. Register `AcmeChallengeRegistry`; use `AcmeHttp01Server`, `AcmeTlsAlpn01Server` or the HTTP-01 middleware seam as appropriate, and make the challenge reachable on the public validation port only after operator approval. Never expose TLS-ALPN validation certificates as normal HTTPS endpoint certificates.
5. Own the scheduler loop calling `AcmePersistentRenewalRunner.RunOnceAsync()`; configure `FileRenewalStateStore` and `FileRenewalLeaseProvider` on the same private directory, surface manual TXT plans/cleanup and `FailedNonRetryable`, and do not run concurrent operator workflows against that directory.
6. Treat state files as secrets in plaintext (private directory, backups, disk protection) and inspect failures before deleting a fail-closed store. Only configure a real CA or live DNS provider after explicit operator approval and staging validation; use `trustedRoots: null` for a publicly trusted CA and pin only isolated test CA roots in tests. Never trust Pebble's throwaway root outside the test.
