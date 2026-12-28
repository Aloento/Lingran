# TsubasaSharp.Cli

A bounded, foreground client command-line host. It loads a strictly validated client
configuration, resolves explicitly referenced operator credentials, composes the real client
host for the selected carrier (HTTP/2 by default, HTTP/3 only by explicit opt-in), and exposes
its existing loopback SOCKS5 / HTTP CONNECT listener, including SOCKS5 UDP ASSOCIATE for
explicit numeric datagram targets. It is a development slice, not an installer, GUI or service.

## English

```text
tsubasa check-config --config <client.json> [--secret-file-root <directory>] [--check-secrets] [--trust-root <file>]
    [--dns-trust-root <file>] [--carrier <http2|h3>] [--h3-helper <file>] [--h3-server-name <name>]
    [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]]
    [--rule-set-store <directory>]
tsubasa run --config <client.json> [--secret-file-root <directory>] [--trust-root <file>]
    [--dns-trust-root <file>] [--carrier <http2|h3>] [--h3-helper <file>] [--h3-server-name <name>]
    [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]]
    [--rule-set-store <directory>]
tsubasa rule-sets-bootstrap --store <directory>
tsubasa system-proxy-restore --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory>
    [--system-proxy-service <name>]
tsubasa system-proxy-recover --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory>
    [--system-proxy-service <name>]
tsubasa help
```

- `check-config` loads the explicit JSON file through `ConfigCodec` / the client host config
  loader, validates every client-host capability gate, compiles and probes the CLI default-route
  policy, and prints an accepted plan summary. Without `--check-secrets` it does not resolve
  credentials (it does validate explicitly supplied helper and trust-root inputs). With
  `--check-secrets` it resolves credentials, composes the selected real host through
  `HttpLaneClientHostComposer` (the default) or `H3ClientHostComposer` (with `--carrier h3`),
  disposes it, and reports `secrets: resolved` and `composition: accepted`; it does not start
  listeners, connect to a carrier, or launch the HTTP/3 helper.
- `run` performs the same validation, then starts the real host and blocks in the foreground.
  It prints the bound loopback listener and exit states, and Ctrl+C stops it cleanly
  (`run: stopping`, `run: stopped`, exit 0). A rejected startup prints a sanitized diagnostic
  and exits 1. Usage errors exit 2; help exits 0.
- `rule-sets-bootstrap --store <directory>` explicitly initializes a new app-owned rule-set store
  offline from the embedded pinned v20261227 canonical release. It needs no client config or
  credentials, accepts no other option, and makes no network request. The existing Feed envelope
  writer and Update validator compile all 16 sets before `state.json` commits the initial bundle.
  It prints `rule-sets: bootstrap initialized ...` or `rule-sets: bootstrap already initialized ...`.
- Diagnostics go to stderr in the form `error: <code> [<json-path>]: <message>`. Exit path and
  status lines go to stdout. Warnings, such as the policy note that an auto contender has
  unknown latency, remain visible and do not reject a valid plan.
- `--trust-root <file>` is an optional explicit trust bundle for the HTTP/2 lane and is
  **required** for HTTP/3. It replaces platform trust for every configured node and must
  contain 1-64 PEM `CERTIFICATE` blocks within a 1 MiB file. Non-certificate blocks, private
  keys, malformed or non-UTF-8 content, and unreadable or oversized files fail closed with a
  sanitized diagnostic before secret lookup. HTTPS, TLS 1.3, certificate validity and configured
  hostname verification are not relaxed. Without this option HTTP/2 uses platform trust; HTTP/3
  has no platform-trust or insecure-loopback mode.

### Carrier selection and HTTP/3

`--carrier http2` is the default. Omitting `--carrier` and explicitly selecting `http2` produce
the same plan summary, host composition and HTTP/2 behavior as before. There is no implicit
carrier inference from the endpoint, helper path or availability of a helper. HTTP/3 is enabled
only by the explicit `--carrier h3` option:

- `--h3-helper <file>` is required with `--carrier h3`. It must be a fully-qualified path to an
  existing executable regular file (a `.exe` file on Windows, with an execute bit on Unix). The
  CLI resolves no default and does no `PATH` lookup. Invalid, missing, directory, non-executable
  or unreadable paths fail before trust-root loading or secret lookup with a sanitized
  `cli.h3_helper_*` diagnostic; paths are not echoed. The helper is the operator's build of the
  separate Go module `src/TsubasaSharp.H3Client.Helper`. It is not bundled, discovered or
  installed by this repository's CLI, and there is no production single-file installer here.
- `--h3-server-name <name>` optionally overrides the SNI and certificate hostname-validation
  target for every node. Without it the effective name is the node's `serverName` or the
  endpoint host, as supplied to the real H3 composer. The override and every effective node
  name are validated using the H3 server-name rules before trust-root loading or secret lookup;
  a name not covered by the server certificate still fails the helper's normal TLS
  verification. This option cannot relax verification.
- Both `--h3-helper` and `--h3-server-name` are rejected as usage errors unless `--carrier h3`
  is selected. `--carrier h3` also requires `--trust-root <file>`. The helper path and server
  name are never printed.

With `--carrier h3`, the CLI calls `H3ClientHostComposer.CreateHost` with the operator's
helper path and trust roots, the normal per-node bindings, `H3ClientNodeBinding` and
`H3ClientAuthenticationGate`, and the existing client host policy context. It requests the real
`Ts1SessionRuntime` via `PreferredCarrier = Ts1CarrierKind.QuicHttp3`. The plan's pools, default
policy, loopback SOCKS5/HTTP CONNECT entry and TCP exit are unchanged. The H3 composer applies
its default lane path `/api/stream`, default packet sizes and timeouts; the node endpoint is
therefore the HTTP/3 authority and UDP port (for example `https://127.0.0.1:443/`), and must
satisfy the existing strict HTTPS endpoint/path rules. `--h3-server-name localhost` is the
normal way to select a certificate name that differs from a numeric endpoint host.

The H3 exits contain only the single H3 carrier factory and node-bound authentication gate
created by `H3ClientHostComposer`. There is no HTTP/2 or direct-TCP factory in that host, and
there is no fallback: if the H3 helper, QUIC connection, TLS 1.3 or TS1 authentication fails,
the flow fails rather than trying another carrier. HTTP/3 uses the existing standard HTTP/3
datagram carrier over QUIC v1, TLS 1.3 and ALPN `h3`. No 0-RTT, session tickets, insecure mode
or relaxed certificate validation is enabled by the CLI, and no performance, anti-detection or
production-readiness claim is made.

The CLI's H3 composition layer only binds the existing H3 client components. Helper processes
are started lazily by the existing carrier on an H3 connection attempt (never by
`check-config`), and are owned by the carrier/session; the normal `run` cancellation path stops
the host and disposes its exits. The CLI adds no independent supervisor. The helper path and
its local IPC channel remain operator deployment obligations; see the H3Client and
ClientHost.H3 READMEs for those limits.

### Explicit DNS and domain targets

Custom DNS is available only when the document explicitly sets `dns.mode` to `custom` with
pools and a default pool. The CLI then creates an in-process restricted `DnsHost` from the
validated `dns` section and injects its `DnsHostDomainResolver` through
`ClientHostOptions.DomainResolver` into the composed client host. It reuses the DNS host's
router, cache, pools and UDP/TCP/DoH/DoT transports. It never starts a DNS listener (no DNS
socket or port is opened), and `check-config` makes no DNS query. Creating the DNS host is
in-process only; no query is sent before the first domain TCP CONNECT or SOCKS5 UDP datagram.

For a name accepted by the restricted DNS router, the resolver supplies its addresses. Each
resolved address is re-evaluated by the real compiled policy: only an address routed to a policy
exit can be used, and then it is connected or sent through the configured TS1 exit and default
pool. A negative answer, resolution failure, timeout or other DNS error fails that request
through the real entry error path: TCP SOCKS5 and HTTP CONNECT receive their normal error, and a
UDP datagram receives no reply. It never falls back to an OS resolver, direct connection or an
A-only retry. Without custom DNS pools domain-name TCP CONNECT and UDP targets fail closed, and
`dns.mode: system` does not enable DNS. Custom DNS with fake-IP
(`fakeIp.enabled` or non-empty prefixes) is rejected with `cli.dns_fakeip_unsupported` before a
listener is opened or secrets are resolved. `--dns-trust-root` without custom DNS is rejected as
`cli.dns_trust_root_unexpected`. It is a distinct input from the carrier `--trust-root`: each
bundle applies only to its own transport.

`--dns-trust-root <file>` is required whenever any configured pool contains a `doh` or `dot`
upstream; missing it yields `cli.dns_trust_root_required` at the first encrypted upstream path.
The certificate bundle uses the same strict 1-64 PEM CERTIFICATE validation, with
`cli.dns_trust_root_unreadable`, `cli.dns_trust_root_too_large` and
`cli.dns_trust_root_invalid` diagnostics. Only this explicit bundle is installed as the DNS
host's trust roots; the platform trust store is never used implicitly. Certificate validity,
hostname verification and TLS are not relaxed. A hostname DoH/DoT upstream needs a bootstrap
address, which the current client configuration schema does not carry, so the in-process DNS
host rejects it with `cli.dns_host_rejected` (`bootstrap_required`) and no OS-resolver fallback.
An IP-literal DoH/DoT upstream with `--dns-trust-root` passes those gates; this slice does not
claim a real loopback DoH/DoT exchange in its tests.

These custom DNS options do not create a local DNS server or listener, fake-IP, TUN, rule-set
references, LAN sharing, an OS DNS setting, IPv6 OS environment configuration or routes, or
transparent capture, and they do not change operating-system proxy settings. This in-process
DNS host is used for SOCKS5 TCP CONNECT, HTTP CONNECT and SOCKS5 UDP ASSOCIATE domain-name
targets. Without custom DNS, domain-name UDP fails closed without using an OS resolver. With
custom DNS, domain UDP replies preserve the original domain in the SOCKS5 UDP header and each
resolved address passes the real policy re-evaluation before dispatch. Numeric UDP is routed by
policy without a DNS query. UDP/53 is not special: it is an ordinary policy-routed datagram and
is never sent to the system resolver or direct. IPv6 OS environment behavior remains the
platform's and is not configured by this CLI.

### Explicit managed system proxy

Managed operating-system proxy settings are an explicit per-run opt-in. `systemProxy.enabled: true`
alone is rejected by `check-config` and `run` before a listener is opened with
`cli.system_proxy_consent_required`; consent flags supplied while `systemProxy.enabled` is false are
also rejected (`cli.system_proxy_consent_unexpected`). `--system-proxy-consent` and
`--system-proxy-app-data` must be supplied together on `check-config` and `run`, and on both
maintenance commands. Consent is never stored in config, an environment variable or a service.

- `--system-proxy-consent <windows|linux-gnome|macos>` selects the managed plan and backend for this
  process. `windows` constructs the live current-user HKCU Internet Settings backend only on
  Windows; `linux-gnome` constructs the per-user GNOME `gsettings` backend only on Linux; `macos`
  constructs the `networksetup` backend only on macOS and also requires
  `--system-proxy-service <name>` (a non-empty name without control characters, surrounding
  whitespace or a leading dash). Unsupported platforms fail closed with
  `cli.system_proxy_platform_unsupported`; a headless Linux session, missing gsettings/networksetup
  tooling or another backend failure is reported rather than falling back. Linux environment-only
  proxy settings are not offered by this CLI.
- The plan is generated only from the already validated `localProxy` loopback endpoint by the
  matching canonical `SystemProxyPlanner`, then checked by `SystemProxyPlanValidator`. The CLI
  accepts no arbitrary targets, shell strings or user-supplied commands.
- `--system-proxy-app-data <directory>` must be an existing absolute, non-reparse directory no longer
  than 1024 characters, not a filesystem root, with no control characters. An existing
  `<app-data>/system-proxy` must be a plain directory and its `journal.json` and `writer.lock` must
  be plain files; paths are never echoed in diagnostics. The manager journals only fields it changes
  below that directory before mutating them. A journal can contain sensitive previous values, so
  protect the app-data directory. If any journal already exists, `check-config` and `run` fail
  before listening with `cli.system_proxy_recovery_required`; a normal start never overwrites it,
  calls recovery or adopts it silently.
- `check-config` with valid consent checks the mode, app-data, plan and pending-journal gate and
  reports `system-proxy: configured consent=<mode>`. It does not apply proxy values, start a
  listener, create a journal or remove one; `--check-secrets` does not change that.
- `run` validates and preflights first, starts the loopback listener, then calls `ApplyAsync`; it
  keeps listening only after a successful apply. On Ctrl+C or normal exit it calls `RestoreAsync`
  without cancellation before it stops the listener and host. A failed apply, failed restore,
  conflict, corruption or reported backend failure returns nonzero and reports only the bounded
  `outcome=... state=...` (never raw backend messages or values). After a failed apply or restore the
  CLI does not claim the previous settings were restored and stops the listener; the retained journal
  can require explicit recovery. Cancellation during apply relies on the manager's rollback: a
  verified rollback with no remaining journal or a successful restore returns zero; unverified
  rollback, a retained journal or a failed restore returns nonzero.
- `system-proxy-restore` and `system-proxy-recover` are explicit maintenance commands. They take the
  same consent, app-data and (for macOS) service flags, reject `--config` and unrelated options, do
  not start a listener, and operate on that mode/directory's journal. They report the bounded outcome
  and return zero only for a verified successful or already-complete result. Failures retain the
  journal and return nonzero; foreign changes and corrupt journals are refused without overwriting
  them. A clean directory is an idempotent no-op.

This is a foreground lifecycle: it adds no watchdog, daemon, OS service, auto-restart, automatic
crash or power-loss restoration, or WinINet broadcast. A crash can leave OS proxy settings pointing
at a dead loopback listener until an operator explicitly recovers. Applications that cache proxy
settings may need a restart after a Windows registry change. The CLI does not configure system-wide
or other-user settings, WinHTTP, WPAD, PAC, macOS service discovery or automatic proxy configuration,
and it does not clear unrelated proxy fields. The automated lifecycle tests use an injected
in-memory backend and a loopback-only test host; the real platform adapters were not exercised
against a real registry, gsettings or networksetup in this change.

### Configuration and secrets

The config path is mandatory and is not echoed. Parsing, validation, size and unknown-field
rules come from the existing config and client-host modules. The CLI accepts the explicit
custom DNS form and the explicit `systemProxy.enabled` opt-in described above, and additionally
rejects `SecretReferenceKind.Store`. Fake-IP, TUN, LAN sharing and every
other unwired capability rejected by `ClientHostConfigLoader` fail closed with diagnostics before
a listener is opened. The CLI owns the system-proxy gate so that loader does not silently ignore
`systemProxy.enabled`: enabling it without the per-run flags is rejected (see above), never
silently omitted. There is no direct, plaintext or unconfigured fallback.

The CLI also accepts ordered `policy.rules` and rule-set references in `policy.ruleSetIds`; the
Config README defines the rule syntax. Without `--rule-set-store`, rule sets are loaded from the
embedded built-in catalog, and an unknown id or version mismatch rejects the document before any
listener opens. A document without `rules` keeps the existing default-pool-only routing.

`--rule-set-store <directory>` is an explicit opt-in accepted only by `check-config` and `run`.
The directory must already contain an initialized `RuleSetBundleStore` (`state.json`); the CLI
never creates or repairs it and never falls back to the built-in or legacy sets when this option
is present. `check-config` loads `ActiveBundlePolicyRuleSetCatalog` from the store's persisted
`Current` bundle, compiles the full 16-set policy, and prints `rule-sets: active ...`; it makes
no network requests and is read-only: it does not construct a store, create directories, clean
`staging`, or write files. Missing, invalid, incomplete, or tampered bundles fail closed before a
listener opens (or before the host starts for `run`). The default path without this option is
unchanged.

`tsubasa rule-sets-bootstrap --store <directory>` is the explicit offline first-install path.
It accepts only `--store` (not config, secret, trust, proxy, carrier, or `--rule-set-store`
options) and performs no network request. The destination must be absent, empty, or contain only
recognizable store-owned `bundles`/`staging` leftover directories; a file or any other non-empty
destination is rejected untouched. The command takes defensive copies of the already verified
embedded v20261227 v5 encodings, generates the app-owned Update manifest with the existing Feed
writer, and validates/compiles every set through the existing Update store before its
`state.json` commit. A fresh bootstrap creates the pinned bundle
`v20261227-7d40a8d226eb171c` and uses the pinned public v20261227 publication time
`2026-12-27T06:56:09Z` (the canonical manifest's `source.generatedAt` is a different field).
Rerunning against an initialized verified store is idempotent: it revalidates without changing
`state.json`, including after a feed update or a manual rollback; it never resets Current,
Previous, or the rollback marker. A damaged initialized store is rejected, not repaired.

During `run`, after host composition the CLI starts a foreground `RuleSetFeedScheduler` on the
same store. It waits for the persisted daily gate (backoff after failures), runs at most one
check at a time, wakes at the next due time, and is cancelled and observed before the host and
system proxy stop. It uses only the existing authorized GitHub feed contract and injected
runtime for tests; no update data is passed to the live policy compiler. A successful update
atomically switches the store's `Current` bundle for the next start, prints
`rule-sets: updated ...; restart required, live policy remains <version>`, and requires a
restart to compile and use it. A failed check prints bounded result/reason lines, records
backoff state, and leaves the host running on its startup policy and last-good store bundle.
There is no hot reload or silent fallback. A store rollback is likewise adopted only by a later
load/start, never by replacing the running snapshot. See the RuleSets.Feed README for the
allowlist, integrity checks, limits, and scheduler contract.

**Single writer; no concurrent-writer protection.** Only one writer may use a store root at a
time. Do not run `run` (including its daily scheduler), `rule-sets-bootstrap`, rollback, or any
other store mutator concurrently against the same directory. There is no OS lock or lease and no
cross-process coordination; constructing `RuleSetBundleStore` clears `staging`, and the Update
service serializes only its own in-process calls. `check-config` itself does not create, clean,
or write anything, but it is not a lock or a consistent snapshot against a concurrent writer: a
writer can replace or stage files during validation, which can reject the check or race with a
reader. Serialize all access by stopping or otherwise excluding writers before `check-config`,
and run bootstrap in a maintenance window with no active `run` on that store.

Only environment and file credential references are resolved, by the CLI itself. An environment
reference names the variable; a file reference names one bare file under the explicit
`--secret-file-root`. The root must exist. Files must be regular, non-reparse owner-only files
(4096-byte cap, UTF-8, optional trailing CR/LF removed) and are checked for group/other or broad
(non-owner) ACL access. Resolved values are held in managed memory, passed to the existing
`ClientHostSecretLoader` as TS1 credentials, cleared on disposal, and never printed. Diagnostics
do not include reference names, values or filesystem paths. There is no plaintext token in
config, command line or committed fixtures.

For H3, the bearer is carried to the helper only in the helper protocol's JSON HELLO on its
redirected stdin (the existing helper/stdio seam). After the normal secret provider resolves
environment references, H3 composition removes those credential variables from this CLI
process's environment before any helper can be launched, so the helper child cannot inherit
them either. `--h3-helper` never accepts a token, no bearer is added to command-line arguments
or a helper-specific environment variable, and nothing is written to a token file or logged.
File credential references are unchanged. The helper inherits only the CLI's remaining process
environment, not these credential variables.

### Actual routing scope

The CLI builds one compiled rule-based policy. Explicit `policy.rules` are evaluated in declared
order by the first-match-wins engine; the first matching rule can block, reject or route to its
named pool. Missing or unknown facts skip the conditions that require them instead of matching
broadly. When no explicit rule matches, the compiler's terminal match-all route sends the flow to
the configured `policy.defaultPool`, subject to the protection boundary below. Pools map to the policy selector kinds Auto, Smart, Manual, Failover and
LoadBalance. Startup policy probes use synthetic all-Healthy observations (unknown latency) only
to validate the compiled rule and pool shape; this is not runtime health and is never installed on
the host. At each TCP/UDP flow or resolved-address decision, ClientHost replaces the evaluation
context's health with a fresh snapshot derived from the live TS1 session runtimes (caller-supplied
static health cannot override it). Only a Connected runtime with an open session is Healthy;
Unavailable, Faulted and Closed are Unhealthy; Idle, Connecting and Reconnecting are Unknown. A Connected runtime with a missing or closed session is also Unknown, and health is never Degraded. Health does not probe destination, latency or exit acceptance; no separate network probe is performed. `run` prints the runtime exit health; `check-config` and initial validation use a separate synthetic healthy context only for startup shape probes. With no eligible connected candidate, routing fails closed
without direct fallback. Manual selection and LoadBalance sticky affinity are preserved while
the chosen runtime is usable; selection changes only for a later flow/address decision. Once an
exit accepts a flow or its payload, that flow is never silently rerouted to another node; an
unusable selection reports failure; a narrow pre-dispatch race fails cleanly. There is no multi-node retry or supervisor, and the session
runtime's own reconnect behavior is used as shipped.

`run` exposes the existing real `ClientHost`: a loopback-only entry listener supporting SOCKS5
and HTTP CONNECT, numeric-IP TCP CONNECT destinations, SOCKS5 UDP ASSOCIATE for explicit numeric
IPv4 and IPv6 datagrams, and (with explicit custom DNS) domain-name TCP CONNECT and domain-name
SOCKS5 UDP targets resolved in-process as described above. Without custom DNS, domain-name TCP
CONNECT and UDP targets fail closed. Each DNS answer for a UDP domain flow is re-evaluated against
the real policy before dispatch; a denied or protected answer never reaches the exit or a direct
path. Domain UDP replies from the exit preserve the original domain header. The CLI policy bridge
validates a numeric UDP probe alongside the TCP probe against the same compiled rules and
protection policy. Only a route to a policy exit is dispatched. An explicit rule may route
private destinations to a pool; destinations classified as platform-protected or local by the
available facts keep their built-in protection decision. The current ClientHost supplies domain,
IP, port and transport facts but not interface-address sets, so local classification is limited
to the facts it actually has (for example, equal source and destination addresses). An unmatched
private destination that reaches the terminal
route keeps its protection decision instead of selecting the default pool. Direct decisions
never authorize CLI egress, and policy or server denial never falls back to direct. UDP/53 is
not treated as a DNS shortcut; it is routed only as an ordinary
UDP destination through the selected TS1 exit. The existing entry/exit limits govern
associations, per-destination flows and datagram sizes; oversized datagrams are dropped rather
than truncated, and closing the association cleans up its flows. The shared `ClientHost` enables
this same TS1 path for the HTTP/2 and HTTP/3 carriers. The explicit managed system-proxy
lifecycle above is the only OS-proxy control; TUN, fake-IP, LAN sharing and
other unwired features remain rejected. HTTP/2 uses the existing composer with its default
`HttpLaneClientHostOptions` (lane path `/api/stream`, default packet/queue bounds). No installer,
GUI, service, supervisor, TUN/route control, ACME or automatic proxy configuration exists; the
managed system-proxy lifecycle is foreground-only. Platform TLS requirements are those of the
selected carrier and are not relaxed here (in particular, there is no TLS 1.2 fallback).

### Verify

`dotnet build src/TsubasaSharp.Cli/TsubasaSharp.Cli.csproj -c Release`

`dotnet test tests/TsubasaSharp.Cli.Tests/TsubasaSharp.Cli.Tests.csproj -c Release`

The tests use synthetic tokens, placeholder endpoints, temporary owner-only files and loopback
sockets only. Unit tests exercise strict config and trust-root rejection, H3 option/preflight
rejection, the absence of helper launch during composition, credential/environment scrubbing,
real composer validation, the CLI policy bridge and a test-injected real `ClientHost` over
loopback via `CliCommandLine.ServeHostAsync`. The policy bridge tests also check truthful UDP
probe facts (UDP transport, explicit numeric destination and source endpoint/port) and that local
or private UDP destinations do not select a policy exit. DNS tests cover the CLI gates and strict DNS trust
root, typed fake-IP/system/encrypted-upstream rejections, and a real loopback `DnsHost` over a
UDP upstream through the test connector seam (not a production carrier or encrypted-DNS proof).
Rule-set store tests use a synthetic 16-set store, a fake GitHub HTTP handler, and
`ManualTimeProvider`; they exercise offline `check-config`, update-to-catalog reload and real
`PolicyEvaluator` matching, failed-check preservation of the startup policy, and the scheduler
in a real in-process composed `ClientHost` through an internal lifecycle seam. They do not use
the live network or prove a compiled-process carrier run with `--rule-set-store`. Bootstrap tests
cover fresh offline initialization, idempotent repeat, non-reset of an updated and rolled-back
store, damaged/unknown destination rejection, and preservation of a concurrent writer's staging
sentinel and absent staging by read-only `check-config`; policy-catalog tests use non-default
store limits and the configured manifest cap.

System-proxy unit tests use a test-only in-memory backend injected through an internal runtime seam
(visible only to the CLI test assembly; the shipped CLI has no environment or configuration switch
for it). They cover config-enabled-without-consent and unexpected-consent rejection, consent on an
unsupported platform, `check-config` without writes, strict app-data rejection, listener-ready before
apply and restore before listener stop (with repeated `StopAsync` idempotence), the cancellation
path, apply failure, restore failure with explicit recovery, stale-journal start refusal,
foreign-change and corrupt-journal refusal without overwrite, and non-echo of synthetic sentinel
values. They do not exercise a real OS adapter. The compiled-process E2E suite separately checks that
an enabled system proxy without explicit consent is rejected before listening with no OS mutation;
there is no compiled fake lifecycle, so the ordering evidence is the in-process fake-host/fake-backend
tests.

`dotnet test tests/TsubasaSharp.EndToEnd.Tests/TsubasaSharp.EndToEnd.Tests.csproj -c Release --filter FullyQualifiedName~CliEndToEndTests`

These are loopback-only child-process tests against a real `ServerHost` HTTPS/TLS 1.3 HTTP/2
lane and TCP exit: they drive the compiled `run` command, SOCKS5 or HTTP CONNECT, environment
or owner-only file credentials, the explicit trust root, echoed traffic and shutdown cleanup.
One compiled CLI fact adds a loopback UDP DNS server for explicit custom DNS and drives domain
SOCKS5 and HTTP CONNECT flows through the same real exit path; another checks that fake-IP and a
DoH upstream without `--dns-trust-root` are rejected before listening. These checks also verify
that the synthetic token is never printed. Additional compiled CLI UDP facts drive SOCKS5 UDP ASSOCIATE through the real HTTP/2 exit path,
with a test-only exit connector mapping documentation addresses to loopback echoes. They cover
numeric IPv4 and IPv6 echoes, a 65,497-byte boundary payload, server allowlist denial for an
unlisted public target, loopback numeric UDP rejection, association cleanup and credential
non-disclosure. Domain UDP facts cover rejection with no custom DNS. With a loopback custom DNS
responder they check a resolved domain flow whose echoed reply preserves the original domain
header, a numeric flow sharing the same association, and loopback/private DNS answers blocked by
policy before any exit authorization or connector call. The HTTP/2 TLS tests, including the DNS
domain flows and these UDP facts, are skipped on platforms that cannot negotiate TLS 1.3 (for
example Windows 10); a skip is not passing evidence. No network access beyond loopback is used.

The opt-in compiled CLI HTTP/3 fact is gated separately. Build the two Go artifacts (for example
with `bash src/TsubasaSharp.H3Client.Helper/build.sh` and
`bash src/TsubasaSharp.Edge.H3/build.sh`, with a Go toolchain matching their `go.mod`), then:

```text
TSUBASA_H3_CLI_E2E=1
TSUBASA_H3_CLI_E2E_HELPER=<absolute path to the built h3-client>
TSUBASA_H3_CLI_E2E_EDGE=<absolute path to the built h3-edge>
dotnet test tests/TsubasaSharp.EndToEnd.Tests/TsubasaSharp.EndToEnd.Tests.csproj -c Release --filter FullyQualifiedName~CliH3EndToEndTests
```

The fact starts a real `ServerHost` HTTP/3 sidecar with the operator-built `h3-edge`, composes
the compiled CLI with `--carrier h3 --h3-helper ... --h3-server-name localhost`, and drives an
SOCKS5 flow through the real Go `h3-client` helper, QUIC v1/TLS 1.3/ALPN `h3`, the TS1
runtime, policy and TCP exit to a loopback echo server. It checks the reported `QuicHttp3`
carrier, token absence from arguments/output/files, that the loopback server offers only its
HTTP/3 sidecar (no HTTP/2 lane), and helper-process and CLI host shutdown after the flow.
Without the three environment variables the fact is explicitly skipped with a reason; a skip
is not passing evidence. Enabling it in CI requires building both Go modules and supplying
those three variables to that test step. (The H3 fact uses the Go helper's own TLS stack, so
it is not limited by Windows Schannel; the HTTP/2 facts above retain their platform TLS 1.3
skip condition.)

## 中文

这是一个边界明确的前台客户端命令行宿主：严格加载经过验证的客户端配置，显式解析操作者提供的
凭据引用，按所选 carrier 组装真实客户端宿主（默认 HTTP/2；只有显式 opt-in 才启用 HTTP/3），
并暴露现有的本机回环 SOCKS5 / HTTP CONNECT 监听器（含用于显式数值数据报目标的 SOCKS5 UDP ASSOCIATE）。
它是开发阶段的切片，不是安装器、GUI 或系统服务。

```text
tsubasa check-config --config <client.json> [--secret-file-root <directory>] [--check-secrets] [--trust-root <file>]
    [--dns-trust-root <file>] [--carrier <http2|h3>] [--h3-helper <file>] [--h3-server-name <name>]
    [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]]
    [--rule-set-store <directory>]
tsubasa run --config <client.json> [--secret-file-root <directory>] [--trust-root <file>]
    [--dns-trust-root <file>] [--carrier <http2|h3>] [--h3-helper <file>] [--h3-server-name <name>]
    [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]]
    [--rule-set-store <directory>]
tsubasa rule-sets-bootstrap --store <directory>
tsubasa system-proxy-restore --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory>
    [--system-proxy-service <name>]
tsubasa system-proxy-recover --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory>
    [--system-proxy-service <name>]
tsubasa help
```

- `check-config` 通过 `ConfigCodec` 和客户端宿主配置加载器加载显式 JSON 文件，检查客户端宿主
  能力门禁，编译并探测 CLI 默认路由策略，然后输出已接受的计划摘要。不加 `--check-secrets` 时
  不解析凭据（但会校验显式给出的 helper 与信任根输入）；加上后还会解析凭据、用所选真实
  composer（默认 `HttpLaneClientHostComposer`，`--carrier h3` 时为 `H3ClientHostComposer`）
  组装宿主并立即释放，报告 `secrets: resolved` 与 `composition: accepted`。它不会启动监听器、
  连接 carrier，也不会启动 HTTP/3 helper。
- `run` 完成同样的校验后启动真实宿主，并在前台阻塞。它打印实际绑定的回环监听地址和各出口
  状态；Ctrl+C 会干净停止（`run: stopping`、`run: stopped`，退出码 0）。启动被拒绝时输出
  已脱敏诊断并退出 1；用法错误退出 2；帮助退出 0。
- `rule-sets-bootstrap --store <directory>` 使用内嵌且已钉定的 v20261227 规范发布离线显式初始化新的
  app 自有规则集 store。无需客户端配置或凭据，不接受其他选项，不发起网络请求。既有 Feed envelope
  写入器与 Update 验证器先编译全部 16 集，再由 `state.json` 提交初始 bundle。输出
  `rule-sets: bootstrap initialized ...` 或 `rule-sets: bootstrap already initialized ...`。
- 诊断输出到 stderr，格式为 `error: <code> [<json-path>]: <message>`；退出路径与状态输出到
  stdout。警告（例如 auto 候选节点延迟未知）会显示，但不会拒绝有效计划。
- `--trust-root <file>` 对 HTTP/2 是可选的显式信任包，对 HTTP/3 则为**必需**。它会替换所有
  已配置节点的平台信任，必须包含 1-64 个 PEM `CERTIFICATE` 块且文件不超过 1 MiB。非证书块、
  私钥、格式错误或非 UTF-8 内容、无法读取或超限的文件都会在秘密查询之前以脱敏诊断
  fail-closed。该选项不放宽 HTTPS、TLS 1.3、证书有效期或主机名校验。HTTP/2 不提供该选项时
  沿用平台信任；HTTP/3 没有平台信任或 insecure-loopback 模式。

### carrier 选择与 HTTP/3

`--carrier http2` 是默认值。省略 `--carrier` 与显式写 `http2` 的计划摘要、宿主组装及
HTTP/2 行为与之前完全一致。CLI 不会根据端点、helper 路径或 helper 是否可用推断 carrier。
只有显式 `--carrier h3` 才启用 HTTP/3：

- `--carrier h3` 必须搭配 `--h3-helper <file>`。它必须是绝对路径，指向存在的、可执行的
  普通文件（Windows 上为 `.exe`，Unix 上须带执行位）。CLI 不查默认位置，也不搜索 `PATH`。
  无效、缺失、目录、不可执行或不可读路径会在读取信任根或查询秘密之前以脱敏的
  `cli.h3_helper_*` 诊断失败，路径不会被回显。helper 是独立的 Go 模块
  `src/TsubasaSharp.H3Client.Helper` 由操作者自行构建的产物；仓库的 CLI 既不捆绑也不
  查找或安装它，且这里没有生产用的单文件安装器。
- `--h3-server-name <name>` 可选地为所有节点覆盖 SNI 及证书主机名校验目标。不指定时沿用
  传给真实 H3 composer 的节点 `serverName` 或端点主机名。覆盖值和每个节点的有效名称都会在
  读取信任根或查询秘密之前按 H3 服务器名规则校验；不在服务器证书覆盖范围内的名称仍会在 helper
  的正常 TLS 校验中失败。该选项不能放宽校验。
- 未选 `--carrier h3` 时，`--h3-helper` 与 `--h3-server-name` 一律作为用法错误拒绝。
  `--carrier h3` 还必须提供 `--trust-root <file>`。helper 路径与服务器名从不打印。

使用 `--carrier h3` 时，CLI 以操作者的 helper 路径、信任根和现有策略上下文调用
`H3ClientHostComposer.CreateHost`，为每个节点保留其 `H3ClientNodeBinding` 和
`H3ClientAuthenticationGate`，并通过 `PreferredCarrier = Ts1CarrierKind.QuicHttp3` 请求
真实的 `Ts1SessionRuntime`。计划中的 pools、默认策略、回环 SOCKS5/HTTP CONNECT 入口和 TCP
出口都不变。H3 composer 使用默认 lane 路径 `/api/stream`、默认包大小与超时；节点 endpoint
因此是 HTTP/3 authority 和 UDP 端口（例如 `https://127.0.0.1:443/`），并须满足现有严格的
HTTPS 端点/路径规则。端点主机是数值 IP 但证书是域名时，通常用
`--h3-server-name localhost` 指定证书上的名称。

H3 宿主中每个出口只包含 `H3ClientHostComposer` 创建的那一个 H3 carrier 工厂和节点绑定的
认证门禁；没有 HTTP/2 或直连 TCP 工厂，也没有回退：helper、QUIC、TLS 1.3 或 TS1 认证失败时
该流直接失败，不会改试其他 carrier。HTTP/3 使用既有的标准 HTTP/3 datagram carrier（QUIC v1、
TLS 1.3、ALPN `h3`）。CLI 不启用 0-RTT、session ticket、insecure 模式或放宽证书校验，也不作
性能、抗检测或生产就绪性声明。

CLI 的 H3 组合层只绑定现有 H3 客户端组件。helper 进程只在现有 carrier 发起 H3 连接时按需
启动（`check-config` 从不启动），其归属与释放由 carrier/session 负责；`run` 正常的取消
路径会停止宿主并释放 exits。CLI 不另加监督器。helper 路径与其本地 IPC 通道的安全部署仍由
操作者负责；相关限制见 H3Client 与 ClientHost.H3 的 README。

### 显式 DNS 与域名目标

仅当文档显式将 `dns.mode` 设为 `custom` 并提供 pools 与 defaultPool 时才启用自定义 DNS。CLI
根据已校验的 `dns` 段创建进程内受限 `DnsHost`，并通过 `ClientHostOptions.DomainResolver` 将
其 `DnsHostDomainResolver` 注入组装后的宿主；复用其 router、cache、pools 以及 UDP/TCP/DoH/DoT
传输。它不启动 DNS 监听（不打开 DNS socket 或端口），`check-config` 也不发送 DNS 查询。创建
DNS 宿主完全是进程内行为，第一次域名 TCP CONNECT 或 SOCKS5 UDP 数据报之前不会查询。

对于受限 DNS router 接受的名称，解析结果给出地址。每个解析地址都会由真实已编译策略重新评估：
只有路由到策略出口的地址才会使用，随后经配置的 TS1 出口和默认池连接或发送。否定应答、解析失败、
超时或其他 DNS 错误会让该请求经真实入口错误路径失败：TCP SOCKS5 与 HTTP CONNECT 收到正常错误，
UDP 数据报不收到回复。绝不回退到 OS resolver、直连或仅 A 重试。无 custom DNS pools 时域名
TCP CONNECT 与 UDP 目标均 fail closed，`dns.mode: system` 不启用 DNS。带 fake-IP（`fakeIp.enabled` 或非空前缀）
的 custom DNS 会在打开监听或解析秘密前以 `cli.dns_fakeip_unsupported` 拒绝。无 custom DNS 时
`--dns-trust-root` 以 `cli.dns_trust_root_unexpected` 拒绝。它独立于 carrier 的 `--trust-root`：
各自的信任包只用于各自的传输。

只要有任一配置池包含 `doh` 或 `dot` upstream，就必须给出 `--dns-trust-root <file>`；缺失时在
第一个加密 upstream 路径报告 `cli.dns_trust_root_required`。证书包沿用同样严格的 1-64 个 PEM
CERTIFICATE 校验，诊断码为 `cli.dns_trust_root_unreadable`、`cli.dns_trust_root_too_large` 与
`cli.dns_trust_root_invalid`。只有该显式包会安装为 DNS 宿主的信任根，绝不隐式使用平台信任库，
也不放宽证书有效期、主机名校验或 TLS。主机名 DoH/DoT upstream 需要 bootstrap 地址，而当前客户端
配置 schema 不包含该字段，故进程内 DNS 宿主会以 `cli.dns_host_rejected`（`bootstrap_required`）
拒绝，不回退 OS resolver。带 `--dns-trust-root` 的数值 IP DoH/DoT upstream 可通过这些门禁；本
切片的测试不声称覆盖真实回环 DoH/DoT 交换。

这些自定义 DNS 选项不创建本地 DNS 服务器或监听、fake-IP、TUN、rule-set 引用、LAN 共享、OS DNS
设置、IPv6 OS 环境配置或路由、透明捕获，也不改变操作系统代理设置。此进程内 DNS 宿主用于 SOCKS5
TCP CONNECT、HTTP CONNECT 与 SOCKS5 UDP ASSOCIATE 域名目标。无 custom DNS 时域名 UDP 在不使用
OS resolver 的前提下 fail closed。有 custom DNS 时，域名 UDP 回复在 SOCKS5 UDP 头中原样保留域名，
每个解析地址在派发前都经过真实策略重新评估。数值 UDP 由策略路由且不触发 DNS 查询。UDP/53 不特殊：
它只是普通策略路由数据报，绝不发送给系统 resolver 或直连。IPv6 OS 环境行为仍由平台决定，本 CLI
不配置。

### 显式受管系统代理

受管操作系统代理设置只按每次调用显式 opt-in。仅配置 `systemProxy.enabled: true` 时，
`check-config` 与 `run` 都会在打开监听器前以 `cli.system_proxy_consent_required` 拒绝；
`systemProxy.enabled` 为 false 却给出同意参数时也以 `cli.system_proxy_consent_unexpected` 拒绝。
`--system-proxy-consent` 与 `--system-proxy-app-data` 必须在 `check-config`/`run` 以及两个维护
命令上成对提供；同意绝不存入配置、环境变量或服务。

- `--system-proxy-consent <windows|linux-gnome|macos>` 为本次进程选择受管计划与后端。`windows`
  仅在 Windows 上构造实时当前用户 HKCU Internet Settings 后端；`linux-gnome` 仅在 Linux 上构造
  每用户 GNOME `gsettings` 后端；`macos` 仅在 macOS 上构造 `networksetup` 后端，且还要求
  `--system-proxy-service <name>`（非空，不含控制字符、首尾空白或以 `-` 开头）。其他平台以
  `cli.system_proxy_platform_unsupported` fail closed；无头 Linux、缺失 gsettings/networksetup
  工具或其他后端失败会被如实报告而不回退。本 CLI 不提供 Linux 环境变量代理模式。
- 计划只由经校验的 `localProxy` 回环端点经对应标准 `SystemProxyPlanner` 生成，再由
  `SystemProxyPlanValidator` 检查；不接受任意目标、shell 字符串或用户命令。
- `--system-proxy-app-data <directory>` 必须是已存在、绝对、非重解析点的目录，长度不超过 1024
  字符，不是文件系统根，且不含控制字符。已有的 `<app-data>/system-proxy` 必须是普通目录，其
  `journal.json` 与 `writer.lock` 必须是普通文件；路径从不出现在诊断中。manager 修改前只把会
  改动的字段记入该目录下的日志。日志可能含敏感旧值，请保护 app-data 目录。已有任何日志时，
  `check-config` 与 `run` 会在监听前以 `cli.system_proxy_recovery_required` 拒绝；正常启动绝不
  覆盖、自动恢复或静默接管它。
- 带有效同意的 `check-config` 校验模式、app-data、计划及未完成日志门禁，并报告
  `system-proxy: configured consent=<mode>`。它不应用代理值、不启动监听器、不创建或删除日志；
  `--check-secrets` 不改变这一点。
- `run` 先校验预检，再启动回环监听器，然后调用 `ApplyAsync`；仅在应用成功后继续监听。Ctrl+C
  或正常退出时，先不取消地调用 `RestoreAsync`，再停止监听器与宿主。apply 失败、restore 失败、
  冲突、损坏或报告的后端失败会返回非零，只报告有界的 `outcome=... state=...`（绝不输出原始
  后端消息或值）。apply/restore 失败后 CLI 不声称旧设置已恢复，并停止监听器；保留的日志可能
  需要显式恢复。apply 期间被取消时依赖管理器的回滚：回滚经验证且日志已清除时退出 0；回滚未
  验证、日志仍保留或 restore 失败时返回非零。
- `system-proxy-restore` 与 `system-proxy-recover` 是显式维护命令。它们接受相同 consent/app-data
  以及 macOS 的 service 参数，拒绝 `--config` 和无关选项，不启动监听器，只针对该模式/目录的日志
  操作。它们报告有界结果，仅在验证成功或已经完成时返回 0。失败保留日志并返回非零；外部修改与
  损坏日志会被拒绝且不覆盖。目录干净时是幂等 no-op。

这是前台生命周期：不增加 watchdog、daemon、OS 服务、自动重启、崩溃/断电自动恢复或 WinINet
广播。崩溃可能让 OS 代理继续指向已死的本地回环端口，直至操作者显式恢复。Windows 注册表更改后
缓存代理设置的程序可能需要重启。CLI 不配置系统级或其他用户设置、WinHTTP、WPAD、PAC、macOS
服务自动发现或自动代理配置，也不清除无关的代理字段。自动生命周期测试使用注入的内存后端和仅
回环测试宿主；本次改动未在真实注册表、gsettings 或 networksetup 上验证真实平台适配器。

### 配置与凭据

配置路径必须显式提供，且不会回显。解析、验证、大小与未知字段规则复用现有配置和客户端宿主模块。
CLI 接受上述显式自定义 DNS 形式与显式 `systemProxy.enabled` opt-in，并拒绝 `SecretReferenceKind.Store`。
CLI 也接受有序的 `policy.rules` 与 `policy.ruleSetIds` 中引用的规则集；规则语法见 Config README。
未指定 `--rule-set-store` 时，规则集从内嵌的内置目录加载，未知 id 或版本不匹配会在打开任何监听器前
拒绝该文档。未写 `rules` 的文档保留原有仅默认池路由。

`--rule-set-store <directory>` 是仅 `check-config` 和 `run` 接受的显式 opt-in。目录必须已含初始化过的
`RuleSetBundleStore`（`state.json`）；CLI 既不创建也不修复它，指定该选项后绝不回退到内置或旧版规则集。
`check-config` 从 store 的持久化 `Current` bundle 用 `ActiveBundlePolicyRuleSetCatalog` 加载并编译完整
16 集策略，输出 `rule-sets: active ...`；不发起网络请求，且真正只读：不构造 store、不创建目录、不清理
`staging`、不写入文件。缺失、无效、不完整或被篡改的 bundle 会在打开任何监听器（对 `run` 则在宿主
启动）前 fail-closed。无此选项的默认路径不变。

`tsubasa rule-sets-bootstrap --store <directory>` 是显式离线首次初始化路径。只接受 `--store`（不接受
config、secret、trust、proxy、carrier 或 `--rule-set-store`），不发起网络请求。目标必须不存在、为空，
或只包含可识别的 store 自有 `bundles`/`staging` 遗留目录；文件或其他非空目录会被原样拒绝。命令复制
已通过验证的内嵌 v20261227 v5 编码、用既有 Feed 写入器生成 app 自有 Update manifest，并通过既有
Update store 验证/编译全部集合，最后由 `state.json` 提交。首次初始化生成钉定 bundle
`v20261227-7d40a8d226eb171c`，发布时间使用公开的 v20261227 发布元数据钉定的
`2026-12-27T06:56:09Z`（规范 manifest 的 `source.generatedAt` 是另一个字段）。对已初始化的完整
store 重跑是幂等的：重新验证而不修改 `state.json`，包括 feed 更新或手动 rollback 之后；绝不重置
Current、Previous 或 rollback 标记。已损坏的初始化 store 会被拒绝而不会修复。

`run` 在宿主组合完成后，于同一 store 上启动前台 `RuleSetFeedScheduler`。它等待持久化的每日门槛（失败后
按退避），一次最多运行一次检查，到下一个到期时间才唤醒，并在宿主和系统代理停止前被取消并等待结束。
它只使用既有获授权的 GitHub feed 合约和测试可注入的运行时。成功更新会原子切换 store 的 `Current` bundle
供下次启动使用，打印 `rule-sets: updated ...; restart required, live policy remains <version>`；需要重启
才能编译并使用。失败检查只打印有界的 result/reason 行并记录退避状态，宿主继续运行于启动时策略和 store
的 last-good bundle，不存在热重载或静默回退。store 回滚同样只在之后的加载/启动被采用，绝不替换运行中的
快照。白名单、完整性检查、上限与调度器合约见 RuleSets.Feed README。

**单写入者；无并发写入保护。** 同一 store 根目录同一时间只允许一个写入者。不可对同一目录并发运行
`run`（含每日调度器）、`rule-sets-bootstrap`、rollback 或其他 store 修改者。没有 OS 锁或 lease，也
没有跨进程协调；构造 `RuleSetBundleStore` 会清理 `staging`，Update 服务只串行化自身进程内调用。
`check-config` 本身不创建、清理或写入任何内容，但它不是锁，也不与并发写入者构成一致快照：写入者可能
在校验期间替换或暂存文件，导致检查失败或与读取竞争。运行 `check-config` 前必须停止或以其他方式排除
写入者；在同一 store 上没有活动的 `run` 的维护窗口内运行 bootstrap。fake-IP、TUN、LAN 共享以及
其他仍会被 `ClientHostConfigLoader` 拒绝的能力，都会在打开任何监听器之前以诊断形式 fail-closed。
系统代理门禁由 CLI 自己负责，
ClientHostConfigLoader 不会静默忽略 `systemProxy.enabled`：未带每次运行的显式参数就启用会被
拒绝（见上文），绝不静默省略。不存在直连、明文或静默降级回退。

凭据只支持环境变量与文件引用，并由 CLI 自己解析。环境引用指向环境变量名；文件引用指向
`--secret-file-root` 下的单个裸文件名，根目录必须存在。文件必须是普通、非重解析点且仅所有者
可访问的文件（最多 4096 字节、UTF-8，末尾 CR/LF 会被去掉），并检查组/其他用户或不符合范围的
ACL。解析后的值仅保存在托管内存中，作为 TS1 凭据交给现有 `ClientHostSecretLoader`，释放时清零，
绝不打印。诊断不会泄露引用名、值或文件路径。配置、命令行和提交的夹具中都没有明文 token。

对于 H3，bearer 只通过 helper 协议中重定向 stdin 上的 JSON HELLO 交给 helper（沿用现有
helper/stdio 接缝）。正常的凭据提供程序解析环境变量引用后，H3 组合会在启动任何 helper
之前把这些凭据变量从本 CLI 进程的环境中移除，因此 helper 子进程也无法从环境继承它们。
`--h3-helper` 不接受 token；CLI 不会向命令行参数或 helper 专用环境变量加入 bearer，也不会把
token 写入文件或打印日志。文件凭据引用不变。helper 只继承 CLI 剩余的环境，不继承这些凭据变量。

### 实际路由范围

CLI 只编译一条基于规则的策略。显式 `policy.rules` 按声明顺序由首条命中引擎求值；首条命中规则可以
block、reject 或路由到其命名池。缺失或未知事实只会跳过依赖它的条件，不会宽泛匹配。显式规则都未
命中时，编译器补上的最终 match-all 规则把流路由到配置的 `policy.defaultPool`（受下文的保护边界约束）。各池映射
到策略的 Auto、Smart、Manual、Failover、LoadBalance 选择器。启动时策略探测使用的全 Healthy 观察
（延迟未知）只用于验证规则与池的结构，不代表运行时健康，也不会安装到宿主。每个 TCP/UDP 流及每次
解析地址决策时，ClientHost 都会以实时 TS1 会话运行时重新生成健康快照并替换求值上下文（调用方传入的
静态健康不能覆盖它）。只有 Connected 且会话打开的运行时为 Healthy；Unavailable、Faulted、Closed 为
Unhealthy；Idle、Connecting、Reconnecting 为 Unknown；Connected 但会话缺失或已关闭也为 Unknown，绝不会是 Degraded。健康不探测目标、延迟或出口是否接受；不执行额外的网络探测。`run` 会打印运行时出口健康；`check-config` 与初始校验只为启动形态探针使用单独的合成健康上下文。没有符合条件的已连接
候选时，路由 fail closed，不会回退直连。只要所选运行时仍可用，Manual 选择与 LoadBalance 粘性亲和
保持不变；选择只会在后续流或地址决策时变化。出口一旦接受流或负载，该流绝不会被静默改路由到其他
节点，选择不可用时会报告失败；狭窄的派发前竞态会干净失败。CLI 不提供多节点重试或进程监督器；沿用已交付的会话运行时自带的重连行为。

`run` 使用现有真实 `ClientHost`：仅回环入口，支持 SOCKS5 和 HTTP CONNECT，支持数值 IP 的
TCP CONNECT 目标，以及显式数值 IPv4/IPv6 数据报的 SOCKS5 UDP ASSOCIATE；在显式 custom DNS 下，
还按上文在进程内解析域名 TCP CONNECT 与域名 SOCKS5 UDP 目标。无 custom DNS 时域名 TCP CONNECT
与域名 UDP 目标 fail closed。每个 UDP 域名流的 DNS 应答都会在派发前由真实策略重新评估；被拒绝或受保护的应答绝不会
到达出口或直连路径。来自出口的域名 UDP 回复保留原始域名头。CLI 策略桥会在同一份已编译规则
与保护策略上校验数值 UDP 探测与 TCP 探测。只有路由到策略出口的目标才会派发。显式规则可以把
私网目标路由到池；平台受保护与本机地址目标沿用内置保护决定，到达最终路由的未命中私网目标也沿用
其保护决定而不会选择默认池。Direct 决定绝不授权 CLI 出站，策略或服务端拒绝绝不直连回退。
UDP/53 不是 DNS 捷径，只作为
普通 UDP 目标经已选 TS1 出口转发。现有入口/出口栈决定关联、每目标流与数据报大小的上限；超限
数据报被丢弃而非截断，关闭关联会清理其流。共享的 `ClientHost` 为 HTTP/2 和 HTTP/3 carrier
启用同一 TS1 路径。上文显式受管系统代理生命周期是唯一 OS 代理控制方式；TUN、fake-IP、
LAN 共享及其他未接线功能仍被拒绝。HTTP/2 客户端 carrier 使用现有 composer 的默认
`HttpLaneClientHostOptions`（lane 路径 `/api/stream`，默认包大小/队列上限）。不包含安装器、GUI、
服务、监督器、TUN/路由控制、ACME 或自动代理配置；受管系统代理生命周期仅前台运行。TLS 与平台
要求沿用所选 carrier，CLI 不会放宽（特别地，没有 TLS 1.2 回退）。

### 验证

`dotnet build src/TsubasaSharp.Cli/TsubasaSharp.Cli.csproj -c Release`

`dotnet test tests/TsubasaSharp.Cli.Tests/TsubasaSharp.Cli.Tests.csproj -c Release`

测试只使用合成 token、占位端点、临时仅所有者可访问文件与回环套接字。单元测试覆盖严格配置与
信任根拒绝、H3 选项/预检拒绝、组合期间不启动 helper、凭据/环境清理、真实 composer 校验、
CLI 策略桥，以及通过 `CliCommandLine.ServeHostAsync` 注入真实 `ClientHost` 的回环交互。
策略桥测试还校验真实 UDP 探测事实（UDP 传输、显式数值目标与源端点/端口），以及回环或私网
UDP 目标不会选中策略出口。DNS 测试覆盖 CLI 门禁与严格 DNS 信任根、带类型的 fake-IP/系统模式/
加密 upstream 拒绝，以及经测试 connector 接缝使用真实回环 `DnsHost` 与 UDP upstream 的解析
（不是生产 carrier 或加密 DNS 证明）。
规则集 store 测试使用合成的 16 集 store、假 GitHub HTTP handler 和 `ManualTimeProvider`；覆盖离线
`check-config`、更新后重载目录与真实 `PolicyEvaluator` 匹配、失败检查保留启动时策略，以及经内部生命周期
接缝在真实进程内组合的 `ClientHost` 中运行调度器。它们不使用真实网络，也不证明带 `--rule-set-store` 的
编译后进程 carrier 运行。Bootstrap 测试覆盖离线首次初始化、幂等重跑、更新与 rollback 状态不被重置、
损坏/未知目标拒绝，以及只读 `check-config` 保存并行写入者的 staging 哨兵且不重建缺失 staging；
策略目录测试覆盖非默认 store limits 与配置的 manifest 上限。

系统代理单元测试通过仅对 CLI 测试程序集可见的内部运行时接缝注入测试专用内存后端（发布的 CLI
没有环境变量或配置开关可启用它）。它们覆盖：已启用配置但无显式同意、未启用却给同意参数、不支持的
平台上的同意、`check-config` 不写入、严格 app-data 拒绝、监听器就绪后才 apply 且监听器停止前
先 restore（含重复 `StopAsync` 幂等）、取消路径、apply 失败、restore 失败与显式恢复、已有日志时
拒绝启动、外部修改与损坏日志被拒绝且不覆盖、合成哨兵值不回显。它们不运行真实 OS 适配器。编译后
进程 E2E 另行检查启用系统代理但没有显式同意时在监听前被拒绝（不改 OS 设置）；没有编译后假后端
生命周期测试，因此顺序证据来自进程内假宿主/假后端测试。

`dotnet test tests/TsubasaSharp.EndToEnd.Tests/TsubasaSharp.EndToEnd.Tests.csproj -c Release --filter FullyQualifiedName~CliEndToEndTests`

这些是仅使用回环的编译后 CLI 子进程测试，对端是真实 `ServerHost` HTTPS/TLS 1.3 HTTP/2 lane
与 TCP 出口：覆盖编译出的 `run` 命令、SOCKS5 或 HTTP CONNECT、环境变量或仅所有者可读文件
凭据、显式信任根、回显流量和关闭清理。其中一个编译后 CLI 测试新增回环 UDP DNS 服务器作为显式
自定义 DNS，并驱动域名 SOCKS5 与 HTTP CONNECT 流经同一真实出口路径；另一个检查 fake-IP 与缺少
`--dns-trust-root` 的 DoH upstream 在监听前被拒绝。这些检查还验证合成 token 绝不会被打印。
编译后 CLI 的其他 UDP 事实经真实 HTTP/2 出口路径驱动 SOCKS5 UDP ASSOCIATE，并用测试专用出口
connector 把文档地址映射到回环回显。它们覆盖数值 IPv4 与 IPv6 回显、65,497 字节边界负载、
服务端 allowlist 对未列出公网目标的拒绝、数值回环 UDP 拒绝、关联清理及凭据不泄露。无 custom DNS
时的域名 UDP 拒绝也在覆盖内。配合回环 custom DNS 应答器，它们检查已解析域名流的回显回复保留
原始域名头、数值流与域名流共享同一关联，以及回环/私网 DNS 应答在任何出口授权或 connector 调用
前即被策略阻止。HTTP/2 的 TLS 测试（包括 DNS 域名流和这些 UDP 事实）在无法协商 TLS 1.3 的平台
（例如 Windows 10）会被跳过；skip 不是通过证据。测试不使用回环以外的网络。

编译后 CLI 的真实 HTTP/3 测试单独设门禁。先构建两个 Go 产物（例如用符合其 `go.mod` 的 Go 工具链
运行 `bash src/TsubasaSharp.H3Client.Helper/build.sh` 和 `bash src/TsubasaSharp.Edge.H3/build.sh`），
然后设置：

```text
TSUBASA_H3_CLI_E2E=1
TSUBASA_H3_CLI_E2E_HELPER=<built h3-client 的绝对路径>
TSUBASA_H3_CLI_E2E_EDGE=<built h3-edge 的绝对路径>
dotnet test tests/TsubasaSharp.EndToEnd.Tests/TsubasaSharp.EndToEnd.Tests.csproj -c Release --filter FullyQualifiedName~CliH3EndToEndTests
```

该测试用操作者构建的真实 `h3-edge` 启动真实 `ServerHost` HTTP/3 sidecar，以
`--carrier h3 --h3-helper ... --h3-server-name localhost` 启动编译后的 CLI，并经真实 Go
`h3-client` helper、QUIC v1/TLS 1.3/ALPN `h3`、TS1 runtime、策略和 TCP 出口，把 SOCKS5 流量
送到回环回显服务器。该测试只启动带 HTTP/3 sidecar 而不启用 HTTP/2 lane 的回环服务器；
它会检查报告的 `QuicHttp3` carrier、token 不出现在参数/输出/文件中，以及流量结束后
helper 进程与 CLI 宿主均关闭。只有上述三个环境变量均未设置时该事实会带原因显式 skip；
skip 不算通过证据。该事实是显式 opt-in；在 CI 运行需要先构建这些 Go 模块，并为该测试
步骤设置上述三个环境变量。
（H3 事实使用 Go helper 自己的 TLS 栈，因此不受 Windows Schannel 限制；上面的 HTTP/2 事实保留
其平台 TLS 1.3 skip 条件。）
