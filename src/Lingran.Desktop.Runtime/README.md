# Lingran.Desktop.Runtime

Desktop-facing service layer for the real Lingran client. It owns strict configuration preflight and the real loopback entry lifecycle. It composes the configured TLS 1.3 carrier through the real client host: **StreamCoreV1** (default, UDP with T1/TLS-TCP fallback), direct `tlsTcpV1`, explicit opt-in `http3Exit` (optionally with `lookProfile: u2Look`), and explicit opt-in FastTCP raw (`fastTcpRaw`, legacy raw-only when `fastTcpFallback` is omitted) or three-tier StreamCoreV1 → FastTCP raw → T1 (`fastTcpFallback: true`). Defaults are unchanged: StreamCoreV1 → T1, with FastTCP raw and three-tier off by default and unqualified. Verified carriers are reported as `streamcore-v1`, `tls-tcp-t1`, `http3-exit` or `fasttcp-raw` with `tls1.3` (legacy `quic-stream` names remain display-compatible). The sanitized configuration summary carries `DesktopRuntimeCarrierPlan` (`Configuration.Carrier`), including the effective mode, profile, TLS backend, look profile, TCP fallback/window state, raw protocol profile, server port, raw/fallback flags and the admission-key environment variable NAME only. There is no fake carrier, Go host, test seam, system-proxy or TUN integration in this project.

Reference `src/Lingran.Desktop.Runtime/Lingran.Desktop.Runtime.csproj` (namespace `Lingran.Desktop.Runtime`). The controller is `DesktopClientRuntime`, `IAsyncDisposable`, with immutable `DesktopRuntimeSnapshot` observations. All public operations are safe to call from different threads.

## Minimal wiring for the desktop UI

```csharp
using Lingran.Desktop.Runtime;

DesktopClientRuntime runtime = new();
runtime.Changed += snapshot =>
{
    // The callback runs on a worker/controller thread. Marshal before touching UI state, for example:
    // Dispatcher.UIThread.Post(() => viewModel.Apply(snapshot));
};

DesktopRuntimeLoadOptions options = new()
{
    TrustRootPath = explicitQuicTrustRootPem, // required PEM anchors (1–64) for strict server verification
    DnsTrustRootPath = explicitDnsTrustRootPem, // required by DoH/DoT upstreams
    SecretFileRoot = explicitSecretDirectory, // only for credential kind "file"
    RuleSetStorePath = explicitRuleSetStore, // optional active bundle store (state.json required)
    SecretEnvironment = explicitEnvironmentDictionary, // optional; null reads process environment
};
DesktopRuntimeOperationResult loaded = await runtime.LoadFileAsync(configPath, options);
if (!loaded.Succeeded)
{
    // loaded.Error.Kind / Code / Message (and loaded.Diagnostics) are safe to show.
    // loaded.Error.Path points to a field path when available. Messages never contain resolved secrets.
}

DesktopRuntimeValidationReport preflight = await runtime.ValidateAsync();
if (!preflight.IsValid)
{
    // Full non-connecting preflight: policy rules, secrets, trust roots, DNS host and
    // configured StreamCoreV1/T1/http3Exit or FastTCP raw/three-tier host composition.
// preflight.NotEvaluated lists what was not checked.
}

DesktopRuntimeOperationResult connected = await runtime.ConnectAsync();
DesktopRuntimeSnapshot now = runtime.Snapshot; // bind State, Error, Diagnostics, Carrier, LocalProxy, Exits, ...
// On success now.State == Connected and now.LocalProxy is the real bound loopback endpoint (for example
// 127.0.0.1:7890). now.Carrier is streamcore-v1/tls-tcp-t1/http3-exit/fasttcp-raw + tls1.3 (legacy
// quic-stream names stay display-compatible). Check connected.Succeeded as well as State. now.Configuration?.Carrier
// is the non-secret configured plan used by the UI for mode, raw settings and fallback status.

// Queries use only loaded state and do not connect or change the controller:
DesktopRuntimeNodesSnapshot nodes = runtime.GetNodesSnapshot(); // real exits; otherwise Unknown
DesktopRuntimeRulesSnapshot rules = await runtime.GetRulesSnapshotAsync(); // rules, pools, default pool, fingerprint, warnings
DesktopRuntimeDiagnosticsSnapshot diagnostics = await runtime.RunDiagnosticsAsync(); // config-derived probes

// Call periodically if the UI wants to pick up new exit health/active connection count; no timer is built in.
// Refresh clears Connected and Carrier when no running host exit remains verified as Connected.
runtime.Refresh();

DesktopRuntimeOperationResult disconnected = await runtime.DisconnectAsync();
await runtime.DisposeAsync(); // idempotent; cancel/dispose from a window closing handler
```

`LoadAsync(configurationJson, options, cancellationToken)` accepts an in-memory document; `LoadFileAsync` takes a path. For a one-shot check without a controller use `DesktopClientRuntime.CheckAsync(...)` or `CheckFileAsync(...)`. Manage one `DesktopClientRuntime` per app/window scope. `Changed` fires after a meaningful snapshot change (state, configuration, error, exit health, local active count, logs) and not for uptime alone. Read `Snapshot` (or call `Refresh` when Connected) instead of polling health yourself; uptime/CapturedAtUtc on Connected are refreshed on read without raising `Changed`. The snapshot is immutable and contains a redacted configuration summary, not the raw document, credentials or resolved secrets.

## Lifecycle and errors

States: `Idle`, `Loading`, `Connecting`, `Connected`, `Disconnecting`, `Failed`, `Stopped`. `LoadAsync`/`LoadFileAsync` are accepted from Idle, Failed and Stopped. `ConnectAsync` requires a loaded configuration and is accepted from Idle, Failed and Stopped; it is a no-op success when already Connected. `DisconnectAsync` is idempotent. Expected failures do not throw: inspect `Succeeded` and `Error`, and bind `Snapshot.State` plus `Snapshot.Error`/`Diagnostics`. `DesktopRuntimeErrorKind` classifies errors as `Validation`, `UnsupportedCapability`, `Credential`, `TrustRoot`, `Dns`, `Policy`, `RuleSet`, `Cancelled`, `InvalidState`, `Disposed`, `Startup`, `Cleanup` or `Unexpected`.

`RequestCancel()` cancels the current Load/Validate/Connect operation and is safe when idle/disposed. The same operation's `CancellationToken` is honored. A cancelled connect/load ends in `Stopped` with `Error.Kind == Cancelled` and has already released any entry/runtimes it created. `DisposeAsync()` is idempotent, cancels pending work, waits for ordered cleanup (ClientHost stops its loopback entry before carrier runtimes and secrets), and never throws observer/cleanup failures. It leaves state `Stopped`. The runtime never reads or modifies system proxy, TUN, LAN-share, Fake-IP or relay settings; `Snapshot.Features` is the explicit supported/unavailable list.

## Validation and snapshots

- `ValidateAsync()` performs policy compilation, secret resolution, trust-root loading, explicit DNS host creation and real StreamCoreV1/T1/http3Exit or FastTCP raw/three-tier host composition through the current client host builders, then disposes it. The configured `tlsBackend` (`auto`/`platform`/`portable`) is mapped consistently for the ordinary StreamCoreV1 composition, its T1 fallback and the raw/three-tier paths. Composition does not bind any listener, open a TUN/WinDivert device or fetch a bootstrap token; the native runtime gate runs when Connect starts each exit session. Validation opens no connection and does not change `State` or `Revision`; `NotEvaluated` lists network reachability, health probes and unsupported OS features. If cancellation is observed after composition it disposes that composition before returning Cancelled.
- `GetRulesSnapshotAsync()` returns the compiled snapshot metadata, rule summaries, rule-set ids and the loaded plan's pools (`DesktopRuntimePoolSnapshot`: selector, members, manual exit and default marker). It does not evaluate a flow.
- `RunDiagnosticsAsync()` runs the registered config-derived diagnostic probes (including `config.rules-snapshot`). `Report.Results` contains the whole catalog; checks without a registered probe are explicitly `Unavailable`, as are the IDs in `UnavailableCheckIds`. Do not render those as healthy; this call performs no network measurement.
- `GetNodesSnapshot()` joins configured nodes with real `ClientHost.CaptureExitHealth`/status observations from the controller. Before a real connected exit, State and Health are `Unknown` (not healthy). Exit health uses only the real local observation; no latency, throughput, success rate or carrier connection count is ever fabricated. `LocalProxyActiveConnections` is the real ClientHost loopback-entry active connection count, not a carrier count.
- `Refresh()` reads the live host only while a composition exists. It derives `Carrier` and `Connected` from an exit that is actually Connected with a verified carrier (`streamcore-v1`, `tls-tcp-t1`, `http3-exit` or `fasttcp-raw` with `tls1.3`); a missing connected exit records a sanitized `connection_lost` error and `Failed` state (and subsequent refreshes can restore `Connected` when an exit reconnects). Disconnect also cleans up a composition in that degraded Failed state.
- `ConfigSource` is `memory` or `file` (with path); `Configuration` is a summary only. `Configuration.Carrier` (`DesktopRuntimeCarrierPlan`) mirrors Config defaults and the effective configuration mode: StreamCoreV1 with T1 fallback (default), StreamCore-only (`tcpFallback=false`), direct T1, HTTP/3 exit, legacy FastTCP raw-only, three-tier fallback or the `fastTcpFallback=false` kill switch. It carries the configured TLS backend and look profile, T1 flow window, whether raw FastTCP is configured, its protocol profile, optional server port, kill-switch state and the admission-key environment variable NAME; it never contains a key value or resolved secret. Structured Settings edits use the same projection (`CarrierSettingsDocument`), and ConfigValidator remains authoritative. `LocalProxy` arrives only from a bound real entry; `Carrier` only from a verified real connected exit. `Uptime` is null when not Connected.
- Logs are a bounded ring (last 200 entries) of codes plus fixed/safe messages. They never contain tokens, secret values, raw config documents or exception text.

## Tests

`tests/Lingran.Desktop.Runtime.Tests` (xunit) covers strict configuration fields/unsupported gates, validation and secret canaries, lifecycle races/cancellation/dispose, snapshot and exit mapping contracts, carrier plan mapping for default/raw-only/three-tier/kill-switch configurations, admission-key value redaction, capability advertisement as explicit opt-in, configured TLS-backend mapping, query availability, and startup failure cleanup/retry against a real composed host with a refused localhost endpoint. Recorded Release result on branch `v1/agent/ui-wiring`: **71 passing Runtime.Tests** (0 failed, 0 skipped). The capability list exposes 17 compile-time features, adding `transport.fasttcp-raw` and `transport.three-tier-fallback` as available explicit opt-in entries while SOCKS5 UDP ASSOCIATE, system proxy, TUN, Fake-IP, LAN sharing and traffic metrics remain unavailable. No successful live outbound carrier connection or real FastTCP raw capture has been verified on this Windows 10 host; a GUI must still surface a real connect failure rather than claim connectivity. This is bounded evidence, not a claim of live outbound connectivity on this host.
