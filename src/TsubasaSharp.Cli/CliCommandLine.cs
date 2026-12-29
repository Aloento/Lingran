using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Config;
using TsubasaSharp.ClientHost.Http2;
using TsubasaSharp.Dns.Host;
using TsubasaSharp.Policy;
using TsubasaSharp.Policy.RuleSets;
using TsubasaSharp.RuleSets.Feed;
using TsubasaSharp.RuleSets.Update;
using TsubasaSharp.SystemProxy.Host;
using TsubasaSharp.SystemTuning;
using ClientHostType = TsubasaSharp.ClientHost.ClientHost;

namespace TsubasaSharp.Cli;

internal enum CliCommandKind
{
    CheckConfig,
    SimulatePolicy,
    Run,
    SystemProxyRestore,
    SystemProxyRecover,
    RuleSetsBootstrap,
    NetworkTuningStatus,
    NetworkTuningApply,
    NetworkTuningRestore,
}

internal sealed record CliOptions(
    CliCommandKind Command,
    string? ConfigPath,
    string? SecretFileRoot,
    bool CheckSecrets,
    string? TrustRootPath,
    string? DnsTrustRootPath = null,
    CliSystemProxyConsent? SystemProxyConsent = null,
    string? SystemProxyAppData = null,
    string? SystemProxyService = null,
    string? RuleSetStorePath = null,
    string? BootstrapStorePath = null,
    string? FactsPath = null,
    bool NetworkTuningConsent = false,
    bool NetworkTuningPersist = false,
    int Http2StreamWindowMib = CliHttp2StreamWindow.DefaultMib);

internal static class CliCommandLine
{
    internal const string UsageText = """
TsubasaSharp v1 client CLI

Usage:
  tsubasa check-config --config <file> [--secret-file-root <directory>] [--check-secrets] [--trust-root <file>]
      [--dns-trust-root <file>] [--http2-stream-window-mib <16|32>]
      [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]]
      [--rule-set-store <directory>]
  tsubasa simulate-policy --config <file> --facts <file> [--rule-set-store <directory>]
  tsubasa run --config <file> [--secret-file-root <directory>] [--trust-root <file>]
      [--dns-trust-root <file>] [--http2-stream-window-mib <16|32>]
      [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]]
      [--rule-set-store <directory>]
  tsubasa system-proxy-restore --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory>
      [--system-proxy-service <name>]
  tsubasa system-proxy-recover --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory>
      [--system-proxy-service <name>]
  tsubasa rule-sets-bootstrap --store <directory>
  tsubasa network-tuning status
  tsubasa network-tuning apply --consent [--persist]
  tsubasa network-tuning restore --consent
  tsubasa help

Commands:
  check-config  Parse, validate and probe the default route policy. With --check-secrets,
                also resolve credentials and validate host composition without opening sockets.
  simulate-policy  Offline what-if only: evaluate caller-supplied synthetic flow facts against
                the compiled policy and print the decision with its ordered explanation. Uses
                synthetic all-Healthy exits, reads no secrets, opens no sockets or listeners,
                sends no DNS query or rule-set feed request, and never connects.
  run           Compose the real client host for the HTTP/2 lane, start the loopback
                SOCKS5/HTTP CONNECT listener and wait for Ctrl+C.
  system-proxy-restore  Explicitly restore the captured values from the journal, then return.
  system-proxy-recover  Explicitly recover the journal from a crashed managed run, then return.
  rule-sets-bootstrap  Offline: validate the embedded v20261227 canonical sets, write an app-owned
                       update manifest to a new local store, and make it the initial active bundle.
  network-tuning status  Read-only Linux preview: show current tcp_wmem/tcp_rmem, the bounded
                       target, ownership state and pending recovery. Never changes anything.
  network-tuning apply   Explicit administrator-only Linux sysctl change: raise only the
                       tcp_wmem/tcp_rmem maximum to 32 MiB, verify both read-backs, and journal
                       the previous values. Requires effective root and --consent.
  network-tuning restore  Explicit/admin-confirmed exact restore of the recorded tcp_wmem/tcp_rmem
                       baseline and the owned drop-in. Requires effective root and --consent.
  help          Show this help.

Options:
  --config <file>              Client configuration JSON file.
  --facts <file>               (simulate-policy) Strict synthetic flow-facts JSON document. Omitted
                               flow fields stay unknown; no resolution or probing is performed.
  --secret-file-root <dir>     Owner-only directory containing file credential references.
  --check-secrets              (check-config) Resolve credentials and validate composition.
  --trust-root <file>          PEM CERTIFICATE bundle (1-64 anchors) replacing platform trust for the lane.
  --dns-trust-root <file>      PEM CERTIFICATE bundle (1-64 anchors) for DoH/DoT DNS upstreams; required
                               when a custom DNS configuration uses either encrypted upstream type.
  --http2-stream-window-mib <16|32>
                               (check-config and run only) Per-stream HTTP/2 receive window for every
                               owned client handler: 16 (default) or 32. Choosing 32 also sets
                               DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_FLOWCONTROL_MAXSTREAMWINDOWSIZE=33554432
                               in this process before any SocketsHttpHandler initializes. That raises the
                               .NET HTTP/2 flow-control ceiling for every HTTP/2 stream in the process and
                               may increase receive memory. The default 16 leaves the environment untouched.
                               Any other value is a usage error (exit 2) and is never clamped.
  --system-proxy-consent <windows|linux-gnome|macos>
                               Explicit per-run consent for managed OS proxy changes. Required
                               together with systemProxy.enabled=true; never implied by config.
  --system-proxy-app-data <directory>
                               Existing absolute non-reparse directory for the system-proxy journal.
  --system-proxy-service <name> macOS networksetup service name; valid only with macos consent.
  --rule-set-store <directory> Compile the active bundle of an initialized local update store instead of
                               the embedded rule sets. check-config validates it without network access.
                               simulate-policy loads it read-only without any feed access.
                               run also checks the authorized public GitHub feed when due; a successful
                               update is compiled into the store for the next run (restart), not hot reloaded.
  --store <directory>          (rule-sets-bootstrap) Destination for the explicit offline initialization.
                               It must be a new empty directory or an already initialized store. This command
                               reads no config or secrets and makes no network request.
  --consent                    (network-tuning apply/restore) Explicit consent to a host-global Linux
                               network-namespace TCP sysctl change. Required; never implied by run/config.
  --persist                    (network-tuning apply) Also install the owned sysctl.d drop-in at
                               /etc/sysctl.d/90-tsubasa-tcp-autotune.conf so the boot sysctl loader may
                               reapply the values after reboot. Without it the change is runtime-only.
                               Repeat apply with the same persistence flag, or restore first.
  -h, --help                   Show this help.

Runtime scope: explicit numeric IPv4/IPv6 TCP CONNECT and SOCKS5 UDP ASSOCIATE destinations
go through the configured default pool and its selected TS1 exit. With an explicit custom DNS
configuration (dns.mode custom with pools), domain-name TCP CONNECT and SOCKS5 UDP targets are
resolved in-process by the restricted DNS host using only the configured pools. Each resolved
address is re-evaluated by the real compiled policy; only an address routed to a policy exit is
dispatched through the selected TS1 exit. No DNS listener is started. Encrypted DNS upstreams
(DoH/DoT) require --dns-trust-root; the platform trust store is never used implicitly. Hostname
DoH/DoT upstreams require a bootstrap address, which this schema does not carry, and fail
closed. Without custom DNS pools, domain-name TCP CONNECT and UDP targets fail closed.

UDP ASSOCIATE replies for a resolved domain preserve the original domain name in the SOCKS5 UDP
response header. Domain UDP is resolved only through custom DNS; without it no OS-resolver
fallback is used. UDP/53 is not a DNS proxy: a datagram to port 53 is only an ordinary
policy-routed payload and never goes to the system resolver or direct. Loopback/private UDP,
including a resolved DNS answer, follows the same built-in policy protection and is not sent
direct. Oversized datagrams are dropped. Direct DNS, TUN, fake-IP, LAN sharing, rule-set
references and other unwired features fail closed when configured. A managed system proxy is
opt-in only: systemProxy.enabled requires --system-proxy-consent and --system-proxy-app-data on
every run, and the listener must be ready before Apply. Normal exit restores the previous values
before releasing the listener; failure retains the journal and exits nonzero, and there is no
crash auto-restore, watchdog, service or WinINet broadcast. Use system-proxy-restore and
system-proxy-recover explicitly. The CLI is a foreground host: no installer, GUI, service or
supervisor.
TCP autotuning is separate, explicit-administrator, Linux-only, and never invoked by check-config
or run. It reads only /proc/sys/net/ipv4/tcp_wmem and tcp_rmem. Apply keeps the current minimum and
default, raises only a lower maximum to 32 MiB (never lowering a larger existing maximum), writes
the verification journal under /var/lib/tsubasa-sharp/tcp-autotune, and installs the owned
sysctl.d drop-in only with --persist. It never reads or writes net.core.*. The effect is
host-global for the current Linux network namespace and applies to every TCP socket, not just
TsubasaSharp. A journal conflict, corrupt journal, foreign/tampered drop-in or any failed
read-back is rejected without overwriting foreign state; a failed apply attempts verified rollback
to the exact recorded baseline and exits nonzero. Runtime-only apply does not survive reboot
(status then reports applied_inactive; apply again or restore). --persist relies on the system's
boot-time sysctl loader and is not a guarantee; TsubasaSharp never schedules an automatic restore
at logout or reboot. Run network-tuning restore --consent to revert explicitly. status is
read-only and needs no consent or root; apply/restore require effective root plus --consent.
Explicit trust roots still require HTTPS, TLS 1.3 and hostname validation. The TS1 carrier is
the default HTTP/2 lane over TLS 1.3 only.
""";

    internal static async Task<int> RunAsync(
        string[] args,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken = default,
        CliSystemProxyRuntime? systemProxyRuntime = null,
        CliRuleSetRuntime? ruleSetRuntime = null,
        ICliNetworkTuningRuntime? networkTuningRuntime = null,
        Action? onEntryEnvironmentPrepared = null)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        int? parseExitCode = Parse(args, output, error, out CliOptions? options);
        if (parseExitCode is int earlyExit)
            return earlyExit;
        // The caller owns this process: when the operator asks for 32 MiB, raise the .NET
        // HTTP/2 flow-control ceiling here, before any command code can compose a client host
        // or otherwise initialize SocketsHttpHandler. The default 16 leaves the environment alone.
        using CliHttp2StreamWindowScope http2StreamWindowScope = CliHttp2StreamWindowScope.Enter(options!.Http2StreamWindowMib);
        onEntryEnvironmentPrepared?.Invoke();
        CliSystemProxyRuntime runtime = systemProxyRuntime ?? CliSystemProxyRuntime.Live;
        CliRuleSetRuntime feedRuntime = ruleSetRuntime ?? CliRuleSetRuntime.Live;
        try
        {
            return options!.Command switch
            {
                CliCommandKind.CheckConfig => await CheckConfigAsync(options, output, error, cancellationToken, runtime, feedRuntime).ConfigureAwait(false),
                CliCommandKind.SimulatePolicy => await SimulatePolicyAsync(options, output, error, cancellationToken, feedRuntime).ConfigureAwait(false),
                CliCommandKind.Run => await RunHostCommandAsync(options, output, error, cancellationToken, runtime, feedRuntime).ConfigureAwait(false),
                CliCommandKind.RuleSetsBootstrap => await RunRuleSetBootstrapAsync(options, output, error, cancellationToken, feedRuntime).ConfigureAwait(false),
                CliCommandKind.SystemProxyRestore => await RunSystemProxyMaintenanceAsync(
                    options, output, error, cancellationToken, runtime).ConfigureAwait(false),
                CliCommandKind.SystemProxyRecover => await RunSystemProxyMaintenanceAsync(
                    options, output, error, cancellationToken, runtime).ConfigureAwait(false),
                CliCommandKind.NetworkTuningStatus or CliCommandKind.NetworkTuningApply or CliCommandKind.NetworkTuningRestore =>
                    await CliNetworkTuning.RunAsync(options, output, error, cancellationToken,
                        networkTuningRuntime ?? CliNetworkTuningRuntime.Live).ConfigureAwait(false),
                _ => throw new InvalidOperationException("The CLI command kind is not supported."),
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            error.WriteLine($"error: cli.internal [$]: The command failed ({exception.GetType().Name}).");
            return 1;
        }
    }

    /// <summary>
    /// The test seam for an already composed host: start it, announce the bound loopback
    /// endpoint, wait for cancellation, then stop. No configuration or secret is read here.
    /// </summary>
    internal static async Task<int> ServeHostAsync(ClientHostType host, TextWriter output, TextWriter error, CancellationToken cancellationToken = default) =>
        await ServeHostAsync(host, output, error, null, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Starts the composed host, optionally applies one explicit system-proxy session only after
    /// the loopback listener is running, and restores it before stopping the host on exit.
    /// </summary>
    internal static async Task<int> ServeHostAsync(
        ClientHostType host,
        TextWriter output,
        TextWriter error,
        CliSystemProxySession? systemProxy,
        CancellationToken cancellationToken = default,
        RuleSetFeedScheduler? ruleSetScheduler = null)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        output.WriteLine("run: starting");
        try
        {
            await host.StartAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ClientHostStartException exception)
        {
            CliOutput.Error(error, exception.Code, "$", exception.Message);
            error.WriteLine("run: rejected");
            return 1;
        }
        catch (HttpLaneBindingException exception)
        {
            CliOutput.Error(error, exception.Code, "$", exception.Message);
            error.WriteLine("run: rejected");
            return 1;
        }

        ClientHostStatus status = host.Status;
        if (status.State != ClientHostState.Running || status.LocalProxyEndPoint is null)
        {
            error.WriteLine("error: cli.internal [$]: The client host did not reach the running state.");
            error.WriteLine("run: rejected");
            return 1;
        }
        output.WriteLine($"run: listening on {status.LocalProxyEndPoint}");
        foreach (var exit in status.Exits)
            output.WriteLine($"exit: {exit.NodeId} state={exit.State} carrier={exit.CurrentCarrier?.ToString() ?? "none"} health={exit.Health}");

        if (systemProxy is not null)
        {
            SystemProxyOperationResult applyResult;
            try
            {
                applyResult = await systemProxy.Manager.ApplyAsync(systemProxy.Plan, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                if (Path.Exists(systemProxy.Manager.JournalFilePath))
                {
                    error.WriteLine("error: cli.system_proxy_apply_failed [$]: System-proxy apply was interrupted and an unfinished journal remains (outcome=unknown state=unknown). The previous operating-system proxy values were not verified as restored; the listener is stopping and explicit system-proxy-recover is required.");
                    await StopHostAfterSystemProxyFailureAsync(host, output).ConfigureAwait(false);
                    return 1;
                }
                output.WriteLine("run: stopping");
                await host.StopAsync().ConfigureAwait(false);
                output.WriteLine("run: stopped");
                return 0;
            }
            catch (Exception)
            {
                error.WriteLine("error: cli.system_proxy_apply_failed [$]: System-proxy apply did not complete (outcome=unknown state=unknown). An unfinished journal may remain; the listener is stopping and explicit system-proxy-recover may be required.");
                await StopHostAfterSystemProxyFailureAsync(host, output).ConfigureAwait(false);
                return 1;
            }
            output.WriteLine($"system-proxy: apply {CliSystemProxy.FormatOutcome(applyResult)}");
            if (!applyResult.Succeeded)
            {
                error.WriteLine($"error: cli.system_proxy_apply_failed [$]: The system-proxy apply did not succeed ({CliSystemProxy.FormatOutcome(applyResult)}). The listener is stopping; an unfinished journal may remain and explicit system-proxy-recover may be required.");
                await StopHostAfterSystemProxyFailureAsync(host, output).ConfigureAwait(false);
                return 1;
            }
        }

        Task? schedulerTask = null;
        bool schedulerObserved = false;
        if (ruleSetScheduler is not null)
            schedulerTask = ruleSetScheduler.RunAsync(cancellationToken);
        try
        {
            if (schedulerTask is null)
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                Task waitTask = Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                Task completed = await Task.WhenAny(waitTask, schedulerTask).ConfigureAwait(false);
                if (ReferenceEquals(completed, schedulerTask))
                {
                    schedulerObserved = true;
                    await ObserveRuleSetSchedulerAsync(schedulerTask, error, cancellationToken).ConfigureAwait(false);
                    if (!cancellationToken.IsCancellationRequested)
                        await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    await waitTask.ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        output.WriteLine("run: stopping");
        if (schedulerTask is not null && !schedulerObserved)
            await ObserveRuleSetSchedulerAsync(schedulerTask, error, cancellationToken).ConfigureAwait(false);
        bool restoreSucceeded = true;
        if (systemProxy is not null)
        {
            SystemProxyOperationResult? restoreResult = null;
            try
            {
                restoreResult = await systemProxy.Manager.RestoreAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception)
            {
                restoreSucceeded = false;
                error.WriteLine("error: cli.system_proxy_restore_failed [$]: System-proxy restore did not complete (outcome=unknown state=unknown). Previous operating-system proxy values were not verified as restored; an unfinished journal may require explicit system-proxy-recover.");
            }
            if (restoreResult is not null)
            {
                output.WriteLine($"system-proxy: restore {CliSystemProxy.FormatOutcome(restoreResult)}");
                restoreSucceeded = restoreResult.Succeeded;
                if (!restoreResult.Succeeded)
                {
                    error.WriteLine($"error: cli.system_proxy_restore_failed [$]: The system-proxy restore did not succeed ({CliSystemProxy.FormatOutcome(restoreResult)}). Previous operating-system proxy values were not verified as restored; a retained journal requires explicit system-proxy-recover.");
                }
            }
        }
        await host.StopAsync().ConfigureAwait(false);
        output.WriteLine("run: stopped");
        return restoreSucceeded ? 0 : 1;
    }

    private static async Task StopHostAfterSystemProxyFailureAsync(ClientHostType host, TextWriter output)
    {
        output.WriteLine("run: stopping");
        await host.StopAsync().ConfigureAwait(false);
        output.WriteLine("run: stopped");
    }

    private static async Task ObserveRuleSetSchedulerAsync(
        Task schedulerTask,
        TextWriter error,
        CancellationToken cancellationToken)
    {
        try
        {
            await schedulerTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            error.WriteLine($"error: cli.rule_set_feed_scheduler [$]: The rule-set feed scheduler stopped unexpectedly ({exception.GetType().Name}); the host remains active on its last validated policy snapshot.");
        }
    }

    /// <summary>Resolves the declared secrets, then composes the real HTTP/2 lane client host.</summary>
    internal static async Task<(ClientHostType? Host, IReadOnlyList<CliDiagnostic> Diagnostics)> ComposeHostAsync(
        ClientHostPlan plan,
        CliPolicyBuild policy,
        CliOptions options,
        IReadOnlyList<X509Certificate2>? trustRoots = null,
        CancellationToken cancellationToken = default,
        IClientHostDomainResolver? domainResolver = null,
        Action<HttpLaneClientHostOptions>? observeLaneOptions = null)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(options);
        if (!policy.IsValid || policy.Snapshot is null || policy.RuntimeContext is null)
        {
            IReadOnlyList<CliDiagnostic> invalid = policy.Errors.Count != 0
                ? policy.Errors
                : [new CliDiagnostic("cli.policy_invalid", "$.policy", "The compiled default route policy is unavailable.")];
            return (null, invalid);
        }

        using CliSecretResolver resolver = await CliSecretResolver.PrepareAsync(plan, options.SecretFileRoot, cancellationToken).ConfigureAwait(false);
        if (!resolver.IsValid)
            return (null, resolver.Diagnostics);

        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver, cancellationToken).ConfigureAwait(false);
        if (!secretResult.IsValid || secretResult.Secrets is null)
        {
            IReadOnlyList<CliDiagnostic> secretDiagnostics = secretResult.Diagnostics
                .Select(static diagnostic => new CliDiagnostic(diagnostic.Code, diagnostic.Path, diagnostic.Message))
                .ToArray();
            return (null, secretDiagnostics);
        }

        ClientHostSecrets secrets = secretResult.Secrets;
        HttpLaneClientHostOptions laneOptions = new()
        {
            TrustRoots = trustRoots,
            InitialHttp2StreamWindowSize = CliHttp2StreamWindow.BytesFromMib(options.Http2StreamWindowMib),
        };
        observeLaneOptions?.Invoke(laneOptions);
        bool ownershipTransferred = false;
        try
        {
            ClientHostType host = HttpLaneClientHostComposer.CreateHost(
                plan,
                policy.Snapshot,
                secrets,
                laneOptions,
                new ClientHostOptions { PolicyContext = policy.RuntimeContext, DomainResolver = domainResolver });
            ownershipTransferred = true;
            return (host, []);
        }
        catch (HttpLaneBindingException exception)
        {
            return (null, [new CliDiagnostic(exception.Code, "$", exception.Message)]);
        }
        catch (ArgumentException)
        {
            return (null, [new CliDiagnostic("cli.host_composition_failed", "$", "The validated plan could not be composed into a client host.")]);
        }
        finally
        {
            if (!ownershipTransferred)
                secrets.Dispose();
        }
    }

    private static async Task<int> CheckConfigAsync(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        CliSystemProxyRuntime systemProxyRuntime,
        CliRuleSetRuntime ruleSetRuntime)
    {
        CliLoadedConfig? loaded = LoadConfig(options.ConfigPath!, error, "check-config");
        if (loaded is null)
            return 1;
        ClientHostPlan plan = loaded.Plan;
        IReadOnlyList<CliDiagnostic> gates = CliConfigurationGate.Validate(plan);
        if (gates.Count != 0)
        {
            WriteDiagnostics(error, gates);
            error.WriteLine("check-config: rejected");
            return 1;
        }
        CliSystemProxyPreparation systemProxy = CliSystemProxy.ValidateAndPrepare(options, loaded, systemProxyRuntime);
        if (systemProxy.Diagnostics.Count != 0)
        {
            WriteDiagnostics(error, systemProxy.Diagnostics);
            error.WriteLine("check-config: rejected");
            return 1;
        }
        IReadOnlyList<CliDiagnostic> dnsGates = CliDnsConfiguration.Validate(loaded.Dns, options.DnsTrustRootPath is not null);
        if (dnsGates.Count != 0)
        {
            WriteDiagnostics(error, dnsGates);
            error.WriteLine("check-config: rejected");
            return 1;
        }
        CliRuleSetActivation? ruleSetActivation = null;
        if (options.RuleSetStorePath is not null)
        {
            (ruleSetActivation, CliDiagnostic? ruleSetDiagnostic) =
                await LoadRuleSetActivationAsync(options.RuleSetStorePath, ruleSetRuntime, writable: false, cancellationToken).ConfigureAwait(false);
            if (ruleSetDiagnostic is not null)
            {
                WriteDiagnostics(error, [ruleSetDiagnostic]);
                error.WriteLine("check-config: rejected");
                return 1;
            }
        }
        CliPolicyBuild policy = CliPolicyBridge.Build(plan, ruleSetActivation?.Catalog);
        WriteWarnings(error, policy.Warnings);
        if (!policy.IsValid)
        {
            WriteDiagnostics(error, policy.Errors);
            error.WriteLine("check-config: rejected");
            return 1;
        }

        CliTrustRootLoadResult trustRootResult = LoadTrustRoots(options);
        if (!trustRootResult.IsValid)
        {
            WriteDiagnostics(error, trustRootResult.Diagnostics);
            error.WriteLine("check-config: rejected");
            return 1;
        }
        using CliTrustRoots? trustRoots = trustRootResult.Roots;

        CliTrustRootLoadResult dnsTrustRootResult = LoadDnsTrustRoots(options);
        if (!dnsTrustRootResult.IsValid)
        {
            WriteDiagnostics(error, dnsTrustRootResult.Diagnostics);
            error.WriteLine("check-config: rejected");
            return 1;
        }
        using CliTrustRoots? dnsTrustRoots = dnsTrustRootResult.Roots;

        CliDnsRuntime? dnsRuntime = null;
        if (loaded.HasCustomDns)
        {
            (CliDnsRuntime? runtime, CliDiagnostic? dnsDiagnostic) =
                CliDnsRuntime.Create(loaded.Dns, dnsTrustRoots?.Certificates);
            if (runtime is null)
            {
                WriteDiagnostics(error, [dnsDiagnostic ?? new CliDiagnostic(
                    CliDnsConfiguration.HostRejectedCode, "$.dns", "The explicit DNS configuration was rejected.")]);
                error.WriteLine("check-config: rejected");
                return 1;
            }
            dnsRuntime = runtime;
        }
        await using (dnsRuntime)
        {
            if (options.CheckSecrets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                (ClientHostType? host, IReadOnlyList<CliDiagnostic> composeDiagnostics) =
                    await ComposeHostAsync(
                        plan, policy, options, trustRoots?.Certificates, cancellationToken, dnsRuntime?.Resolver).ConfigureAwait(false);
                if (host is null)
                {
                    WriteDiagnostics(error, composeDiagnostics);
                    error.WriteLine("check-config: rejected");
                    return 1;
                }
                await host.DisposeAsync().ConfigureAwait(false);
                output.WriteLine("check-config: accepted");
                WritePlanSummary(output, plan);
                if (ruleSetActivation is not null)
                    WriteRuleSetActivation(output, ruleSetActivation);
                if (systemProxy.Session is not null)
                    output.WriteLine($"system-proxy: configured consent={CliSystemProxy.ConsentName(systemProxy.Session.Consent)}");
                if (loaded.HasCustomDns)
                    output.WriteLine("dns: custom in-process");
                output.WriteLine("secrets: resolved");
                output.WriteLine("composition: accepted");
                return 0;
            }

            output.WriteLine("check-config: accepted");
            WritePlanSummary(output, plan);
            if (ruleSetActivation is not null)
                WriteRuleSetActivation(output, ruleSetActivation);
            if (systemProxy.Session is not null)
                output.WriteLine($"system-proxy: configured consent={CliSystemProxy.ConsentName(systemProxy.Session.Consent)}");
            if (loaded.HasCustomDns)
                output.WriteLine("dns: custom in-process");
            return 0;
        }
    }

    private static async Task<int> SimulatePolicyAsync(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        CliRuleSetRuntime ruleSetRuntime)
    {
        cancellationToken.ThrowIfCancellationRequested();
        CliLoadedConfig? loaded = LoadConfig(options.ConfigPath!, error, "simulate-policy");
        if (loaded is null)
            return 1;
        ClientHostPlan plan = loaded.Plan;
        IReadOnlyList<CliDiagnostic> gates = CliConfigurationGate.Validate(plan);
        if (gates.Count != 0)
        {
            WriteDiagnostics(error, gates);
            error.WriteLine("simulate-policy: rejected");
            return 1;
        }

        CliRuleSetActivation? ruleSetActivation = null;
        if (options.RuleSetStorePath is not null)
        {
            (ruleSetActivation, CliDiagnostic? ruleSetDiagnostic) =
                await LoadRuleSetActivationAsync(options.RuleSetStorePath, ruleSetRuntime, writable: false, cancellationToken).ConfigureAwait(false);
            if (ruleSetDiagnostic is not null)
            {
                WriteDiagnostics(error, [ruleSetDiagnostic]);
                error.WriteLine("simulate-policy: rejected");
                return 1;
            }
        }

        CliPolicyBuild policy = CliPolicyBridge.Build(plan, ruleSetActivation?.Catalog);
        WriteWarnings(error, policy.Warnings);
        if (!policy.IsValid)
        {
            WriteDiagnostics(error, policy.Errors);
            error.WriteLine("simulate-policy: rejected");
            return 1;
        }

        CliPolicyFactsLoadResult facts = CliPolicyFacts.LoadFile(options.FactsPath!);
        if (!facts.IsValid)
        {
            WriteDiagnostics(error, facts.Diagnostics);
            error.WriteLine("simulate-policy: rejected");
            return 1;
        }

        CompiledPolicySnapshot snapshot = policy.Snapshot!;
        PolicyEvaluationContext validationContext = policy.ValidationContext!;
        var steps = new List<PolicySimulationStep>(facts.Flows.Count);
        foreach (FlowFacts flow in facts.Flows)
        {
            cancellationToken.ThrowIfCancellationRequested();
            PolicySimulationReport report = PolicySimulator.Simulate(
                snapshot, [flow], validationContext, isolateStickyState: true);
            steps.Add(report.Steps[0]);
        }

        output.WriteLine("simulate-policy: offline what-if only; no network, DNS, sockets, listeners, process scan, rule-set feed or OS changes.");
        output.WriteLine($"policy: id={snapshot.PolicyId} mode={snapshot.Mode} rules={snapshot.RuleCount.ToString(CultureInfo.InvariantCulture)} fingerprint={snapshot.Fingerprint}");
        if (ruleSetActivation is not null)
        {
            output.WriteLine($"rule-sets: active {ruleSetActivation.Catalog.Version} sets={ruleSetActivation.Catalog.Entries.Count.ToString(CultureInfo.InvariantCulture)} bundle={ruleSetActivation.Catalog.Descriptor.BundleId} (loaded read-only; no feed access)");
        }
        else
        {
            output.WriteLine("rule-sets: embedded catalog when the policy references a rule set");
        }
        if (loaded.SystemProxyEnabled)
            output.WriteLine("runtime-only: systemProxy.enabled is present in the config and ignored by this offline policy simulation; it does not authorize an OS change.");
        output.WriteLine("assumptions: synthetic exit context = all Healthy, unknown latency/success measurements, fresh sticky state per flow; no runtime health is observed.");
        output.WriteLine("facts: caller supplied only; no DNS resolution or address correlation is performed. A domain plus destinationAddress models a separate post-resolution what-if fact, not a verified DNS answer.");
        output.WriteLine("dispatch: the CLI host dispatches only a Route to a Selected exit. Block, Reject, Direct, Dns and FailClosed are not dispatched; a simulated Route is not authorization to connect.");
        output.WriteLine("flows: " + facts.Flows.Count.ToString(CultureInfo.InvariantCulture));

        for (int index = 0; index < steps.Count; index++)
        {
            PolicyDecision decision = steps[index].Decision;
            bool hostPermits = !decision.IsFailClosed && decision.UsesPolicyExit && decision.Exit is not null;
            output.WriteLine();
            output.WriteLine("flow [" + index.ToString(CultureInfo.InvariantCulture) + "]: " +
                CliPolicySimulation.SummarizeDecision(decision, hostPermits));
            output.Write(steps[index].Explanation);
            if (!steps[index].Explanation.EndsWith('\n'))
                output.WriteLine();
        }
        output.WriteLine("simulate-policy: completed");
        return 0;
    }

    private static async Task<int> RunHostCommandAsync(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        CliSystemProxyRuntime systemProxyRuntime,
        CliRuleSetRuntime ruleSetRuntime)
    {
        CliLoadedConfig? loaded = LoadConfig(options.ConfigPath!, error, "run");
        if (loaded is null)
            return 1;
        ClientHostPlan plan = loaded.Plan;
        IReadOnlyList<CliDiagnostic> gates = CliConfigurationGate.Validate(plan);
        if (gates.Count != 0)
        {
            WriteDiagnostics(error, gates);
            error.WriteLine("run: rejected");
            return 1;
        }
        CliSystemProxyPreparation systemProxy = CliSystemProxy.ValidateAndPrepare(options, loaded, systemProxyRuntime);
        if (systemProxy.Diagnostics.Count != 0)
        {
            WriteDiagnostics(error, systemProxy.Diagnostics);
            error.WriteLine("run: rejected");
            return 1;
        }
        IReadOnlyList<CliDiagnostic> dnsGates = CliDnsConfiguration.Validate(loaded.Dns, options.DnsTrustRootPath is not null);
        if (dnsGates.Count != 0)
        {
            WriteDiagnostics(error, dnsGates);
            error.WriteLine("run: rejected");
            return 1;
        }
        CliRuleSetActivation? ruleSetActivation = null;
        if (options.RuleSetStorePath is not null)
        {
            (ruleSetActivation, CliDiagnostic? ruleSetDiagnostic) =
                await LoadRuleSetActivationAsync(options.RuleSetStorePath, ruleSetRuntime, writable: true, cancellationToken).ConfigureAwait(false);
            if (ruleSetDiagnostic is not null)
            {
                WriteDiagnostics(error, [ruleSetDiagnostic]);
                error.WriteLine("run: rejected");
                return 1;
            }
        }
        CliPolicyBuild policy = CliPolicyBridge.Build(plan, ruleSetActivation?.Catalog);
        WriteWarnings(error, policy.Warnings);
        if (!policy.IsValid)
        {
            WriteDiagnostics(error, policy.Errors);
            error.WriteLine("run: rejected");
            return 1;
        }

        CliTrustRootLoadResult trustRootResult = LoadTrustRoots(options);
        if (!trustRootResult.IsValid)
        {
            WriteDiagnostics(error, trustRootResult.Diagnostics);
            error.WriteLine("run: rejected");
            return 1;
        }
        using CliTrustRoots? trustRoots = trustRootResult.Roots;

        CliTrustRootLoadResult dnsTrustRootResult = LoadDnsTrustRoots(options);
        if (!dnsTrustRootResult.IsValid)
        {
            WriteDiagnostics(error, dnsTrustRootResult.Diagnostics);
            error.WriteLine("run: rejected");
            return 1;
        }
        using CliTrustRoots? dnsTrustRoots = dnsTrustRootResult.Roots;

        CliDnsRuntime? dnsRuntime = null;
        if (loaded.HasCustomDns)
        {
            (CliDnsRuntime? runtime, CliDiagnostic? dnsDiagnostic) =
                CliDnsRuntime.Create(loaded.Dns, dnsTrustRoots?.Certificates);
            if (runtime is null)
            {
                WriteDiagnostics(error, [dnsDiagnostic ?? new CliDiagnostic(
                    CliDnsConfiguration.HostRejectedCode, "$.dns", "The explicit DNS configuration was rejected.")]);
                error.WriteLine("run: rejected");
                return 1;
            }
            dnsRuntime = runtime;
        }
        await using (dnsRuntime)
        {
            (ClientHostType? host, IReadOnlyList<CliDiagnostic> composeDiagnostics) =
                await ComposeHostAsync(
                    plan, policy, options, trustRoots?.Certificates, cancellationToken, dnsRuntime?.Resolver).ConfigureAwait(false);
            if (host is null)
            {
                WriteDiagnostics(error, composeDiagnostics);
                error.WriteLine("run: rejected");
                return 1;
            }

            await using (host)
            {
                return await ServeComposedHostAsync(
                    host, ruleSetActivation, ruleSetRuntime, systemProxy.Session, output, error, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Owns the optional rule-set feed scheduler for one already-composed host: prints the startup
    /// snapshot, wires due checks and their result callback, then disposes the service after the host
    /// has stopped and the scheduler has been observed. The host's live policy remains the startup
    /// snapshot; a successful store update is reported as requiring a restart.
    /// </summary>
    internal static async Task<int> ServeComposedHostAsync(
        ClientHostType host,
        CliRuleSetActivation? ruleSetActivation,
        CliRuleSetRuntime ruleSetRuntime,
        CliSystemProxySession? systemProxy,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken = default)
    {
        RuleSetFeedService? feedService = null;
        RuleSetFeedScheduler? scheduler = null;
        if (ruleSetActivation is not null)
        {
            WriteRuleSetActivation(output, ruleSetActivation);
            string startupVersion = ruleSetActivation.Catalog.Version;
            if (ruleSetActivation.Store is not { } activationStore)
                throw new InvalidOperationException("A writable rule-set store is required for the composed host scheduler.");
            try
            {
                feedService = new RuleSetFeedService(
                    activationStore,
                    ruleSetRuntime.FeedOptions,
                    ruleSetRuntime.TimeProvider,
                    ruleSetRuntime.HttpMessageHandler,
                    ruleSetRuntime.Random);
                scheduler = new RuleSetFeedScheduler(
                    feedService,
                    result => WriteRuleSetFeedResult(output, error, result, startupVersion));
            }
            catch (RuleSetFeedException exception)
            {
                feedService?.Dispose();
                feedService = null;
                error.WriteLine($"error: cli.rule_set_feed_unavailable [$]: The rule-set feed scheduler is disabled because persisted feed state could not be read ({exception.Reason}). The configured active bundle remains in use; no update was attempted.");
            }
        }
        try
        {
            return await ServeHostAsync(
                host, output, error, systemProxy, cancellationToken, scheduler).ConfigureAwait(false);
        }
        finally
        {
            feedService?.Dispose();
        }
    }

    private static async Task<int> RunSystemProxyMaintenanceAsync(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        CliSystemProxyRuntime systemProxyRuntime)
    {
        bool recover = options.Command == CliCommandKind.SystemProxyRecover;
        string operation = recover ? "recover" : "restore";
        string commandName = recover ? "system-proxy-recover" : "system-proxy-restore";
        CliSystemProxyMaintenancePreparation preparation = CliSystemProxy.PrepareMaintenance(options, systemProxyRuntime);
        if (preparation.Manager is null || preparation.Diagnostics.Count != 0)
        {
            WriteDiagnostics(error, preparation.Diagnostics);
            error.WriteLine($"{commandName}: rejected");
            return 1;
        }
        SystemProxyOperationResult result = recover
            ? await preparation.Manager.RecoverAsync(cancellationToken).ConfigureAwait(false)
            : await preparation.Manager.RestoreAsync(cancellationToken).ConfigureAwait(false);
        output.WriteLine($"system-proxy: {operation} {CliSystemProxy.FormatOutcome(result)}");
        if (!result.Succeeded)
        {
            string code = recover ? "cli.system_proxy_recover_failed" : "cli.system_proxy_restore_failed";
            error.WriteLine($"error: {code} [$]: The system-proxy {operation} did not succeed ({CliSystemProxy.FormatOutcome(result)}). Previous operating-system proxy values were not verified as restored; resolve the reported outcome before retrying and use system-proxy-recover if a journal remains.");
            error.WriteLine($"{commandName}: failed");
            return 1;
        }
        output.WriteLine($"{commandName}: completed");
        return 0;
    }

    private static CliLoadedConfig? LoadConfig(string configPath, TextWriter error, string command)
    {
        CliConfigLoadResult result = CliConfigLoader.LoadFile(configPath);
        if (!result.IsValid)
        {
            WriteDiagnostics(error, result.Diagnostics);
            error.WriteLine($"{command}: rejected");
            return null;
        }
        return result.Config;
    }

    private static CliTrustRootLoadResult LoadDnsTrustRoots(CliOptions options) =>
        options.DnsTrustRootPath is { } path
            ? CliTrustRoots.LoadDns(path)
            : new CliTrustRootLoadResult(null, []);

    private static async Task<(CliRuleSetActivation? Activation, CliDiagnostic? Diagnostic)> LoadRuleSetActivationAsync(
        string path,
        CliRuleSetRuntime runtime,
        bool writable,
        CancellationToken cancellationToken)
    {
        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(path);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return (null, RuleSetStoreInvalid("The configured rule-set store path is invalid."));
        }

        if (!File.Exists(Path.Combine(fullPath, "state.json")))
            return (null, RuleSetStoreInvalid("The configured rule-set store has no initialized state."));

        try
        {
            ActiveBundlePolicyRuleSetCatalog catalog;
            if (writable)
            {
                var store = new RuleSetBundleStore(fullPath, runtime.FeedOptions.RuleSetLimits);
                catalog = await ActiveBundlePolicyRuleSetCatalog.LoadAsync(
                    store, runtime.FeedOptions.MaxManifestBytes, cancellationToken).ConfigureAwait(false);
                return (new CliRuleSetActivation(store, catalog), null);
            }
            catalog = await ActiveBundlePolicyRuleSetCatalog.LoadReadOnlyAsync(
                fullPath, runtime.FeedOptions.RuleSetLimits, runtime.FeedOptions.MaxManifestBytes, cancellationToken).ConfigureAwait(false);
            return (new CliRuleSetActivation(null, catalog), null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (RuleSetBundleException exception)
        {
            return (null, RuleSetStoreInvalid("The configured rule-set store's active bundle is invalid (" + exception.Reason + ")."));
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return (null, RuleSetStoreInvalid("The configured rule-set store could not be loaded."));
        }
    }

    private static CliDiagnostic RuleSetStoreInvalid(string message) =>
        new("cli.policy_rule_set_store_invalid", "$.ruleSetStore", message);

    private static async Task<int> RunRuleSetBootstrapAsync(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        CliRuleSetRuntime runtime)
    {
        if (string.IsNullOrWhiteSpace(options.BootstrapStorePath))
            throw new InvalidOperationException("The bootstrap store path is missing after parsing.");
        try
        {
            RuleSetEmbeddedBootstrapResult result = await RuleSetEmbeddedStoreBootstrap.InitializeAsync(
                options.BootstrapStorePath, runtime.FeedOptions, cancellationToken).ConfigureAwait(false);
            RuleSetBundleDescriptor builtin = result.BuiltinBundle;
            RuleSetBundleDescriptor active = result.ActiveBundle;
            if (result.AlreadyInitialized)
            {
                output.WriteLine($"rule-sets: bootstrap already initialized builtin v{builtin.BundleVersion.ToString(CultureInfo.InvariantCulture)} bundle={builtin.BundleId}; active v{active.BundleVersion.ToString(CultureInfo.InvariantCulture)} bundle={active.BundleId}");
            }
            else
            {
                output.WriteLine($"rule-sets: bootstrap initialized v{active.BundleVersion.ToString(CultureInfo.InvariantCulture)} sets={active.SetCount.ToString(CultureInfo.InvariantCulture)} bundle={active.BundleId}");
            }
            output.WriteLine("rule-sets-bootstrap: completed");
            return 0;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (RuleSetBundleException exception)
        {
            WriteDiagnostics(error, [new CliDiagnostic(
                "cli.rule_set_store_bootstrap_invalid", "$.store",
                "The rule-set bootstrap store was rejected (" + exception.Reason + ").")]);
            error.WriteLine("rule-sets-bootstrap: rejected");
            return 1;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            error.WriteLine("error: cli.rule_set_store_bootstrap_invalid [$]: The rule-set bootstrap could not initialize the store.");
            error.WriteLine("rule-sets-bootstrap: rejected");
            return 1;
        }
    }

    private static void WriteDiagnostics(TextWriter error, IEnumerable<CliDiagnostic> diagnostics)
    {
        foreach (CliDiagnostic diagnostic in diagnostics)
            CliOutput.Error(error, diagnostic.Code, diagnostic.Path, diagnostic.Message);
    }

    private static void WriteWarnings(TextWriter error, IEnumerable<CliDiagnostic> warnings)
    {
        foreach (CliDiagnostic warning in warnings)
            CliOutput.Warning(error, warning.Code, warning.Path, warning.Message);
    }

    private static void WritePlanSummary(TextWriter output, ClientHostPlan plan)
    {
        output.WriteLine($"local-proxy: {plan.LocalProxyEndPoint}");
        output.WriteLine($"nodes: {plan.Nodes.Count.ToString(CultureInfo.InvariantCulture)}");
        output.WriteLine($"pools: {plan.Pools.Count.ToString(CultureInfo.InvariantCulture)}");
        output.WriteLine($"default-pool: {plan.DefaultPoolId}");
    }

    private static void WriteRuleSetActivation(TextWriter output, CliRuleSetActivation activation)
    {
        output.WriteLine($"rule-sets: active {activation.Catalog.Version} sets={activation.Catalog.Entries.Count.ToString(CultureInfo.InvariantCulture)} bundle={activation.Catalog.Descriptor.BundleId}");
    }

    private static void WriteRuleSetFeedResult(
        TextWriter output,
        TextWriter error,
        RuleSetFeedResult result,
        string startupVersion)
    {
        string activeBundle = result.ActiveBundle?.BundleId ?? "none";
        switch (result.Status)
        {
            case RuleSetFeedStatus.Updated:
                string setCount = result.ActiveBundle is { } bundle
                    ? bundle.SetCount.ToString(CultureInfo.InvariantCulture)
                    : "unknown";
                output.WriteLine($"rule-sets: updated {result.ReleaseTag ?? "unknown"} bundle={activeBundle} sets={setCount}; restart required, live policy remains {startupVersion}.");
                break;
            case RuleSetFeedStatus.NoUpdate:
                output.WriteLine($"rule-sets: checked reason={result.Reason} bundle={activeBundle}; live policy remains {startupVersion}.");
                break;
            case RuleSetFeedStatus.Failed:
                output.WriteLine($"rule-sets: failed reason={result.Reason} active-bundle={activeBundle}; live policy remains {startupVersion}.");
                error.WriteLine($"error: cli.rule_set_feed_failed [$]: The rule-set feed check failed ({result.Reason}); the active store bundle and live policy remain in use.");
                break;
            case RuleSetFeedStatus.Cancelled:
                output.WriteLine("rule-sets: check cancelled");
                break;
            default:
                throw new InvalidOperationException("The rule-set feed result status is not supported.");
        }
    }

    private static CliTrustRootLoadResult LoadTrustRoots(CliOptions options) =>
        options.TrustRootPath is { } path
            ? CliTrustRoots.Load(path)
            : new CliTrustRootLoadResult(null, []);

    private static int? Parse(string[] args, TextWriter output, TextWriter error, out CliOptions? options)
    {
        options = null;
        if (args.Length == 0)
            return UsageError(error, "a command is required.");
        string commandText = args[0];
        if (commandText is "-h" or "--help" or "help")
        {
            output.Write(UsageText);
            return 0;
        }
        int firstOptionIndex = 1;
        CliCommandKind command;
        if (commandText == "network-tuning")
        {
            if (args.Length < 2)
                return UsageError(error, "network-tuning requires status, apply or restore.");
            string networkCommand = args[1];
            if (networkCommand is "-h" or "--help")
            {
                output.Write(UsageText);
                return 0;
            }
            if (networkCommand == "status")
                command = CliCommandKind.NetworkTuningStatus;
            else if (networkCommand == "apply")
                command = CliCommandKind.NetworkTuningApply;
            else if (networkCommand == "restore")
                command = CliCommandKind.NetworkTuningRestore;
            else
                return UsageError(error, "unknown network-tuning command.");
            firstOptionIndex = 2;
        }
        else switch (commandText)
        {
            case "check-config":
                command = CliCommandKind.CheckConfig;
                break;
            case "simulate-policy":
                command = CliCommandKind.SimulatePolicy;
                break;
            case "run":
                command = CliCommandKind.Run;
                break;
            case "system-proxy-restore":
                command = CliCommandKind.SystemProxyRestore;
                break;
            case "system-proxy-recover":
                command = CliCommandKind.SystemProxyRecover;
                break;
            case "rule-sets-bootstrap":
                command = CliCommandKind.RuleSetsBootstrap;
                break;
            default:
                return UsageError(error, "unknown command.");
        }
        bool maintenance = command is CliCommandKind.SystemProxyRestore or CliCommandKind.SystemProxyRecover;
        bool bootstrap = command == CliCommandKind.RuleSetsBootstrap;
        bool simulate = command == CliCommandKind.SimulatePolicy;
        bool networkTuning = command is CliCommandKind.NetworkTuningStatus or CliCommandKind.NetworkTuningApply or CliCommandKind.NetworkTuningRestore;
        bool networkTuningMutation = command is CliCommandKind.NetworkTuningApply or CliCommandKind.NetworkTuningRestore;

        for (int index = firstOptionIndex; index < args.Length; index++)
        {
            if (args[index] is "-h" or "--help")
            {
                output.Write(UsageText);
                return 0;
            }
        }

        string? configPath = null;
        string? secretFileRoot = null;
        string? trustRootPath = null;
        string? dnsTrustRootPath = null;
        int? http2StreamWindowMib = null;
        bool checkSecrets = false;
        CliSystemProxyConsent? systemProxyConsent = null;
        string? systemProxyAppData = null;
        string? systemProxyService = null;
        string? ruleSetStorePath = null;
        string? bootstrapStorePath = null;
        string? factsPath = null;
        bool networkTuningConsent = false;
        bool networkTuningPersist = false;
        for (int index = firstOptionIndex; index < args.Length; index++)
        {
            string argument = args[index];
            switch (argument)
            {
                case "--config":
                    if (configPath is not null)
                        return UsageError(error, "--config may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? configValue))
                        return UsageError(error, "--config requires a non-empty file path.");
                    configPath = configValue;
                    index++;
                    break;
                case "--facts":
                    if (!simulate)
                        return UsageError(error, "unknown option.");
                    if (factsPath is not null)
                        return UsageError(error, "--facts may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? factsValue))
                        return UsageError(error, "--facts requires a non-empty file path.");
                    factsPath = factsValue;
                    index++;
                    break;
                case "--secret-file-root":
                    if (secretFileRoot is not null)
                        return UsageError(error, "--secret-file-root may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? rootValue))
                        return UsageError(error, "--secret-file-root requires a non-empty directory path.");
                    secretFileRoot = rootValue;
                    index++;
                    break;
                case "--consent":
                    if (!networkTuningMutation)
                        return UsageError(error, "unknown option.");
                    if (networkTuningConsent)
                        return UsageError(error, "--consent may be specified only once.");
                    networkTuningConsent = true;
                    break;
                case "--persist":
                    if (command != CliCommandKind.NetworkTuningApply)
                        return UsageError(error, "unknown option.");
                    if (networkTuningPersist)
                        return UsageError(error, "--persist may be specified only once.");
                    networkTuningPersist = true;
                    break;
                case "--check-secrets":
                    if (command != CliCommandKind.CheckConfig)
                        return UsageError(error, "unknown option.");
                    if (checkSecrets)
                        return UsageError(error, "--check-secrets may be specified only once.");
                    checkSecrets = true;
                    break;
                case "--trust-root":
                    if (trustRootPath is not null)
                        return UsageError(error, "--trust-root may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? trustRootValue))
                        return UsageError(error, "--trust-root requires a non-empty PEM file path.");
                    trustRootPath = trustRootValue;
                    index++;
                    break;
                case "--dns-trust-root":
                    if (dnsTrustRootPath is not null)
                        return UsageError(error, "--dns-trust-root may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? dnsTrustRootValue))
                        return UsageError(error, "--dns-trust-root requires a non-empty PEM file path.");
                    dnsTrustRootPath = dnsTrustRootValue;
                    index++;
                    break;
                case "--http2-stream-window-mib":
                    if (command is not (CliCommandKind.CheckConfig or CliCommandKind.Run))
                        return UsageError(error, "--http2-stream-window-mib is supported only by check-config and run.");
                    if (http2StreamWindowMib is not null)
                        return UsageError(error, "--http2-stream-window-mib may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? http2StreamWindowValue))
                        return UsageError(error, "--http2-stream-window-mib requires 16 or 32.");
                    if (!CliHttp2StreamWindow.TryParseMib(http2StreamWindowValue!, out int parsedHttp2StreamWindowMib))
                        return UsageError(error, "--http2-stream-window-mib must be 16 or 32.");
                    http2StreamWindowMib = parsedHttp2StreamWindowMib;
                    index++;
                    break;
                case "--system-proxy-consent":
                    if (systemProxyConsent is not null)
                        return UsageError(error, "--system-proxy-consent may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? consentValue))
                        return UsageError(error, "--system-proxy-consent requires windows, linux-gnome or macos.");
                    if (!CliSystemProxy.TryParseConsent(consentValue!, out CliSystemProxyConsent parsedConsent))
                        return UsageError(error, "--system-proxy-consent must be windows, linux-gnome or macos.");
                    systemProxyConsent = parsedConsent;
                    index++;
                    break;
                case "--system-proxy-app-data":
                    if (systemProxyAppData is not null)
                        return UsageError(error, "--system-proxy-app-data may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? appDataValue))
                        return UsageError(error, "--system-proxy-app-data requires a non-empty directory path.");
                    systemProxyAppData = appDataValue;
                    index++;
                    break;
                case "--system-proxy-service":
                    if (systemProxyService is not null)
                        return UsageError(error, "--system-proxy-service may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? serviceValue))
                        return UsageError(error, "--system-proxy-service requires a non-empty networksetup service name.");
                    systemProxyService = serviceValue;
                    index++;
                    break;
                case "--rule-set-store":
                    if (ruleSetStorePath is not null)
                        return UsageError(error, "--rule-set-store may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? storeValue))
                        return UsageError(error, "--rule-set-store requires a non-empty directory path.");
                    ruleSetStorePath = storeValue;
                    index++;
                    break;
                case "--store":
                    if (command != CliCommandKind.RuleSetsBootstrap)
                        return UsageError(error, "unknown option.");
                    if (bootstrapStorePath is not null)
                        return UsageError(error, "--store may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? bootstrapStoreValue))
                        return UsageError(error, "--store requires a non-empty directory path.");
                    bootstrapStorePath = bootstrapStoreValue;
                    index++;
                    break;
                default:
                    return UsageError(error, "unknown option.");
            }
        }

        if (networkTuning)
        {
            if (configPath is not null || secretFileRoot is not null || checkSecrets || trustRootPath is not null ||
                dnsTrustRootPath is not null || systemProxyConsent is not null || systemProxyAppData is not null ||
                systemProxyService is not null || ruleSetStorePath is not null || bootstrapStorePath is not null || factsPath is not null)
                return UsageError(error, "unknown option for this command.");
            if (networkTuningMutation && !networkTuningConsent)
                return UsageError(error, "network-tuning apply/restore requires --consent.");
            options = new CliOptions(
                command, null, null, false, null, null, null, null, null, null, null, null,
                networkTuningConsent, networkTuningPersist);
            return null;
        }
        if (bootstrap)
        {
            if (configPath is not null || secretFileRoot is not null || checkSecrets || trustRootPath is not null ||
                dnsTrustRootPath is not null ||
                systemProxyConsent is not null || systemProxyAppData is not null || systemProxyService is not null ||
                ruleSetStorePath is not null)
                return UsageError(error, "unknown option for this command.");
            if (bootstrapStorePath is null)
                return UsageError(error, "rule-sets-bootstrap requires --store <directory>.");
            options = new CliOptions(
                command, configPath, secretFileRoot, checkSecrets, trustRootPath, dnsTrustRootPath,
                systemProxyConsent, systemProxyAppData, systemProxyService, ruleSetStorePath, bootstrapStorePath);
            return null;
        }
        if (maintenance && (configPath is not null || secretFileRoot is not null || trustRootPath is not null ||
            dnsTrustRootPath is not null || checkSecrets || ruleSetStorePath is not null))
            return UsageError(error, "unknown option for this command.");
        if (simulate && (secretFileRoot is not null || trustRootPath is not null || dnsTrustRootPath is not null ||
            systemProxyConsent is not null || systemProxyAppData is not null || systemProxyService is not null))
            return UsageError(error, "unknown option for this command.");
        if (!maintenance)
        {
            if (configPath is null)
                return UsageError(error, "--config <file> is required.");
            if (simulate && factsPath is null)
                return UsageError(error, "--facts <file> is required.");
        }
        if (maintenance)
        {
            if (systemProxyConsent is null || systemProxyAppData is null)
                return UsageError(error, "system-proxy restore/recover requires --system-proxy-consent and --system-proxy-app-data.");
        }
        else if ((systemProxyConsent is null) != (systemProxyAppData is null))
        {
            return UsageError(error, "--system-proxy-consent and --system-proxy-app-data must be specified together.");
        }
        if (systemProxyService is not null && systemProxyConsent is null)
            return UsageError(error, "--system-proxy-service requires --system-proxy-consent macos and --system-proxy-app-data.");
        options = new CliOptions(
            command, configPath, secretFileRoot, checkSecrets, trustRootPath, dnsTrustRootPath,
            systemProxyConsent, systemProxyAppData, systemProxyService, ruleSetStorePath,
            null, factsPath, Http2StreamWindowMib: http2StreamWindowMib ?? CliHttp2StreamWindow.DefaultMib);
        return null;
    }

    private static bool TryReadOptionValue(string[] args, int index, out string? value)
    {
        value = null;
        if (index + 1 >= args.Length)
            return false;
        string candidate = args[index + 1];
        if (string.IsNullOrWhiteSpace(candidate) || candidate.StartsWith("--", StringComparison.Ordinal))
            return false;
        value = candidate;
        return true;
    }

    private static int UsageError(TextWriter error, string message)
    {
        error.WriteLine("error: " + message);
        error.Write(UsageText);
        return 2;
    }
}
