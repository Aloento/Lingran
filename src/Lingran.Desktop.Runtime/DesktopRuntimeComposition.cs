using Lingran.ClientHost;
using Lingran.Config;
using Lingran.FastTcp.Raw;
using Lingran.Policy;
using Lingran.SystemDns.Host;
using Lingran.StreamCore;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;
using Lingran.TlsTcp;
using Lingran.TlsTcp.Portable;
using Lingran.Tun.Host;

namespace Lingran.Desktop.Runtime;

internal sealed record DesktopCompositionResult(DesktopRuntimeComposition? Composition, IReadOnlyList<DesktopRuntimeDiagnostic> Diagnostics)
{
    internal bool IsValid => Composition is not null;
}

/// <summary>
/// Owns everything created for one host: trust anchors, explicit DNS host, resolved secrets (via the host),
/// and the real ClientHost bound by the configured carrier composer (default StreamCore with FastTCP raw and TLS-TCP
/// fallback or explicit tlsTcp). Disposal stops the ClientHost first
/// (which stops EntryServer and its runtimes), then releases the DNS host and trust anchors.
/// </summary>
internal sealed class DesktopRuntimeComposition : IAsyncDisposable
{
    private global::Lingran.ClientHost.ClientHost? _host;
    private DesktopDnsRuntime? _dns;
    private SystemDnsSession? _systemDns;
    private DesktopTrustRootStore? _httpTrust;
    private DesktopTrustRootStore? _dnsTrust;
    private readonly IReadOnlyList<IClientHostDirectTcpExit> _exits;
    private readonly Func<global::Lingran.ClientHost.ClientHost, ProxyTunHostOptions, IDesktopTunHost> _tunHostFactory;
    private DesktopTunSession? _tun;
    private int _disposed;

    private DesktopRuntimeComposition(
        global::Lingran.ClientHost.ClientHost host, DesktopDnsRuntime? dns, DesktopTrustRootStore? httpTrust,
        DesktopTrustRootStore? dnsTrust, IReadOnlyList<IClientHostDirectTcpExit> exits,
        Func<global::Lingran.ClientHost.ClientHost, ProxyTunHostOptions, IDesktopTunHost> tunHostFactory)
    {
        _host = host;
        _dns = dns;
        _httpTrust = httpTrust;
        _dnsTrust = dnsTrust;
        _exits = exits;
        _tunHostFactory = tunHostFactory;
    }

    internal global::Lingran.ClientHost.ClientHost Host => _host ?? throw new ObjectDisposedException(nameof(DesktopRuntimeComposition));
    internal bool SystemDnsEnabled => _systemDns is { IsRunning: true };
    internal DesktopRuntimeTun? TunStatus => _tun?.Status;
    internal ProxyTunHostStatus? TunHostStatus => _tun?.HostStatus;
    internal bool TunIsActive => _tun?.IsActive == true;
    internal bool TunRelaysChanged() => _tun?.RelaysChanged() == true;

    /// <summary>
    /// Starts the configured TUN host on the connected ClientHost. Relay endpoints must be the actual endpoints
    /// of connected direct exits; without one no device is opened and no route is changed (never a direct fallback).
    /// </summary>
    internal async ValueTask<DesktopTunStart> StartTunAsync(DesktopLoadedConfig loaded, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(loaded);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        _tun ??= new DesktopTunSession(
            () => Host.GetConnectedDirectExitEndPoints(),
            options => _tunHostFactory(Host, options));
        return await _tun.StartAsync(loaded.Config.Tun, loaded.Options, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Stops and releases the TUN host before the ClientHost and system DNS are torn down; idempotent.</summary>
    internal async ValueTask<DesktopTunStart> StopTunAsync()
    {
        DesktopTunSession? tun = Interlocked.Exchange(ref _tun, null);
        if (tun is null)
        {
            return new DesktopTunStart(false, new DesktopRuntimeTun { Enabled = false, Active = false, Mode = "disabled" }, null);
        }
        return await tun.StopAsync().ConfigureAwait(false);
    }

    /// <summary>
    /// Starts the explicit system DNS takeover for a verified connection, if enabled. Listeners are
    /// bound before the OS DNS settings are changed. Any failure is returned as a warning and never
    /// stops the proxy connection; a partially applied change is rolled back by the DNS session.
    /// </summary>
    internal async ValueTask<DesktopSystemDnsStart> StartSystemDnsTakeoverAsync(DesktopLoadedConfig loaded, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(loaded);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        DesktopRuntimeLoadOptions options = loaded.Options;
        if (!options.EnableSystemDns)
            return new DesktopSystemDnsStart(false, new DesktopRuntimeSystemDns { Enabled = false, Active = false }, null);

        DesktopSystemDnsPreparation preparation = DesktopSystemDns.Prepare(loaded.Config.Dns, options, _dnsTrust?.Certificates);
        if (preparation.WarningCode is not null || preparation.Plan?.Session is null || preparation.WarningMessage is not null)
        {
            string code = preparation.WarningCode ?? DesktopSystemDns.UnavailableCode;
            string message = preparation.WarningMessage ?? "System DNS takeover could not be prepared. No system DNS setting was changed.";
            return new DesktopSystemDnsStart(false,
                new DesktopRuntimeSystemDns { Enabled = true, Active = false, Target = preparation.Plan?.TargetDescription, Message = message },
                new DesktopRuntimeDiagnostic(code, "$.systemDns", message, DesktopRuntimeDiagnosticSeverity.Warning));
        }

        SystemDnsSession session = preparation.Plan.Session;
        _systemDns = session;
        cancellationToken.ThrowIfCancellationRequested();
        SystemDnsStartResult start;
        try
        {
            start = await session.StartAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw; // Composition disposal restores any applied or journaled change.
        }
        catch (Exception)
        {
            start = new SystemDnsStartResult(null, session.ApplyResult,
                "System DNS takeover failed unexpectedly. Any verified rollback was attempted; if a recovery journal remains, use system-dns-recover before reconnecting. The proxy connection continues without system DNS takeover.");
        }

        if (start.Succeeded && session.IsRunning)
        {
            SystemDnsOperationResult applied = start.Apply ?? session.ApplyResult!;
            return new DesktopSystemDnsStart(true,
                new DesktopRuntimeSystemDns
                {
                    Enabled = true, Active = true, Target = session.TargetDescription,
                    Outcome = applied.Outcome.ToString(), Message = applied.Message,
                }, null);
        }

        // The session already rolled back on failure and stopped any listeners it started; it holds no
        // resources now. Do not run a second restore here: a remaining journal is reported for explicit recovery.
        Interlocked.CompareExchange(ref _systemDns, null, session);
        SystemDnsOperationResult? result = start.Apply ?? session.ApplyResult;
        string failureMessage = (start.Error ?? "System DNS takeover was not applied.") + " The proxy connection continues without system DNS takeover.";
        return new DesktopSystemDnsStart(false,
            new DesktopRuntimeSystemDns
            {
                Enabled = true, Active = false, Target = session.TargetDescription,
                Outcome = result?.Outcome.ToString(), Message = failureMessage,
            },
            new DesktopRuntimeDiagnostic(DesktopSystemDns.UnavailableCode, "$.systemDns", failureMessage, DesktopRuntimeDiagnosticSeverity.Warning));
    }
    internal bool IsUdpAssociateAvailable => _exits.Any(static exit => exit is IClientHostDirectUdpExit { IsUdpEnabled: true });

    internal static async ValueTask<DesktopCompositionResult> CreateAsync(
        DesktopLoadedConfig loaded,
        CancellationToken cancellationToken,
        Func<global::Lingran.ClientHost.ClientHost, ProxyTunHostOptions, IDesktopTunHost>? tunHostFactory = null)
    {
        ArgumentNullException.ThrowIfNull(loaded);
        cancellationToken.ThrowIfCancellationRequested();

        DesktopTrustRootStore? httpTrust = null;
        DesktopTrustRootStore? dnsTrust = null;
        DesktopDnsRuntime? dnsRuntime = null;
        ClientHostSecrets? secrets = null;
        global::Lingran.ClientHost.ClientHost? host = null;
        bool transferred = false;
        try
        {
            DesktopRuntimeLoadOptions options = loaded.Options;

            if (options.TrustRootPath is not null)
            {
                DesktopTrustRootLoadResult loadedTrust = DesktopTrustRootStore.Load(options.TrustRootPath);
                if (!loadedTrust.IsValid || loadedTrust.Roots is null)
                    return new DesktopCompositionResult(null, loadedTrust.Diagnostics);
                httpTrust = loadedTrust.Roots;
            }

            if (options.DnsTrustRootPath is not null)
            {
                DesktopTrustRootLoadResult loadedDnsTrust = DesktopTrustRootStore.LoadDns(options.DnsTrustRootPath);
                if (!loadedDnsTrust.IsValid || loadedDnsTrust.Roots is null)
                    return new DesktopCompositionResult(null, loadedDnsTrust.Diagnostics);
                dnsTrust = loadedDnsTrust.Roots;
            }

            if (loaded.Config.Dns.Mode == DnsMode.Custom)
            {
                if (dnsTrust is null)
                {
                    // A custom DNS host can still use UDP/TCP upstreams without anchors. Encrypted upstreams were
                    // already refused without an explicit DNS trust root at load time.
                    dnsTrust = null;
                }
                var createdDns = DesktopDnsRuntime.Create(loaded.Config.Dns, dnsTrust?.Certificates);
                if (createdDns.Diagnostic is not null)
                    return new DesktopCompositionResult(null, [createdDns.Diagnostic]);
                dnsRuntime = createdDns.Runtime;
            }

            var compositionDiagnostics = new List<DesktopRuntimeDiagnostic>();
            DesktopSecretResolver? resolver = null;
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                resolver = await DesktopSecretResolver.PrepareAsync(
                    loaded.Plan, options.SecretFileRoot, options.SecretEnvironment, cancellationToken).ConfigureAwait(false);
                if (!resolver.IsValid)
                    return new DesktopCompositionResult(null, resolver.Diagnostics.ToArray());

                ClientHostSecretResult resolved = await ClientHostSecretLoader.ResolveAsync(
                    loaded.Plan, resolver, cancellationToken).ConfigureAwait(false);
                if (!resolved.IsValid || resolved.Secrets is null)
                {
                    return new DesktopCompositionResult(null, resolved.Diagnostics.Select(static diagnostic =>
                        new DesktopRuntimeDiagnostic(diagnostic.Code, diagnostic.Path, diagnostic.Message)).ToArray());
                }
                secrets = resolved.Secrets;
            }
            finally
            {
                resolver?.Dispose();
            }

            cancellationToken.ThrowIfCancellationRequested();
            IReadOnlyList<System.Security.Cryptography.X509Certificates.X509Certificate2> trustRoots = httpTrust?.Certificates ?? [];
            ClientQuicStreamConfig configured = loaded.Config.QuicStream ?? new ClientQuicStreamConfig();
            var hostOptions = new ClientHostOptions
            {
                PolicyContext = new PolicyEvaluationContext { Sticky = new ExitStickyState() },
                DomainResolver = dnsRuntime?.Resolver,
                RelayBufferSize = 256 * 1024,
            };

            IReadOnlyList<IClientHostDirectTcpExit>? composedExits = null;
            try
            {
                // Bind the configured exits and compose the real ClientHost without the eager native
                // runtime gate: validation composes without an app-local native runtime and the gate
                // runs when Connect starts each exit session. The UDP primary probe decides fallback.
                ClientHostCompositeExitOptions? qualityCompositeOptions = configured.QualityFallback is { } qualityFallback
                    ? new ClientHostCompositeExitOptions
                    {
                        InitialCarrierKindHint = ClientCarrierKind.StreamCore,
                        Quality = ClientHostQualityPolicy.FromConfig(qualityFallback),
                    }
                    : null;
                IReadOnlyList<ClientHostExit> BindOrdinaryStreamCore()
                {
                    var primaryOptions = new StreamCoreClientOptions
                    {
                        TrustRoots = trustRoots,
                        TlsBackend = MapTlsBackend(configured.TlsBackend),
                    };
                    if (configured.TcpFallbackEnabled)
                    {
                        var fallbackOptions = new TlsTcpClientOptions
                        {
                            TrustRoots = trustRoots,
                            FlowReceiveWindowBytes = configured.TlsTcpFlowWindowBytes,
                            StreamFactory = PortableTlsTcpStreamFactory.CreateForCurrentPlatform(),
                        };
                        return StreamCoreTcpFallbackClientHostComposer.Bind(
                            loaded.Plan, secrets, primaryOptions, fallbackOptions, qualityCompositeOptions)
                            .Select(static binding => binding.Exit).ToArray();
                    }
                    return StreamCoreClientHostComposer.Bind(loaded.Plan, secrets, primaryOptions)
                        .Select(static binding => binding.Exit).ToArray();
                }

                IReadOnlyList<ClientHostExit>? exits = null;
                bool wantsThreeTier = configured.FastTcpFallbackEnabled;
                bool rawOnly = configured.FastTcpRawOnlyEnabled;
                if (configured.Profile == QuicStreamProfile.StreamCore && (wantsThreeTier || rawOnly))
                {
                    if (configured.FastTcpFallback == true && !configured.FastTcpFallbackEnabled)
                    {
                        return new DesktopCompositionResult(null, [new DesktopRuntimeDiagnostic(
                            "fasttcp.raw.client.bootstrap_invalid", "$.quicStream.fastTcpFallback",
                            "fastTcpFallback=true requires quicStream.profile=streamCore with tcpFallback enabled.")]);
                    }
                    Func<string, string?> environmentAccessor = options.SecretEnvironment is null
                        ? static name => Environment.GetEnvironmentVariable(name)
                        : name => options.SecretEnvironment.TryGetValue(name, out string? value) ? value : null;
                    FastTcpRawClientResolution resolution = await FastTcpRawClientDefaults.ResolveAsync(
                        loaded.Plan, configured.EffectiveFastTcpRaw, rawOnly,
                        environment: environmentAccessor, cancellationToken: cancellationToken).ConfigureAwait(false);
                    if (!resolution.IsAvailable)
                    {
                        string reason = resolution.SkipReason ?? "Raw FastTCP is unavailable.";
                        if (rawOnly)
                        {
                            string code = resolution.SkipCode == "fasttcp.raw.client.admission_key_invalid"
                                ? "cli.fasttcp_raw_admission_key_invalid" : resolution.SkipCode ?? "fasttcp.raw.client.bootstrap_invalid";
                            return new DesktopCompositionResult(null, [new DesktopRuntimeDiagnostic(
                                code, "$.quicStream.fastTcpRaw", reason)]);
                        }
                        compositionDiagnostics.Add(new DesktopRuntimeDiagnostic(
                            "desktop_runtime.fasttcp_raw_skipped", "$.quicStream.fastTcpRaw", reason, DesktopRuntimeDiagnosticSeverity.Warning));
                    }
                    else if (wantsThreeTier)
                    {
                        ClientFastTcpRawConfig rawConfig = resolution.Config!;
                        byte[] admissionKey = resolution.AdmissionKey!;
                        StreamCoreTlsBackend tlsBackend = MapTlsBackend(configured.TlsBackend);
                        var threeTierPrimaryOptions = new StreamCoreClientOptions { TrustRoots = trustRoots, TlsBackend = tlsBackend };
                        var threeTierFallbackOptions = new TlsTcpClientOptions
                        {
                            TrustRoots = trustRoots,
                            FlowReceiveWindowBytes = configured.TlsTcpFlowWindowBytes,
                            StreamFactory = PortableTlsTcpStreamFactory.CreateForCurrentPlatform(),
                        };
                        try
                        {
                            exits = StreamCoreFastTcpTcpFallbackClientHostComposer.Bind(
                                loaded.Plan, secrets, threeTierPrimaryOptions, rawConfig, admissionKey, threeTierFallbackOptions,
                                qualityCompositeOptions)
                                .Select(static binding => binding.Exit).ToArray();
                            hostOptions = StreamCoreFastTcpTcpFallbackClientHostComposer.ConfigureHostOptions(
                                loaded.Plan, secrets, threeTierPrimaryOptions, rawConfig, admissionKey, hostOptions);
                        }
                        catch (FastTcpRawClientHostBindingException exception)
                        {
                            compositionDiagnostics.Add(new DesktopRuntimeDiagnostic(
                                "desktop_runtime.fasttcp_raw_skipped", "$.quicStream.fastTcpRaw",
                                "Raw FastTCP could not be bound (" + exception.Code + "); continuing with StreamCore/TLS-TCP without the raw tier.",
                                DesktopRuntimeDiagnosticSeverity.Warning));
                        }
                    }
                    else
                    {
                        ClientFastTcpRawConfig rawConfig = resolution.Config!;
                        byte[] admissionKey = resolution.AdmissionKey!;
                        FastTcpRawNodeBinding rawBinding = FastTcpRawClientHostComposer.Bind(
                            loaded.Plan, secrets, trustRoots, rawConfig, admissionKey,
                            MapTlsBackend(configured.TlsBackend), hostOptions);
                        exits = [rawBinding.Exit];
                        hostOptions = FastTcpRawClientHostComposer.ConfigureHostOptions(hostOptions, rawBinding.Bootstrap);
                    }
                }
                if (exits is null)
                {
                    if (configured.Profile == QuicStreamProfile.StreamCore)
                    {
                        exits = BindOrdinaryStreamCore();
                    }
                    else if (configured.Profile == QuicStreamProfile.TlsTcp)
                    {
                        var tlsTcpOptions = new TlsTcpClientOptions
                        {
                            TrustRoots = trustRoots,
                            FlowReceiveWindowBytes = configured.TlsTcpFlowWindowBytes,
                            StreamFactory = PortableTlsTcpStreamFactory.CreateForCurrentPlatform(),
                        };
                        exits = TlsTcpClientHostComposer.Bind(loaded.Plan, secrets, tlsTcpOptions)
                            .Select(static binding => binding.Exit).ToArray();
                    }
                    else
                    {
                        return new DesktopCompositionResult(null, [new DesktopRuntimeDiagnostic(
                            "desktop_runtime.host_composition_failed", "$.quicStream.profile",
                            "The configured carrier profile is not supported by the desktop runtime.")]);
                    }
                }
                composedExits = exits.Select(static binding => binding.DirectTcpExit).ToArray();
                host = global::Lingran.ClientHost.ClientHost.Create(
                    loaded.Plan, loaded.PolicySnapshot, exits, secrets, hostOptions);
                secrets = null; // Ownership transferred to the real ClientHost.
            }
            catch (StreamCoreClientHostBindingException exception)
            {
                return new DesktopCompositionResult(null, [new DesktopRuntimeDiagnostic(
                    exception.Code, "$", exception.Message)]);
            }
            catch (FastTcpRawClientHostBindingException exception)
            {
                return new DesktopCompositionResult(null, [new DesktopRuntimeDiagnostic(
                    exception.Code, "$", exception.Message)]);
            }
            catch (TlsTcpClientHostBindingException exception)
            {
                return new DesktopCompositionResult(null, [new DesktopRuntimeDiagnostic(
                    exception.Code, "$", exception.Message)]);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (ArgumentException)
            {
                return new DesktopCompositionResult(null, [new DesktopRuntimeDiagnostic(
                    "desktop_runtime.host_composition_failed", "$", "The validated configuration was rejected during client host composition.")]);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return new DesktopCompositionResult(null, [new DesktopRuntimeDiagnostic(
                    "desktop_runtime.host_composition_failed", "$", "The client host could not be composed.")]);
            }

            var composition = new DesktopRuntimeComposition(
                host, dnsRuntime, httpTrust, dnsTrust, composedExits!, tunHostFactory ?? DesktopTunHost.Create);
            transferred = true;
            return new DesktopCompositionResult(composition, compositionDiagnostics);
        }
        finally
        {
            if (!transferred)
            {
                if (host is not null)
                    await host.DisposeAsync().ConfigureAwait(false);
                secrets?.Dispose();
                if (dnsRuntime is not null)
                    await dnsRuntime.DisposeAsync().ConfigureAwait(false);
                httpTrust?.Dispose();
                dnsTrust?.Dispose();
            }
        }
    }

    internal static StreamCoreTlsBackend MapTlsBackend(QuicStreamTlsBackend backend) => backend switch
    {
        QuicStreamTlsBackend.Auto => StreamCoreTlsBackend.Auto,
        QuicStreamTlsBackend.Platform => StreamCoreTlsBackend.Platform,
        QuicStreamTlsBackend.Portable => StreamCoreTlsBackend.Portable,
        _ => throw new ArgumentOutOfRangeException(nameof(backend), backend, "Unknown StreamCore TLS backend."),
    };

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        Exception? first = null;
        // TUN must release its device and roll back routes while the connected ClientHost is still alive.
        try
        {
            DesktopTunStart stop = await StopTunAsync().ConfigureAwait(false);
            if (stop.Error is not null)
                throw new InvalidOperationException(
                    "TUN cleanup failed (" + stop.Error.Code + "): " + stop.Error.Message);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            first = exception;
        }
        global::Lingran.ClientHost.ClientHost? host = Interlocked.Exchange(ref _host, null);
        try
        {
            if (host is not null)
                await host.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            first = exception;
        }
        finally
        {
            SystemDnsSession? systemDns = Interlocked.Exchange(ref _systemDns, null);
            if (systemDns is not null)
            {
                try
                {
                    SystemDnsOperationResult restore = await systemDns.StopAsync().ConfigureAwait(false);
                    if (!restore.Succeeded)
                    {
                        throw new InvalidOperationException(
                            "System DNS settings could not be restored (" + restore.Outcome + "): " + restore.Message
                            + " Run system-dns-recover with the same target options and administrator privileges before reconnecting.");
                    }
                }
                catch (Exception exception)
                {
                    first ??= exception;
                }
            }
            DesktopDnsRuntime? dns = Interlocked.Exchange(ref _dns, null);
            if (dns is not null)
            {
                try { await dns.DisposeAsync().ConfigureAwait(false); }
                catch (Exception exception) { first ??= exception; }
            }
            try { Interlocked.Exchange(ref _httpTrust, null)?.Dispose(); }
            catch (Exception exception) { first ??= exception; }
            try { Interlocked.Exchange(ref _dnsTrust, null)?.Dispose(); }
            catch (Exception exception) { first ??= exception; }
        }

        if (first is not null)
            throw new InvalidOperationException("Desktop runtime resource cleanup failed.", first);
    }
}
