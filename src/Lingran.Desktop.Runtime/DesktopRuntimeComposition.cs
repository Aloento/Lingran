using Lingran.ClientHost;
using Lingran.Config;
using Lingran.FastTcp.Raw;
using Lingran.MsQuic.Hosting;
using Lingran.Policy;
using Lingran.QuicStreams;
using Lingran.StreamCore;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;
using Lingran.TlsTcp;
using Lingran.TlsTcp.Portable;

namespace Lingran.Desktop.Runtime;

internal sealed record DesktopCompositionResult(DesktopRuntimeComposition? Composition, IReadOnlyList<DesktopRuntimeDiagnostic> Diagnostics)
{
    internal bool IsValid => Composition is not null;
}

/// <summary>
/// Owns everything created for one host: trust anchors, explicit DNS host, resolved secrets (via the host),
/// and the real ClientHost bound by the configured carrier composer (default StreamCore with FastTCP raw and TLS-TCP
/// fallback, explicit tlsTcp, or explicit opt-in http3Exit). Disposal stops the ClientHost first
/// (which stops EntryServer and its runtimes), then releases the DNS host and trust anchors.
/// </summary>
internal sealed class DesktopRuntimeComposition : IAsyncDisposable
{
    private global::Lingran.ClientHost.ClientHost? _host;
    private DesktopDnsRuntime? _dns;
    private DesktopTrustRootStore? _httpTrust;
    private DesktopTrustRootStore? _dnsTrust;
    private int _disposed;

    private DesktopRuntimeComposition(global::Lingran.ClientHost.ClientHost host, DesktopDnsRuntime? dns, DesktopTrustRootStore? httpTrust, DesktopTrustRootStore? dnsTrust, QuicStreamClientOptions? quicOptions)
    {
        _host = host;
        _dns = dns;
        _httpTrust = httpTrust;
        _dnsTrust = dnsTrust;
        QuicOptions = quicOptions;
    }

    internal global::Lingran.ClientHost.ClientHost Host => _host ?? throw new ObjectDisposedException(nameof(DesktopRuntimeComposition));
    internal QuicStreamClientOptions? QuicOptions { get; }

    internal static QuicStreamClientOptions BuildHttp3ExitOptions(ClientConfig config, IReadOnlyList<System.Security.Cryptography.X509Certificates.X509Certificate2> trustRoots)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(trustRoots);
        ClientQuicStreamConfig configured = config.QuicStream ?? new ClientQuicStreamConfig();
        return new QuicStreamClientOptions
        {
            Profile = QuicStreamProfile.Http3Exit,
            LookProfile = configured.LookProfile,
            TrustRoots = trustRoots,
        };
    }

    internal static async ValueTask<DesktopCompositionResult> CreateAsync(DesktopLoadedConfig loaded, CancellationToken cancellationToken)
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
            QuicStreamClientOptions? quicOptions = null;
            var hostOptions = new ClientHostOptions
            {
                PolicyContext = new PolicyEvaluationContext { Sticky = new ExitStickyState() },
                DomainResolver = dnsRuntime?.Resolver,
                RelayBufferSize = 256 * 1024,
            };

            try
            {
                // Bind the configured exits and compose the real ClientHost without the eager native
                // runtime gate: validation composes without an app-local native runtime and the gate
                // runs when Connect starts each exit session. The UDP primary probe decides fallback.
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
                            loaded.Plan, secrets, primaryOptions, fallbackOptions)
                            .Select(static binding => binding.Exit).ToArray();
                    }
                    return StreamCoreClientHostComposer.Bind(loaded.Plan, secrets, primaryOptions)
                        .Select(static binding => binding.Exit).ToArray();
                }

                IReadOnlyList<ClientHostExit>? exits = null;
                bool wantsThreeTier = configured.FastTcpFallbackEnabled;
                bool rawOnly = configured.FastTcpRawOnlyEnabled;
                if (configured.Profile == QuicStreamProfile.StreamCoreV1 && (wantsThreeTier || rawOnly))
                {
                    if (configured.FastTcpFallback == true && !configured.FastTcpFallbackEnabled)
                    {
                        return new DesktopCompositionResult(null, [new DesktopRuntimeDiagnostic(
                            "fasttcp.raw.client.bootstrap_invalid", "$.quicStream.fastTcpFallback",
                            "fastTcpFallback=true requires quicStream.profile=streamCoreV1 with tcpFallback enabled.")]);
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
                                loaded.Plan, secrets, threeTierPrimaryOptions, rawConfig, admissionKey, threeTierFallbackOptions)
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
                    if (configured.Profile == QuicStreamProfile.StreamCoreV1)
                    {
                        exits = BindOrdinaryStreamCore();
                    }
                    else if (configured.Profile == QuicStreamProfile.TlsTcpV1)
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
                    else if (configured.Profile == QuicStreamProfile.Http3Exit)
                    {
                        quicOptions = BuildHttp3ExitOptions(loaded.Config, trustRoots);
                        exits = QuicStreamClientHostComposer.Bind(loaded.Plan, secrets, quicOptions)
                            .Select(static binding => binding.Exit).ToArray();
                    }
                    else
                    {
                        return new DesktopCompositionResult(null, [new DesktopRuntimeDiagnostic(
                            "desktop_runtime.host_composition_failed", "$.quicStream.profile",
                            "The configured carrier profile is not supported by the desktop runtime.")]);
                    }
                }
                host = global::Lingran.ClientHost.ClientHost.Create(
                    loaded.Plan, loaded.PolicySnapshot, exits, secrets, hostOptions);
                secrets = null; // Ownership transferred to the real ClientHost.
            }
            catch (MsQuicHostBindingException exception)
            {
                return new DesktopCompositionResult(null, [new DesktopRuntimeDiagnostic(
                    exception.Code, "$", exception.Message)]);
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

            var composition = new DesktopRuntimeComposition(host, dnsRuntime, httpTrust, dnsTrust, quicOptions);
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