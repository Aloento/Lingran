using TsubasaSharp.ClientHost;
using TsubasaSharp.Config;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.Policy;
using TsubasaSharp.QuicStreams;

namespace TsubasaSharp.Desktop.Runtime;

internal sealed record DesktopCompositionResult(DesktopRuntimeComposition? Composition, IReadOnlyList<DesktopRuntimeDiagnostic> Diagnostics)
{
    internal bool IsValid => Composition is not null;
}

/// <summary>
/// Owns everything created for one host: trust anchors, explicit DNS host, resolved secrets (via the host),
/// and the real ClientHost bound by QuicStreamClientHostComposer. Disposal stops the ClientHost first
/// (which stops EntryServer and its runtimes), then releases the DNS host and trust anchors.
/// </summary>
internal sealed class DesktopRuntimeComposition : IAsyncDisposable
{
    private global::TsubasaSharp.ClientHost.ClientHost? _host;
    private DesktopDnsRuntime? _dns;
    private DesktopTrustRootStore? _httpTrust;
    private DesktopTrustRootStore? _dnsTrust;
    private int _disposed;

    private DesktopRuntimeComposition(global::TsubasaSharp.ClientHost.ClientHost host, DesktopDnsRuntime? dns, DesktopTrustRootStore? httpTrust, DesktopTrustRootStore? dnsTrust, QuicStreamClientOptions quicOptions)
    {
        _host = host;
        _dns = dns;
        _httpTrust = httpTrust;
        _dnsTrust = dnsTrust;
        QuicOptions = quicOptions;
    }

    internal global::TsubasaSharp.ClientHost.ClientHost Host => _host ?? throw new ObjectDisposedException(nameof(DesktopRuntimeComposition));
    internal QuicStreamClientOptions QuicOptions { get; }

    internal static QuicStreamClientOptions BuildQuicOptions(ClientConfig config, IReadOnlyList<System.Security.Cryptography.X509Certificates.X509Certificate2> trustRoots)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(trustRoots);
        ClientQuicStreamConfig configured = config.QuicStream ?? new ClientQuicStreamConfig();
        return new QuicStreamClientOptions
        {
            Profile = configured.Profile,
            LookProfile = configured.LookProfile,
            TrustRoots = trustRoots,
            StreamReceiveWindowBytes = configured.StreamReceiveWindowBytes,
            StreamReceiveBufferBytes = configured.StreamReceiveBufferBytes,
            ConnectionFlowControlWindowBytes = configured.ConnectionFlowControlWindowBytes,
            CongestionControlAlgorithm = configured.CongestionControl == QuicStreamCongestionControl.Bbr
                ? Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr
                : Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic,
            EnableDatagrams = configured.EnableDatagrams,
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
        global::TsubasaSharp.ClientHost.ClientHost? host = null;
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
            QuicStreamClientOptions quicOptions = BuildQuicOptions(loaded.Config, httpTrust?.Certificates ?? []);
            var hostOptions = new ClientHostOptions
            {
                PolicyContext = new PolicyEvaluationContext { Sticky = new ExitStickyState() },
                DomainResolver = dnsRuntime?.Resolver,
            };

            try
            {
                // Bind the exact QUIC-STREAM/1 exits and compose the real ClientHost without the eager
                // native runtime gate: validation composes without the app-local DLL and the gate runs
                // when Connect starts each exit session.
                IReadOnlyList<QuicStreamNodeBinding> bindings = QuicStreamClientHostComposer.Bind(
                    loaded.Plan, secrets, quicOptions);
                host = global::TsubasaSharp.ClientHost.ClientHost.Create(
                    loaded.Plan, loaded.PolicySnapshot, bindings.Select(static binding => binding.Exit).ToArray(), secrets, hostOptions);
                secrets = null; // Ownership transferred to the real ClientHost.
            }
            catch (MsQuicHostBindingException exception)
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
                    "desktop_runtime.host_composition_failed", "$", "The validated configuration was rejected during QUIC-STREAM/1 host composition.")]);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return new DesktopCompositionResult(null, [new DesktopRuntimeDiagnostic(
                    "desktop_runtime.host_composition_failed", "$", "The QUIC-STREAM/1 host could not be composed.")]);
            }

            var composition = new DesktopRuntimeComposition(host, dnsRuntime, httpTrust, dnsTrust, quicOptions);
            transferred = true;
            return new DesktopCompositionResult(composition, []);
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

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        Exception? first = null;
        global::TsubasaSharp.ClientHost.ClientHost? host = Interlocked.Exchange(ref _host, null);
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
