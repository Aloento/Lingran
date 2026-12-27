using System.Net;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Carrier;
using TsubasaSharp.Client.Core;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Obfs;
using TsubasaSharp.Transport;
using TsubasaSharp.Tun;
using AutoWirePhase = TsubasaSharp.Transport.AutoWirePhase;
using AutoWireSnapshot = TsubasaSharp.Transport.AutoWireSnapshot;

namespace TsubasaSharp.Cli;

/// <summary>Per-tick carrier state included with tun control statistics.</summary>
internal sealed record TunCarrierMetrics(
    string Transport,
    bool AutoSelectionEnabled,
    byte? AutoSelectedPath,
    bool AutoUsesFakeTcp,
    AutoWirePhase? AutoPhase,
    IReadOnlyDictionary<byte, TransportCarrierKind> PathKinds,
    string Front);

/// <summary>An established latest raw-IP client and the carrier policy it actually activated.</summary>
internal sealed class TunCarrierSession : IAsyncDisposable
{
    private static readonly TimeSpan FakeTcpAttachGrace = TimeSpan.FromMilliseconds(750);
    private readonly UdpTransportClient _client;
    private readonly ObfsCodec? _ownedObfs;
    private readonly RelayCarriedTransport? _carried;

    private TunCarrierSession(UdpTransportClient client, CarrierSelectionMode requested, string transport,
        string front = "off", ObfsCodec? ownedObfs = null, RelayCarriedTransport? carried = null)
    {
        _client = client;
        Requested = requested;
        Transport = transport;
        Front = front;
        _ownedObfs = ownedObfs;
        _carried = carried;
    }

    public UdpTransportClient Client => _client;
    public CarrierSelectionMode Requested { get; }
    /// <summary>Effective carrier: udp, faketcp, or auto when both the UDP and fake-TCP wires are attached.</summary>
    public string Transport { get; }
    /// <summary>Active outer front: off, obfs-tls, obfs-random, look-quic, or look-tls.</summary>
    public string Front { get; }
    public string Backend => Transport switch
    {
        "faketcp" => "raw-ip-faketcp",
        "auto" => "raw-ip-auto",
        _ => "raw-ip-udp",
    };

    /// <summary>Connects the requested carrier policy. Auto prefers UDP, attaches fake-TCP for measured selection, and falls back to a fake-TCP primary when UDP cannot connect within half the timeout.</summary>
    public static async Task<TunCarrierSession> ConnectAsync(TunPreparedOptions prepared, CancellationToken cancellationToken, IPEndPoint? serverEndPoint = null)
    {
        ArgumentNullException.ThrowIfNull(prepared);
        cancellationToken.ThrowIfCancellationRequested();
        IPEndPoint endpoint = serverEndPoint ?? prepared.ServerEndPoint;
        if (prepared.UsingVia)
            return await ConnectViaAsync(prepared, endpoint, cancellationToken).ConfigureAwait(false);
        if (prepared.LookName is not null)
            return await ConnectLookAsync(prepared, endpoint, cancellationToken).ConfigureAwait(false);
        if (prepared.ObfsStyle != ObfsPrefix.Off)
            return await ConnectObfsUdpAsync(prepared, endpoint, cancellationToken).ConfigureAwait(false);
        return prepared.Transport switch
        {
            CarrierSelectionMode.Udp => await ConnectUdpOnlyAsync(prepared, endpoint, cancellationToken).ConfigureAwait(false),
            CarrierSelectionMode.FakeTcp => await ConnectFakeTcpPrimaryAsync(prepared, endpoint, cancellationToken).ConfigureAwait(false),
            _ => await ConnectAutoAsync(prepared, endpoint, cancellationToken).ConfigureAwait(false),
        };
    }

    public TunCarrierMetrics GetMetrics()
    {
        var kinds = new Dictionary<byte, TransportCarrierKind>();
        foreach (TransportPathStatistics path in _client.PathStatistics)
        {
            TransportCarrierKind kind = _client.GetCarrierKind(path.Path) ?? TransportCarrierKind.Other;
            kinds[path.Path] = kind;
        }
        AutoWireSnapshot? auto = _client.CarrierAutoWireState;
        return new TunCarrierMetrics(
            Transport,
            _client.CarrierAutoSelectionEnabled,
            _client.CarrierAutoSelectedPath,
            auto?.UsesFakeTcp ?? false,
            auto?.Phase,
            kinds,
            Front);
    }

    /// <summary>Adds the extra UDP paths requested for this session; obfuscated paths get their own wrapped socket.</summary>
    public async Task AddAdditionalUdpPathsAsync(int totalPaths, CancellationToken cancellationToken)
    {
        if (totalPaths <= 1) return;
        if (_carried is not null)
        {
            if (_carried.ActiveOuterPaths.Count < totalPaths)
                throw new InvalidOperationException($"the carried via link opened {_carried.ActiveOuterPaths.Count} of {totalPaths} outer paths; additional paths must be requested when the session connects");
            return;
        }
        if (Front.StartsWith("look-", StringComparison.Ordinal))
            throw new InvalidOperationException("Look raw-IP sessions support only their look path");
        for (int i = 1; i < totalPaths; i++)
        {
            if (_ownedObfs is null)
            {
                await _client.AddUdpPathAsync(cancellationToken).ConfigureAwait(false);
            }
            else
            {
                IPEndPoint endpoint = _client.ServerEndPoint;
                var wrapped = new ObfsDatagramCarrier(
                    new RelayUdpSocketCarrier("udp-obfs-path", endpoint.AddressFamily, endpoint), _ownedObfs);
                bool attached = false;
                try
                {
                    await _client.AddCarrierAsync(wrapped, TransportCarrierKind.Udp, cancellationToken).ConfigureAwait(false);
                    attached = true;
                }
                finally
                {
                    if (!attached) await wrapped.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (_client.GetActivePaths().Count < totalPaths)
        {
            if (!_client.IsEstablished)
                throw new InvalidOperationException("the latest transport session closed while enabling the additional UDP paths");
            if (DateTime.UtcNow >= deadline)
                throw new TimeoutException($"only {_client.GetActivePaths().Count} of {totalPaths} UDP paths became active");
            await Task.Delay(20, cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (_carried is not null) await _carried.DisposeAsync().ConfigureAwait(false);
            else await _client.DisposeAsync().ConfigureAwait(false);
        }
        finally { _ownedObfs?.Dispose(); }
    }

    private static async Task<TunCarrierSession> ConnectViaAsync(TunPreparedOptions prepared, IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        if (prepared.ViaPsk is null) throw new InvalidOperationException("carried TUN session has no via PSK");
        ObfsCodec? outerObfs = null;
        RelayCarriedTransport? carried = null;
        try
        {
            string front = "off";
            if (prepared.ObfsStyle != ObfsPrefix.Off)
            {
                ObfsPrefixStyle style = prepared.ObfsStyle == ObfsPrefix.Tls ? ObfsPrefixStyle.TlsRecord : ObfsPrefixStyle.Random;
                outerObfs = new ObfsCodec(prepared.ViaPsk, style);
                front = style == ObfsPrefixStyle.TlsRecord ? "obfs-tls" : "obfs-random";
            }
            carried = await RelayCarriedTransport.ConnectRawIpAsync(endpoint, prepared.ViaPsk, outerObfs,
                prepared.TransportOptions, prepared.Paths, prepared.TransportOptions.ConnectTimeout, cancellationToken).ConfigureAwait(false);
            await carried.Inner.StartAsync(cancellationToken).ConfigureAwait(false);
            return new TunCarrierSession(carried.Inner, CarrierSelectionMode.Udp, "udp", front, outerObfs, carried);
        }
        catch
        {
            if (carried is not null) await carried.DisposeAsync().ConfigureAwait(false);
            outerObfs?.Dispose();
            throw;
        }
    }

    private static async Task<TunCarrierSession> ConnectLookAsync(TunPreparedOptions prepared, IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        TransportOptions options = prepared.TransportOptions;
        string lookName = prepared.LookName!;
        LookClientConnection connection;
        string front;
        string transport;
        if (prepared.Transport == CarrierSelectionMode.FakeTcp)
        {
            connection = await TlsLookClientConnector.ConnectAsync(endpoint, options.Psk, options,
                LatestCapabilities.OfferedBy(options), lookName, TimeProvider.System, options.ConnectTimeout,
                returning: false, cancellationToken).ConfigureAwait(false);
            front = "look-tls";
            transport = "faketcp";
        }
        else if (prepared.Transport == CarrierSelectionMode.Udp)
        {
            connection = await QuicLookClientConnector.ConnectAsync(endpoint, options.Psk, options,
                LatestCapabilities.OfferedBy(options), lookName, TimeProvider.System, options.ConnectTimeout,
                returning: false, cancellationToken).ConfigureAwait(false);
            front = "look-quic";
            transport = "udp";
        }
        else
        {
            throw new InvalidOperationException("Look requires the UDP carrier or an explicit TLS-record Look fake-TCP carrier");
        }
        try
        {
            await connection.Transport.StartAsync(cancellationToken).ConfigureAwait(false);
            return new TunCarrierSession(connection.Transport, prepared.Transport, transport, front);
        }
        catch
        {
            await connection.Transport.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<TunCarrierSession> ConnectObfsUdpAsync(TunPreparedOptions prepared, IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        TransportOptions options = prepared.TransportOptions;
        ObfsPrefixStyle style = prepared.ObfsStyle == ObfsPrefix.Tls ? ObfsPrefixStyle.TlsRecord : ObfsPrefixStyle.Random;
        ObfsCodec? obfs = null;
        ObfsDatagramCarrier? wrapped = null;
        UdpTransportClient? client = null;
        try
        {
            obfs = new ObfsCodec(options.Psk, style);
            wrapped = new ObfsDatagramCarrier(
                new RelayUdpSocketCarrier("udp-obfs", endpoint.AddressFamily, endpoint), obfs);
            client = new UdpTransportClient(wrapped, endpoint, options, TransportCarrierKind.Udp);
            wrapped = null;
            await client.StartAsync(cancellationToken).ConfigureAwait(false);
            string front = style == ObfsPrefixStyle.TlsRecord ? "obfs-tls" : "obfs-random";
            return new TunCarrierSession(client, CarrierSelectionMode.Udp, "udp", front, obfs);
        }
        catch
        {
            if (client is not null) await client.DisposeAsync().ConfigureAwait(false);
            else if (wrapped is not null) await wrapped.DisposeAsync().ConfigureAwait(false);
            obfs?.Dispose();
            throw;
        }
    }

    private static async Task<TunCarrierSession> ConnectUdpOnlyAsync(TunPreparedOptions prepared, IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        var client = new UdpTransportClient(endpoint, prepared.TransportOptions);
        try
        {
            await client.StartAsync(cancellationToken).ConfigureAwait(false);
            return new TunCarrierSession(client, CarrierSelectionMode.Udp, "udp");
        }
        catch
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<TunCarrierSession> ConnectFakeTcpPrimaryAsync(TunPreparedOptions prepared, IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        TransportOptions options = prepared.TransportOptions;
        FakeTcpCapability capability = FakeTcpCapabilities.Probe(endpoint.AddressFamily);
        if (!capability.Supported)
            throw new InvalidOperationException($"fake-TCP is not supported for {endpoint.AddressFamily}: {capability.Detail}");
        DateTime deadline = DateTime.UtcNow + options.ConnectTimeout;
        using var dialCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        dialCancellation.CancelAfter(options.ConnectTimeout);
        FakeTcpDatagramCarrier? carrier = null;
        UdpTransportClient? client = null;
        try
        {
            carrier = await FakeTcpDatagramCarrier.ConnectAsync(endpoint, options.Psk,
                new FakeTcpDatagramCarrierOptions { DialTimeout = options.ConnectTimeout }, dialCancellation.Token).ConfigureAwait(false);
            TimeSpan remaining = Remaining(deadline);
            if (remaining <= TimeSpan.Zero) throw new TimeoutException("fake-TCP carrier connected after the connect timeout");
            using var startCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            startCancellation.CancelAfter(remaining);
            try
            {
                client = new UdpTransportClient(carrier, endpoint, options with { ConnectTimeout = remaining }, TransportCarrierKind.FakeTcp);
                carrier = null;
                await client.StartAsync(startCancellation.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && startCancellation.IsCancellationRequested)
            {
                throw new TimeoutException("fake-TCP transport handshake did not complete within the connect timeout");
            }
            return new TunCarrierSession(client, CarrierSelectionMode.FakeTcp, "faketcp");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && dialCancellation.IsCancellationRequested)
        {
            throw new TimeoutException("fake-TCP carrier handshake did not complete within the connect timeout");
        }
        catch
        {
            if (client is not null) await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        finally
        {
            if (carrier is not null) await carrier.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static async Task<TunCarrierSession> ConnectAutoAsync(TunPreparedOptions prepared, IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        TransportOptions options = prepared.TransportOptions;
        FakeTcpCapability capability = FakeTcpCapabilities.Probe(endpoint.AddressFamily);
        if (!capability.Supported)
            return await ConnectUdpOnlyAsync(prepared, endpoint, cancellationToken).ConfigureAwait(false);

        DateTime deadline = DateTime.UtcNow + options.ConnectTimeout;
        using var dialCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task<FakeTcpDatagramCarrier> dial;
        try
        {
            dial = FakeTcpDatagramCarrier.ConnectAsync(endpoint, options.Psk,
                new FakeTcpDatagramCarrierOptions { DialTimeout = options.ConnectTimeout }, dialCancellation.Token).AsTask();
        }
        catch
        {
            dialCancellation.Cancel();
            throw;
        }

        UdpTransportClient? udp = null;
        Exception? udpError = null;
        TimeSpan udpBudget = TimeSpan.FromTicks(Math.Max(1, options.ConnectTimeout.Ticks / 2));
        try
        {
            udp = new UdpTransportClient(endpoint, options with { ConnectTimeout = udpBudget });
            await udp.StartAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (udp is not null) await udp.DisposeAsync().ConfigureAwait(false);
            await CancelFakeDialAsync(dialCancellation, dial).ConfigureAwait(false);
            throw;
        }
        catch (Exception ex)
        {
            udpError = ex;
            if (udp is not null)
            {
                await udp.DisposeAsync().ConfigureAwait(false);
                udp = null;
            }
        }

        if (udp is not null)
        {
            TimeSpan remaining = Remaining(deadline);
            TimeSpan grace = remaining < FakeTcpAttachGrace ? remaining : FakeTcpAttachGrace;
            if (grace <= TimeSpan.Zero)
            {
                await CancelFakeDialAsync(dialCancellation, dial).ConfigureAwait(false);
                return new TunCarrierSession(udp, CarrierSelectionMode.Auto, "udp");
            }
            (FakeTcpDatagramCarrier? carrier, Exception? fakeError) = await WaitForFakeDialAsync(dial, dialCancellation, grace, cancellationToken).ConfigureAwait(false);
            if (carrier is null)
                return new TunCarrierSession(udp, CarrierSelectionMode.Auto, "udp");
            bool attached = false;
            try
            {
                byte fakePath = await udp.AddCarrierAsync(carrier, TransportCarrierKind.FakeTcp, cancellationToken).ConfigureAwait(false);
                attached = true;
                udp.EnableCarrierAutoSelection(0, fakePath);
                return new TunCarrierSession(udp, CarrierSelectionMode.Auto, "auto");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                if (!attached) await carrier.DisposeAsync().ConfigureAwait(false);
                await udp.DisposeAsync().ConfigureAwait(false);
                throw;
            }
            catch (Exception)
            {
                if (!attached) await carrier.DisposeAsync().ConfigureAwait(false);
                return new TunCarrierSession(udp, CarrierSelectionMode.Auto, "udp");
            }
        }

        TimeSpan rest = Remaining(deadline);
        FakeTcpDatagramCarrier? fakePrimary = null;
        Exception? fakeDialError = null;
        if (rest > TimeSpan.Zero)
        {
            (fakePrimary, fakeDialError) = await WaitForFakeDialAsync(dial, dialCancellation, rest, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            fakeDialError = new TimeoutException("auto connect budget expired before fake-TCP could connect");
            await CancelFakeDialAsync(dialCancellation, dial).ConfigureAwait(false);
        }
        if (fakePrimary is null)
        {
            throw new InvalidOperationException(
                $"auto could not connect: UDP {DescribeFailure(udpError)}; fake-TCP {DescribeFailure(fakeDialError)}");
        }

        UdpTransportClient? client = null;
        try
        {
            rest = Remaining(deadline);
            if (rest <= TimeSpan.Zero) throw new TimeoutException("auto connect budget expired before the fake-TCP transport handshake");
            using var startCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            startCancellation.CancelAfter(rest);
            client = new UdpTransportClient(fakePrimary, endpoint, options with { ConnectTimeout = rest }, TransportCarrierKind.FakeTcp);
            fakePrimary = null;
            try
            {
                await client.StartAsync(startCancellation.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && startCancellation.IsCancellationRequested)
            {
                throw new TimeoutException("fake-TCP transport handshake did not complete within the auto connect budget");
            }
            byte udpPath = await client.AddUdpPathAsync(cancellationToken).ConfigureAwait(false);
            client.EnableCarrierAutoSelection(udpPath, 0, startsOnFakeTcp: true);
            return new TunCarrierSession(client, CarrierSelectionMode.Auto, "auto");
        }
        catch
        {
            if (client is not null) await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        finally
        {
            if (fakePrimary is not null) await fakePrimary.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static async Task<(FakeTcpDatagramCarrier? Carrier, Exception? Error)> WaitForFakeDialAsync(
        Task<FakeTcpDatagramCarrier> dial, CancellationTokenSource dialCancellation, TimeSpan budget, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (budget <= TimeSpan.Zero)
        {
            await CancelFakeDialAsync(dialCancellation, dial).ConfigureAwait(false);
            return (null, new TimeoutException("fake-TCP carrier did not connect within the remaining connect budget"));
        }
        try
        {
            FakeTcpDatagramCarrier carrier = await dial.WaitAsync(budget, cancellationToken).ConfigureAwait(false);
            return (carrier, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await CancelFakeDialAsync(dialCancellation, dial).ConfigureAwait(false);
            throw;
        }
        catch (Exception ex)
        {
            if (ex is TimeoutException)
                ex = new TimeoutException("fake-TCP carrier did not connect within the remaining connect budget");
            await CancelFakeDialAsync(dialCancellation, dial).ConfigureAwait(false);
            return (null, ex);
        }
    }

    private static async Task CancelFakeDialAsync(CancellationTokenSource dialCancellation, Task<FakeTcpDatagramCarrier> dial)
    {
        try { await dialCancellation.CancelAsync().ConfigureAwait(false); }
        catch (ObjectDisposedException) { }
        try
        {
            FakeTcpDatagramCarrier carrier = await dial.ConfigureAwait(false);
            await carrier.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
    }

    private static TimeSpan Remaining(DateTime deadline)
    {
        TimeSpan remaining = deadline - DateTime.UtcNow;
        return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
    }

    private static string DescribeFailure(Exception? error) => error is null ? "did not connect" : $"{error.GetType().Name}: {error.Message}";
}
