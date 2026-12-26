using System.Net;
using TsubasaSharp.Carrier;
using TsubasaSharp.Client.Core;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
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
    IReadOnlyDictionary<byte, TransportCarrierKind> PathKinds);

/// <summary>An established latest raw-IP client and the carrier policy it actually activated.</summary>
internal sealed class TunCarrierSession : IAsyncDisposable
{
    private static readonly TimeSpan FakeTcpAttachGrace = TimeSpan.FromMilliseconds(750);
    private readonly UdpTransportClient _client;

    private TunCarrierSession(UdpTransportClient client, CarrierSelectionMode requested, string transport)
    {
        _client = client;
        Requested = requested;
        Transport = transport;
    }

    public UdpTransportClient Client => _client;
    public CarrierSelectionMode Requested { get; }
    /// <summary>Effective carrier: udp, faketcp, or auto when both the UDP and fake-TCP wires are attached.</summary>
    public string Transport { get; }
    public string Backend => Transport switch
    {
        "faketcp" => "raw-ip-faketcp",
        "auto" => "raw-ip-auto",
        _ => "raw-ip-udp",
    };

    /// <summary>Connects the requested carrier policy. Auto prefers UDP, attaches fake-TCP for measured selection, and falls back to a fake-TCP primary when UDP cannot connect within half the timeout.</summary>
    public static async Task<TunCarrierSession> ConnectAsync(TunPreparedOptions prepared, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(prepared);
        cancellationToken.ThrowIfCancellationRequested();
        return prepared.Transport switch
        {
            CarrierSelectionMode.Udp => await ConnectUdpOnlyAsync(prepared, cancellationToken).ConfigureAwait(false),
            CarrierSelectionMode.FakeTcp => await ConnectFakeTcpPrimaryAsync(prepared, cancellationToken).ConfigureAwait(false),
            _ => await ConnectAutoAsync(prepared, cancellationToken).ConfigureAwait(false),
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
            kinds);
    }

    public ValueTask DisposeAsync() => _client.DisposeAsync();

    private static async Task<TunCarrierSession> ConnectUdpOnlyAsync(TunPreparedOptions prepared, CancellationToken cancellationToken)
    {
        var client = new UdpTransportClient(prepared.ServerEndPoint, prepared.TransportOptions);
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

    private static async Task<TunCarrierSession> ConnectFakeTcpPrimaryAsync(TunPreparedOptions prepared, CancellationToken cancellationToken)
    {
        IPEndPoint endpoint = prepared.ServerEndPoint;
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

    private static async Task<TunCarrierSession> ConnectAutoAsync(TunPreparedOptions prepared, CancellationToken cancellationToken)
    {
        IPEndPoint endpoint = prepared.ServerEndPoint;
        TransportOptions options = prepared.TransportOptions;
        FakeTcpCapability capability = FakeTcpCapabilities.Probe(endpoint.AddressFamily);
        if (!capability.Supported)
            return await ConnectUdpOnlyAsync(prepared, cancellationToken).ConfigureAwait(false);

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
