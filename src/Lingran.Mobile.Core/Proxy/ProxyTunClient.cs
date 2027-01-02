using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.Client.Net;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.L3;
using Lingran.Mobile.Core.Configuration;
using Lingran.Mobile.Core.L3;
using Lingran.TcpStack;

namespace Lingran.Mobile.Core.Proxy;

/// <summary>Non-secret connection status of the mobile full-tunnel client.</summary>
public sealed record ProxyTunStatus(L3TunClientState State, string Message);

/// <summary>Non-secret counters for the UDP, ICMP and TCP adapters over the shared TUN pipeline.</summary>
public sealed record ProxyTunDataCounters(
    int ActiveUdpSessions,
    long UdpSessionsOpened,
    long UdpSessionsRetired,
    long UdpDatagramsSent,
    long UdpRepliesForwarded,
    long UdpRepliesDropped,
    long UdpTableFullRejections,
    long UdpTransportFailures,
    long IcmpRequests,
    long IcmpReplies,
    long IcmpEmptyReplies,
    long IcmpTimedOut,
    long IcmpBusy,
    long IcmpFailures,
    long TcpFlowsOpened,
    long TcpFlowsFailed,
    int TcpFlowsActive);

/// <summary>Non-secret tuning for the mobile full-tunnel client.</summary>
public sealed class MobileProxyTunClientOptions
{
    /// <summary>MTU in 1280..1500 assigned to the local TUN interface and the TCP terminator.</summary>
    public int Mtu { get; init; } = 1500;

    /// <summary>Stable local IPv4 address of the full-tunnel interface.</summary>
    // privacy-scan: allow-next-line ip.private reason="Local TUN interface address fixture; never routed outside the device"
    public IPAddress Ipv4Address { get; init; } = IPAddress.Parse("10.111.0.2");

    /// <summary>Stable local IPv6 address of the full-tunnel interface.</summary>
    public IPAddress Ipv6Address { get; init; } = IPAddress.Parse("fd00:111::2");

    /// <summary>Lifetime of the synthetic full-tunnel lease description.</summary>
    public int LeaseTtlSeconds { get; init; } = 300;

    /// <summary>Upper bound on concurrently mapped UDP flows; new flows fail closed when full.</summary>
    public int MaxUdpSessions { get; init; } = 1024;

    /// <summary>Bound on UDP replies waiting for the shared TUN pipeline.</summary>
    public int MaxQueuedReplies { get; init; } = 1024;

    /// <summary>Upper bound on concurrent ICMP echo requests.</summary>
    public int MaxConcurrentIcmp { get; init; } = 128;

    /// <summary>Per-echo timeout; an echo without a reply is reported as no reply.</summary>
    public TimeSpan IcmpTimeout { get; init; } = TimeSpan.FromSeconds(5);

    internal void Validate()
    {
        if (Mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
            throw new ArgumentException("The TUN MTU must be between 1280 and 1500.", nameof(Mtu));
        if (Ipv4Address is null || Ipv4Address.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("The local IPv4 address must be an IPv4 address.", nameof(Ipv4Address));
        if (Ipv6Address is null || Ipv6Address.AddressFamily != AddressFamily.InterNetworkV6)
            throw new ArgumentException("The local IPv6 address must be an IPv6 address.", nameof(Ipv6Address));
        if (LeaseTtlSeconds is < 1 or > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(LeaseTtlSeconds));
        if (MaxUdpSessions is < 1 or > 65536)
            throw new ArgumentOutOfRangeException(nameof(MaxUdpSessions));
        if (MaxQueuedReplies is < 1 or > 65536)
            throw new ArgumentOutOfRangeException(nameof(MaxQueuedReplies));
        if (MaxConcurrentIcmp is < 1 or > 1024)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentIcmp));
        if (IcmpTimeout <= TimeSpan.Zero || IcmpTimeout > TimeSpan.FromMinutes(1))
            throw new ArgumentOutOfRangeException(nameof(IcmpTimeout));
    }
}

/// <summary>
/// Platform-neutral mobile VPN client. It composes a real client host from the standard client
/// configuration, creates the platform TUN device through <c>establishTun</c>, and runs the shared
/// TUN pipeline with TCP termination, UDP forwarding and ICMP echo over the selected carriers.
/// Every flow is routed through the client host policy and selected exit; there is no direct fallback.
/// </summary>
public sealed class ProxyTunClient : IL3TunClient
{
    private const string StartingMessage = "Starting the VPN connection.";
    private const string RunningMessage = "The VPN is connected.";
    private const string StoppedMessage = "The VPN is stopped.";
    private const string FaultedMessage = "The VPN connection could not be established.";
    private const string UnexpectedStopMessage = "The VPN connection stopped unexpectedly.";
    private const string CancelledMessage = "The VPN connection was cancelled.";

    private readonly Func<CancellationToken, ValueTask<IProxyTunHost>> _hostFactory;
    private readonly MobileProxyTunClientOptions _options;
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly object _statusGate = new();
    private L3TunClientStatus _status = new(L3TunClientState.Ready, "The VPN is ready.");
    private Run? _run;
    private CancellationTokenSource? _startingCts;
    private volatile bool _stopStarting;
    private int _disposed;

    internal ProxyTunClient(Func<CancellationToken, ValueTask<IProxyTunHost>> hostFactory, MobileProxyTunClientOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(hostFactory);
        _hostFactory = hostFactory;
        _options = options ?? new MobileProxyTunClientOptions();
        _options.Validate();
    }

    /// <summary>The validated non-secret options.</summary>
    public MobileProxyTunClientOptions Options => _options;

    /// <inheritdoc />
    public L3TunClientStatus Status
    {
        get
        {
            lock (_statusGate)
            {
                return _status;
            }
        }
    }

    /// <inheritdoc />
    public event Action<L3TunClientStatus>? StatusChanged;

    /// <summary>Current client host status, or null while no tunnel is active.</summary>
    public ClientHostStatus? HostStatus
    {
        get
        {
            Run? run = _run;
            if (run is null)
            {
                return null;
            }

            try
            {
                return run.Host.Status;
            }
            catch (Exception)
            {
                return null;
            }
        }
    }

    /// <summary>Current client host traffic snapshot, or null while no tunnel is active.</summary>
    public ClientHostTrafficSnapshot? HostTraffic
    {
        get
        {
            Run? run = _run;
            if (run is null)
            {
                return null;
            }

            try
            {
                return run.Host.CaptureTraffic();
            }
            catch (Exception)
            {
                return null;
            }
        }
    }

    /// <summary>Shared TUN pipeline counters for the active tunnel, or null while stopped.</summary>
    public TunPipelineCounters? PipelineCounters => _run?.Pipeline.Counters;

    /// <summary>TCP terminator statistics for the active tunnel, or null while stopped.</summary>
    public TcpTerminatorStatistics? TcpStatistics
    {
        get
        {
            Run? run = _run;
            if (run is null)
            {
                return null;
            }

            try
            {
                return run.Terminator.GetStatistics();
            }
            catch (Exception)
            {
                return null;
            }
        }
    }

    /// <summary>Number of active UDP adapters.</summary>
    public int ActiveUdpSessions => _run?.Udp.ActiveSessions ?? 0;

    /// <summary>Aggregated non-secret adapter counters for the active tunnel, or null while stopped.</summary>
    public ProxyTunDataCounters? DataCounters
    {
        get
        {
            Run? run = _run;
            if (run is null)
            {
                return null;
            }

            return new ProxyTunDataCounters(
                run.Udp.ActiveSessions,
                run.Udp.SessionsOpened,
                run.Udp.SessionsRetired,
                run.Udp.DatagramsSent,
                run.Udp.RepliesForwarded,
                run.Udp.RepliesDropped,
                run.Udp.TableFullRejections,
                run.Udp.TransportFailures,
                run.Icmp.Requests,
                run.Icmp.Replies,
                run.Icmp.EmptyReplies,
                run.Icmp.TimedOut,
                run.Icmp.Busy,
                run.Icmp.Failures,
                run.Tcp.FlowsOpened,
                run.Tcp.FlowsFailed,
                run.Tcp.FlowsActive);
        }
    }

    internal ProxyDatagramTransport? UdpTransport => _run?.Udp;
    internal ProxyIcmpTransport? IcmpTransport => _run?.Icmp;
    internal ProxyTcpHandler? TcpHandler => _run?.Tcp;
    internal TunPipeline? Pipeline => _run?.Pipeline;
    internal VpnHoodTcpTerminator? Terminator => _run?.Terminator;
    internal IProxyTunHost? Host => _run?.Host;

    /// <inheritdoc />
    public async ValueTask StartAsync(
        Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>> establishTun,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(establishTun);
        cancellationToken.ThrowIfCancellationRequested();
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (_run is not null || Status.State is L3TunClientState.Connecting or L3TunClientState.Running)
            {
                throw new InvalidOperationException("The VPN connection is already active.");
            }

            SetStatus(L3TunClientState.Connecting, StartingMessage);
            _stopStarting = false;
            IProxyTunHost? host = null;
            IL3TunDevice? device = null;
            L3TunDeviceAdapter? adapter = null;
            VpnHoodTcpTerminator? terminator = null;
            TunPipeline? pipeline = null;
            ProxyDatagramTransport? udp = null;
            CancellationTokenSource? cts = null;
            Run? run = null;
            try
            {
                cts = new CancellationTokenSource();
                Volatile.Write(ref _startingCts, cts);
                host = await _hostFactory(cts.Token).ConfigureAwait(false);
                if (host is null)
                {
                    throw new InvalidOperationException("The VPN host factory returned no host.");
                }

                await host.StartAsync(cts.Token).ConfigureAwait(false);
                device = await establishTun(CreateLease(), cts.Token).ConfigureAwait(false);
                if (device is null)
                {
                    throw new InvalidOperationException("The TUN device callback returned no device.");
                }

                adapter = new L3TunDeviceAdapter(device);
                device = null;
                udp = new ProxyDatagramTransport(host.DispatchTunUdpAsync, _options);
                var icmp = new ProxyIcmpTransport(host.DispatchTunIcmpAsync, _options);
                var tcp = new ProxyTcpHandler(host.DispatchTunTcpAsync);
                terminator = new VpnHoodTcpTerminator(tcp, new VpnHoodTcpTerminatorOptions());
                pipeline = new TunPipeline(
                    adapter,
                    new ProxyOnlyFlowRouter(),
                    new TunPipelineOptions { AllowIpv6 = true, InterceptDns = false },
                    dnsInterceptor: null,
                    directTransport: null,
                    proxyTransport: udp,
                    tcpTerminator: terminator,
                    clock: null,
                    icmpTransport: icmp);
                pipeline.TcpTerminator = terminator;
                terminator.AttachSink(pipeline);
                run = new Run
                {
                    Host = host,
                    Cts = cts,
                    Pipeline = pipeline,
                    Terminator = terminator,
                    Udp = udp,
                    Icmp = icmp,
                    Tcp = tcp,
                };
                _run = run;
                Volatile.Write(ref _startingCts, null);
                host = null;
                cts = null;
                terminator = null;
                pipeline = null;
                udp = null;
                run.PipelineTask = run.Pipeline.RunAsync(run.Cts.Token).AsTask();
                SetStatus(L3TunClientState.Running, RunningMessage);
                _ = WatchRunAsync(run);
            }
            catch (Exception exception)
            {
                if (run is not null)
                {
                    if (ReferenceEquals(_run, run))
                    {
                        _run = null;
                    }

                    await CleanupRunAsync(run).ConfigureAwait(false);
                }
                else
                {
                    if (ReferenceEquals(Volatile.Read(ref _startingCts), cts))
                    {
                        Volatile.Write(ref _startingCts, null);
                    }

                    if (cts is not null)
                    {
                        try { cts.Cancel(); } catch (ObjectDisposedException) { }
                    }
                    if (terminator is not null)
                    {
                        try { await terminator.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    }
                    if (pipeline is not null)
                    {
                        try { await pipeline.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    }
                    else
                    {
                        if (udp is not null)
                        {
                            try { await udp.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                        }
                        if (adapter is not null)
                        {
                            try { await adapter.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                        }
                        else if (device is not null)
                        {
                            try { await device.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                        }
                    }
                    if (host is not null)
                    {
                        try { await host.StopAsync().ConfigureAwait(false); } catch (Exception) { }
                        try { await host.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    }
                    cts?.Dispose();
                }

                bool cancelled = exception is OperationCanceledException && (cancellationToken.IsCancellationRequested || _stopStarting);
                _stopStarting = false;
                if (cancelled)
                {
                    SetStatus(L3TunClientState.Stopped, CancelledMessage);
                }
                else
                {
                    string message = exception is MobileClientConfigurationException ? exception.Message : FaultedMessage;
                    SetStatus(L3TunClientState.Faulted, message);
                }

                throw;
            }
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask StopAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        CancelPendingStart();
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Run? run = _run;
            if (run is not null)
            {
                run.StopRequested = true;
                _run = null;
                await CleanupRunAsync(run).ConfigureAwait(false);
                SetStatus(L3TunClientState.Stopped, StoppedMessage);
                return;
            }

            if (Status.State is L3TunClientState.Ready or L3TunClientState.Stopped)
            {
                SetStatus(L3TunClientState.Stopped, StoppedMessage);
            }
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        CancelPendingStart();
        await _lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            Run? run = _run;
            if (run is not null)
            {
                run.StopRequested = true;
                _run = null;
                await CleanupRunAsync(run).ConfigureAwait(false);
            }

            SetStatus(L3TunClientState.Stopped, StoppedMessage);
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    private L3LeaseSnapshot CreateLease()
    {
        ushort ttl = checked((ushort)_options.LeaseTtlSeconds);
        TimeSpan created = TimeSpan.Zero;
        return new L3LeaseSnapshot(
            1UL,
            L3LeaseState.Active,
            L3AddressFamilies.All,
            checked((ushort)_options.Mtu),
            ttl,
            _options.Ipv4Address,
            _options.Ipv6Address,
            created,
            created.Add(TimeSpan.FromSeconds(ttl)));
    }

    private void CancelPendingStart()
    {
        CancellationTokenSource? starting = Volatile.Read(ref _startingCts);
        if (starting is null)
        {
            return;
        }

        _stopStarting = true;
        try { starting.Cancel(); } catch (ObjectDisposedException) { }
    }

    private async Task WatchRunAsync(Run run)
    {
        try
        {
            await run.PipelineTask.ConfigureAwait(false);
        }
        catch (Exception)
        {
        }

        if (run.StopRequested)
        {
            return;
        }

        await _lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            if (!ReferenceEquals(_run, run) || run.StopRequested || Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            _run = null;
            await CleanupRunAsync(run).ConfigureAwait(false);
            SetStatus(L3TunClientState.Faulted, UnexpectedStopMessage);
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    private static async Task CleanupRunAsync(Run run)
    {
        if (Interlocked.Exchange(ref run.CleanupStarted, 1) != 0)
        {
            return;
        }

        run.StopRequested = true;
        try { run.Cts.Cancel(); } catch (ObjectDisposedException) { }
        try { await run.PipelineTask.ConfigureAwait(false); } catch (Exception) { }
        try { await run.Terminator.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        try { await run.Pipeline.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        try { await run.Host.StopAsync().ConfigureAwait(false); } catch (Exception) { }
        try { await run.Host.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        try { run.Cts.Dispose(); } catch (Exception) { }
    }

    private void SetStatus(L3TunClientState state, string message)
    {
        var status = new L3TunClientStatus(state, message);
        Action<L3TunClientStatus>? handlers;
        lock (_statusGate)
        {
            if (_status == status)
            {
                return;
            }

            _status = status;
            handlers = StatusChanged;
        }

        if (handlers is null)
        {
            return;
        }

        foreach (Action<L3TunClientStatus> handler in handlers.GetInvocationList().Cast<Action<L3TunClientStatus>>())
        {
            try
            {
                handler(status);
            }
            catch (Exception)
            {
            }
        }
    }

    private sealed class Run
    {
        public required IProxyTunHost Host { get; init; }
        public required CancellationTokenSource Cts { get; init; }
        public required TunPipeline Pipeline { get; init; }
        public required VpnHoodTcpTerminator Terminator { get; init; }
        public required ProxyDatagramTransport Udp { get; init; }
        public required ProxyIcmpTransport Icmp { get; init; }
        public required ProxyTcpHandler Tcp { get; init; }
        public Task PipelineTask { get; set; } = Task.CompletedTask;
        public volatile bool StopRequested;
        public int CleanupStarted;
    }
}

internal interface IProxyTunHost : IAsyncDisposable
{
    ValueTask StartAsync(CancellationToken cancellationToken = default);
    ValueTask StopAsync(CancellationToken cancellationToken = default);
    ValueTask<IEntryTcpFlow> DispatchTunTcpAsync(IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default);
    ValueTask<IEntryUdpFlow> DispatchTunUdpAsync(IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default);
    ValueTask<IEntryIcmpFlow> DispatchTunIcmpAsync(IPEndPoint source, IPAddress destination, CancellationToken cancellationToken = default);
    ClientHostStatus Status { get; }
    ClientHostTrafficSnapshot CaptureTraffic();
}

internal sealed class ClientHostProxyTunHost : IProxyTunHost
{
    private readonly global::Lingran.ClientHost.ClientHost _host;

    public ClientHostProxyTunHost(global::Lingran.ClientHost.ClientHost host)
    {
        ArgumentNullException.ThrowIfNull(host);
        _host = host;
    }

    public ValueTask StartAsync(CancellationToken cancellationToken = default) => new(_host.StartAsync(cancellationToken));

    public ValueTask StopAsync(CancellationToken cancellationToken = default) => new(_host.StopAsync());

    public ValueTask<IEntryTcpFlow> DispatchTunTcpAsync(IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default) =>
        _host.DispatchTunTcpAsync(source, destination, cancellationToken);

    public ValueTask<IEntryUdpFlow> DispatchTunUdpAsync(IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default) =>
        _host.DispatchTunUdpAsync(source, destination, cancellationToken);

    public ValueTask<IEntryIcmpFlow> DispatchTunIcmpAsync(IPEndPoint source, IPAddress destination, CancellationToken cancellationToken = default) =>
        _host.DispatchTunIcmpAsync(source, destination, cancellationToken);

    public ClientHostStatus Status => _host.Status;

    public ClientHostTrafficSnapshot CaptureTraffic() => _host.CaptureTraffic();

    public ValueTask DisposeAsync() => _host.DisposeAsync();
}

internal sealed class L3TunDeviceAdapter : ITunDevice
{
    private readonly IL3TunDevice _inner;

    public L3TunDeviceAdapter(IL3TunDevice inner)
    {
        ArgumentNullException.ThrowIfNull(inner);
        _inner = inner;
    }

    public string? InterfaceName => _inner.Name;

    public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        _inner.ReadPacketAsync(buffer, cancellationToken);

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) =>
        _inner.WritePacketAsync(packet, cancellationToken);

    public ValueTask DisposeAsync() => _inner.DisposeAsync();
}

internal sealed class ProxyOnlyFlowRouter : IFlowRouter
{
    public FlowDecision Decide(FlowKey flow, string? domain) => FlowDecision.Proxy("mobile.full_tunnel");
}
