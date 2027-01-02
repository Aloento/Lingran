using System.Net.Sockets;
using System.Threading.Channels;

namespace Lingran.Client.Net;

/// <summary>
/// Platform-independent TUN packet pipeline: parse → IPv6 gate / fragment gate → protected
/// destination gate → UDP DNS interception → UDP NAT/routing, TCP termination or ICMP echo.
/// Malformed or unsupported packets are dropped with a counted reason and never escape as
/// exceptions; transport and router failures are likewise caught and counted (fail closed).
/// <para>TCP and other control packets are processed in order. UDP packets use a bounded FIFO
/// worker and ICMP echo requests run detached, so a stalled UDP or ICMP transport never blocks
/// TCP. All device writes are serialized by one lock.</para>
/// </summary>
public sealed class TunPipeline : ITcpPacketSink
{
    private readonly ITunDevice _device;
    private readonly IFlowRouter _router;
    private readonly TunPipelineOptions _options;
    private readonly IDnsInterceptor? _dns;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly byte[] _readBuffer;
    private readonly object _lifecycleGate = new();
    private readonly object _backgroundGate = new();
    private readonly HashSet<Task> _backgroundTasks = new();
    private ITcpTerminator? _tcpTerminator;
    private IIcmpEchoTransport? _icmpEchoTransport;
    private CancellationTokenSource? _runCts;
    private Task? _runCompletion;
    private bool _runStarted;
    private int _disposed;

    /// <param name="device">Platform TUN adapter (the pipeline takes ownership and disposes it).</param>
    /// <param name="router">Flow router deciding Direct / Proxy / Reject for UDP flows.</param>
    /// <param name="options">Pipeline options; defaults are safe (IPv6 off, checksums verified).</param>
    /// <param name="dnsInterceptor">Hook for UDP port 53. If null, DNS is dropped (DnsUnavailable) unless interception is disabled.</param>
    /// <param name="directTransport">Protected direct UDP transport (owned by the pipeline; may be null).</param>
    /// <param name="proxyTransport">Proxy UDP transport (owned by the pipeline; may be null, in which case Proxy flows fail closed).</param>
    /// <param name="tcpTerminator">TCP termination adapter (may be set later via <see cref="TcpTerminator"/>).</param>
    /// <param name="clock">Monotonic clock for NAT expiry; defaults to <see cref="SystemClock"/>.</param>
    /// <param name="icmpTransport">ICMP / ICMPv6 echo transport (may be set later via <see cref="IcmpEchoTransport"/>); null drops echo requests.</param>
    public TunPipeline(
        ITunDevice device,
        IFlowRouter router,
        TunPipelineOptions? options = null,
        IDnsInterceptor? dnsInterceptor = null,
        IDatagramTransport? directTransport = null,
        IDatagramTransport? proxyTransport = null,
        ITcpTerminator? tcpTerminator = null,
        IClock? clock = null,
        IIcmpEchoTransport? icmpTransport = null)
    {
        ArgumentNullException.ThrowIfNull(device);
        ArgumentNullException.ThrowIfNull(router);
        options ??= new TunPipelineOptions();
        options.Validate();

        _device = device;
        _router = router;
        _options = options;
        _dns = dnsInterceptor;
        _tcpTerminator = tcpTerminator;
        _icmpEchoTransport = icmpTransport;
        _readBuffer = new byte[options.MaxPacketLength];
        Counters = new TunPipelineCounters();
        Nat = new UdpNat(options.Nat, this, directTransport, proxyTransport, clock);
    }

    public TunPipelineOptions Options => _options;
    public TunPipelineCounters Counters { get; }
    public UdpNat Nat { get; }

    /// <summary>TCP termination adapter. May be assigned before start; null drops TCP as TcpUnavailable.</summary>
    public ITcpTerminator? TcpTerminator
    {
        get => Volatile.Read(ref _tcpTerminator);
        set => Volatile.Write(ref _tcpTerminator, value);
    }

    /// <summary>ICMP / ICMPv6 echo transport. May be assigned before start; null drops echo requests as Icmp.</summary>
    public IIcmpEchoTransport? IcmpEchoTransport
    {
        get => Volatile.Read(ref _icmpEchoTransport);
        set => Volatile.Write(ref _icmpEchoTransport, value);
    }

    /// <summary>
    /// Runs the read loop until the device returns 0 (closed) or cancellation is requested.
    /// Runs NAT receive pumps concurrently and stops them before completing. May be called once.
    /// Cancellation completes normally (no exception).
    /// </summary>
    public ValueTask RunAsync(CancellationToken cancellationToken = default)
    {
        CancellationTokenSource linked;
        Task completion;
        lock (_lifecycleGate)
        {
            ObjectDisposedException.ThrowIf(_disposed != 0, this);
            if (_runStarted) throw new InvalidOperationException("TunPipeline.RunAsync may only be called once.");
            _runStarted = true;
            linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _runCts = linked;
            completion = RunLoopAsync(linked);
            _runCompletion = completion;
        }
        return new ValueTask(completion);
    }

    private async Task RunLoopAsync(CancellationTokenSource linked)
    {
        CancellationToken cancellationToken = linked.Token;
        Task natTask = Nat.RunAsync(cancellationToken);
        Channel<byte[]> udpQueue = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(_options.UdpDispatchQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
        Task udpTask = ProcessUdpDispatchAsync(udpQueue.Reader, cancellationToken);
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                int count;
                try
                {
                    count = await _device.ReadPacketAsync(_readBuffer, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception)
                {
                    Counters.RecordDeviceReadError();
                    break;
                }

                if (count == 0) break;
                if (count < 0 || count > _readBuffer.Length)
                {
                    Counters.RecordDrop(DropReason.Malformed);
                    continue;
                }

                ReadOnlyMemory<byte> packet = _readBuffer.AsMemory(0, count);
                if (MayContainUdp(packet.Span))
                {
                    if (!udpQueue.Writer.TryWrite(packet.ToArray()))
                    {
                        Counters.RecordDrop(DropReason.UdpQueueFull);
                    }
                }
                else if (MayContainIcmp(packet.Span))
                {
                    // Keep slow echo transports off the read loop; copy because the shared read
                    // buffer is reused by the next device read.
                    TrackBackgroundTask(ProcessIcmpDetachedAsync(packet.ToArray(), cancellationToken));
                }
                else
                {
                    await ProcessPacketAsync(packet, cancellationToken).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Cancellation is a normal stop condition.
        }
        finally
        {
            udpQueue.Writer.TryComplete();
            try
            {
                await udpTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }

            linked.Cancel();
            try
            {
                await natTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }

            Task[] pending;
            lock (_backgroundGate) pending = _backgroundTasks.ToArray();
            if (pending.Length > 0) await Task.WhenAll(pending).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Starts only the UDP NAT reply pumps and waits until cancellation. Used by an embedder that
    /// owns packet I/O (for example the Layer 3 userspace forwarder): feed validated non-TCP packets
    /// to <see cref="ProcessPacketAsync"/>. May be called once and is mutually exclusive with
    /// <see cref="RunAsync"/>.
    /// </summary>
    public async ValueTask RunNatAsync(CancellationToken cancellationToken = default)
    {
        CancellationTokenSource linked;
        Task natTask;
        lock (_lifecycleGate)
        {
            ObjectDisposedException.ThrowIf(_disposed != 0, this);
            if (_runStarted) throw new InvalidOperationException("TunPipeline.RunAsync may only be called once.");
            _runStarted = true;
            linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _runCts = linked;
            natTask = Nat.RunAsync(linked.Token);
        }
        try
        {
            await natTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (linked.Token.IsCancellationRequested)
        {
        }
        finally
        {
            try { linked.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    /// <summary>
    /// Processes one inbound (from the application's point of view: outbound) IP packet. Intended
    /// for embedders/tests that drive packets themselves; do not call concurrently with
    /// <see cref="RunAsync"/>. Counters and any replies go through the device exactly as in the loop.
    /// </summary>
    public async ValueTask ProcessPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        Counters.RecordPacketIn(packet.Length);

        if (!IpPacketCodec.TryParse(packet.Span, out var ip, out var error, _options.VerifyIpv4HeaderChecksum))
        {
            Counters.RecordDrop(MapParseError(error));
            return;
        }

        if (ip.Version == IpVersion.IPv6 && !_options.AllowIpv6)
        {
            Counters.RecordDrop(DropReason.Ipv6Disabled);
            return;
        }

        if (ip.IsFragmented)
        {
            Counters.RecordDrop(DropReason.Fragmented);
            return;
        }

        if (!_options.AllowProtectedDestinations && ProtectedDestination.IsProtected(ip.Destination))
        {
            Counters.RecordDrop(DropReason.Protected);
            return;
        }

        switch (ip.Protocol)
        {
            case IpProtocol.Udp:
                await ProcessUdpAsync(packet, ip, cancellationToken).ConfigureAwait(false);
                break;
            case IpProtocol.Tcp:
                await ProcessTcpAsync(packet, ip, cancellationToken).ConfigureAwait(false);
                break;
            case IpProtocol.Icmp:
            case IpProtocol.IcmpV6:
                await ProcessIcmpAsync(packet, ip, cancellationToken).ConfigureAwait(false);
                break;
            default:
                Counters.RecordDrop(DropReason.UnsupportedProtocol);
                break;
        }
    }

    private async ValueTask ProcessUdpAsync(ReadOnlyMemory<byte> packet, ParsedIpPacket ip, CancellationToken cancellationToken)
    {
        if (!UdpCodec.TryParse(packet.Span, ip, out var udp, out var error, _options.VerifyTransportChecksums))
        {
            Counters.RecordDrop(MapParseError(error));
            return;
        }

        if (udp.DestinationPort == 53 && _options.InterceptDns)
        {
            await ProcessDnsAsync(packet, ip, udp, cancellationToken).ConfigureAwait(false);
            return;
        }

        var flow = new FlowKey(ip.AddressFamily, ip.Protocol, ip.Source, udp.SourcePort, ip.Destination, udp.DestinationPort);
        FlowDecision decision;
        try
        {
            decision = _router.Decide(flow, null);
        }
        catch (Exception)
        {
            Counters.RecordDrop(DropReason.RouteRejected);
            return;
        }

        if (decision.Action == FlowAction.Reject)
        {
            Counters.RecordDrop(DropReason.RouteRejected);
            return;
        }

        var payload = packet.Slice(udp.PayloadOffset, udp.PayloadLength);
        var originalPacket = packet.Slice(0, ip.TotalLength);
        UdpNatSendStatus status;
        try
        {
            status = await Nat.SendAsync(flow, decision.Action, payload, originalPacket, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            Counters.RecordDrop(DropReason.TransportFailed);
            return;
        }

        switch (status)
        {
            case UdpNatSendStatus.Sent:
                Counters.RecordUdpForwarded();
                break;
            case UdpNatSendStatus.NoTransport:
                Counters.RecordDrop(DropReason.NoTransport);
                break;
            case UdpNatSendStatus.RouteRejected:
                Counters.RecordDrop(DropReason.RouteRejected);
                break;
            case UdpNatSendStatus.TableFull:
                Counters.RecordDrop(DropReason.NatTableFull);
                break;
            case UdpNatSendStatus.DatagramTooLarge:
                Counters.RecordDrop(DropReason.DatagramTooLarge);
                break;
            case UdpNatSendStatus.TransportFailed:
                Counters.RecordDrop(DropReason.TransportFailed);
                break;
            default:
                Counters.RecordDrop(DropReason.RouteRejected);
                break;
        }
    }

    private async ValueTask ProcessDnsAsync(ReadOnlyMemory<byte> packet, ParsedIpPacket ip, ParsedUdpDatagram udp, CancellationToken cancellationToken)
    {
        IDnsInterceptor? interceptor = _dns;
        if (interceptor is null)
        {
            Counters.RecordDrop(DropReason.DnsUnavailable);
            return;
        }

        var flow = new FlowKey(ip.AddressFamily, ip.Protocol, ip.Source, udp.SourcePort, ip.Destination, udp.DestinationPort);
        var query = new DnsInterceptRequest(flow, packet.Slice(udp.PayloadOffset, udp.PayloadLength));
        Counters.RecordDnsIntercepted();

        ReadOnlyMemory<byte>? response;
        try
        {
            response = await interceptor.InterceptAsync(query, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            Counters.RecordDrop(DropReason.DnsFailed);
            return;
        }

        if (response is null) return;

        byte[] reply;
        try
        {
            reply = IpPacketWriter.BuildUdp(ip.Version, ip.Destination, udp.DestinationPort, ip.Source, udp.SourcePort, response.Value.Span, _options.ReplyHopLimit);
        }
        catch (Exception)
        {
            Counters.RecordDrop(DropReason.DnsFailed);
            return;
        }

        if (await TryWriteToTunAsync(reply, cancellationToken).ConfigureAwait(false))
        {
            Counters.RecordDnsReplied();
        }
    }

    private async ValueTask ProcessIcmpAsync(ReadOnlyMemory<byte> packet, ParsedIpPacket ip, CancellationToken cancellationToken)
    {
        if (!IcmpCodec.TryParse(packet.Span, ip, out var icmp, out var error, _options.VerifyTransportChecksums))
        {
            Counters.RecordDrop(MapParseError(error));
            return;
        }

        if (!icmp.IsEchoRequest)
        {
            Counters.RecordDrop(DropReason.Icmp);
            return;
        }

        Counters.RecordIcmpEchoRequest();
        IIcmpEchoTransport? transport = IcmpEchoTransport;
        if (transport is null)
        {
            Counters.RecordIcmpEchoDropped();
            Counters.RecordDrop(DropReason.Icmp);
            return;
        }

        var flow = new FlowKey(ip.AddressFamily, ip.Protocol, ip.Source, 0, ip.Destination, 0);
        ReadOnlyMemory<byte> payload = packet.Slice(icmp.PayloadOffset, icmp.PayloadLength);
        Counters.RecordIcmpForwarded();

        ReadOnlyMemory<byte>? replyPayload;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.IcmpEchoTimeout);
        try
        {
            ValueTask<ReadOnlyMemory<byte>?> pending = transport.EchoAsync(flow, payload, timeout.Token);
            replyPayload = pending.IsCompletedSuccessfully
                ? pending.Result
                : await pending.AsTask().WaitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            Counters.RecordIcmpEchoTimedOut();
            Counters.RecordIcmpEchoDropped();
            Counters.RecordDrop(DropReason.Icmp);
            return;
        }
        catch (Exception)
        {
            Counters.RecordIcmpEchoDropped();
            Counters.RecordDrop(DropReason.Icmp);
            return;
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (replyPayload is null)
        {
            if (timeout.IsCancellationRequested) Counters.RecordIcmpEchoTimedOut();
            Counters.RecordIcmpEchoDropped();
            Counters.RecordDrop(DropReason.Icmp);
            return;
        }

        byte[] reply;
        try
        {
            reply = IpPacketWriter.BuildIcmpEchoReply(
                ip.Version,
                ip.Destination,
                ip.Source,
                icmp.Identifier,
                icmp.SequenceNumber,
                replyPayload.Value.Span,
                _options.ReplyHopLimit);
        }
        catch (Exception)
        {
            Counters.RecordIcmpEchoDropped();
            Counters.RecordDrop(DropReason.Icmp);
            return;
        }

        if (await TryWriteToTunAsync(reply, cancellationToken).ConfigureAwait(false))
        {
            Counters.RecordIcmpReplied();
        }
        else
        {
            Counters.RecordIcmpEchoDropped();
        }
    }

    private static bool MayContainIcmp(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < IpPacketCodec.MinIPv4HeaderLength) return false;
        int version = packet[0] >> 4;
        if (version == 4) return packet[9] is IpProtocol.Icmp or IpProtocol.IcmpV6;
        if (version != 6 || packet.Length < IpPacketCodec.MinIPv6HeaderLength) return false;
        byte nextHeader = packet[6];
        if (nextHeader is IpProtocol.Icmp or IpProtocol.IcmpV6) return true;
        if (nextHeader is not (0 or 43 or 44 or 60)) return false;
        return IpPacketCodec.TryParse(packet, out var parsed, out _, verifyHeaderChecksum: false)
            && parsed.Protocol is IpProtocol.Icmp or IpProtocol.IcmpV6;
    }

    private static bool MayContainUdp(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < IpPacketCodec.MinIPv4HeaderLength) return false;
        int version = packet[0] >> 4;
        if (version == 4) return packet[9] == IpProtocol.Udp;
        if (version != 6 || packet.Length < IpPacketCodec.MinIPv6HeaderLength) return false;
        byte nextHeader = packet[6];
        if (nextHeader == IpProtocol.Udp) return true;
        if (nextHeader is not (0 or 43 or 44 or 60)) return false;
        return IpPacketCodec.TryParse(packet, out var parsed, out _, verifyHeaderChecksum: false)
            && parsed.Protocol == IpProtocol.Udp;
    }

    private async Task ProcessUdpDispatchAsync(ChannelReader<byte[]> reader, CancellationToken cancellationToken)
    {
        try
        {
            while (await reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                while (reader.TryRead(out byte[]? packet))
                {
                    try
                    {
                        await ProcessPacketAsync(packet, cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception)
                    {
                    }
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    private async Task ProcessIcmpDetachedAsync(byte[] packet, CancellationToken cancellationToken)
    {
        try
        {
            await ProcessPacketAsync(packet, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
            // ProcessPacketAsync counts its own failures; a detached task must never fault the loop.
        }
    }

    private void TrackBackgroundTask(Task task)
    {
        if (task.IsCompleted)
        {
            return;
        }

        lock (_backgroundGate) _backgroundTasks.Add(task);
        _ = task.ContinueWith(
            static (completed, state) =>
            {
                var self = (TunPipeline)state!;
                lock (self._backgroundGate) self._backgroundTasks.Remove(completed);
            },
            this,
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private async ValueTask ProcessTcpAsync(ReadOnlyMemory<byte> packet, ParsedIpPacket ip, CancellationToken cancellationToken)
    {
        if (!TcpCodec.TryParse(packet.Span, ip, out var tcp, out var error, _options.VerifyTransportChecksums))
        {
            Counters.RecordDrop(MapParseError(error));
            return;
        }

        ITcpTerminator? terminator = TcpTerminator;
        if (terminator is null)
        {
            Counters.RecordDrop(DropReason.TcpUnavailable);
            return;
        }

        var info = new TcpPacketInfo(packet.Slice(0, ip.TotalLength), ip, tcp);
        TcpTerminationResult result;
        try
        {
            result = await terminator.HandlePacketAsync(info, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            Counters.RecordDrop(DropReason.TcpFailed);
            return;
        }

        Counters.RecordTcpDelegated();
        if (result.IsRejected)
        {
            Counters.RecordDrop(DropReason.TcpRejected);
            return;
        }

        for (int i = 0; i < result.Packets.Length; i++)
        {
            ReadOnlyMemory<byte> reply = result.Packets[i];
            if (reply.IsEmpty) continue;
            if (await TryWriteToTunAsync(reply, cancellationToken).ConfigureAwait(false))
            {
                Counters.RecordTcpReplyPacket();
            }
        }
    }

    private static DropReason MapParseError(PacketError error) => error switch
    {
        PacketError.BadHeaderChecksum or PacketError.BadTransportChecksum => DropReason.BadChecksum,
        PacketError.Fragmented => DropReason.Fragmented,
        _ => DropReason.Malformed,
    };

    /// <summary>
    /// Writes one packet to the TUN (ITcpPacketSink). Counts WriteFailed and rethrows when the
    /// device fails, except for caller-requested cancellation. Zero-length packets are passed
    /// through to the device unchanged.
    /// </summary>
    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        => WriteCoreAsync(packet, cancellationToken);

    private async ValueTask WriteCoreAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
    {
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            try
            {
                await _device.WritePacketAsync(packet, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                Counters.RecordDrop(DropReason.WriteFailed);
                throw;
            }
            Counters.RecordPacketOut(packet.Length);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async ValueTask<bool> TryWriteToTunAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
    {
        try
        {
            await WriteCoreAsync(packet, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// Stops the loop (if running), waits for it, then disposes the NAT (and its transports) and
    /// the device. Must not be called from inside a packet callback.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        CancellationTokenSource? runCts;
        Task? runCompletion;
        lock (_lifecycleGate)
        {
            if (_disposed != 0) return;
            _disposed = 1;
            runCts = _runCts;
            runCompletion = _runCompletion;
        }

        if (runCts is not null)
        {
            try { runCts.Cancel(); } catch (ObjectDisposedException) { }
        }

        try
        {
            if (runCompletion is not null) await runCompletion.ConfigureAwait(false);
        }
        finally
        {
            try
            {
                await Nat.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                try
                {
                    await _device.DisposeAsync().ConfigureAwait(false);
                }
                finally
                {
                    runCts?.Dispose();
                    _writeLock.Dispose();
                }
            }
        }
    }
}
