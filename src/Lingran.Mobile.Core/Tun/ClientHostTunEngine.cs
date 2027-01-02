using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Lingran.Entry;
using Lingran.L3;

namespace Lingran.Mobile.Core.Tun;

/// <summary>
/// Platform-neutral TUN packets-to-ClientHost engine. It parses IPv4/IPv6 packets, forwards UDP
/// datagrams and ICMPv4/ICMPv6 echo requests through an <see cref="IClientHostTunDispatcher"/>,
/// and writes validated IP replies back to the platform device. It never opens a socket, resolves a
/// name, or falls back to a direct flow. TCP is deliberately fail-closed here: the shared ClientHost
/// TCP TUN dispatch is IPv4-only and the mobile host still runs TCP on the QUIC-L3 path, so wiring a
/// partial TCP stack would create an unannounced behavior difference. DNS is not intercepted: full
/// capture sends DNS to the fail-closed documentation placeholder until a shared DNS proxy exists.
/// </summary>
public sealed class ClientHostTunEngine : IAsyncDisposable
{
    private readonly IClientHostTunDispatcher _dispatcher;
    private readonly ClientHostTunEngineOptions _options;
    private readonly SemaphoreSlim _flowGate = new(1, 1);
    private readonly object _lifecycleLock = new();
    private readonly Dictionary<UdpFlowKey, UdpFlowEntry> _udpFlows = new();
    private readonly ConcurrentDictionary<ClientHostTunDropReason, long> _drops = new();
    private readonly CancellationTokenSource _stopCts = new();
    private Task? _cleanupTask;
    private string? _message;
    private int _state = (int)ClientHostTunEngineState.Created;
    private int _disposed;
    private int _stopRequested;
    private int _runStarted;
    private long _packetsReceived;
    private long _packetsWritten;
    private long _packetsDropped;
    private long _udpFlowsOpened;
    private long _udpFlowsClosed;
    private int _activeUdpFlows;
    private long _icmpEchoReplies;
    private long _icmpNoReplies;

    /// <summary>Creates an engine over the given host dispatch seam.</summary>
    public ClientHostTunEngine(IClientHostTunDispatcher dispatcher, ClientHostTunEngineOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(dispatcher);
        _dispatcher = dispatcher;
        _options = (options ?? new ClientHostTunEngineOptions()).Validate();
    }

    /// <summary>The validated engine options.</summary>
    public ClientHostTunEngineOptions Options => _options;

    /// <summary>Current lifecycle state, safe to read from any thread.</summary>
    public ClientHostTunEngineState State => (ClientHostTunEngineState)Volatile.Read(ref _state);

    /// <summary>Raised after the lifecycle state changes; may fire on a worker thread.</summary>
    public event Action<ClientHostTunEngineStatus>? StatusChanged;

    /// <summary>Returns an immutable non-secret status snapshot for UI/status readers.</summary>
    public ClientHostTunEngineStatus GetStatus()
    {
        Dictionary<ClientHostTunDropReason, long> drops = _drops.ToDictionary(static pair => pair.Key, static pair => pair.Value);
        return new ClientHostTunEngineStatus(
            (ClientHostTunEngineState)Volatile.Read(ref _state),
            Volatile.Read(ref _message),
            Volatile.Read(ref _packetsReceived),
            Volatile.Read(ref _packetsWritten),
            Volatile.Read(ref _packetsDropped),
            Volatile.Read(ref _udpFlowsOpened),
            Volatile.Read(ref _udpFlowsClosed),
            Volatile.Read(ref _activeUdpFlows),
            Volatile.Read(ref _icmpEchoReplies),
            Volatile.Read(ref _icmpNoReplies),
            drops);
    }

    /// <summary>
    /// Reads packets from the platform TUN device until it closes, the token is cancelled, the engine
    /// is stopped, or a transport error faults the engine. Cleanup always releases every UDP flow.
    /// </summary>
    public async Task RunAsync(IL3TunDevice device, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        lock (_lifecycleLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _stopRequested) != 0)
                throw new ObjectDisposedException(nameof(ClientHostTunEngine));
            if (_runStarted != 0)
                throw new InvalidOperationException("The TUN engine run loop can only be started once.");
            _runStarted = 1;
        }
        if (!TryStartRunning())
            throw new ObjectDisposedException(nameof(ClientHostTunEngine));

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stopCts.Token);
        byte[] buffer = new byte[_options.Mtu + 1];
        try
        {
            while (!linked.IsCancellationRequested)
            {
                int read = await device.ReadPacketAsync(buffer, linked.Token).ConfigureAwait(false);
                if (read <= 0) break;
                if (read > buffer.Length)
                    throw new IOException("The TUN device returned a packet larger than the supplied buffer.");
                try
                {
                    await ProcessPacketAsync(buffer.AsMemory(0, read), device, linked.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (linked.IsCancellationRequested)
                {
                    break;
                }
                catch (ObjectDisposedException) when (Volatile.Read(ref _stopRequested) != 0)
                {
                    break;
                }
            }
        }
        catch (OperationCanceledException) when (linked.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            RecordFault(exception);
            throw;
        }
        finally
        {
            await CleanupAsync().ConfigureAwait(false);
            TryMarkStopped();
        }
    }

    /// <summary>
    /// Processes one complete IP packet. Invalid, unsupported, denied, unavailable or oversized
    /// packets are dropped and classified in the returned result/status; transport cancellation of
    /// the caller is propagated. This method is also the per-packet unit used by <see cref="RunAsync"/>.
    /// </summary>
    public async ValueTask<ClientHostTunPacketResult> ProcessPacketAsync(
        ReadOnlyMemory<byte> packet,
        IL3TunDevice device,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _stopRequested) != 0)
            throw new ObjectDisposedException(nameof(ClientHostTunEngine), "The TUN engine is stopped or disposed.");

        Interlocked.Increment(ref _packetsReceived);
        if (!TryParsePacket(packet, out ParsedTunPacket parsed, out ClientHostTunDropReason reason))
            return Drop(reason);

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stopCts.Token);
        CancellationToken token = linked.Token;
        try
        {
            if (parsed.Kind == TunPacketKind.Udp)
                return await ProcessUdpAsync(parsed, device, token).ConfigureAwait(false);
            return await ProcessIcmpAsync(parsed, device, token, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return Drop(ClientHostTunDropReason.FlowClosed);
        }
    }

    /// <summary>Stops the engine and releases all UDP flows; idempotent. A faulted state is preserved.</summary>
    public async ValueTask StopAsync()
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        Interlocked.Exchange(ref _stopRequested, 1);
        await CleanupAsync().ConfigureAwait(false);
        TryMarkStopped();
    }

    /// <summary>Stops the engine, releases every flow, and moves it to the disposed state.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Interlocked.Exchange(ref _stopRequested, 1);
        try
        {
            await CleanupAsync().ConfigureAwait(false);
            TryMarkDisposed();
        }
        finally
        {
            _stopCts.Dispose();
        }
    }

    private async ValueTask<ClientHostTunPacketResult> ProcessUdpAsync(
        ParsedTunPacket parsed, IL3TunDevice device, CancellationToken token)
    {
        var key = new UdpFlowKey(parsed.Source, parsed.SourcePort, parsed.Destination, parsed.DestinationPort);
        UdpFlowEntry? entry;
        ClientHostTunDropReason reason;
        try
        {
            (entry, reason) = await GetOrCreateUdpFlowAsync(key, device, token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }

        if (entry is null) return Drop(reason);
        try
        {
            await entry.Flow.SendAsync(parsed.Payload, token).ConfigureAwait(false);
            return new ClientHostTunPacketResult(true, ClientHostTunDropReason.None, false);
        }
        catch (EntryFlowDispatchException exception)
        {
            await RemoveFlowAsync(entry).ConfigureAwait(false);
            return Drop(MapFailure(exception.Failure));
        }
        catch (OperationCanceledException)
        {
            await RemoveFlowAsync(entry).ConfigureAwait(false);
            throw;
        }
        catch (Exception)
        {
            await RemoveFlowAsync(entry).ConfigureAwait(false);
            return Drop(ClientHostTunDropReason.Failed);
        }
    }

    private async ValueTask<ClientHostTunPacketResult> ProcessIcmpAsync(
        ParsedTunPacket request, IL3TunDevice device, CancellationToken token, CancellationToken callerToken)
    {
        IEntryIcmpFlow? flow;
        try
        {
            flow = await _dispatcher.DispatchTunIcmpAsync(
                new IPEndPoint(request.Source, 0), request.Destination, token).ConfigureAwait(false);
        }
        catch (EntryFlowDispatchException exception)
        {
            return Drop(MapFailure(exception.Failure));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            return Drop(ClientHostTunDropReason.Failed);
        }

        try
        {
            if (flow is null) return Drop(ClientHostTunDropReason.Failed);
            ReadOnlyMemory<byte>? echo;
            try
            {
                echo = await flow.EchoAsync(request.Payload, token).ConfigureAwait(false);
            }
            catch (EntryFlowDispatchException exception)
            {
                return Drop(MapFailure(exception.Failure));
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception)
            {
                return Drop(ClientHostTunDropReason.Failed);
            }

            if (echo is null)
            {
                Interlocked.Increment(ref _icmpNoReplies);
                return Drop(ClientHostTunDropReason.NoReply);
            }
            if (!TryBuildIcmpReply(request, echo.Value.Span, out byte[] reply))
                return Drop(ClientHostTunDropReason.ReplyTooLarge);

            await device.WritePacketAsync(reply, token).ConfigureAwait(false);
            Interlocked.Increment(ref _packetsWritten);
            Interlocked.Increment(ref _icmpEchoReplies);
            return new ClientHostTunPacketResult(true, ClientHostTunDropReason.None, true);
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        finally
        {
            if (flow is not null)
            {
                try { await flow.DisposeAsync().ConfigureAwait(false); }
                catch (Exception) { }
            }
        }
    }

    private async ValueTask<(UdpFlowEntry? Entry, ClientHostTunDropReason Reason)> GetOrCreateUdpFlowAsync(
        UdpFlowKey key, IL3TunDevice device, CancellationToken token)
    {
        while (true)
        {
            UdpFlowEntry? created = null;
            IEntryUdpFlow? rejectedFlow = null;
            List<UdpFlowEntry>? expired = null;
            await _flowGate.WaitAsync(token).ConfigureAwait(false);
            try
            {
                if (_udpFlows.TryGetValue(key, out UdpFlowEntry? existing))
                {
                    existing.Touch();
                    return (existing, ClientHostTunDropReason.None);
                }
                if (Volatile.Read(ref _stopRequested) != 0 || _stopCts.IsCancellationRequested)
                    return (null, ClientHostTunDropReason.FlowClosed);

                if (_udpFlows.Count >= _options.MaxUdpFlows)
                {
                    long now = Stopwatch.GetTimestamp();
                    double idleTicks = _options.UdpFlowIdleTimeout.TotalSeconds * Stopwatch.Frequency;
                    foreach (KeyValuePair<UdpFlowKey, UdpFlowEntry> pair in _udpFlows)
                    {
                        if (now - Volatile.Read(ref pair.Value.LastUsedTimestamp) >= idleTicks)
                            (expired ??= []).Add(pair.Value);
                    }
                    if (expired is null) return (null, ClientHostTunDropReason.FlowTableFull);
                    foreach (UdpFlowEntry entry in expired) _udpFlows.Remove(entry.Key);
                    Interlocked.Add(ref _activeUdpFlows, -expired.Count);
                    Interlocked.Add(ref _udpFlowsClosed, expired.Count);
                }
                else
                {
                    IEntryUdpFlow flow;
                    try
                    {
                        flow = await _dispatcher.DispatchTunUdpAsync(
                            key.LocalEndPoint, key.RemoteEndPoint, token).ConfigureAwait(false);
                    }
                    catch (EntryFlowDispatchException exception)
                    {
                        return (null, MapFailure(exception.Failure));
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                    catch (Exception)
                    {
                        return (null, ClientHostTunDropReason.Failed);
                    }

                    if (flow is null)
                    {
                        return (null, ClientHostTunDropReason.Failed);
                    }
                    if (Volatile.Read(ref _stopRequested) != 0 || _stopCts.IsCancellationRequested)
                    {
                        rejectedFlow = flow;
                    }
                    else
                    {
                        var entry = new UdpFlowEntry(key, flow);
                        _udpFlows.Add(key, entry);
                        Interlocked.Increment(ref _activeUdpFlows);
                        Interlocked.Increment(ref _udpFlowsOpened);
                        entry.ReceiveTask = Task.Run(() => ReceiveUdpLoopAsync(entry, device));
                        created = entry;
                    }
                }
            }
            finally
            {
                _flowGate.Release();
            }

            if (created is not null) return (created, ClientHostTunDropReason.None);
            if (rejectedFlow is not null)
            {
                try { await rejectedFlow.DisposeAsync().ConfigureAwait(false); }
                catch (Exception) { }
                return (null, ClientHostTunDropReason.FlowClosed);
            }
            if (expired is not null)
            {
                foreach (UdpFlowEntry entry in expired)
                    await entry.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private async Task ReceiveUdpLoopAsync(UdpFlowEntry entry, IL3TunDevice device)
    {
        CancellationToken token = _stopCts.Token;
        try
        {
            while (!token.IsCancellationRequested)
            {
                EntryDatagram? datagram = await entry.Flow.ReceiveAsync(token).ConfigureAwait(false);
                if (datagram is null) break;
                entry.Touch();
                if (!TryBuildUdpReply(entry.Key, datagram.Value.Payload.Span, out byte[] reply))
                {
                    RecordDrop(ClientHostTunDropReason.ReplyTooLarge);
                    continue;
                }

                try
                {
                    await device.WritePacketAsync(reply, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception exception)
                {
                    RecordFault(exception);
                    break;
                }
                Interlocked.Increment(ref _packetsWritten);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (EntryFlowDispatchException exception)
        {
            RecordDrop(MapFailure(exception.Failure));
        }
        catch (Exception)
        {
            if (!token.IsCancellationRequested) RecordDrop(ClientHostTunDropReason.Failed);
        }
        finally
        {
            await RemoveFlowAsync(entry).ConfigureAwait(false);
        }
    }

    private async Task RemoveFlowAsync(UdpFlowEntry entry)
    {
        await _flowGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_udpFlows.TryGetValue(entry.Key, out UdpFlowEntry? current) && ReferenceEquals(current, entry))
            {
                _udpFlows.Remove(entry.Key);
                Interlocked.Decrement(ref _activeUdpFlows);
                Interlocked.Increment(ref _udpFlowsClosed);
            }
        }
        finally
        {
            _flowGate.Release();
        }
        await entry.DisposeAsync().ConfigureAwait(false);
    }

    private Task CleanupAsync()
    {
        lock (_lifecycleLock)
        {
            return _cleanupTask ??= CleanupCoreAsync();
        }
    }

    private async Task CleanupCoreAsync()
    {
        try
        {
            if (!_stopCts.IsCancellationRequested) _stopCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        List<UdpFlowEntry> entries;
        await _flowGate.WaitAsync().ConfigureAwait(false);
        try
        {
            entries = [.. _udpFlows.Values];
            _udpFlows.Clear();
            if (entries.Count > 0)
            {
                Interlocked.Add(ref _activeUdpFlows, -entries.Count);
                Interlocked.Add(ref _udpFlowsClosed, entries.Count);
            }
        }
        finally
        {
            _flowGate.Release();
        }

        foreach (UdpFlowEntry entry in entries)
            await entry.DisposeAsync().ConfigureAwait(false);
        foreach (UdpFlowEntry entry in entries)
        {
            try { await entry.ReceiveTask.ConfigureAwait(false); }
            catch (Exception) { }
        }
    }

    private void RecordDrop(ClientHostTunDropReason reason)
    {
        Interlocked.Increment(ref _packetsDropped);
        _drops.AddOrUpdate(reason, 1, static (_, current) => current + 1);
    }

    private ClientHostTunPacketResult Drop(ClientHostTunDropReason reason)
    {
        RecordDrop(reason);
        return ClientHostTunPacketResult.Dropped(reason);
    }

    private void RecordFault(Exception exception)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        int current = Volatile.Read(ref _state);
        if (current is (int)ClientHostTunEngineState.Created or (int)ClientHostTunEngineState.Running)
        {
            Transition(ClientHostTunEngineState.Faulted, "TUN engine fault: " + exception.GetType().Name + ": " + exception.Message);
        }
        try { _stopCts.Cancel(); }
        catch (ObjectDisposedException) { }
    }

    private bool TryStartRunning()
    {
        while (true)
        {
            int current = Volatile.Read(ref _state);
            if (current != (int)ClientHostTunEngineState.Created) return false;
            if (Interlocked.CompareExchange(ref _state, (int)ClientHostTunEngineState.Running, current) == current)
            {
                Volatile.Write(ref _message, null);
                PublishStatus();
                return true;
            }
        }
    }

    private void TryMarkStopped()
    {
        while (true)
        {
            int current = Volatile.Read(ref _state);
            if (current is not ((int)ClientHostTunEngineState.Created or (int)ClientHostTunEngineState.Running)) return;
            if (Interlocked.CompareExchange(ref _state, (int)ClientHostTunEngineState.Stopped, current) == current)
            {
                Volatile.Write(ref _message, null);
                PublishStatus();
                return;
            }
        }
    }

    private void TryMarkDisposed()
    {
        int previous = Interlocked.Exchange(ref _state, (int)ClientHostTunEngineState.Disposed);
        Volatile.Write(ref _message, null);
        if (previous != (int)ClientHostTunEngineState.Disposed) PublishStatus();
    }

    private void Transition(ClientHostTunEngineState state, string? message)
    {
        int previous = Interlocked.Exchange(ref _state, (int)state);
        Volatile.Write(ref _message, message);
        if (previous != (int)state) PublishStatus();
    }

    private void PublishStatus()
    {
        Action<ClientHostTunEngineStatus>? handlers = StatusChanged;
        if (handlers is null) return;
        ClientHostTunEngineStatus status = GetStatus();
        foreach (Action<ClientHostTunEngineStatus> handler in handlers.GetInvocationList())
        {
            try { handler(status); }
            catch (Exception) { }
        }
    }

    private static ClientHostTunDropReason MapFailure(EntryFlowFailure failure) => failure switch
    {
        EntryFlowFailure.Denied => ClientHostTunDropReason.Denied,
        EntryFlowFailure.Unavailable => ClientHostTunDropReason.Unavailable,
        EntryFlowFailure.Timeout => ClientHostTunDropReason.Timeout,
        EntryFlowFailure.InvalidTarget => ClientHostTunDropReason.InvalidTarget,
        _ => ClientHostTunDropReason.Failed,
    };

    private enum TunPacketKind
    {
        Udp,
        Icmpv4Echo,
        Icmpv6Echo,
    }

    private readonly record struct UdpFlowKey(IPAddress LocalAddress, int LocalPort, IPAddress RemoteAddress, int RemotePort)
    {
        public IPEndPoint LocalEndPoint => new(LocalAddress, LocalPort);
        public IPEndPoint RemoteEndPoint => new(RemoteAddress, RemotePort);
    }

    private sealed class UdpFlowEntry
    {
        private int _disposed;

        public UdpFlowEntry(UdpFlowKey key, IEntryUdpFlow flow)
        {
            Key = key;
            Flow = flow;
            Touch();
        }

        public UdpFlowKey Key { get; }
        public IEntryUdpFlow Flow { get; }
        public long LastUsedTimestamp;
        public Task ReceiveTask { get; set; } = Task.CompletedTask;

        public void Touch() => Volatile.Write(ref LastUsedTimestamp, Stopwatch.GetTimestamp());

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { await Flow.DisposeAsync().ConfigureAwait(false); }
            catch (Exception) { }
        }
    }

    private readonly record struct ParsedTunPacket(
        TunPacketKind Kind,
        IPAddress Source,
        IPAddress Destination,
        int SourcePort,
        int DestinationPort,
        ReadOnlyMemory<byte> Payload,
        ushort IcmpIdentifier,
        ushort IcmpSequence);

    private bool TryParsePacket(ReadOnlyMemory<byte> memory, out ParsedTunPacket parsed, out ClientHostTunDropReason reason)
    {
        parsed = default;
        reason = ClientHostTunDropReason.None;
        ReadOnlySpan<byte> packet = memory.Span;
        if (packet.IsEmpty)
        {
            reason = ClientHostTunDropReason.Malformed;
            return false;
        }
        if (packet.Length > _options.Mtu)
        {
            reason = ClientHostTunDropReason.PacketTooLarge;
            return false;
        }
        int version = packet[0] >> 4;
        if (version is not (4 or 6))
        {
            reason = ClientHostTunDropReason.UnsupportedVersion;
            return false;
        }
        if (version == 4 && !_options.CaptureIpv4)
        {
            reason = ClientHostTunDropReason.FamilyDisabled;
            return false;
        }
        if (version == 6 && !_options.CaptureIpv6)
        {
            reason = ClientHostTunDropReason.FamilyDisabled;
            return false;
        }
        return version == 4
            ? TryParseIpv4(memory, out parsed, out reason)
            : TryParseIpv6(memory, out parsed, out reason);
    }

    private static bool TryParseIpv4(ReadOnlyMemory<byte> memory, out ParsedTunPacket parsed, out ClientHostTunDropReason reason)
    {
        parsed = default;
        reason = ClientHostTunDropReason.None;
        ReadOnlySpan<byte> packet = memory.Span;
        if (packet.Length < 20)
        {
            reason = ClientHostTunDropReason.Malformed;
            return false;
        }
        int headerLength = (packet[0] & 0x0F) * 4;
        if (headerLength < 20 || headerLength > packet.Length)
        {
            reason = ClientHostTunDropReason.Malformed;
            return false;
        }
        int totalLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
        if (totalLength < headerLength || totalLength != packet.Length)
        {
            reason = ClientHostTunDropReason.LengthMismatch;
            return false;
        }
        if (L3IpPacket.ComputeIpv4HeaderChecksum(packet.Slice(0, headerLength)) != 0)
        {
            reason = ClientHostTunDropReason.BadIpChecksum;
            return false;
        }
        ushort flagsAndOffset = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(6, 2));
        if ((flagsAndOffset & 0x2000) != 0 || (flagsAndOffset & 0x1FFF) != 0)
        {
            reason = ClientHostTunDropReason.Fragmented;
            return false;
        }
        var source = new IPAddress(packet.Slice(12, 4));
        var destination = new IPAddress(packet.Slice(16, 4));
        if (!L3IpPacket.IsUnicast(source) || !L3IpPacket.IsUnicast(destination))
        {
            reason = ClientHostTunDropReason.NonUnicast;
            return false;
        }
        return TryParseTransport(
            memory.Slice(headerLength, totalLength - headerLength), 4, source, destination, packet[9], out parsed, out reason);
    }

    private static bool TryParseIpv6(ReadOnlyMemory<byte> memory, out ParsedTunPacket parsed, out ClientHostTunDropReason reason)
    {
        parsed = default;
        reason = ClientHostTunDropReason.None;
        ReadOnlySpan<byte> packet = memory.Span;
        if (packet.Length < 40)
        {
            reason = ClientHostTunDropReason.Malformed;
            return false;
        }
        int payloadLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2));
        if (payloadLength == 0)
        {
            // Jumbograms and zero-payload IPv6 packets are not accepted by the L3 boundary either.
            reason = ClientHostTunDropReason.Malformed;
            return false;
        }
        if (payloadLength != packet.Length - 40)
        {
            reason = ClientHostTunDropReason.LengthMismatch;
            return false;
        }
        var source = new IPAddress(packet.Slice(8, 16));
        var destination = new IPAddress(packet.Slice(24, 16));
        if (!L3IpPacket.IsUnicast(source) || !L3IpPacket.IsUnicast(destination))
        {
            reason = ClientHostTunDropReason.NonUnicast;
            return false;
        }

        byte nextHeader = packet[6];
        int offset = 40;
        for (int count = 0; nextHeader is 0 or 43 or 44 or 51 or 60; count++)
        {
            if (count >= 8 || offset + 8 > packet.Length)
            {
                reason = ClientHostTunDropReason.Malformed;
                return false;
            }
            if (nextHeader == 44)
            {
                reason = ClientHostTunDropReason.Fragmented;
                return false;
            }
            int extensionLength = nextHeader == 51
                ? (packet[offset + 1] + 2) * 4
                : (packet[offset + 1] + 1) * 8;
            if (extensionLength < 8 || offset + extensionLength > packet.Length)
            {
                reason = ClientHostTunDropReason.Malformed;
                return false;
            }
            nextHeader = packet[offset];
            offset += extensionLength;
        }
        if (nextHeader == 59)
        {
            reason = ClientHostTunDropReason.UnsupportedProtocol;
            return false;
        }
        return TryParseTransport(memory.Slice(offset, packet.Length - offset), 6, source, destination, nextHeader, out parsed, out reason);
    }

    private static bool TryParseTransport(
        ReadOnlyMemory<byte> transportMemory,
        int version,
        IPAddress source,
        IPAddress destination,
        byte nextHeader,
        out ParsedTunPacket parsed,
        out ClientHostTunDropReason reason)
    {
        parsed = default;
        reason = ClientHostTunDropReason.None;
        ReadOnlySpan<byte> transport = transportMemory.Span;
        if (nextHeader == 6)
        {
            reason = ClientHostTunDropReason.TcpUnsupported;
            return false;
        }
        if (nextHeader == 17)
        {
            if (transport.Length < 8)
            {
                reason = ClientHostTunDropReason.Malformed;
                return false;
            }
            int sourcePort = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(0, 2));
            int destinationPort = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(2, 2));
            int udpLength = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(4, 2));
            if (sourcePort == 0 || destinationPort == 0)
            {
                reason = ClientHostTunDropReason.InvalidPort;
                return false;
            }
            if (udpLength < 8 || udpLength != transport.Length)
            {
                reason = ClientHostTunDropReason.Malformed;
                return false;
            }
            ushort checksum = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(6, 2));
            if (version == 6 && checksum == 0)
            {
                reason = ClientHostTunDropReason.BadTransportChecksum;
                return false;
            }
            if ((version == 6 || checksum != 0) && ComputeTransportChecksum(source, destination, 17, transport) != 0)
            {
                reason = ClientHostTunDropReason.BadTransportChecksum;
                return false;
            }
            parsed = new ParsedTunPacket(
                TunPacketKind.Udp, source, destination, sourcePort, destinationPort,
                transportMemory.Slice(8), 0, 0);
            return true;
        }
        if (version == 4 && nextHeader == 1)
        {
            if (transport.Length < 8)
            {
                reason = ClientHostTunDropReason.Malformed;
                return false;
            }
            if (transport[0] != 8 || transport[1] != 0)
            {
                reason = ClientHostTunDropReason.UnsupportedIcmp;
                return false;
            }
            if (ComputeChecksum(transport) != 0)
            {
                reason = ClientHostTunDropReason.BadTransportChecksum;
                return false;
            }
            ushort identifier = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(4, 2));
            ushort sequence = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(6, 2));
            parsed = new ParsedTunPacket(
                TunPacketKind.Icmpv4Echo, source, destination, 0, 0, transportMemory.Slice(8), identifier, sequence);
            return true;
        }
        if (version == 6 && nextHeader == 58)
        {
            if (transport.Length < 8)
            {
                reason = ClientHostTunDropReason.Malformed;
                return false;
            }
            if (transport[0] != 128 || transport[1] != 0)
            {
                reason = ClientHostTunDropReason.UnsupportedIcmp;
                return false;
            }
            if (ComputeTransportChecksum(source, destination, 58, transport) != 0)
            {
                reason = ClientHostTunDropReason.BadTransportChecksum;
                return false;
            }
            ushort identifier = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(4, 2));
            ushort sequence = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(6, 2));
            parsed = new ParsedTunPacket(
                TunPacketKind.Icmpv6Echo, source, destination, 0, 0, transportMemory.Slice(8), identifier, sequence);
            return true;
        }
        reason = ClientHostTunDropReason.UnsupportedProtocol;
        return false;
    }

    private bool TryBuildUdpReply(UdpFlowKey key, ReadOnlySpan<byte> payload, out byte[] reply)
    {
        reply = [];
        int headerLength = key.LocalAddress.AddressFamily == AddressFamily.InterNetwork ? 20 : 40;
        if (payload.Length > ushort.MaxValue - 8) return false;
        int udpLength = 8 + payload.Length;
        int totalLength = headerLength + udpLength;
        if (totalLength > _options.Mtu) return false;

        byte[] packet = new byte[totalLength];
        if (headerLength == 20)
            WriteIpv4Header(packet.AsSpan(0, 20), totalLength, 17, _options.ReplyHopLimit, key.RemoteAddress, key.LocalAddress);
        else
            WriteIpv6Header(packet.AsSpan(0, 40), udpLength, 17, _options.ReplyHopLimit, key.RemoteAddress, key.LocalAddress);

        Span<byte> udp = packet.AsSpan(headerLength, udpLength);
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(0, 2), (ushort)key.RemotePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(2, 2), (ushort)key.LocalPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(4, 2), (ushort)udpLength);
        payload.CopyTo(udp.Slice(8));
        ushort checksum = ComputeTransportChecksum(key.RemoteAddress, key.LocalAddress, 17, udp);
        if (checksum == 0) checksum = 0xFFFF;
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(6, 2), checksum);
        reply = packet;
        return true;
    }

    private bool TryBuildIcmpReply(ParsedTunPacket request, ReadOnlySpan<byte> echoPayload, out byte[] reply)
    {
        reply = [];
        bool ipv4 = request.Source.AddressFamily == AddressFamily.InterNetwork;
        int headerLength = ipv4 ? 20 : 40;
        if (echoPayload.Length > ushort.MaxValue - 8) return false;
        int icmpLength = 8 + echoPayload.Length;
        int totalLength = headerLength + icmpLength;
        if (totalLength > _options.Mtu) return false;

        byte[] packet = new byte[totalLength];
        byte protocol = ipv4 ? (byte)1 : (byte)58;
        if (ipv4)
            WriteIpv4Header(packet.AsSpan(0, 20), totalLength, protocol, _options.ReplyHopLimit, request.Destination, request.Source);
        else
            WriteIpv6Header(packet.AsSpan(0, 40), icmpLength, protocol, _options.ReplyHopLimit, request.Destination, request.Source);

        Span<byte> icmp = packet.AsSpan(headerLength, icmpLength);
        icmp[0] = ipv4 ? (byte)0 : (byte)129;
        icmp[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.Slice(4, 2), request.IcmpIdentifier);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.Slice(6, 2), request.IcmpSequence);
        echoPayload.CopyTo(icmp.Slice(8));
        ushort checksum = ipv4
            ? ComputeChecksum(icmp)
            : ComputeTransportChecksum(request.Destination, request.Source, 58, icmp);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.Slice(2, 2), checksum);
        reply = packet;
        return true;
    }

    private static void WriteIpv4Header(
        Span<byte> header, int totalLength, byte protocol, byte hopLimit, IPAddress source, IPAddress destination)
    {
        header.Clear();
        header[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(header.Slice(2, 2), checked((ushort)totalLength));
        BinaryPrimitives.WriteUInt16BigEndian(header.Slice(6, 2), 0x4000);
        header[8] = hopLimit;
        header[9] = protocol;
        source.TryWriteBytes(header.Slice(12, 4), out _);
        destination.TryWriteBytes(header.Slice(16, 4), out _);
        BinaryPrimitives.WriteUInt16BigEndian(header.Slice(10, 2), L3IpPacket.ComputeIpv4HeaderChecksum(header.Slice(0, 20)));
    }

    private static void WriteIpv6Header(
        Span<byte> header, int payloadLength, byte nextHeader, byte hopLimit, IPAddress source, IPAddress destination)
    {
        header.Clear();
        header[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(header.Slice(4, 2), checked((ushort)payloadLength));
        header[6] = nextHeader;
        header[7] = hopLimit;
        source.TryWriteBytes(header.Slice(8, 16), out _);
        destination.TryWriteBytes(header.Slice(24, 16), out _);
    }

    private static ushort ComputeChecksum(ReadOnlySpan<byte> data)
    {
        uint sum = AddBytes(0, data);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static ushort ComputeTransportChecksum(
        IPAddress source, IPAddress destination, byte nextHeader, ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        Span<byte> address = stackalloc byte[16];
        if (source.AddressFamily == AddressFamily.InterNetwork && destination.AddressFamily == AddressFamily.InterNetwork)
        {
            WriteAddress(source, address.Slice(0, 4), AddressFamily.InterNetwork);
            WriteAddress(destination, address.Slice(4, 4), AddressFamily.InterNetwork);
            sum = AddBytes(sum, address.Slice(0, 8));
            sum += nextHeader;
            sum += (ushort)data.Length;
        }
        else if (source.AddressFamily == AddressFamily.InterNetworkV6 && destination.AddressFamily == AddressFamily.InterNetworkV6)
        {
            WriteAddress(source, address, AddressFamily.InterNetworkV6);
            sum = AddBytes(sum, address);
            WriteAddress(destination, address, AddressFamily.InterNetworkV6);
            sum = AddBytes(sum, address);
            sum += (uint)(data.Length >> 16);
            sum += (ushort)data.Length;
            sum += nextHeader;
        }
        else
        {
            throw new ArgumentException("Pseudo-header checksums require two addresses of the same family.");
        }
        sum = AddBytes(sum, data);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static void WriteAddress(IPAddress address, Span<byte> destination, AddressFamily family)
    {
        if (address.AddressFamily != family
            || !address.TryWriteBytes(destination, out int written)
            || written != destination.Length)
            throw new ArgumentException("The pseudo-header address family or length is invalid.");
    }

    private static uint AddBytes(uint sum, ReadOnlySpan<byte> data)
    {
        int index = 0;
        for (; index + 1 < data.Length; index += 2)
            sum += (uint)((data[index] << 8) | data[index + 1]);
        if (index < data.Length)
            sum += (uint)(data[index] << 8);
        return sum;
    }
}
