using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks.Sources;

namespace Lingran.Entry;

public sealed partial class EntryServer
{
    private const int UdpRelaySocketBufferBytes = 4 * 1024 * 1024;

    private async Task HandleSocks5UdpAssociateAsync(
        Socket client,
        EntryBufferedReader reader,
        IPEndPoint remote,
        IPEndPoint local,
        Socks5Address destination,
        CancellationTokenSource handshake)
    {
        CancellationToken cancellationToken = handshake.Token;
        if (destination.Address is null)
        {
            // The hint may not name a domain: it identifies the client's own expected source address.
            await SendSocks5FailureAsync(client, Socks5Codec.ReplyAddressTypeNotSupported, cancellationToken).ConfigureAwait(false);
            return;
        }

        IPAddress hint = EntrySourceAcl.Normalize(destination.Address);
        bool hintIsUnspecified = hint.Equals(IPAddress.Any) || hint.Equals(IPAddress.IPv6Any);
        if (!hintIsUnspecified && !AddressesEqual(hint, remote.Address, compareScope: false))
        {
            await SendSocks5FailureAsync(client, Socks5Codec.ReplyNotAllowed, cancellationToken).ConfigureAwait(false);
            return;
        }

        Socket udp = new(local.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            // Match the exit socket's explicit receive buffer and keep the return path from
            // stalling on the small platform default when the relay is briefly CPU-busy.
            try
            {
                udp.ReceiveBufferSize = UdpRelaySocketBufferBytes;
                udp.SendBufferSize = UdpRelaySocketBufferBytes;
            }
            catch (SocketException)
            {
                // The OS may clamp or deny an explicit size; the relay still works with its default.
            }
            try
            {
                udp.Bind(new IPEndPoint(local.Address, 0));
            }
            catch (SocketException)
            {
                await SendSocks5FailureAsync(client, Socks5Codec.ReplyGeneralFailure, cancellationToken).ConfigureAwait(false);
                return;
            }

            IPEndPoint bound = (IPEndPoint)udp.LocalEndPoint!;
            await SendAllAsync(client, Socks5Codec.BuildReply(Socks5Codec.ReplySucceeded, bound), cancellationToken).ConfigureAwait(false);
            handshake.CancelAfter(Timeout.InfiniteTimeSpan);

            var association = new Socks5UdpAssociation(this, udp, remote, local, destination.Port);
            await association.RunAsync(client, reader, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            udp.Dispose();
        }
    }

    private static bool AddressesEqual(IPAddress left, IPAddress right, bool compareScope)
    {
        left = EntrySourceAcl.Normalize(left);
        right = EntrySourceAcl.Normalize(right);
        if (left.AddressFamily != right.AddressFamily)
            return false;
        if (!left.GetAddressBytes().AsSpan().SequenceEqual(right.GetAddressBytes()))
            return false;
        if (compareScope
            && left.AddressFamily == AddressFamily.InterNetworkV6
            && left.ScopeId != 0
            && right.ScopeId != 0
            && left.ScopeId != right.ScopeId)
        {
            return false;
        }

        return true;
    }

    // Allocation-free equivalent of AddressesEqual for the per-datagram relay path:
    // IPAddress.GetAddressBytes() would allocate a small array on every call.
    private static bool AddressesEqualFast(IPAddress left, IPAddress right, bool compareScope)
    {
        Span<byte> leftBytes = stackalloc byte[16];
        Span<byte> rightBytes = stackalloc byte[16];
        if (!TryGetNormalizedAddressBytes(left, leftBytes, out int leftLength)
            || !TryGetNormalizedAddressBytes(right, rightBytes, out int rightLength)
            || leftLength != rightLength)
            return false;
        if (!leftBytes[..leftLength].SequenceEqual(rightBytes[..rightLength]))
            return false;
        if (compareScope
            && leftLength == 16
            && left.AddressFamily == AddressFamily.InterNetworkV6
            && right.AddressFamily == AddressFamily.InterNetworkV6
            && left.ScopeId != 0
            && right.ScopeId != 0
            && left.ScopeId != right.ScopeId)
            return false;
        return true;
    }

    private static bool TryGetNormalizedAddressBytes(IPAddress address, Span<byte> destination, out int length)
    {
        Span<byte> raw = stackalloc byte[16];
        if (!address.TryWriteBytes(raw, out int rawLength))
        {
            length = 0;
            return false;
        }
        if (address.IsIPv4MappedToIPv6 && rawLength == 16)
        {
            raw.Slice(12, 4).CopyTo(destination);
            length = 4;
            return true;
        }
        raw[..rawLength].CopyTo(destination);
        length = rawLength;
        return true;
    }

    private static IPEndPoint NormalizeEndPoint(IPEndPoint endpoint)
        => new(EntrySourceAcl.Normalize(endpoint.Address), endpoint.Port);

    private static bool SameEndpoint(IPEndPoint left, IPEndPoint right)
        => left.Port == right.Port && AddressesEqualFast(left.Address, right.Address, compareScope: true);

    private sealed class Socks5UdpAssociation
    {
        private readonly EntryServer _server;
        private readonly Socket _udp;
        private readonly IPEndPoint _tcpPeer;
        private readonly IPEndPoint _localControlEndPoint;
        private readonly int _requestedClientPort;
        private readonly EntryBandwidthLimiter? _uploadLimiter;
        private readonly EntryBandwidthLimiter? _downloadLimiter;
        private readonly Dictionary<EntryDestination, UdpFlowState> _flows = new();
        private readonly List<UdpFlowState> _allFlows = new();
        private readonly byte[] _cachedHeader = new byte[4 + 1 + 255 + 2];
        private int _cachedHeaderLength;
        private UdpFlowState? _cachedState;
        private IPEndPoint? _pinnedClient;

        public Socks5UdpAssociation(
            EntryServer server,
            Socket udp,
            IPEndPoint tcpPeer,
            IPEndPoint localControlEndPoint,
            int requestedClientPort)
        {
            _server = server;
            _udp = udp;
            _tcpPeer = tcpPeer;
            _localControlEndPoint = localControlEndPoint;
            _requestedClientPort = requestedClientPort;
            _uploadLimiter = server._options.MaxUploadBytesPerSecond > 0
                ? new EntryBandwidthLimiter(server._options.MaxUploadBytesPerSecond, server._timeProvider)
                : null;
            _downloadLimiter = server._options.MaxDownloadBytesPerSecond > 0
                ? new EntryBandwidthLimiter(server._options.MaxDownloadBytesPerSecond, server._timeProvider)
                : null;
        }

        public async Task RunAsync(Socket control, EntryBufferedReader reader, CancellationToken cancellationToken)
        {
            using var associationCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            CancellationToken token = associationCancellation.Token;
            Task controlTask = DiscardControlAsync(reader, token);
            Task datagramTask = ReceiveDatagramsAsync(token);
            try
            {
                await Task.WhenAny(controlTask, datagramTask).ConfigureAwait(false);
                associationCancellation.Cancel();
            }
            finally
            {
                associationCancellation.Cancel();
                // The receiver no longer passes a cancellation token to every socket call; closing the
                // UDP socket wakes a pending receive with OperationAborted/direct completion during teardown.
                try { _udp.Dispose(); } catch (Exception) { }
                try
                {
                    await Task.WhenAll(controlTask, datagramTask).ConfigureAwait(false);
                }
                catch
                {
                }

                await CleanupAsync().ConfigureAwait(false);
            }
        }

        private static async Task DiscardControlAsync(EntryBufferedReader reader, CancellationToken cancellationToken)
        {
            byte[] scratch = new byte[512];
            try
            {
                while (await reader.ReadAsync(scratch, cancellationToken).ConfigureAwait(false) > 0)
                {
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
        }

        private async Task ReceiveDatagramsAsync(CancellationToken cancellationToken)
        {
            // Read the largest possible UDP payload so an oversized datagram is detected and dropped
            // rather than silently truncated to the configured limit.
            byte[] receiveBuffer = new byte[65535];
            var receiveArgs = new SocketAsyncEventArgs();
            // A single reused SocketAsyncEventArgs avoids allocating an awaitable wrapper per received
            // datagram and keeps completion inline with the socket callback.
            EndPoint any = _udp.AddressFamily == AddressFamily.InterNetwork
                ? new IPEndPoint(IPAddress.Any, 0)
                : new IPEndPoint(IPAddress.IPv6Any, 0);
            receiveArgs.RemoteEndPoint = any;
            receiveArgs.SetBuffer(receiveBuffer, 0, receiveBuffer.Length);
            var receiveSlot = new OperationSlot();
            receiveArgs.UserToken = receiveSlot;
            receiveArgs.Completed += static (_, args) => ((OperationSlot)((SocketAsyncEventArgs)args!).UserToken!).Complete();

            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    receiveSlot.Source.Reset();
                    short version = receiveSlot.Source.Version;
                    bool pending;
                    try
                    {
                        pending = _udp.ReceiveFromAsync(receiveArgs);
                    }
                    catch (SocketException exception) when (exception.SocketErrorCode == SocketError.ConnectionReset)
                    {
                        // Windows surfaces an ICMP port-unreachable as a reset on a connected-less UDP socket.
                        continue;
                    }
                    catch (SocketException)
                    {
                        break;
                    }
                    catch (ObjectDisposedException)
                    {
                        break;
                    }

                    if (pending)
                    {
                        try
                        {
                            await new ValueTask<bool>(receiveSlot, version).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }
                    }
                    if (cancellationToken.IsCancellationRequested)
                        break;
                    SocketError error = receiveArgs.SocketError;
                    if (error == SocketError.ConnectionReset)
                        continue;
                    if (error != SocketError.Success)
                        break;
                    int receivedBytes = receiveArgs.BytesTransferred;
                    if (receivedBytes > _server._options.MaxUdpDatagramBytes)
                        continue;
                    if (receiveArgs.RemoteEndPoint is not IPEndPoint remoteEndPoint)
                        continue;
                    if (!AddressesEqualFast(remoteEndPoint.Address, _tcpPeer.Address, compareScope: true))
                        continue;
                    if (_requestedClientPort != 0 && remoteEndPoint.Port != _requestedClientPort)
                        continue;
                    if (_pinnedClient is { } pinned && !SameEndpoint(remoteEndPoint, pinned))
                        continue;

                    UdpFlowState? state;
                    int payloadOffset;
                    // The relay usually carries one long sequence of packets for one destination. Match the
                    // encoded SOCKS5 destination header against the last resolved flow without allocating a new
                    // IPAddress, host string, record or endpoint per datagram.
                    if (_cachedState is { } cachedState
                        && _cachedHeaderLength > 0
                        && receivedBytes >= _cachedHeaderLength
                        && receiveBuffer.AsSpan(0, _cachedHeaderLength).SequenceEqual(_cachedHeader.AsSpan(0, _cachedHeaderLength)))
                    {
                        state = cachedState;
                        payloadOffset = _cachedHeaderLength;
                    }
                    else
                    {
                        if (!Socks5Codec.TryParseUdpDatagram(receiveBuffer.AsSpan(0, receivedBytes), out EntryDestination? destination, out payloadOffset)
                            || destination is null)
                        {
                            continue;
                        }

                        if (_pinnedClient is null)
                            _pinnedClient = remoteEndPoint;

                        state = await GetOrCreateFlowAsync(destination, remoteEndPoint, cancellationToken).ConfigureAwait(false);
                        if (state is null || state.Flow is null || Volatile.Read(ref state.Closed) != 0)
                            continue;
                        if (payloadOffset <= _cachedHeader.Length)
                        {
                            receiveBuffer.AsSpan(0, payloadOffset).CopyTo(_cachedHeader);
                            _cachedHeaderLength = payloadOffset;
                            _cachedState = state;
                        }
                    }

                    if (state is null || state.Flow is null || Volatile.Read(ref state.Closed) != 0)
                        continue;
                    IEntryUdpFlow flow = state.Flow;
                    int payloadLength = receivedBytes - payloadOffset;
                    try
                    {
                        if (_uploadLimiter is not null)
                            await _uploadLimiter.AcquireAsync(payloadLength, cancellationToken).ConfigureAwait(false);
                        await flow.SendAsync(receiveBuffer.AsMemory(payloadOffset, payloadLength), cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        break;
                    }
                    catch
                    {
                        Volatile.Write(ref state.Closed, 1);
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
            catch (ObjectDisposedException)
            {
            }
            finally
            {
                receiveArgs.Dispose();
            }
        }

        private sealed class OperationSlot : IValueTaskSource<bool>
        {
            internal ManualResetValueTaskSourceCore<bool> Source = new();

            bool IValueTaskSource<bool>.GetResult(short token) => Source.GetResult(token);
            ValueTaskSourceStatus IValueTaskSource<bool>.GetStatus(short token) => Source.GetStatus(token);
            void IValueTaskSource<bool>.OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags)
                => Source.OnCompleted(continuation, state, token, flags);

            internal void Complete() => Source.SetResult(true);
        }

        private async ValueTask<UdpFlowState?> GetOrCreateFlowAsync(
            EntryDestination destination,
            IPEndPoint remoteEndPoint,
            CancellationToken cancellationToken)
        {
            if (_flows.TryGetValue(destination, out UdpFlowState? existing))
                return existing;
            if (_flows.Count >= _server._options.MaxUdpFlowsPerAssociation)
                return null;

            IPEndPoint requestSource = NormalizeEndPoint(remoteEndPoint);
            var request = new EntryFlowRequest(
                EntryProtocol.Socks5UdpAssociate,
                EntryTransportProtocol.Udp,
                destination,
                requestSource,
                _localControlEndPoint);

            (IEntryUdpFlow? flow, _) = await _server.DispatchUdpAsync(request, cancellationToken).ConfigureAwait(false);
            byte[] header = Socks5Codec.BuildUdpHeader(destination);
            if (flow is null)
            {
                // Remember a failed destination for the life of the association. It consumes one
                // slot so a failure cannot be retried into an amplification or dial loop.
                var failed = new UdpFlowState(destination, header, null);
                Volatile.Write(ref failed.Closed, 1);
                _flows[destination] = failed;
                _allFlows.Add(failed);
                return failed;
            }

            if (cancellationToken.IsCancellationRequested)
            {
                await DisposeUdpFlowQuietlyAsync(flow).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
            }

            var state = new UdpFlowState(destination, header, flow);
            _flows[destination] = state;
            _allFlows.Add(state);
            state.PumpTask = PumpFlowAsync(state, _pinnedClient!, cancellationToken);
            return state;
        }

        private async Task PumpFlowAsync(UdpFlowState state, IPEndPoint clientEndPoint, CancellationToken cancellationToken)
        {
            IEntryUdpFlow flow = state.Flow!;
            IEntryUdpFlowInlineReceive? inlineFlow = flow as IEntryUdpFlowInlineReceive;
            int headerLength = state.Header.Length;
            byte[] packet = ArrayPool<byte>.Shared.Rent(_server._options.MaxUdpDatagramBytes);
            // Reusing one send operation avoids per-datagram awaitable and endpoint allocations on the
            // return path. The pump handles one datagram at a time and socket datagrams are atomic.
            var sendArgs = new SocketAsyncEventArgs();
            sendArgs.RemoteEndPoint = clientEndPoint;
            var sendSlot = new OperationSlot();
            sendArgs.UserToken = sendSlot;
            sendArgs.Completed += static (_, args) => ((OperationSlot)((SocketAsyncEventArgs)args!).UserToken!).Complete();
            try
            {
                while (true)
                {
                    EntryDatagram? datagram;
                    try
                    {
                        datagram = inlineFlow is not null
                            ? await inlineFlow.ReceiveInlineAsync(cancellationToken).ConfigureAwait(false)
                            : await flow.ReceiveAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        break;
                    }

                    if (datagram is null)
                        break;
                    ReadOnlyMemory<byte> payload = datagram.Value.Payload;
                    if (payload.Length > _server._options.MaxUdpDatagramBytes - headerLength)
                        break;

                    int packetLength = headerLength + payload.Length;
                    state.Header.CopyTo(packet, 0);
                    payload.Span.CopyTo(packet.AsSpan(headerLength));
                    if (_downloadLimiter is not null)
                        await _downloadLimiter.AcquireAsync(packetLength, cancellationToken).ConfigureAwait(false);

                    // Socket datagram sends are atomic; each flow has a single sequential pump, so the former
                    // association-wide semaphore only added a wait per datagram.
                    sendArgs.SetBuffer(packet, 0, packetLength);
                    sendSlot.Source.Reset();
                    short sendVersion = sendSlot.Source.Version;
                    bool sendPending = _udp.SendToAsync(sendArgs);
                    if (sendPending)
                        await new ValueTask<bool>(sendSlot, sendVersion).ConfigureAwait(false);
                    else if (sendArgs.SocketError != SocketError.Success)
                        throw new SocketException((int)sendArgs.SocketError);
                    if (sendArgs.BytesTransferred != packetLength)
                        throw new IOException("The UDP relay socket did not send the complete datagram.");
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
            catch
            {
                // A failed flow is retired: no datagram is reflected and no new flow is dispatched.
            }
            finally
            {
                Volatile.Write(ref state.Closed, 1);
                sendArgs.Dispose();
                ArrayPool<byte>.Shared.Return(packet);
            }
        }

        private async Task CleanupAsync()
        {
            var pumps = new List<Task>(_allFlows.Count);
            foreach (UdpFlowState state in _allFlows)
            {
                if (state.PumpTask is { } pump)
                    pumps.Add(pump);
            }

            if (pumps.Count > 0)
            {
                try
                {
                    await Task.WhenAll(pumps).ConfigureAwait(false);
                }
                catch
                {
                }
            }

            foreach (UdpFlowState state in _allFlows)
            {
                if (state.Flow is not null)
                    await DisposeUdpFlowQuietlyAsync(state.Flow).ConfigureAwait(false);
            }

            _flows.Clear();
            _allFlows.Clear();
        }

        private static async ValueTask DisposeUdpFlowQuietlyAsync(IEntryUdpFlow flow)
        {
            try
            {
                await flow.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }

        private sealed class UdpFlowState
        {
            public UdpFlowState(EntryDestination destination, byte[] header, IEntryUdpFlow? flow)
            {
                Destination = destination;
                Header = header;
                Flow = flow;
            }

            public EntryDestination Destination { get; }

            public byte[] Header { get; }

            public IEntryUdpFlow? Flow { get; }

            public Task? PumpTask { get; set; }

            public int Closed;
        }
    }
}
