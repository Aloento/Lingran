using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Lingran.StreamCore;

public enum StreamCoreHandshakeAction
{
    Drop,
    SendRetry,
    SendAccept,
}

public readonly record struct StreamCoreHandshakeDecision(StreamCoreHandshakeAction Action, int ResponseLength, StreamCoreSessionContext? AcceptedContext);

public sealed class StreamCoreHandshakeOptions
{
    public int HandshakeTimeoutMs { get; init; } = 2000;
    public int RetransmitMs { get; init; } = 50;
    internal void Validate()
    {
        if (HandshakeTimeoutMs < 10 || HandshakeTimeoutMs > 120000) throw new ArgumentOutOfRangeException(nameof(HandshakeTimeoutMs));
        if (RetransmitMs < 5 || RetransmitMs >= HandshakeTimeoutMs) throw new ArgumentOutOfRangeException(nameof(RetransmitMs));
    }
}

public sealed class StreamCoreHandshakeServerOptions
{
    /// <summary>Optional 32-byte HMAC cookie secret. If null a random per-server secret is generated.</summary>
    public byte[]? CookieSecret { get; init; }
    public int MaxRequestsPerIpPerSecond { get; init; } = 20;
    public int PerIpBurst { get; init; } = 40;
    public int MaxPendingHandshakes { get; init; } = 256;
    public int PendingHandshakeTimeoutMs { get; init; } = 5000;
    public int MaxTrackedIps { get; init; } = 4096;
    internal void Validate()
    {
        if (CookieSecret is not null && CookieSecret.Length != 32) throw new ArgumentException("CookieSecret must be exactly 32 bytes.", nameof(CookieSecret));
        if (MaxRequestsPerIpPerSecond < 1 || MaxRequestsPerIpPerSecond > 100000) throw new ArgumentOutOfRangeException(nameof(MaxRequestsPerIpPerSecond));
        if (PerIpBurst < 1 || PerIpBurst > 100000) throw new ArgumentOutOfRangeException(nameof(PerIpBurst));
        if (MaxPendingHandshakes < 1 || MaxPendingHandshakes > 1_000_000) throw new ArgumentOutOfRangeException(nameof(MaxPendingHandshakes));
        if (PendingHandshakeTimeoutMs < 100 || PendingHandshakeTimeoutMs > 600000) throw new ArgumentOutOfRangeException(nameof(PendingHandshakeTimeoutMs));
        if (MaxTrackedIps < 1 || MaxTrackedIps > 1_000_000) throw new ArgumentOutOfRangeException(nameof(MaxTrackedIps));
    }
}

/// <summary>
/// Stateless-cookie handshake server for shared-socket dispatchers. Hello (56 B) gets a Retry (56 B) whose cookie
/// is HMAC-bound to sessionId, client nonce and remote IP:port. Only a Hello carrying that valid cookie (72 B)
/// gets an Accept (88 B); Retry is always <= 3x request bytes, no pre-cookie TLS bytes are allowed, per-IP token
/// buckets bound handshake work and accepted sessions occupy a bounded, expiring pending table until taken.
/// Allocation is one-shot: a valid-cookie Hello allocates at most one pending entry. Retransmitted Hello+cookie
/// while pending resends the identical Accept without reallocating. After TryTakePending the consumed SessionId is kept
/// as a bounded expiry tombstone. A valid-cookie retransmission that arrives while the tombstone is live regenerates the
/// identical Accept with AcceptedContext=null (response-only replay: no pending allocation and no second session), so a
/// dispatcher that already created the active session can retransmit an Accept lost on the path. Invalid cookies and
/// requests from another endpoint are still dropped. Dispatchers must reject a null-context replay unless an active
/// session already exists for the exact SessionId and remote endpoint, and must still deduplicate sessions across hosts.
/// Call Cleanup(nowMs) periodically to reclaim expired pending entries and consumed-Accept tombstones without waiting
/// for new traffic.
/// </summary>
public sealed class StreamCoreHandshakeServer : IDisposable
{
    private const byte CookieBytes = 16;
    private const byte NonceBytes = 16;
    private const byte ProofBytes = 16;
    private const long CookieTimeBucketMs = 60_000;
    private static readonly byte[] RetryLabel = "TS-v2-retry\0"u8.ToArray();
    private static readonly byte[] AcceptLabel = "TS-v2-accept\0"u8.ToArray();

    private sealed class PendingEntry { public StreamCoreSessionContext Context; public long ExpiresMs; }
    private sealed class IpBucket { public double Tokens; public long LastMs; }

    private readonly StreamCoreHandshakeServerOptions _options;
    private readonly byte[] _secret;
    private readonly object _sync = new();
    private readonly Dictionary<IPAddress, IpBucket> _buckets = new();
    private readonly Dictionary<StreamCoreSessionId, PendingEntry> _pending = new();
    private readonly Dictionary<StreamCoreSessionId, PendingEntry> _recentAccept = new();
    private long _lastNowMs;
    private bool _disposed;

    public StreamCoreHandshakeServer(StreamCoreHandshakeServerOptions? options = null)
    {
        _options = options ?? new StreamCoreHandshakeServerOptions();
        _options.Validate();
        _secret = _options.CookieSecret is { Length: 32 } supplied ? supplied.ToArray() : RandomNumberGenerator.GetBytes(32);
    }

    public int PendingHandshakes
    {
        get { lock (_sync) { PrunePending(_lastNowMs); return _pending.Count; } }
    }

    public StreamCoreHandshakeDecision ProcessDatagram(ReadOnlySpan<byte> datagram, IPEndPoint remoteEndPoint, long nowMs, Span<byte> response)
    {
        ArgumentNullException.ThrowIfNull(remoteEndPoint);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _lastNowMs = nowMs;
            PrunePending(nowMs);
            if (datagram.Length < StreamCoreWire.HeaderBytes || datagram[0] != (byte)'T' || datagram[1] != (byte)'S' || datagram[2] != StreamCoreWire.Version)
                return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.Drop, 0, null);
            if (!WireFormat.TryParseHeader(datagram, out PacketHeader h) || h.Kind != StreamCorePacketKind.Hello)
                return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.Drop, 0, null);
            if (h.Direction != StreamCoreRole.Initiator || h.Flags != 0 || h.Seq != 1 || h.BlockId != 0 || h.Aux != 0
                || h.Index != 0 || h.DataCount != 0 || h.BaseParityRows != 0 || h.SessionId.IsZero)
                return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.Drop, 0, null);
            if (h.PayloadLength != NonceBytes && h.PayloadLength != NonceBytes + CookieBytes)
                return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.Drop, 0, null);
            if (!AllowRequest(remoteEndPoint.Address, nowMs))
                return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.Drop, 0, null);
            ReadOnlySpan<byte> payload = datagram.Slice(StreamCoreWire.HeaderBytes);
            ReadOnlySpan<byte> nonce = payload.Slice(0, NonceBytes);
            byte[] expectedCookie = ComputeCookie(h.SessionId, nonce, remoteEndPoint, nowMs);
            if (payload.Length == NonceBytes)
            {
                int retryLength = StreamCoreWire.HeaderBytes + CookieBytes;
                if (response.Length < retryLength || retryLength > 3 * datagram.Length) return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.Drop, 0, null);
                WriteHandshakeHeader(response, StreamCorePacketKind.Retry, h.SessionId, StreamCoreRole.Responder, CookieBytes);
                expectedCookie.CopyTo(response.Slice(StreamCoreWire.HeaderBytes, CookieBytes));
                return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.SendRetry, retryLength, null);
            }
            ReadOnlySpan<byte> suppliedCookie = payload.Slice(NonceBytes, CookieBytes);
            // Cookies are bound to the endpoint and a coarse monotonic time bucket; accept the current bucket or the
            // immediately preceding one to tolerate a handshake crossing a bucket boundary, but reject stale cookies.
            byte[]? matchedCookie = null;
            if (CryptographicOperations.FixedTimeEquals(suppliedCookie, expectedCookie)) matchedCookie = expectedCookie;
            else
            {
                byte[] previousCookie = ComputeCookie(h.SessionId, nonce, remoteEndPoint, nowMs, 1);
                if (CryptographicOperations.FixedTimeEquals(suppliedCookie, previousCookie)) matchedCookie = previousCookie;
            }
            if (matchedCookie is null)
                return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.Drop, 0, null);
            expectedCookie = matchedCookie;
            bool alreadyPending = _pending.TryGetValue(h.SessionId, out PendingEntry? existingPending);
            // A valid-cookie Hello replayed after the host took the pending session must not allocate again. While its
            // bounded tombstone is live, regenerate the identical Accept as a response-only replay (null context): the
            // client's cookie hello may simply have lost its original Accept. Tombstones hold no pending capacity.
            bool replayAfterTake = !alreadyPending && _recentAccept.ContainsKey(h.SessionId);
            if (!alreadyPending && !replayAfterTake && _pending.Count >= _options.MaxPendingHandshakes)
                return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.Drop, 0, null);
            StreamCoreSessionContext context = existingPending?.Context ?? new(h.SessionId, StreamCoreRole.Responder);
            int acceptLength = StreamCoreWire.HeaderBytes + NonceBytes + CookieBytes + ProofBytes;
            if (response.Length < acceptLength) return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.Drop, 0, null);
            WriteHandshakeHeader(response, StreamCorePacketKind.Accept, h.SessionId, StreamCoreRole.Responder, NonceBytes + CookieBytes + ProofBytes);
            Span<byte> outPayload = response.Slice(StreamCoreWire.HeaderBytes);
            nonce.CopyTo(outPayload.Slice(0, NonceBytes));
            expectedCookie.CopyTo(outPayload.Slice(NonceBytes, CookieBytes));
            byte[] proof = ComputeAcceptProof(h.SessionId, nonce, expectedCookie);
            proof.CopyTo(outPayload.Slice(NonceBytes + CookieBytes, ProofBytes));
            if (!alreadyPending && !replayAfterTake)
                _pending[h.SessionId] = new PendingEntry { Context = context, ExpiresMs = nowMs + _options.PendingHandshakeTimeoutMs };
            return new StreamCoreHandshakeDecision(StreamCoreHandshakeAction.SendAccept, acceptLength, replayAfterTake ? null : context);
        }
    }

    public bool TryTakePending(StreamCoreSessionId sessionId, out StreamCoreSessionContext context)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            PrunePending(_lastNowMs);
            if (_pending.Remove(sessionId, out PendingEntry? entry))
            {
                // Bound replay tombstones independently of pending capacity; each tombstone only blocks replay of the
                // same SessionId until Cleanup/expiry and stores no buffers.
                if (_recentAccept.Count >= _options.MaxPendingHandshakes)
                {
                    StreamCoreSessionId? oldestId = null; long oldest = long.MaxValue;
                    foreach (KeyValuePair<StreamCoreSessionId, PendingEntry> pair in _recentAccept)
                        if (pair.Value.ExpiresMs < oldest) { oldest = pair.Value.ExpiresMs; oldestId = pair.Key; }
                    if (oldestId is { } evict) _recentAccept.Remove(evict);
                }
                _recentAccept[sessionId] = new PendingEntry { Context = entry.Context, ExpiresMs = _lastNowMs + _options.PendingHandshakeTimeoutMs };
                context = entry.Context;
                return true;
            }
            context = default;
            return false;
        }
    }

    /// <summary>Reclaims expired pending/recent Accept tombstones and idle per-IP buckets using the caller's monotonic clock.</summary>
    public void Cleanup(long nowMs)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _lastNowMs = nowMs;
            PrunePending(nowMs);
            if (_buckets.Count > 0)
            {
                List<IPAddress>? idle = null;
                foreach (KeyValuePair<IPAddress, IpBucket> pair in _buckets)
                    if (nowMs - pair.Value.LastMs > 60_000) (idle ??= new()).Add(pair.Key);
                if (idle is not null) foreach (IPAddress address in idle) _buckets.Remove(address);
            }
        }
    }

    private void PrunePending(long nowMs)
    {
        if (_pending.Count == 0 && _recentAccept.Count == 0) return;
        List<StreamCoreSessionId>? expired = null;
        foreach (KeyValuePair<StreamCoreSessionId, PendingEntry> pair in _pending)
        {
            if (pair.Value.ExpiresMs <= nowMs) (expired ??= new()).Add(pair.Key);
        }
        if (expired is not null) foreach (StreamCoreSessionId id in expired) _pending.Remove(id);
        expired = null;
        foreach (KeyValuePair<StreamCoreSessionId, PendingEntry> pair in _recentAccept)
        {
            if (pair.Value.ExpiresMs <= nowMs) (expired ??= new()).Add(pair.Key);
        }
        if (expired is not null) foreach (StreamCoreSessionId id in expired) _recentAccept.Remove(id);
    }

    private bool AllowRequest(IPAddress address, long nowMs)
    {
        if (!_buckets.TryGetValue(address, out IpBucket? bucket))
        {
            if (_buckets.Count >= _options.MaxTrackedIps)
            {
                IPAddress? victim = null; long oldest = long.MaxValue;
                foreach (KeyValuePair<IPAddress, IpBucket> pair in _buckets)
                {
                    if (pair.Value.LastMs < oldest) { oldest = pair.Value.LastMs; victim = pair.Key; }
                }
                if (victim is not null) _buckets.Remove(victim);
            }
            bucket = new IpBucket { Tokens = _options.PerIpBurst, LastMs = nowMs };
            _buckets[address] = bucket;
        }
        if (bucket.LastMs > nowMs) { bucket.LastMs = nowMs; }
        long dtMs = nowMs - bucket.LastMs;
        if (dtMs > 0)
        {
            bucket.Tokens = Math.Min(_options.PerIpBurst, bucket.Tokens + dtMs * _options.MaxRequestsPerIpPerSecond / 1000.0);
            bucket.LastMs = nowMs;
        }
        if (bucket.Tokens < 1.0) return false;
        bucket.Tokens -= 1.0;
        return true;
    }

    private static void WriteHandshakeHeader(Span<byte> destination, StreamCorePacketKind kind, StreamCoreSessionId sessionId, StreamCoreRole role, ushort payloadLength)
    {
        StreamCoreSessionContext context = new(sessionId, role);
        WireFormat.WriteHeader(destination, kind, context, 0, payloadLength, 1, 0, 0, 0, 0, 0);
    }

    private byte[] ComputeCookie(StreamCoreSessionId sessionId, ReadOnlySpan<byte> nonce, IPEndPoint remoteEndPoint, long nowMs, int bucketBack = 0)
    {
        Span<byte> sid = stackalloc byte[StreamCoreWire.SessionIdBytes];
        sessionId.WriteTo(sid);
        byte[] addressBytes = remoteEndPoint.Address.GetAddressBytes();
        if (nowMs < 0) nowMs = 0;
        long bucket = Math.Max(0, nowMs / CookieTimeBucketMs - bucketBack);
        byte[] input = new byte[RetryLabel.Length + sid.Length + NonceBytes + addressBytes.Length + 2 + 8];
        int offset = 0;
        RetryLabel.CopyTo(input.AsSpan(offset)); offset += RetryLabel.Length;
        sid.CopyTo(input.AsSpan(offset, sid.Length)); offset += sid.Length;
        nonce.CopyTo(input.AsSpan(offset, NonceBytes)); offset += NonceBytes;
        addressBytes.CopyTo(input.AsSpan(offset)); offset += addressBytes.Length;
        BinaryPrimitives.WriteUInt16BigEndian(input.AsSpan(offset, 2), (ushort)remoteEndPoint.Port);
        offset += 2;
        BinaryPrimitives.WriteInt64BigEndian(input.AsSpan(offset, 8), bucket);
        byte[] mac = HMACSHA256.HashData(_secret, input);
        return mac.AsSpan(0, CookieBytes).ToArray();
    }

    private byte[] ComputeAcceptProof(StreamCoreSessionId sessionId, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> cookie)
    {
        Span<byte> sid = stackalloc byte[StreamCoreWire.SessionIdBytes];
        sessionId.WriteTo(sid);
        byte[] input = new byte[AcceptLabel.Length + sid.Length + CookieBytes];
        int offset = 0;
        AcceptLabel.CopyTo(input.AsSpan(offset)); offset += AcceptLabel.Length;
        sid.CopyTo(input.AsSpan(offset, sid.Length)); offset += sid.Length;
        cookie.CopyTo(input.AsSpan(offset, CookieBytes));
        // Keyed by the client's fresh nonce. This proves consistency/liveness of the Accept to the client without
        // exposing the server cookie secret; TLS authenticates the server certificate above this transport.
        byte[] mac = HMACSHA256.HashData(nonce, input);
        return mac.AsSpan(0, ProofBytes).ToArray();
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            _pending.Clear();
            _buckets.Clear();
            CryptographicOperations.ZeroMemory(_secret);
        }
    }
}

/// <summary>
/// Cookie-validated handshake helpers for connected per-flow UDP sockets. ClientHello -> Retry(cookie) -> Hello+cookie ->
/// Accept(proof); callers must finish this handshake before constructing a StreamCoreDuplexSession or sending any TLS
/// bytes. Server Accept only returns after cookie validation (address ownership proof), so TLS certificate work is gated.
/// </summary>
public static class StreamCoreHandshake
{
    private const int NonceBytes = 16;
    private const int CookieBytes = 16;
    private const int ProofBytes = 16;
    private static readonly byte[] AcceptLabel = "TS-v2-accept\0"u8.ToArray();

    public static Task<StreamCoreSessionContext> ConnectAsync(Socket connectedSocket, StreamCoreHandshakeOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connectedSocket);
        options ??= new StreamCoreHandshakeOptions();
        options.Validate();
        return Task.Run(() => ConnectSync(connectedSocket, options, cancellationToken), cancellationToken);
    }

    /// <summary>
    /// Cookie handshake over an arbitrary per-session datagram transport (for carriers such as the FastTCP v2
    /// pseudo-TCP appearance channel). Wire format, timeout, retransmission cadence and proof checks are identical to
    /// <see cref="ConnectAsync(Socket, StreamCoreHandshakeOptions?, CancellationToken)"/>; each datagram is sent and
    /// received whole through <see cref="IStreamCoreDatagramTransport"/>. The transport is borrowed, not owned.
    /// </summary>
    public static async Task<StreamCoreSessionContext> ConnectAsync(
        IStreamCoreDatagramTransport transport,
        StreamCoreHandshakeOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        options ??= new StreamCoreHandshakeOptions();
        options.Validate();
        byte[] sessionIdBytes = new byte[StreamCoreWire.SessionIdBytes];
        do RandomNumberGenerator.Fill(sessionIdBytes); while (IsAllZero(sessionIdBytes));
        StreamCoreSessionId sessionId = new(sessionIdBytes);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        byte[] hello = new byte[StreamCoreWire.HeaderBytes + NonceBytes];
        WriteHandshakeHeader(hello, StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, NonceBytes);
        nonce.CopyTo(hello.AsSpan(StreamCoreWire.HeaderBytes, NonceBytes));
        byte[] helloWithCookie = new byte[StreamCoreWire.HeaderBytes + NonceBytes + CookieBytes];
        byte[]? cookie = null;
        byte[] receive = new byte[2048];
        long startMs = Environment.TickCount64;
        long lastSendMs = long.MinValue / 2;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            long nowMs = Environment.TickCount64;
            if (nowMs - startMs >= options.HandshakeTimeoutMs) throw new TimeoutException("StreamCore handshake timed out.");
            if (nowMs - lastSendMs >= options.RetransmitMs)
            {
                await transport.SendAsync(cookie is null ? hello : helloWithCookie, cancellationToken).ConfigureAwait(false);
                lastSendMs = Environment.TickCount64;
            }
            long untilRetransmit = Math.Max(1L, options.RetransmitMs - (Environment.TickCount64 - lastSendMs));
            long remaining = options.HandshakeTimeoutMs - (Environment.TickCount64 - startMs);
            if (remaining <= 0) throw new TimeoutException("StreamCore handshake timed out.");
            using var receiveCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            receiveCts.CancelAfter((int)Math.Min(remaining, untilRetransmit));
            int length;
            try
            {
                length = await transport.ReceiveAsync(receive.AsMemory(), receiveCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                continue;
            }
            if (length < StreamCoreWire.HeaderBytes || receive[0] != (byte)'T' || receive[1] != (byte)'S' || receive[2] != StreamCoreWire.Version) continue;
            if (!WireFormat.TryParseHeader(receive.AsSpan(0, length), out PacketHeader header) || header.SessionId != sessionId || header.Direction != StreamCoreRole.Responder)
                continue;
            if (header.Seq != 1 || header.Flags != 0 || header.BlockId != 0 || header.Aux != 0 || header.Index != 0 || header.DataCount != 0 || header.BaseParityRows != 0)
                continue;
            ReadOnlySpan<byte> payload = receive.AsSpan(StreamCoreWire.HeaderBytes, length - StreamCoreWire.HeaderBytes);
            if (header.Kind == StreamCorePacketKind.Retry)
            {
                if (payload.Length != CookieBytes) continue;
                cookie = payload.Slice(0, CookieBytes).ToArray();
                WriteHandshakeHeader(helloWithCookie, StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, NonceBytes + CookieBytes);
                nonce.CopyTo(helloWithCookie.AsSpan(StreamCoreWire.HeaderBytes, NonceBytes));
                cookie.CopyTo(helloWithCookie.AsSpan(StreamCoreWire.HeaderBytes + NonceBytes, CookieBytes));
                await transport.SendAsync(helloWithCookie, cancellationToken).ConfigureAwait(false);
                lastSendMs = Environment.TickCount64;
                continue;
            }
            if (header.Kind != StreamCorePacketKind.Accept || cookie is null) continue;
            if (payload.Length != NonceBytes + CookieBytes + ProofBytes) continue;
            if (!CryptographicOperations.FixedTimeEquals(payload.Slice(0, NonceBytes), nonce)) continue;
            if (!CryptographicOperations.FixedTimeEquals(payload.Slice(NonceBytes, CookieBytes), cookie)) continue;
            byte[] expectedProof = ComputeAcceptProof(sessionId, nonce, cookie);
            if (!CryptographicOperations.FixedTimeEquals(payload.Slice(NonceBytes + CookieBytes, ProofBytes), expectedProof)) continue;
            return new StreamCoreSessionContext(sessionId, StreamCoreRole.Initiator);
        }
    }

    public static Task<StreamCoreSessionContext> AcceptAsync(Socket connectedSocket, StreamCoreHandshakeServerOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connectedSocket);
        options ??= new StreamCoreHandshakeServerOptions();
        return Task.Run(() => AcceptSync(connectedSocket, options, cancellationToken), cancellationToken);
    }

    private static StreamCoreSessionContext ConnectSync(Socket socket, StreamCoreHandshakeOptions options, CancellationToken cancellationToken)
    {
        if (socket.SocketType != SocketType.Dgram || !socket.Connected) throw new ArgumentException("A connected UDP socket is required.", nameof(socket));
        byte[] sessionIdBytes = new byte[StreamCoreWire.SessionIdBytes];
        do RandomNumberGenerator.Fill(sessionIdBytes); while (IsAllZero(sessionIdBytes));
        StreamCoreSessionId sessionId = new(sessionIdBytes);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        byte[] hello = new byte[StreamCoreWire.HeaderBytes + NonceBytes];
        WriteHandshakeHeader(hello, StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, NonceBytes);
        nonce.CopyTo(hello.AsSpan(StreamCoreWire.HeaderBytes, NonceBytes));
        byte[] helloWithCookie = new byte[StreamCoreWire.HeaderBytes + NonceBytes + CookieBytes];
        byte[]? cookie = null;
        byte[] receive = new byte[2048];
        long startMs = Environment.TickCount64;
        long lastSendMs = long.MinValue / 2;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            long nowMs = Environment.TickCount64;
            if (nowMs - startMs >= options.HandshakeTimeoutMs) throw new TimeoutException("StreamCore handshake timed out.");
            if (nowMs - lastSendMs >= options.RetransmitMs)
            {
                try
                {
                    if (cookie is null) socket.Send(hello);
                    else socket.Send(helloWithCookie);
                }
                catch (SocketException) { }
                lastSendMs = nowMs;
            }
            if (!socket.Poll(5000, SelectMode.SelectRead)) continue;
            int length;
            try { length = socket.Receive(receive); }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionRefused or SocketError.ConnectionReset or SocketError.WouldBlock or SocketError.TimedOut or SocketError.MessageSize) { continue; }
            if (length < StreamCoreWire.HeaderBytes || receive[0] != (byte)'T' || receive[1] != (byte)'S' || receive[2] != StreamCoreWire.Version) continue;
            if (!WireFormat.TryParseHeader(receive.AsSpan(0, length), out PacketHeader header) || header.SessionId != sessionId || header.Direction != StreamCoreRole.Responder)
                continue;
            if (header.Seq != 1 || header.Flags != 0 || header.BlockId != 0 || header.Aux != 0 || header.Index != 0 || header.DataCount != 0 || header.BaseParityRows != 0)
                continue;
            ReadOnlySpan<byte> payload = receive.AsSpan(StreamCoreWire.HeaderBytes, length - StreamCoreWire.HeaderBytes);
            if (header.Kind == StreamCorePacketKind.Retry)
            {
                if (payload.Length != CookieBytes) continue;
                cookie = payload.Slice(0, CookieBytes).ToArray();
                WriteHandshakeHeader(helloWithCookie, StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, NonceBytes + CookieBytes);
                nonce.CopyTo(helloWithCookie.AsSpan(StreamCoreWire.HeaderBytes, NonceBytes));
                cookie.CopyTo(helloWithCookie.AsSpan(StreamCoreWire.HeaderBytes + NonceBytes, CookieBytes));
                try { socket.Send(helloWithCookie); } catch (SocketException) { }
                lastSendMs = Environment.TickCount64;
                continue;
            }
            if (header.Kind != StreamCorePacketKind.Accept || cookie is null) continue;
            if (payload.Length != NonceBytes + CookieBytes + ProofBytes) continue;
            if (!CryptographicOperations.FixedTimeEquals(payload.Slice(0, NonceBytes), nonce)) continue;
            if (!CryptographicOperations.FixedTimeEquals(payload.Slice(NonceBytes, CookieBytes), cookie)) continue;
            byte[] expectedProof = ComputeAcceptProof(sessionId, nonce, cookie);
            if (!CryptographicOperations.FixedTimeEquals(payload.Slice(NonceBytes + CookieBytes, ProofBytes), expectedProof)) continue;
            return new StreamCoreSessionContext(sessionId, StreamCoreRole.Initiator);
        }
    }

    private static StreamCoreSessionContext AcceptSync(Socket socket, StreamCoreHandshakeServerOptions options, CancellationToken cancellationToken)
    {
        if (socket.SocketType != SocketType.Dgram || !socket.Connected) throw new ArgumentException("A connected UDP socket is required.", nameof(socket));
        if (socket.RemoteEndPoint is not IPEndPoint remote) throw new ArgumentException("A connected IP endpoint is required.", nameof(socket));
        using StreamCoreHandshakeServer server = new(options);
        byte[] receive = new byte[2048];
        byte[] response = new byte[256];
        long startMs = Environment.TickCount64;
        long deadlineMs = startMs + Math.Max(2000, options.PendingHandshakeTimeoutMs);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Environment.TickCount64 - startMs >= deadlineMs - startMs) throw new TimeoutException("StreamCore handshake server timed out.");
            if (!socket.Poll(5000, SelectMode.SelectRead)) continue;
            int length;
            try { length = socket.Receive(receive); }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionRefused or SocketError.ConnectionReset or SocketError.WouldBlock or SocketError.TimedOut or SocketError.MessageSize) { continue; }
            StreamCoreHandshakeDecision decision = server.ProcessDatagram(receive.AsSpan(0, length), remote, Environment.TickCount64, response);
            if (decision.Action == StreamCoreHandshakeAction.Drop) continue;
            try { socket.Send(response.AsSpan(0, decision.ResponseLength)); } catch (SocketException) { continue; }
            if (decision.Action == StreamCoreHandshakeAction.SendAccept && decision.AcceptedContext is { } accepted)
            {
                if (server.TryTakePending(accepted.SessionId, out StreamCoreSessionContext taken)) return taken;
                return accepted; // idempotent Accept retransmission for an already-taken handshake
            }
        }
    }

    private static void WriteHandshakeHeader(Span<byte> destination, StreamCorePacketKind kind, StreamCoreSessionId sessionId, StreamCoreRole role, ushort payloadLength)
    {
        StreamCoreSessionContext context = new(sessionId, role);
        WireFormat.WriteHeader(destination, kind, context, 0, payloadLength, 1, 0, 0, 0, 0, 0);
    }

    private static byte[] ComputeAcceptProof(StreamCoreSessionId sessionId, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> cookie)
    {
        Span<byte> sid = stackalloc byte[StreamCoreWire.SessionIdBytes];
        sessionId.WriteTo(sid);
        byte[] input = new byte[AcceptLabel.Length + sid.Length + CookieBytes];
        int offset = 0;
        AcceptLabel.CopyTo(input.AsSpan(offset)); offset += AcceptLabel.Length;
        sid.CopyTo(input.AsSpan(offset, sid.Length)); offset += sid.Length;
        cookie.CopyTo(input.AsSpan(offset, CookieBytes));
        byte[] mac = HMACSHA256.HashData(nonce, input);
        return mac.AsSpan(0, ProofBytes).ToArray();
    }

    private static bool IsAllZero(byte[] bytes)
    {
        foreach (byte value in bytes) if (value != 0) return false;
        return true;
    }
}
