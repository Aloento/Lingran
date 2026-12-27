using System.Net;
using System.Threading.Channels;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Protocol;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Client.Relay;

/// <summary>
/// Adopts TLS-record look handshakes over fake-TCP datagram carriers into latest transport.
/// A new-session handshake authenticates the PSK and agrees the phase-1 keys installed by the
/// transport; a path handshake only authenticates the path of an existing session. After
/// completion every packet is one masked TLS application-data record carrying a Cap312
/// long-header session packet.
/// </summary>
internal static class TlsLookClientConnector
{
    private static readonly int[] ResendDelaysMilliseconds = [300, 600, 1200, 2400];

    public static async ValueTask<LookClientConnection> ConnectAsync(IPEndPoint server, ReadOnlyMemory<byte> psk,
        TransportOptions transportOptions, ulong lookOfferedCapabilities, string serverName, TimeProvider? timeProvider, TimeSpan handshakeTimeout,
        bool returning, CancellationToken ct)
    {
        FakeTcpDatagramCarrier carrier = await DialAsync(server, psk, timeProvider, handshakeTimeout, ct).ConfigureAwait(false);
        return await AdoptLookAsync(carrier, server, psk, transportOptions, lookOfferedCapabilities, serverName, timeProvider, handshakeTimeout, returning, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Runs the TLS look handshake on an already connected carrier and returns an unstarted
    /// latest transport adopting its keys. This function owns the carrier and disposes it on
    /// failure; on success the returned transport owns the record-layer decorator and carrier.
    /// </summary>
    public static async Task<UdpTransportClient> AdoptAsync(ITransportDatagramCarrier carrier, IPEndPoint server,
        ReadOnlyMemory<byte> psk, TransportOptions transportOptions, string serverName, TimeProvider? timeProvider,
        TimeSpan handshakeTimeout, bool returning, CancellationToken ct) =>
        (await AdoptLookAsync(carrier, server, psk, transportOptions, lookOfferedCapabilities: 0, serverName,
            timeProvider, handshakeTimeout, returning, ct).ConfigureAwait(false)).Transport;

    internal static async Task<LookClientConnection> AdoptLookAsync(ITransportDatagramCarrier carrier, IPEndPoint server,
        ReadOnlyMemory<byte> psk, TransportOptions transportOptions, ulong lookOfferedCapabilities, string serverName, TimeProvider? timeProvider,
        TimeSpan handshakeTimeout, bool returning, CancellationToken ct)
    {
        TlsRecordDatagramCarrier? shaped = null;
        TlsLookClientHandshake? handshake = null;
        bool transferred = false;
        try
        {
            // The answer may be cut into any MSS-sized segments. TCP presents an ordered
            // byte stream to TLS; enable that before any reply segment can arrive.
            if (carrier is ITransportCarrierOrderedReassembly ordered) ordered.ReassembleIncoming = true;
            handshake = await RunHandshakeAsync(carrier, psk, serverName,
                CreateClientOptions(transportOptions, timeProvider, path: null, returning, lookOfferedCapabilities,
                    MaximumSegmentSize(carrier)),
                timeProvider, handshakeTimeout, ct).ConfigureAwait(false);
            if (handshake.Gone)
                throw new IOException($"TLS look session for {serverName} reports that it is gone.");
            TlsLookNegotiatedSession negotiated = handshake.NegotiatedSession
                ?? throw new InvalidOperationException("TLS look handshake completed without negotiated session material.");
            if (carrier is FakeTcpDatagramCarrier fakeCarrier) fakeCarrier.UsesCap312 = true;
            try { await carrier.SendAsync(handshake.Finished(), ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException) { }
            ulong offered = LatestCapabilities.OfferedBy(transportOptions);
            var adopted = new TransportNegotiatedSession(negotiated.SessionId, isClient: true,
                negotiated.NegotiatedCapabilities & offered, negotiated.ClientToServerKey, negotiated.ServerToClientKey);
            shaped = new TlsRecordDatagramCarrier(carrier, new TlsLookRecordShaper(psk.Span, shortHeaders: true));
            var transport = new UdpTransportClient(shaped, server, transportOptions, adopted, TransportCarrierKind.FakeTcp);
            transferred = true;
            return new LookClientConnection(transport, negotiated.NegotiatedCapabilities);
        }
        finally
        {
            handshake?.Session?.Dispose();
            if (!transferred)
            {
                if (shaped is not null) await shaped.DisposeAsync().ConfigureAwait(false);
                else await carrier.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    /// <summary>Dials a fresh fake-TCP carrier and performs an authenticated path-join handshake.</summary>
    public static async Task<TlsRecordDatagramCarrier> ConnectPathAsync(IPEndPoint server, ReadOnlyMemory<byte> psk,
        TransportOptions transportOptions, ulong lookOfferedCapabilities, string serverName, uint sessionId, byte path, TimeProvider? timeProvider,
        TimeSpan handshakeTimeout, CancellationToken ct)
    {
        FakeTcpDatagramCarrier carrier = await DialAsync(server, psk, timeProvider, handshakeTimeout, ct).ConfigureAwait(false);
        return await AdoptPathAsync(carrier, server, psk, transportOptions, serverName, sessionId, path,
            timeProvider, handshakeTimeout, ct, lookOfferedCapabilities).ConfigureAwait(false);
    }

    /// <summary>Dials a fresh fake-TCP carrier and authenticates a Back flow for an existing resting look session.</summary>
    public static async Task<TlsRecordDatagramCarrier> ResumePathAsync(IPEndPoint server, ReadOnlyMemory<byte> psk,
        TransportOptions transportOptions, ulong lookOfferedCapabilities, string serverName, uint sessionId, byte path,
        TimeProvider? timeProvider, TimeSpan handshakeTimeout, CancellationToken ct)
    {
        FakeTcpDatagramCarrier carrier = await DialAsync(server, psk, timeProvider, handshakeTimeout, ct).ConfigureAwait(false);
        return await AdoptPathAsync(carrier, server, psk, transportOptions, serverName, sessionId, path,
            timeProvider, handshakeTimeout, ct, lookOfferedCapabilities, back: true).ConfigureAwait(false);
    }

    /// <summary>
    /// Completes the path TLS look handshake on a connected fake-TCP carrier and returns the
    /// TLS-record decorator ready for UdpTransportClient.AttachCarrierAsync. It owns and
    /// disposes the carrier on failure; the caller attaches and owns the returned carrier.
    /// </summary>
    public static async Task<TlsRecordDatagramCarrier> AdoptPathAsync(ITransportDatagramCarrier carrier, IPEndPoint server,
        ReadOnlyMemory<byte> psk, TransportOptions transportOptions, string serverName, uint sessionId, byte path,
        TimeProvider? timeProvider, TimeSpan handshakeTimeout, CancellationToken ct, ulong lookOfferedCapabilities = 0, bool back = false)
    {
        TlsRecordDatagramCarrier? shaped = null;
        TlsLookClientHandshake? handshake = null;
        bool transferred = false;
        try
        {
            if (carrier is ITransportCarrierOrderedReassembly ordered) ordered.ReassembleIncoming = true;
            handshake = await RunHandshakeAsync(carrier, psk, serverName,
                CreateClientOptions(transportOptions, timeProvider, new TlsLookPathJoin(sessionId, path, back), returning: true, lookOfferedCapabilities,
                    MaximumSegmentSize(carrier)),
                timeProvider, handshakeTimeout, ct).ConfigureAwait(false);
            // A path handshake carries fresh ephemeral material and its own ephemeral session
            // id; it does not return the parent's id. Only a Back reply can mark it Gone.
            if (handshake.Gone)
                throw new IOException($"TLS look {(back ? "back" : "path")} for session {sessionId:x8} reports that it is gone.");
            if (handshake.NegotiatedSession is not null)
                throw new InvalidOperationException("TLS look path handshake unexpectedly produced new-session keys.");
            if (carrier is FakeTcpDatagramCarrier fakeCarrier) fakeCarrier.UsesCap312 = true;
            try { await carrier.SendAsync(handshake.Finished(), ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException) { }
            shaped = new TlsRecordDatagramCarrier(carrier, new TlsLookRecordShaper(psk.Span, shortHeaders: true));
            transferred = true;
            return shaped;
        }
        finally
        {
            handshake?.Session?.Dispose();
            if (!transferred)
            {
                if (shaped is not null) await shaped.DisposeAsync().ConfigureAwait(false);
                else await carrier.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    internal static TlsLookClientOptions CreateClientOptions(TransportOptions transportOptions,
        TimeProvider? timeProvider, TlsLookPathJoin? path, bool returning, ulong lookOfferedCapabilities = 0,
        int maximumSegmentSize = TlsLookClientOptions.DefaultMaximumSegmentSize) => new()
    {
        Capabilities = lookOfferedCapabilities != 0 ? lookOfferedCapabilities : LatestCapabilities.OfferedBy(transportOptions),
        TimeProvider = timeProvider,
        Path = path,
        // Path joins always offer a returning ticket, without early data.
        Returns = path is not null || returning,
        MaximumSegmentSize = Math.Clamp(maximumSegmentSize, 64, TlsLookClientOptions.MaximumSegmentSizeLimit),
    };

    private static int MaximumSegmentSize(ITransportDatagramCarrier carrier) =>
        carrier is ITransportCarrierSegmentSize sized ? sized.RemoteMaximumSegmentSize : TlsLookClientOptions.DefaultMaximumSegmentSize;

    private static async Task<FakeTcpDatagramCarrier> DialAsync(IPEndPoint server, ReadOnlyMemory<byte> psk,
        TimeProvider? timeProvider, TimeSpan handshakeTimeout, CancellationToken ct)
    {
        TimeSpan dialTimeout = TimeSpan.FromSeconds(5);
        if (handshakeTimeout != Timeout.InfiniteTimeSpan && handshakeTimeout < dialTimeout) dialTimeout = handshakeTimeout;
        return await FakeTcpDatagramCarrier.ConnectAsync(server, psk,
            new FakeTcpDatagramCarrierOptions
            {
                DialTimeout = dialTimeout,
                Connection = new DatagramTcpConnectionOptions { TimeProvider = timeProvider ?? TimeProvider.System },
            }, ct).ConfigureAwait(false);
    }

    private static async Task<TlsLookClientHandshake> RunHandshakeAsync(ITransportDatagramCarrier carrier, ReadOnlyMemory<byte> psk,
        string serverName, TlsLookClientOptions options, TimeProvider? timeProvider, TimeSpan handshakeTimeout, CancellationToken ct)
    {
        TlsLookClientHandshake? handshake = null;
        Channel<byte[]>? datagrams = null;
        Action<ReadOnlyMemory<byte>>? received = null;
        Action<Exception?>? closed = null;
        bool completed = false;
        try
        {
            handshake = new TlsLookClientHandshake(psk.Span, serverName, options);
            datagrams = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
            {
                SingleReader = true,
                SingleWriter = true,
                AllowSynchronousContinuations = false,
            });
            received = memory => datagrams.Writer.TryWrite(memory.ToArray());
            closed = error => datagrams.Writer.TryComplete(error ?? new IOException("fake-TCP carrier closed during TLS look handshake"));
            carrier.DatagramReceived += received;
            carrier.Closed += closed;
            await SendHelloAsync(carrier, handshake.Hello, ct).ConfigureAwait(false);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (handshakeTimeout != Timeout.InfiniteTimeSpan) timeout.CancelAfter(handshakeTimeout);
            int retries = 0;
            while (!handshake.IsCompleted)
            {
                int waitMilliseconds = retries < ResendDelaysMilliseconds.Length ? ResendDelaysMilliseconds[retries] : Timeout.Infinite;
                bool resend;
                try
                {
                    resend = await ReadHandshakeAsync(handshake, datagrams.Reader, timeout.Token, waitMilliseconds).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    throw new TimeoutException($"TLS look handshake timed out after {handshakeTimeout}.");
                }
                if (handshake.IsCompleted) break;
                if (!resend) continue;
                retries++;
                await SendHelloAsync(carrier, handshake.Hello, timeout.Token).ConfigureAwait(false);
            }
            completed = true;
            return handshake;
        }
        finally
        {
            if (received is not null) carrier.DatagramReceived -= received;
            if (closed is not null) carrier.Closed -= closed;
            if (!completed) handshake?.Session?.Dispose();
        }
    }

    private static async Task SendHelloAsync(ITransportDatagramCarrier carrier, IReadOnlyList<byte[]> hello, CancellationToken ct)
    {
        foreach (byte[] segment in hello) await carrier.SendAsync(segment, ct).ConfigureAwait(false);
    }

    /// <summary>Returns true when the resend delay expired without completing the handshake.</summary>
    private static async Task<bool> ReadHandshakeAsync(TlsLookClientHandshake handshake, ChannelReader<byte[]> reader,
        CancellationToken ct, int waitMilliseconds)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (waitMilliseconds != Timeout.Infinite) wait.CancelAfter(waitMilliseconds);
        while (true)
        {
            bool available;
            try { available = await reader.WaitToReadAsync(wait.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested && waitMilliseconds != Timeout.Infinite && wait.IsCancellationRequested)
            { return true; }
            if (!available) throw new IOException("fake-TCP carrier closed during TLS look handshake");
            while (reader.TryRead(out byte[]? segment))
            {
                TlsLookClientResult result = handshake.Receive(segment);
                if (result.Verdict == TlsLookClientVerdict.Failed)
                    throw new IOException($"TLS look handshake failed: {result.Error}.");
                if (handshake.IsCompleted) return false;
            }
        }
    }
}
