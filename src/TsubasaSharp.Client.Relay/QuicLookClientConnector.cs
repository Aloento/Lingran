using System.Net;
using System.Security.Cryptography;
using System.Threading.Channels;
using TsubasaSharp.Look;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Client.Relay;

/// <summary>Look-adopted latest Transport and the complete look-layer capabilities negotiated in its handshake.</summary>
internal sealed record LookClientConnection(UdpTransportClient Transport, ulong NegotiatedCapabilities);

/// <summary>
/// Runs the QUIC look hybrid handshake on a raw UDP carrier, then hands that carrier to latest
/// Transport as an adopted session. Look replaces both the plain handshake and the PQ upgrade:
/// its negotiated phase-one keys are installed directly by UdpTransportClient, and only session
/// data is shaped with the normal client look shaper.
/// </summary>
internal static class QuicLookClientConnector
{
    public static bool IsValidServerName(string? name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 253) return false;
        if (IPAddress.TryParse(name, out _)) return false;
        string body = name.EndsWith('.') ? name[..^1] : name;
        if (body.Length == 0) return false;
        foreach (string label in body.Split('.'))
        {
            if (label.Length is 0 or > 63) return false;
            if (label[0] == '-' || label[^1] == '-') return false;
            foreach (char c in label)
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false;
        }
        return true;
    }

    public static async Task<LookClientConnection> ConnectAsync(IPEndPoint server, ReadOnlyMemory<byte> psk,
        TransportOptions transportOptions, ulong lookOfferedCapabilities, string serverName, TimeProvider timeProvider, TimeSpan handshakeTimeout,
        bool returning, CancellationToken ct)
    {
        var socket = new RelayUdpSocketCarrier("udp-look", server.Address.AddressFamily, server);
        try
        {
            using var handshake = CreatePrimaryHandshake(psk.Span, serverName,
                lookOfferedCapabilities, returning, timeProvider);
            await RunHandshakeAsync(socket, handshake, handshakeTimeout, ct).ConfigureAwait(false);

            QuicLookNegotiatedSession negotiated = handshake.NegotiatedSession
                ?? throw new InvalidOperationException("QUIC look handshake completed without negotiated session material.");
            ulong offered = LatestCapabilities.OfferedBy(transportOptions);
            var adopted = new TransportNegotiatedSession(
                negotiated.SessionId, isClient: true, negotiated.NegotiatedCapabilities & offered,
                negotiated.ClientToServerKey, negotiated.ServerToClientKey);
            var shaped = new LookDatagramCarrier(socket, new QuicLookDataShaper(psk.Span, client: true, shortHeaders: true));
            var transport = new UdpTransportClient(shaped, server, transportOptions, adopted);
            socket = null!;
            return new LookClientConnection(transport, negotiated.NegotiatedCapabilities);
        }
        catch
        {
            if (socket is not null) await socket.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal static QuicLookClientHandshake CreatePrimaryHandshake(ReadOnlySpan<byte> psk, string serverName,
        ulong offeredCapabilities, bool returning, TimeProvider timeProvider)
    {
        byte[]? ticket = returning ? QuicLookTickets.CreateTicket(serverName) : null;
        return new QuicLookClientHandshake(psk, serverName, offeredCapabilities,
            QuicLookClientHandshake.DefaultDatagramSize, random: null, timeProvider: timeProvider, ticket: ticket,
            earlyData: returning, shortHeaders: true);
    }

    /// <summary>
    /// Opens one additional QUIC look path for an already established session. The server answers
    /// the path-join hello and accepts the first authenticated data packet from this socket.
    /// </summary>
    public static async Task<LookDatagramCarrier> ConnectPathAsync(IPEndPoint server, ReadOnlyMemory<byte> psk,
        ulong offeredCapabilities, string serverName, uint sessionId, byte path, TimeProvider timeProvider,
        TimeSpan handshakeTimeout, CancellationToken ct) =>
        await ConnectPathCoreAsync(server, psk, offeredCapabilities, serverName, sessionId, path, timeProvider,
            handshakeTimeout, back: false, ct).ConfigureAwait(false);

    /// <summary>Authenticates a fresh flow to an existing resting look session and returns its flow shaper for Transport.ResumeCarrierAsync.</summary>
    public static async Task<LookDatagramCarrier> ConnectBackAsync(IPEndPoint server, ReadOnlyMemory<byte> psk,
        ulong offeredCapabilities, string serverName, uint sessionId, byte path, TimeProvider timeProvider,
        TimeSpan handshakeTimeout, CancellationToken ct)
    {
        return await ConnectPathCoreAsync(server, psk, offeredCapabilities, serverName, sessionId, path, timeProvider,
            handshakeTimeout, back: true, ct).ConfigureAwait(false);
    }

    private static async Task<LookDatagramCarrier> ConnectPathCoreAsync(IPEndPoint server, ReadOnlyMemory<byte> psk,
        ulong offeredCapabilities, string serverName, uint sessionId, byte path, TimeProvider timeProvider,
        TimeSpan handshakeTimeout, bool back, CancellationToken ct)
    {
        var socket = new RelayUdpSocketCarrier("udp-look-path", server.Address.AddressFamily, server);
        try
        {
            using var handshake = CreatePathHandshake(psk.Span, serverName, offeredCapabilities,
                sessionId, path, timeProvider, back);
            await RunHandshakeAsync(socket, handshake, handshakeTimeout, ct).ConfigureAwait(false);
            // A path handshake carries fresh hybrid material and its own ephemeral session id;
            // it does not return the parent session's id. Only a Back reply can report Gone.
            if (handshake.Gone)
                throw new IOException($"QUIC look {(back ? "back" : "path")} for session {sessionId:x8} reports that it is gone.");
            var shaped = new LookDatagramCarrier(socket, handshake.Shaper());
            socket = null!;
            return shaped;
        }
        catch
        {
            if (socket is not null) await socket.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal static QuicLookClientHandshake CreatePathHandshake(ReadOnlySpan<byte> psk, string serverName,
        ulong offeredCapabilities, uint sessionId, byte path, TimeProvider timeProvider, bool back = false)
    {
        // Path joins always offer a returning ticket, but never send early application data.
        return new QuicLookClientHandshake(psk, serverName, offeredCapabilities,
            QuicLookClientHandshake.DefaultDatagramSize, random: null, timeProvider: timeProvider,
            ticket: QuicLookTickets.CreateTicket(serverName), path: new QuicLookPathJoin(sessionId, path, back),
            shortHeaders: true);
    }

    private static async Task RunHandshakeAsync(RelayUdpSocketCarrier socket, QuicLookClientHandshake handshake,
        TimeSpan handshakeTimeout, CancellationToken ct)
    {
        var datagrams = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = true,
            AllowSynchronousContinuations = false,
        });
        Action<ReadOnlyMemory<byte>> received = memory => datagrams.Writer.TryWrite(memory.ToArray());
        Action<Exception?> closed = error => datagrams.Writer.TryComplete(
            error is null ? new IOException("QUIC look UDP carrier closed during the handshake") : error);
        socket.DatagramReceived += received;
        socket.Closed += closed;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (handshakeTimeout != Timeout.InfiniteTimeSpan) timeout.CancelAfter(handshakeTimeout);
            CancellationToken token = timeout.Token;
            try
            {
                await SendFlightAsync(socket, handshake.Resend(), token).ConfigureAwait(false);
                if (handshake.Returns && handshake.EarlyData)
                {
                    // One random 0-RTT-sized datagram behind the first flight only, like a browser
                    // that has a ticket to offer. This is cover, not buffered application data.
                    byte[] cover = RandomNumberGenerator.GetBytes(RandomNumberGenerator.GetInt32(58, 66));
                    await socket.SendAsync(handshake.Early(handshake.Shaper(), cover), token).ConfigureAwait(false);
                }
                int retries = 0;
                while (!handshake.IsCompleted)
                {
                    token.ThrowIfCancellationRequested();
                    byte[] datagram;
                    if (retries < QuicLookClientHandshake.ResendDelaysMilliseconds.Count)
                    {
                        using var wait = CancellationTokenSource.CreateLinkedTokenSource(token);
                        wait.CancelAfter(QuicLookClientHandshake.ResendDelaysMilliseconds[retries]);
                        try { datagram = await datagrams.Reader.ReadAsync(wait.Token).ConfigureAwait(false); }
                        catch (OperationCanceledException) when (!token.IsCancellationRequested && wait.IsCancellationRequested)
                        {
                            ++retries;
                            await SendFlightAsync(socket, handshake.Resend(), token).ConfigureAwait(false);
                            continue;
                        }
                    }
                    else datagram = await datagrams.Reader.ReadAsync(token).ConfigureAwait(false);

                    QuicLookHandshakeStatus status = handshake.Receive(datagram);
                    if (status == QuicLookHandshakeStatus.Failed)
                        throw new IOException($"QUIC look handshake failed: {handshake.Error}: {handshake.ErrorMessage}");
                }
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested && !ct.IsCancellationRequested)
            {
                throw new TimeoutException($"QUIC look handshake timed out after {handshakeTimeout}.");
            }
        }
        finally
        {
            socket.DatagramReceived -= received;
            socket.Closed -= closed;
        }
    }

    private static async Task SendFlightAsync(RelayUdpSocketCarrier socket, byte[][] flight, CancellationToken ct)
    {
        foreach (byte[] datagram in flight)
            await socket.SendAsync(datagram, ct).ConfigureAwait(false);
    }
}
