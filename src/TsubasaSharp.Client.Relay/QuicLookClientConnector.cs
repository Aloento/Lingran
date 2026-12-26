using System.Net;
using System.Threading.Channels;
using TsubasaSharp.Look;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Client.Relay;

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

    public static async Task<UdpTransportClient> ConnectAsync(IPEndPoint server, ReadOnlyMemory<byte> psk,
        TransportOptions transportOptions, string serverName, TimeProvider timeProvider, TimeSpan handshakeTimeout,
        CancellationToken ct)
    {
        var socket = new RelayUdpSocketCarrier("udp-look", server.Address.AddressFamily, server);
        try
        {
            using var handshake = new QuicLookClientHandshake(
                psk.Span, serverName, LatestCapabilities.OfferedBy(transportOptions), QuicLookClientHandshake.DefaultDatagramSize,
                random: null, timeProvider: timeProvider, shortHeaders: true);
            var datagrams = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
            {
                SingleReader = true,
                SingleWriter = true,
                AllowSynchronousContinuations = false,
            });
            socket.DatagramReceived += memory => datagrams.Writer.TryWrite(memory.ToArray());
            socket.Closed += error => datagrams.Writer.TryComplete(
                error is null ? new IOException("QUIC look UDP carrier closed during the handshake") : error);

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (handshakeTimeout != Timeout.InfiniteTimeSpan) timeout.CancelAfter(handshakeTimeout);
            CancellationToken token = timeout.Token;
            try
            {
                await SendFlightAsync(socket, handshake.Resend(), token).ConfigureAwait(false);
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

            QuicLookNegotiatedSession negotiated = handshake.NegotiatedSession
                ?? throw new InvalidOperationException("QUIC look handshake completed without negotiated session material.");
            ulong offered = LatestCapabilities.OfferedBy(transportOptions);
            var adopted = new TransportNegotiatedSession(
                negotiated.SessionId, isClient: true, negotiated.NegotiatedCapabilities & offered,
                negotiated.ClientToServerKey, negotiated.ServerToClientKey);
            var shaped = new LookDatagramCarrier(socket, new QuicLookDataShaper(psk.Span, client: true, shortHeaders: true));
            var transport = new UdpTransportClient(shaped, server, transportOptions, adopted);
            socket = null!;
            return transport;
        }
        catch
        {
            if (socket is not null) await socket.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task SendFlightAsync(RelayUdpSocketCarrier socket, byte[][] flight, CancellationToken ct)
    {
        foreach (byte[] datagram in flight)
            await socket.SendAsync(datagram, ct).ConfigureAwait(false);
    }
}
