using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Lingran.Exit;
using Lingran.StreamCore;
using Lingran.StreamCore.Carrier;

namespace Lingran.AntiDetection.Harness;

internal sealed class UdpHarness : IAsyncDisposable
{
    private int _sessionCalls;
    private int _nativeCalls;

    private UdpHarness(StreamCoreUdpServer udp) => Udp = udp;

    public StreamCoreUdpServer Udp { get; }
    public IPEndPoint Endpoint => Udp.LocalEndPoint;
    public int SessionCalls => Volatile.Read(ref _sessionCalls);
    public int NativeCalls => Volatile.Read(ref _nativeCalls);

    public static async Task<UdpHarness> StartAsync(CancellationToken cancellationToken, bool withNativeMatcher = false)
    {
        UdpHarness? harness = null;
        StreamCoreUdpServer? server = null;
        try
        {
            harness = new UdpHarness(null!);
            server = new StreamCoreUdpServer(new StreamCoreUdpServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                MaxSessions = 8,
                MaxPendingSessions = 8,
                MaxPendingPerIp = 8,
                MaxSessionsPerIp = 8,
                PendingHandshakeTimeoutMs = 5000,
                HandshakeOptions = new StreamCoreHandshakeServerOptions
                {
                    MaxRequestsPerIpPerSecond = 1000,
                    PerIpBurst = 1000,
                    MaxPendingHandshakes = 8,
                    PendingHandshakeTimeoutMs = 5000,
                },
                SessionHandler = async (_, _, _, token) =>
                {
                    Interlocked.Increment(ref harness._sessionCalls);
                    try { await Task.Delay(Timeout.InfiniteTimeSpan, token).ConfigureAwait(false); }
                    catch (OperationCanceledException) { }
                },
                NativeDatagramMatcher = withNativeMatcher ? UdpAssociationProtocol.HasDatagramMagic : null,
                NativeDatagramHandler = withNativeMatcher
                    ? (_, _, _, _) => { Interlocked.Increment(ref harness._nativeCalls); return ValueTask.CompletedTask; }
                    : null,
            });
            harness = new UdpHarness(server);
            _ = server.RunAsync(cancellationToken);
            await Task.Yield();
            return harness;
        }
        catch
        {
            if (server is not null) await server.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async ValueTask DisposeAsync() => await Udp.DisposeAsync().ConfigureAwait(false);
}

internal static class UdpProbes
{
    private const byte Hello = 0x30;
    private const byte Retry = 0x31;
    private const byte Accept = 0x32;

    private sealed record DatagramResult(bool GotResponse, int Bytes, long ElapsedMs, string ErrorType);

    private static string OneLine(Exception exception)
    {
        string message = exception.Message.Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);
        if (message.Length > 180) message = message[..180];
        return exception.GetType().Name + ": " + message;
    }

    private static async Task CheckAsync(
        EvidenceRecorder recorder, string id, string carrier, string transport, string category, string gate,
        string title, string expected, IReadOnlyList<string> refs, Func<Task<(bool Passed, string Observed, object? Details, string? Note)>> probe)
    {
        try
        {
            (bool passed, string observed, object? details, string? note) = await probe().ConfigureAwait(false);
            recorder.Gate(id, carrier, transport, category, gate, title, expected, passed, observed, details, refs, note);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            recorder.Unknown(id, carrier, transport, category, gate, title, expected, "probe_exception: " + OneLine(exception), null, refs);
        }
    }

    private static async Task<DatagramResult> ExchangeAsync(IPEndPoint server, byte[] datagram, int timeoutMs = 500)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        socket.Connect(server);
        socket.Send(datagram);
        socket.ReceiveTimeout = timeoutMs;
        byte[] buffer = new byte[2048];
        long start = System.Diagnostics.Stopwatch.GetTimestamp();
        try
        {
            int received = socket.Receive(buffer);
            long elapsed = (long)System.Diagnostics.Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            return new DatagramResult(true, received, elapsed, "none");
        }
        catch (SocketException exception) when (exception.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock)
        {
            long elapsed = (long)System.Diagnostics.Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            return new DatagramResult(false, 0, elapsed, exception.SocketErrorCode.ToString());
        }
    }

    private static byte[] HelloDatagram(byte[] sessionId, byte[] nonce, byte[]? cookie = null, byte? kind = null, byte? version = null)
    {
        int payload = 16 + (cookie?.Length ?? 0);
        byte[] datagram = new byte[40 + payload];
        datagram[0] = (byte)'T';
        datagram[1] = (byte)'S';
        datagram[2] = version ?? StreamCoreWire.Version;
        datagram[3] = kind ?? Hello;
        sessionId.CopyTo(datagram, 4);
        datagram[20] = 0;
        datagram[21] = 0;
        BinaryPrimitives.WriteUInt16LittleEndian(datagram.AsSpan(22, 2), (ushort)payload);
        BinaryPrimitives.WriteUInt32LittleEndian(datagram.AsSpan(24, 4), 1);
        nonce.CopyTo(datagram, 40);
        cookie?.CopyTo(datagram, 56);
        return datagram;
    }

    private static IPEndPoint NewClient() => new(IPAddress.Loopback, 0);

    public static async Task RunAsync(EvidenceRecorder recorder, CancellationToken cancellationToken)
    {
        await using UdpHarness harness = await UdpHarness.StartAsync(cancellationToken, withNativeMatcher: true).ConfigureAwait(false);
        IPEndPoint server = harness.Endpoint;
        var handshakeRefs = new[] { "src/Lingran.StreamCore/HandshakePublicTypes.cs:96-158", "src/Lingran.StreamCore/HandshakePublicTypes.cs:118-125", "src/Lingran.StreamCore.Carrier/StreamCoreUdpDemux.cs:372-435", "docs/en/protocols.md:26" };

        await CheckAsync(recorder, "SEC-UDP-01", "StreamCore", "UDP", "negative-control", "security",
            "Plaintext HTTP bytes and a short non-protocol datagram to the StreamCore UDP port get no response and create no session",
            "Both datagrams time out with zero replies; SessionsAccepted=0",
            ["src/Lingran.StreamCore.Carrier/StreamCoreUdpDemux.cs:372-435", "docs/en/protocols.md:26,52"], async () =>
            {
                byte[] http = System.Text.Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: cover.example\r\n\r\n");
                DatagramResult first = await ExchangeAsync(server, http).ConfigureAwait(false);
                DatagramResult second = await ExchangeAsync(server, [1, 2, 3]).ConfigureAwait(false);
                await Task.Delay(50).ConfigureAwait(false);
                bool passed = !first.GotResponse && !second.GotResponse && harness.Udp.GetStats().SessionsAccepted == 0 && harness.SessionCalls == 0;
                return (passed, "httpResponse=" + first.GotResponse + "; shortResponse=" + second.GotResponse + "; sessionsAccepted=" + harness.Udp.GetStats().SessionsAccepted,
                    new { http = first, shortDatagram = second, stats = harness.Udp.GetStats() }, null);
            });

        await CheckAsync(recorder, "SEC-UDP-02", "StreamCore", "UDP", "negative-control", "security",
            "Bad version or bad handshake kind with a TS header is silently dropped before allocations",
            "No reply; SessionsAccepted=0",
            handshakeRefs, async () =>
            {
                byte[] sessionId = RandomNumberGenerator.GetBytes(16);
                byte[] nonce = RandomNumberGenerator.GetBytes(16);
                DatagramResult badVersion = await ExchangeAsync(server, HelloDatagram(sessionId, nonce, version: 9)).ConfigureAwait(false);
                DatagramResult badKind = await ExchangeAsync(server, HelloDatagram(sessionId, nonce, kind: 0x33)).ConfigureAwait(false);
                await Task.Delay(50).ConfigureAwait(false);
                bool passed = !badVersion.GotResponse && !badKind.GotResponse && harness.Udp.GetStats().SessionsAccepted == 0;
                return (passed, "badVersionResponse=" + badVersion.GotResponse + "; badKindResponse=" + badKind.GotResponse + "; sessionsAccepted=" + harness.Udp.GetStats().SessionsAccepted,
                    new { badVersion, badKind, stats = harness.Udp.GetStats() }, null);
            });

        await CheckAsync(recorder, "SEC-UDP-03", "StreamCore", "UDP", "negative-control", "security",
            "Hello carrying a forged 16-byte cookie is silently dropped",
            "No reply; SessionsAccepted=0; zero session callbacks",
            handshakeRefs, async () =>
            {
                byte[] sessionId = RandomNumberGenerator.GetBytes(16);
                byte[] nonce = RandomNumberGenerator.GetBytes(16);
                DatagramResult forged = await ExchangeAsync(server, HelloDatagram(sessionId, nonce, RandomNumberGenerator.GetBytes(16))).ConfigureAwait(false);
                await Task.Delay(50).ConfigureAwait(false);
                bool passed = !forged.GotResponse && harness.Udp.GetStats().SessionsAccepted == 0 && harness.SessionCalls == 0;
                return (passed, "forgedCookieResponse=" + forged.GotResponse + "; sessionsAccepted=" + harness.Udp.GetStats().SessionsAccepted + "; sessionCallbacks=" + harness.SessionCalls,
                    new { forged, stats = harness.Udp.GetStats(), sessionCallbacks = harness.SessionCalls }, null);
            });

        await CheckAsync(recorder, "OBS-UDP-01", "StreamCore", "UDP", "passive-dpi", "observation",
            "Pre-cookie StreamCore Hello elicits a plaintext 56-byte TS Retry before any TLS bytes",
            "56-byte reply with TS 0x02 magic, kind 0x31, responder direction, 16-byte cookie",
            handshakeRefs, async () =>
            {
                byte[] sessionId = RandomNumberGenerator.GetBytes(16);
                byte[] nonce = RandomNumberGenerator.GetBytes(16);
                byte[] hello = HelloDatagram(sessionId, nonce);
                using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                socket.Connect(server);
                socket.Send(hello);
                socket.ReceiveTimeout = 600;
                byte[] buffer = new byte[512];
                DatagramResult result;
                int received = 0;
                try { received = socket.Receive(buffer); result = new DatagramResult(true, received, 0, "none"); }
                catch (SocketException exception) when (exception.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock)
                { result = new DatagramResult(false, 0, 0, exception.SocketErrorCode.ToString()); }
                byte[] response = buffer.AsSpan(0, received).ToArray();
                bool isRetry = received == 56 && response[0] == (byte)'T' && response[1] == (byte)'S' && response[2] == 2 && response[3] == Retry
                    && response[20] == 1 && BinaryPrimitives.ReadUInt16LittleEndian(response.AsSpan(22, 2)) == 16
                    && response.AsSpan(4, 16).SequenceEqual(sessionId) && !response.AsSpan(40, 16).SequenceEqual(new byte[16]);
                bool passed = result.GotResponse && isRetry;
                return (passed, "replyBytes=" + received + "; plaintextTSRetry=" + isRetry + "; headerHex=" + NetworkProbes.Hex(response.AsSpan(0, Math.Min(24, response.Length))),
                    new { requestBytes = hello.Length, responseBytes = received, first24Hex = response.Length >= 24 ? NetworkProbes.Hex(response.AsSpan(0, 24)) : NetworkProbes.Hex(response), isRetry, cookieHex = response.Length >= 56 ? NetworkProbes.Hex(response.AsSpan(40, 16)) : null },
                    "Passive DPI can match TS 0x02 / kind 0x31 in the first four bytes of a 56-byte UDP datagram; no TLS record precedes this reply.");
            });

        await CheckAsync(recorder, "OBS-UDP-02", "StreamCore", "UDP", "passive-dpi", "observation",
            "Valid-cookie Hello elicits a plaintext 88-byte TS Accept and creates a session before TLS",
            "56-byte Retry then 88-byte Accept (TS 0x02 kind 0x32); SessionsAccepted>=1, session callback fired",
            handshakeRefs, async () =>
            {
                byte[] sessionId = RandomNumberGenerator.GetBytes(16);
                byte[] nonce = RandomNumberGenerator.GetBytes(16);
                using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                socket.Connect(server);
                socket.ReceiveTimeout = 600;
                byte[] buffer = new byte[512];
                socket.Send(HelloDatagram(sessionId, nonce));
                int retryBytes = socket.Receive(buffer);
                byte[] cookie = buffer.AsSpan(40, 16).ToArray();
                socket.Send(HelloDatagram(sessionId, nonce, cookie));
                int acceptBytes = socket.Receive(buffer);
                byte[] accept = buffer.AsSpan(0, acceptBytes).ToArray();
                bool isAccept = acceptBytes == 88 && accept[0] == (byte)'T' && accept[1] == (byte)'S' && accept[2] == 2 && accept[3] == Accept
                    && accept[20] == 1 && BinaryPrimitives.ReadUInt16LittleEndian(accept.AsSpan(22, 2)) == 48
                    && accept.AsSpan(4, 16).SequenceEqual(sessionId) && accept.AsSpan(40, 16).SequenceEqual(nonce)
                    && accept.AsSpan(56, 16).SequenceEqual(cookie);
                await Task.Delay(100).ConfigureAwait(false);
                StreamCoreUdpServerStats stats = harness.Udp.GetStats();
                bool passed = retryBytes == 56 && isAccept && stats.SessionsAccepted >= 1 && harness.SessionCalls >= 1;
                return (passed, "retry=" + retryBytes + "B; accept=" + acceptBytes + "B; plaintextTSAccept=" + isAccept + "; sessionsAccepted=" + stats.SessionsAccepted + "; sessionCallbacks=" + harness.SessionCalls,
                    new { retryBytes, acceptBytes, first24Hex = accept.Length >= 24 ? NetworkProbes.Hex(accept.AsSpan(0, 24)) : null, nonceEcho = accept.Length >= 56 && accept.AsSpan(40, 16).SequenceEqual(nonce), cookieEcho = accept.Length >= 72 && accept.AsSpan(56, 16).SequenceEqual(cookie), stats.SessionsAccepted, stats.HandshakeRetryResponses, stats.HandshakeAcceptResponses, sessionCallbacks = harness.SessionCalls },
                    "DPI observes an extra plaintext admission round trip and the TS 0x02/0x32 magic before any TLS handshake. Later data may be TLS, but the admission layer is not QUIC/HTTP3-shaped.");
            });

        await CheckAsync(recorder, "OBS-UDP-03", "StreamCore", "UDP", "active-probe", "observation",
            "A TLS ClientHello-shaped UDP datagram to the StreamCore port receives no QUIC/HTTP3 or DTLS response",
            "No response (not a QUIC Version Negotiation/Retry or HTTP/3 ServerHello)",
            ["docs/en/protocols.md:62-64", "src/Lingran.StreamCore/HandshakePublicTypes.cs:104-108"], async () =>
            {
                byte[] clientHello = new byte[11 + 512];
                clientHello[0] = 0x16; clientHello[1] = 0x03; clientHello[2] = 0x01;
                clientHello[3] = 0x02; clientHello[4] = 0x00;
                clientHello[5] = 0x01; clientHello[6] = 0x00; clientHello[7] = 0x00; clientHello[8] = 0x00; clientHello[9] = 0xFC;
                clientHello[10] = 0x03;
                RandomNumberGenerator.Fill(clientHello.AsSpan(11));
                DatagramResult result = await ExchangeAsync(server, clientHello, 700).ConfigureAwait(false);
                StreamCoreUdpServerStats stats = harness.Udp.GetStats();
                return (!result.GotResponse, "tlsClientHelloDatagram=" + clientHello.Length + "B; gotResponse=" + result.GotResponse + "; receivedBytes=" + result.Bytes + "; errorType=" + result.ErrorType,
                    new { sentBytes = clientHello.Length, result, stats.ReceiveSocketErrors, stats.RxDatagrams },
                    "StreamCore is TLS-over-UDP with its own plaintext pre-TLS admission, not QUIC/HTTP3: a QUIC endpoint would answer Version Negotiation or drop without magic; here no encrypted QUIC shape exists.");
            });

        await CheckAsync(recorder, "PAR-UDP-01", "StreamCore", "UDP", "cover-parity", "parity",
            "UDP transport appearance matches an encrypted QUIC/HTTP3 or DTLS endpoint for an unauth Chan probe",
            "No plaintext magic bytes or extra admission round trip before cryptographic handshake",
            ["docs/en/protocols.md:26,52,62-64"], async () =>
            {
                byte[] sessionId = RandomNumberGenerator.GetBytes(16);
                byte[] nonce = RandomNumberGenerator.GetBytes(16);
                DatagramResult result = await ExchangeAsync(server, HelloDatagram(sessionId, nonce), 700).ConfigureAwait(false);
                bool passed = false;
                return (passed, "plaintext TS 0x02 Retry/control handshake is observable on the UDP port; no QUIC version negotiation or TLS/DTLS record before it (gotResponse=" + result.GotResponse + ")",
                    new { expected = "encrypted-first handshake", observed = "TS magic + 56-byte plaintext Retry (see OBS-UDP-01/02)", gotResponse = result.GotResponse },
                    "GAP (known, architecture-level): StreamCore native UDP/ICMP datagrams carry plaintext LRUD magic; the StreamCore UDP session begins with plaintext TS handshake before TLS. This test gate is expected to fail until the UDP carrier is wrapped in an indistinguishable transport (e.g. QUIC/HTTP3-style) or moved behind an existing encrypted channel.");
            });

        await CheckAsync(recorder, "PAR-UDP-02", "StreamCore", "UDP", "cover-parity", "parity",
            "Valid-cookie UDP handshake requires no extra plaintext control round trip beyond the encrypted transport",
            "One indistinguishable handshake exchange with no plaintext TS Accept frame",
            ["docs/en/protocols.md:26,52,62-64", "src/Lingran.StreamCore.Carrier/StreamCoreUdpDemux.cs:372-435"], async () =>
            {
                byte[] sessionId = RandomNumberGenerator.GetBytes(16);
                byte[] nonce = RandomNumberGenerator.GetBytes(16);
                using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                socket.Connect(server);
                socket.ReceiveTimeout = 600;
                byte[] buffer = new byte[512];
                socket.Send(HelloDatagram(sessionId, nonce));
                int retryBytes = socket.Receive(buffer);
                byte[] cookie = buffer.AsSpan(40, 16).ToArray();
                socket.Send(HelloDatagram(sessionId, nonce, cookie));
                int acceptBytes = socket.Receive(buffer);
                byte[] accept = buffer.AsSpan(0, acceptBytes).ToArray();
                bool hasPlaintextAccept = acceptBytes >= 4 && accept[0] == (byte)'T' && accept[1] == (byte)'S' && accept[2] == 2 && accept[3] == Accept;
                return (!hasPlaintextAccept, "retry=" + retryBytes + "B; accept=" + acceptBytes + "B; plaintextTSAccept=" + hasPlaintextAccept,
                    new { retryBytes, acceptBytes, acceptFirst8Hex = accept.Length >= 8 ? NetworkProbes.Hex(accept.AsSpan(0, 8)) : null, hasPlaintextAccept },
                    "GAP (known, architecture-level): two plaintext TS control datagrams (Hello -> Retry -> Hello+cookie -> Accept) precede the TLS layer.");
            });

        await CheckAsync(recorder, "SEC-UDP-04", "StreamCore", "UDP", "negative-control", "security",
            "Native LRUD datagram with unknown association reaches the native matcher but produces no reply and no StreamCore session",
            "NativeDatagramMatcher recognizes LRUD magic; no reply (unknown association); SessionsAccepted=0",
            ["src/Lingran.Exit/UdpAssociationProtocol.cs:100-110,379", "src/Lingran.ServerHost/StreamCoreServerHost.cs:357-373"], async () =>
            {
                byte[] lrud = new byte[15 + 1 + 16];
                System.Text.Encoding.ASCII.GetBytes("LRUD").CopyTo(lrud, 0);
                lrud[4] = 1;
                lrud[5] = 1; lrud[12] = 0x7F;
                BinaryPrimitives.WriteUInt16BigEndian(lrud.AsSpan(21, 2), 1);
                lrud[23] = 0x55;
                int nativeBefore = harness.NativeCalls;
                long sessionsBefore = harness.Udp.GetStats().SessionsAccepted;
                DatagramResult result = await ExchangeAsync(server, lrud, 500).ConfigureAwait(false);
                await Task.Delay(100).ConfigureAwait(false);
                int nativeAfter = harness.NativeCalls;
                long sessionsAfter = harness.Udp.GetStats().SessionsAccepted;
                bool recognized = nativeAfter > nativeBefore;
                bool passed = recognized && !result.GotResponse && sessionsAfter == sessionsBefore;
                return (passed, "nativeMatcherCallsDelta=" + (nativeAfter - nativeBefore) + "; reply=" + result.GotResponse + "; sessionsAcceptedDelta=" + (sessionsAfter - sessionsBefore),
                    new { datagramBytes = lrud.Length, nativeMatcherCallsDelta = nativeAfter - nativeBefore, replyBytes = result.Bytes, errorType = result.ErrorType, sessionsAcceptedDelta = sessionsAfter - sessionsBefore },
                    "Harness wires the real UdpAssociationProtocol.HasDatagramMagic matcher to a counting handler; the full exit association service is not started. Plaintext LRUD magic appears before any AEAD check.");
            });
    }
}
