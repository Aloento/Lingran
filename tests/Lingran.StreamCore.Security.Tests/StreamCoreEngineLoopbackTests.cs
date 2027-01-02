using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading.Channels;
using Lingran.Auth;

namespace Lingran.StreamCore.Security.Tests;

/// <summary>
/// Real StreamCore windowed-UDP engine loopback on Windows (or any TLS 1.3-capable test host):
/// CreateClientAsync runs the cookie handshake on a connected UDP socket, while the server demultiplexes the shared
/// socket handshake with StreamCoreHandshakeServer and feeds a per-session IStreamCoreDatagramTransport into
/// CreateServerAsync. These tests are conditional and are NOT run on Windows 10 Schannel or before the engine lands.
/// </summary>
public sealed class StreamCoreEngineLoopbackTests
{
    private const int MaxDatagramBytes = 65536;

    [StreamCoreEngineLoopbackFact]
    public async Task Real_StreamCore_loopback_CreateClientAsync_CreateServerAsync_TLS13_and_admission_end_to_end()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create("loopback.test");
        (BearerTokenService service, _) = TestTokens.CreateService();
        var (token, issued) = await TestTokens.IssueAsync(service, "loopback-device");
        using (issued)
        {
            using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(40));
            using Socket serverSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            serverSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var serverEndPoint = (IPEndPoint)serverSocket.LocalEndPoint!;

            using Socket clientSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            clientSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            clientSocket.Connect(serverEndPoint);
            var clientEndPoint = (IPEndPoint)clientSocket.LocalEndPoint!;

            var clientOptions = new StreamCoreTlsClientOptions
            {
                TargetHost = bundle.Hostname,
                TrustRoots = bundle.Roots(),
                BearerToken = token,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
                AdmissionTimeout = TimeSpan.FromSeconds(15),
            };
            var serverOptions = new StreamCoreTlsServerOptions
            {
                ServerCertificate = bundle.Leaf,
                Authenticator = service,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
                AdmissionTimeout = TimeSpan.FromSeconds(15),
            };
            // Start the client before blocking on the shared server socket so a client-side handshake failure is surfaced
            // immediately instead of appearing as a 40-second server receive timeout.
            Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.CreateClientAsync(clientSocket, clientOptions, lifetime.Token);
            using var handshakeServer = new StreamCoreHandshakeServer();
            byte[] receiveBuffer = new byte[MaxDatagramBytes];
            byte[] responseBuffer = new byte[MaxDatagramBytes];
            StreamCoreSessionContext serverContext = default;
            bool accepted = false;
            while (!accepted)
            {
                var anyRemote = new IPEndPoint(IPAddress.Any, 0);
                Task<SocketReceiveFromResult> receiveTask = serverSocket.ReceiveFromAsync(receiveBuffer, SocketFlags.None, anyRemote, lifetime.Token).AsTask();
                if (await Task.WhenAny(receiveTask, clientTask) == clientTask)
                {
                    await clientTask;
                    throw new InvalidOperationException("The TLS client completed before the cookie handshake was accepted.");
                }
                SocketReceiveFromResult received = await receiveTask;
                var remoteEndPoint = (IPEndPoint)received.RemoteEndPoint;
                ReadOnlySpan<byte> datagram = receiveBuffer.AsSpan(0, received.ReceivedBytes);
                StreamCorePacketInfo? helloInfo = StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo parsedHello) ? parsedHello : null;
                StreamCoreHandshakeDecision decision = handshakeServer.ProcessDatagram(datagram, remoteEndPoint, Environment.TickCount64, responseBuffer);
                if (decision.ResponseLength > 0)
                {
                    await serverSocket.SendToAsync(responseBuffer.AsMemory(0, decision.ResponseLength), SocketFlags.None, remoteEndPoint, lifetime.Token);
                }
                if (decision.Action != StreamCoreHandshakeAction.SendAccept)
                    continue;

                if (decision.AcceptedContext is StreamCoreSessionContext directContext)
                {
                    serverContext = directContext;
                }
                else if (helloInfo is StreamCorePacketInfo info
                    && handshakeServer.TryTakePending(info.SessionId, out StreamCoreSessionContext pendingContext))
                {
                    serverContext = pendingContext;
                }
                else
                {
                    throw new InvalidOperationException("The handshake server accepted a session without exposing its context.");
                }
                accepted = true;
            }
            Assert.Equal(StreamCoreRole.Responder, serverContext.LocalRole);
            Assert.False(serverContext.SessionId.IsZero);

            await using var transport = new LoopbackSessionTransport(serverSocket, clientEndPoint, serverContext.SessionId);
            Task pump = PumpSharedSocketAsync(serverSocket, transport, serverContext.SessionId, lifetime.Token);
            try
            {
                Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.CreateServerAsync(transport, serverContext, serverOptions, lifetime.Token);
                StreamCoreTlsSession client = await clientTask.WaitAsync(lifetime.Token);
                StreamCoreTlsSession server;
                try
                {
                    server = await serverTask.WaitAsync(lifetime.Token);
                }
                catch
                {
                    await client.DisposeAsync();
                    throw;
                }

                try
                {
                    Assert.Equal(SslProtocols.Tls13, client.SslProtocol);
                    Assert.Equal(SslProtocols.Tls13, server.SslProtocol);
                    Assert.Equal(StreamCoreTlsProtocol.Alpn, client.NegotiatedApplicationProtocol);
                    Assert.Equal(StreamCoreTlsProtocol.Alpn, server.NegotiatedApplicationProtocol);
                    BearerTokenIdentity? identity = server.Identity;
                    Assert.NotNull(identity);
                    Assert.Equal(issued.TokenId, identity.TokenId);
                    Assert.Equal(issued.DeviceId, identity.DeviceId);

                    byte[] clientPayload = new byte[64 * 1024 + 17];
                    byte[] serverPayload = new byte[48 * 1024 + 9];
                    for (int index = 0; index < clientPayload.Length; index++)
                        clientPayload[index] = (byte)(index * 37 + 11);
                    for (int index = 0; index < serverPayload.Length; index++)
                        serverPayload[index] = (byte)(index * 53 + 7);

                    Task clientWriter = WriteChunksAsync(client, clientPayload, 4096, lifetime.Token);
                    Task<byte[]> serverReader = ReadExactAsync(server, clientPayload.Length, lifetime.Token);
                    Task serverWriter = WriteChunksAsync(server, serverPayload, 3077, lifetime.Token);
                    Task<byte[]> clientReader = ReadExactAsync(client, serverPayload.Length, lifetime.Token);
                    await Task.WhenAll(clientWriter, serverReader, serverWriter, clientReader).WaitAsync(lifetime.Token);
                    Assert.Equal(clientPayload, await serverReader);
                    Assert.Equal(serverPayload, await clientReader);

                    await client.CompleteWritingAsync(lifetime.Token);
                    byte[] probe = new byte[1];
                    Assert.Equal(0, await server.ReadAsync(probe, lifetime.Token));
                    await server.WriteAsync(new byte[] { 0x5A }, lifetime.Token);
                    Assert.Equal((byte)0x5A, await ReadByteAsync(client, lifetime.Token));
                    await server.CompleteWritingAsync(lifetime.Token);
                    Assert.Equal(0, await client.ReadAsync(probe, lifetime.Token));
                }
                finally
                {
                    await client.DisposeAsync();
                    await server.DisposeAsync();
                }
            }
            finally
            {
                lifetime.Cancel();
                try { await pump; } catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException or SocketException) { }
            }
        }
    }

    private static async Task PumpSharedSocketAsync(Socket sharedSocket, LoopbackSessionTransport transport, StreamCoreSessionId sessionId, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[MaxDatagramBytes];
        var anyRemote = new IPEndPoint(IPAddress.Any, 0);
        while (!cancellationToken.IsCancellationRequested)
        {
            SocketReceiveFromResult received = await sharedSocket.ReceiveFromAsync(buffer, SocketFlags.None, anyRemote, cancellationToken);
            ReadOnlySpan<byte> datagram = buffer.AsSpan(0, received.ReceivedBytes);
            bool compact = datagram.Length >= 3 && datagram[2] == StreamCoreWire.Version3;
            StreamCorePacketInfo info;
            if (compact ? !StreamCoreWire.TryParsePacketInfoV3(datagram, out info) : !StreamCoreWire.TryParsePacketInfo(datagram, out info))
                continue;
            if (compact)
            {
                // Compact v3 frames carry the derived 8-byte tag instead of the full session id and have no
                // direction byte; this pump only relays client->server frames to the server's transport.
                if (info.SessionTag != StreamCoreWire.DeriveSessionTag(sessionId))
                    continue;
            }
            else if (info.SessionId != sessionId || info.Direction != StreamCoreRole.Initiator)
            {
                continue;
            }
            await transport.EnqueueAsync(datagram.ToArray(), cancellationToken);
        }
    }

    private static async Task WriteChunksAsync(StreamCoreTlsSession session, byte[] payload, int chunkSize, CancellationToken cancellationToken)
    {
        for (int offset = 0; offset < payload.Length; offset += chunkSize)
        {
            int length = Math.Min(chunkSize, payload.Length - offset);
            await session.WriteAsync(payload.AsMemory(offset, length), cancellationToken);
        }
    }

    private static async Task<byte[]> ReadExactAsync(StreamCoreTlsSession session, int length, CancellationToken cancellationToken)
    {
        byte[] result = new byte[length];
        int read = 0;
        while (read < length)
        {
            int count = await session.ReadAsync(result.AsMemory(read), cancellationToken);
            Assert.True(count > 0, $"Unexpected EOF after {read} of {length} bytes.");
            read += count;
        }
        return result;
    }

    private static async Task<byte> ReadByteAsync(StreamCoreTlsSession session, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[1];
        while (true)
        {
            int count = await session.ReadAsync(buffer, cancellationToken);
            Assert.True(count > 0, "Unexpected EOF while waiting for one byte.");
            if (count == 1)
                return buffer[0];
        }
    }

    /// <summary>Per-session demultiplexed transport for the shared UDP socket (bounded inbound queue, SendTo via shared socket).</summary>
    private sealed class LoopbackSessionTransport : IStreamCoreDatagramTransport
    {
        private readonly Socket _sharedSocket;
        private readonly IPEndPoint _clientEndPoint;
        private readonly Channel<byte[]> _inbound = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(512)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
        private int _disposed;

        public LoopbackSessionTransport(Socket sharedSocket, IPEndPoint clientEndPoint, StreamCoreSessionId sessionId)
        {
            _sharedSocket = sharedSocket;
            _clientEndPoint = clientEndPoint;
            SessionId = sessionId;
        }

        public StreamCoreSessionId SessionId { get; }

        public ValueTask EnqueueAsync(byte[] datagram, CancellationToken cancellationToken)
            => _inbound.Writer.WriteAsync(datagram, cancellationToken);

        public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            try
            {
                byte[] datagram = await _inbound.Reader.ReadAsync(cancellationToken);
                if (datagram.Length > buffer.Length)
                    throw new InvalidOperationException($"Demultiplexed datagram length {datagram.Length} exceeds receive buffer {buffer.Length}.");
                datagram.AsSpan().CopyTo(buffer.Span);
                return datagram.Length;
            }
            catch (ChannelClosedException)
            {
                return 0;
            }
        }

        public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            await _sharedSocket.SendToAsync(datagram, SocketFlags.None, _clientEndPoint, cancellationToken);
        }

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                _inbound.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }
}