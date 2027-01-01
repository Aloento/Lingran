using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using Lingran.FastTcp;

namespace Lingran.FastTcp.Experiment;

internal sealed class LoopbackExperimentOptions
{
    public int Port { get; init; }
    public double LossPercent { get; init; }
    public int DelayMs { get; init; }
    public int JitterMs { get; init; }
    public FastTcpCongestionControl CongestionControl { get; init; } = FastTcpCongestionControl.Cubic;
    public int Seed { get; init; } = 1;
    public string? CertificateDirectory { get; init; }
}

internal sealed record LoopbackExperimentCounters
{
    public long ConnectionsAccepted { get; init; }
    public long RequestsServed { get; init; }
    public long TlsHandshakeFailures { get; init; }
    public long ServerPacketsSent { get; init; }
    public long ServerPacketsReceived { get; init; }
    public long LinkDropped { get; init; }
    public long BytesDownloaded { get; init; }
    public long Retransmissions { get; init; }
    public long FastRetransmits { get; init; }
    public long TimeoutRetransmissions { get; init; }
    public long WindowUpdates { get; init; }
    public string LastTlsProtocol { get; init; } = "";
}

internal sealed class LoopbackTlsServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptTask;
    private readonly List<Task> _connections = [];
    private readonly object _connectionsGate = new();
    private readonly LoopbackExperimentOptions _options;
    private readonly X509Certificate2 _certificate;
    private readonly string _caCertificatePath;
    private long _nextConnectionId;
    private long _connectionsAccepted;
    private long _requestsServed;
    private long _tlsHandshakeFailures;
    private long _serverPacketsSent;
    private long _serverPacketsReceived;
    private long _bytesDownloaded;
    private long _retransmissions;
    private long _fastRetransmits;
    private long _timeoutRetransmissions;
    private long _windowUpdates;
    private long _linkDropped;
    private volatile string _lastTlsProtocol = "";

    private LoopbackTlsServer(LoopbackExperimentOptions options, string caPath, X509Certificate2 certificate)
    {
        _options = options;
        _caCertificatePath = caPath;
        _certificate = certificate;
        _listener = new TcpListener(IPAddress.Loopback, options.Port);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptTask = Task.Run(AcceptLoopAsync);
    }

    public int Port { get; }
    public string CaCertificatePath => _caCertificatePath;
    public string CaCertificatePem => File.ReadAllText(_caCertificatePath);

    public static LoopbackTlsServer Start(LoopbackExperimentOptions options)
    {
        string directory = options.CertificateDirectory ?? Path.Combine(Path.GetTempPath(), "lingran-fasttcp-loopback-" + Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Directory.CreateDirectory(directory);
        string caPath = Path.Combine(directory, "fasttcp-experimental-ca.pem");
        (X509Certificate2 leaf, X509Certificate2 root) = CreateCertificates();
        File.WriteAllText(caPath, root.ExportCertificatePem());
        return new LoopbackTlsServer(options, caPath, leaf);
    }

    private static (X509Certificate2 Leaf, X509Certificate2 Root) CreateCertificates()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using RSA rootKey = RSA.Create(2048);
        CertificateRequest rootRequest = new("CN=Lingran FastTcp Experimental Root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(7));

        using RSA leafKey = RSA.Create(2048);
        CertificateRequest leafRequest = new("CN=localhost", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        SubjectAlternativeNameBuilder san = new();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        leafRequest.CertificateExtensions.Add(san.Build());
        leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
        byte[] serial = new byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        using X509Certificate2 issued = leafRequest.Create(root, now.AddHours(-1), now.AddDays(2), serial);
        using X509Certificate2 ephemeralLeaf = issued.CopyWithPrivateKey(leafKey);
        byte[] pfx = ephemeralLeaf.Export(X509ContentType.Pfx, "fasttcp-experimental");
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(
            pfx,
            "fasttcp-experimental",
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet);
        return (leaf, X509Certificate2Loader(root.Export(X509ContentType.Cert)));
    }

    private static X509Certificate2 X509Certificate2Loader(byte[] raw) => X509CertificateLoader.LoadCertificate(raw);

    internal static void DebugLog(string message)
    {
        if (Environment.GetEnvironmentVariable("FASTTCP_DEBUG") == "1")
        {
            Console.Error.WriteLine("[debug] " + message);
        }
    }

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
            }
            catch (Exception) when (_cts.IsCancellationRequested)
            {
                break;
            }
            catch (SocketException)
            {
                continue;
            }

            long id = Interlocked.Increment(ref _nextConnectionId);
            Task task = Task.Run(() => HandleConnectionAsync(client, id));
            lock (_connectionsGate)
            {
                _connections.Add(task);
            }
        }
    }

    private async Task HandleConnectionAsync(TcpClient osClient, long connectionId)
    {
        Interlocked.Increment(ref _connectionsAccepted);
        using CancellationTokenSource connectionCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        LoopbackConnection connection = new(
            this,
            _options,
            _certificate,
            osClient,
            connectionId,
            connectionCts.Token);
        try
        {
            await connection.RunAsync().ConfigureAwait(false);
        }
        catch (Exception) when (connectionCts.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            DebugLog("connection failed: " + exception.GetType().Name + ": " + exception.Message);
        }
        finally
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            osClient.Dispose();
        }
    }

    internal void RecordRequest(long bytes, string protocol)
    {
        Interlocked.Increment(ref _requestsServed);
        Interlocked.Add(ref _bytesDownloaded, bytes);
        _lastTlsProtocol = protocol;
    }

    internal void RecordTlsHandshakeFailure() => Interlocked.Increment(ref _tlsHandshakeFailures);
    internal void RecordServerPacketSent() => Interlocked.Increment(ref _serverPacketsSent);
    internal void RecordServerPacketReceived() => Interlocked.Increment(ref _serverPacketsReceived);
    internal void RecordLinkDrop() => Interlocked.Increment(ref _linkDropped);

    internal void RecordEngineStatistics(FastTcpStatistics statistics)
    {
        DebugLog($"engine stats: sent={statistics.SegmentsSent} received={statistics.PacketsReceived} retrans={statistics.Retransmissions} fast={statistics.FastRetransmits} timeout={statistics.TimeoutRetransmissions} ooo={statistics.OutOfOrderSegments} dupAcks={statistics.DuplicateAcks} errors={statistics.SendCallbackErrors}");
        Interlocked.Add(ref _retransmissions, statistics.Retransmissions);
        Interlocked.Add(ref _fastRetransmits, statistics.FastRetransmits);
        Interlocked.Add(ref _timeoutRetransmissions, statistics.TimeoutRetransmissions);
        Interlocked.Add(ref _windowUpdates, statistics.WindowUpdates);
    }

    public LoopbackExperimentCounters GetCounters() => new()
    {
        ConnectionsAccepted = Interlocked.Read(ref _connectionsAccepted),
        RequestsServed = Interlocked.Read(ref _requestsServed),
        TlsHandshakeFailures = Interlocked.Read(ref _tlsHandshakeFailures),
        ServerPacketsSent = Interlocked.Read(ref _serverPacketsSent),
        ServerPacketsReceived = Interlocked.Read(ref _serverPacketsReceived),
        LinkDropped = Interlocked.Read(ref _linkDropped),
        BytesDownloaded = Interlocked.Read(ref _bytesDownloaded),
        Retransmissions = Interlocked.Read(ref _retransmissions),
        FastRetransmits = Interlocked.Read(ref _fastRetransmits),
        TimeoutRetransmissions = Interlocked.Read(ref _timeoutRetransmissions),
        WindowUpdates = Interlocked.Read(ref _windowUpdates),
        LastTlsProtocol = _lastTlsProtocol,
    };

    internal async Task WaitForIdleAsync(TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (true)
        {
            Task[] pending;
            lock (_connectionsGate)
            {
                pending = [.. _connections.Where(task => !task.IsCompleted)];
            }

            if (pending.Length == 0)
            {
                return;
            }

            TimeSpan remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                DebugLog("idle wait timed out with " + pending.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + " connection(s) still running");
                return;
            }

            try
            {
                await Task.WhenAll(pending).WaitAsync(remaining).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                DebugLog("idle wait timed out with " + pending.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + " connection(s) still running");
                return;
            }
            catch (Exception)
            {
                // Finished faulted tasks will be filtered out on the next pass.
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _listener.Stop();
        try
        {
            await _acceptTask.ConfigureAwait(false);
        }
        catch (Exception)
        {
        }

        Task[] tasks;
        lock (_connectionsGate)
        {
            tasks = [.. _connections];
        }

        try
        {
            await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }

        _certificate.Dispose();
        _cts.Dispose();
    }
}

internal sealed class LoopbackConnection : IAsyncDisposable
{
    private readonly LoopbackTlsServer _server;
    private readonly LoopbackExperimentOptions _options;
    private readonly X509Certificate2 _certificate;
    private readonly TcpClient _osClient;
    private readonly NetworkStream _osStream;
    private readonly CancellationToken _cancellationToken;
    private readonly long _connectionId;
    private readonly FastTcpStack _stack;
    private readonly FastTcpListener _listener;
    private readonly LoopbackLink _link;
    private readonly ShimPeer _peer;
    private readonly Task _acceptTask;
    private readonly int _clientPort;
    private int _disposed;

    private static void DebugLog(string message) => LoopbackTlsServer.DebugLog(message);

    public LoopbackConnection(LoopbackTlsServer server, LoopbackExperimentOptions options, X509Certificate2 certificate, TcpClient osClient, long connectionId, CancellationToken cancellationToken)
    {
        _server = server;
        _options = options;
        _certificate = certificate;
        _osClient = osClient;
        _osClient.NoDelay = true;
        _osStream = osClient.GetStream();
        _cancellationToken = cancellationToken;
        _connectionId = connectionId;
        _clientPort = 40000 + (int)(connectionId % 20000);
        FastTcpOptions tcpOptions = new()
        {
            EnableTimers = true,
            CongestionControl = options.CongestionControl,
            InitialRtoMs = 300,
            MinRtoMs = 100,
            MaxRtoMs = 5000,
            MaxRetransmissions = 16,
        };
        _stack = new FastTcpStack(tcpOptions, () => 5000, () => Environment.TickCount64);
        _listener = _stack.ListenAny();
        _peer = new ShimPeer(_clientPort, _options.Seed, _cancellationToken);
        _link = new LoopbackLink(
            options.LossPercent,
            options.DelayMs,
            options.JitterMs,
            _cancellationToken,
            enqueueServerToPeer: _peer.ReceiveServerPacketAsync,
            enqueuePeerToServer: raw =>
            {
                _server.RecordServerPacketReceived();
                _stack.ProcessIncoming(raw);
                return Task.CompletedTask;
            },
            onDrop: _server.RecordLinkDrop);
        _stack.OnPacketSend = raw =>
        {
            _server.RecordServerPacketSent();
            _link.SendServerPacket(raw.ToArray());
        };
        _peer.AttachLink(_link);
        _acceptTask = Task.Run(HandleAcceptedClientAsync);
    }

    public async Task RunAsync()
    {
        _link.Start();
        Task peerTask = _peer.RunAsync(_osStream, _cancellationToken);
        Task acceptTask = _acceptTask;
        Task firstCompleted = await Task.WhenAny(peerTask, acceptTask, Task.Delay(Timeout.Infinite, _cancellationToken)).ConfigureAwait(false);
        if (firstCompleted == acceptTask)
        {
            await acceptTask.ConfigureAwait(false);
        }

        try
        {
            await peerTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (IOException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private async Task HandleAcceptedClientAsync()
    {
        FastTcpClient client;
        try
        {
            client = await _listener.AcceptAsync(_cancellationToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            return;
        }

        await using (client)
        {
            try
            {
                await ServeHttpAsync(client).ConfigureAwait(false);
            }
            catch (AuthenticationException exception)
            {
                _server.RecordTlsHandshakeFailure();
                DebugLog("TLS authentication failed: " + exception.GetType().Name + ": " + exception.Message + " inner=" + exception.InnerException?.Message);
            }
            catch (IOException exception)
            {
                _server.RecordTlsHandshakeFailure();
                DebugLog("TLS/HTTP IO failed: " + exception.GetType().Name + ": " + exception.Message + " inner=" + exception.InnerException?.Message);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception exception)
            {
                DebugLog("handler failed: " + exception);
            }
        }
    }

    private async Task ServeHttpAsync(FastTcpClient client)
    {
        await using SslStream ssl = new(client.Stream, leaveInnerStreamOpen: true);
        SslServerAuthenticationOptions authOptions = new()
        {
            ServerCertificate = _certificate,
            ClientCertificateRequired = false,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            ApplicationProtocols = [SslApplicationProtocol.Http11],
        };
        await ssl.AuthenticateAsServerAsync(authOptions, _cancellationToken).ConfigureAwait(false);
        string protocol = ssl.SslProtocol.ToString();

        byte[] headerBuffer = new byte[16384];
        int headerLength = 0;
        while (headerLength < headerBuffer.Length)
        {
            int read = await ssl.ReadAsync(headerBuffer.AsMemory(headerLength, headerBuffer.Length - headerLength), _cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return;
            }

            headerLength += read;
            if (headerBuffer.AsSpan(0, headerLength).IndexOf("\r\n\r\n"u8) >= 0)
            {
                break;
            }
        }

        string header = Encoding.ASCII.GetString(headerBuffer, 0, headerLength);
        string requestLine = header.Split("\r\n", 2)[0];
        string[] parts = requestLine.Split(' ');
        if (parts.Length < 3)
        {
            return;
        }

        string method = parts[0];
        string path = parts[1];
        if (path.StartsWith("/bytes/", StringComparison.Ordinal)
            && int.TryParse(path.AsSpan(7), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int count)
            && count is >= 0 and <= 8 * 1024 * 1024)
        {
            byte[] body = new byte[count];
            for (int index = 0; index < body.Length; index++)
            {
                body[index] = (byte)('A' + (index % 26));
            }

            await WriteResponseAsync(ssl, method == "HEAD" ? 0 : body.Length, body, "text/plain; charset=us-ascii", protocol, _cancellationToken).ConfigureAwait(false);
            _server.RecordRequest(body.Length, protocol);
            return;
        }

        if (path is "/" or "/health")
        {
            byte[] body = path == "/health" ? "ok\n"u8.ToArray() : "fasttcp-loopback-ok\n"u8.ToArray();
            await WriteResponseAsync(ssl, method == "HEAD" ? 0 : body.Length, body, "text/plain; charset=utf-8", protocol, _cancellationToken).ConfigureAwait(false);
            _server.RecordRequest(body.Length, protocol);
            return;
        }

        byte[] notFound = "not found\n"u8.ToArray();
        await WriteResponseAsync(ssl, method == "HEAD" ? 0 : notFound.Length, notFound, "text/plain; charset=utf-8", protocol, _cancellationToken, status: "404 Not Found").ConfigureAwait(false);
        _server.RecordRequest(notFound.Length, protocol);
    }

    private static async Task WriteResponseAsync(SslStream ssl, int contentLength, byte[] body, string contentType, string protocol, CancellationToken cancellationToken, string status = "200 OK")
    {
        string responseHeader = "HTTP/1.1 " + status + "\r\n"
            + "Content-Type: " + contentType + "\r\n"
            + "Content-Length: " + contentLength.ToString(System.Globalization.CultureInfo.InvariantCulture) + "\r\n"
            + "Connection: close\r\n"
            + "X-Experimental-Transport: FastTcpLoopbackShim\r\n"
            + "X-Tls-Protocol: " + protocol + "\r\n"
            + "\r\n";
        await ssl.WriteAsync(Encoding.ASCII.GetBytes(responseHeader), cancellationToken).ConfigureAwait(false);
        for (int offset = 0; offset < contentLength; offset += 16384)
        {
            int count = Math.Min(16384, contentLength - offset);
            await ssl.WriteAsync(body.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);
        }

        await ssl.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _server.RecordEngineStatistics(_stack.GetStatistics());
        await _link.DisposeAsync().ConfigureAwait(false);
        _stack.Dispose();
        _listener.Dispose();
        try
        {
            await _acceptTask.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
    }
}

internal sealed class LoopbackLink : IAsyncDisposable
{
    private readonly Channel<(long DeliverAtMs, byte[] Packet)> _toPeer = Channel.CreateUnbounded<(long, byte[])>();
    private readonly Channel<(long DeliverAtMs, byte[] Packet)> _toServer = Channel.CreateUnbounded<(long, byte[])>();
    private readonly Func<byte[], Task> _enqueueServerToPeer;
    private readonly Func<byte[], Task> _enqueuePeerToServer;
    private readonly Action _onDrop;
    private readonly CancellationTokenSource _cts = new();
    private readonly CancellationToken _outerToken;
    private readonly double _lossProbability;
    private readonly int _delayMs;
    private readonly int _jitterMs;
    private readonly Random _random;
    private readonly object _randomGate = new();
    private Task? _pumpTask;

    public LoopbackLink(double lossPercent, int delayMs, int jitterMs, CancellationToken outerToken, Func<byte[], Task> enqueueServerToPeer, Func<byte[], Task> enqueuePeerToServer, Action onDrop)
    {
        _enqueueServerToPeer = enqueueServerToPeer;
        _enqueuePeerToServer = enqueuePeerToServer;
        _onDrop = onDrop;
        _outerToken = outerToken;
        _lossProbability = Math.Clamp(lossPercent, 0, 100) / 100.0;
        _delayMs = Math.Max(0, delayMs);
        _jitterMs = Math.Max(0, jitterMs);
        _random = new Random(1337);
    }

    public void Start()
    {
        _pumpTask = Task.WhenAll(
            Task.Run(() => PumpAsync(_toPeer, _enqueueServerToPeer)),
            Task.Run(() => PumpAsync(_toServer, _enqueuePeerToServer)));
    }

    public void SendServerPacket(byte[] raw) => Enqueue(_toPeer, raw);
    public void SendPeerPacket(byte[] raw) => Enqueue(_toServer, raw);

    private void Enqueue(Channel<(long DeliverAtMs, byte[] Packet)> channel, byte[] raw)
    {
        bool drop;
        lock (_randomGate)
        {
            drop = _random.NextDouble() < _lossProbability;
        }

        if (drop)
        {
            _onDrop();
            return;
        }

        int jitter = 0;
        if (_jitterMs > 0)
        {
            lock (_randomGate)
            {
                jitter = _random.Next(0, _jitterMs + 1);
            }
        }

        long deliverAt = Environment.TickCount64 + _delayMs + jitter;
        channel.Writer.TryWrite((deliverAt, raw));
    }

    private async Task PumpAsync(Channel<(long DeliverAtMs, byte[] Packet)> channel, Func<byte[], Task> sink)
    {
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token, _outerToken);
        try
        {
            await foreach ((long DeliverAtMs, byte[] Packet) item in channel.Reader.ReadAllAsync(linked.Token).ConfigureAwait(false))
            {
                long wait = item.DeliverAtMs - Environment.TickCount64;
                if (wait > 0)
                {
                    await Task.Delay((int)Math.Min(wait, int.MaxValue), linked.Token).ConfigureAwait(false);
                }

                await sink(item.Packet).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _toPeer.Writer.TryComplete();
        _toServer.Writer.TryComplete();
        if (_pumpTask is not null)
        {
            try
            {
                await _pumpTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }

        _cts.Dispose();
    }
}

internal sealed class ShimPeer
{
    private sealed class PeerSegment
    {
        public uint Seq;
        public byte[] Data = [];
        public bool Fin;
        public long LastSentMs;
        public long RetryAtMs;
        public int Sends;
    }

    private readonly int _clientPort;
    private readonly CancellationToken _cancellationToken;
    private readonly uint _clientIsn;
    private readonly uint _mss = 1460;
    private readonly ushort _peerWindowField = 32768; // 4 MiB >> window-scale 7
    private readonly object _gate = new();
    private readonly List<PeerSegment> _sent = [];
    private readonly SortedDictionary<uint, byte[]> _outOfOrder = [];
    private readonly TaskCompletionSource<bool> _handshake = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private LoopbackLink? _link;
    private NetworkStream? _osStream;
    private uint _seq;
    private uint _sendUna;
    private uint _ack;
    private uint _serverIss;
    private uint _serverWindowScale = 5;
    private uint _peerWindowBytes = 4 << 20;
    private long _unackedBytes;
    private TaskCompletionSource _windowSignal = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _established;
    private bool _localFinSent;
    private bool _serverFinReceived;
    private bool _serverFinDelivered;
    private uint _serverFinSeq;
    private Exception? _error;

    public ShimPeer(int clientPort, int seed, CancellationToken cancellationToken)
    {
        _clientPort = clientPort;
        _cancellationToken = cancellationToken;
        _clientIsn = unchecked((uint)(1000 + (seed * 131)));
        _seq = _clientIsn;
    }

    public void AttachLink(LoopbackLink link) => _link = link;

    private static int SeqDiff(uint a, uint b) => unchecked((int)(a - b));

    private byte[] BuildPacket(FastTcpFlags flags, uint seq, uint ack, ReadOnlySpan<byte> payload = default, ReadOnlySpan<byte> options = default, ushort window = 0)
        => FastTcpPacketWriter.Build(
            IPAddress.Parse("10.0.0.2"),
            _clientPort,
            IPAddress.Parse("203.0.113.10"),
            443,
            seq,
            ack,
            flags,
            window,
            payload,
            options);

    private void Send(FastTcpFlags flags, uint seq, uint ack, ReadOnlySpan<byte> payload = default, ReadOnlySpan<byte> options = default, ushort? window = null)
        => _link!.SendPeerPacket(BuildPacket(flags, seq, ack, payload, options, window ?? _peerWindowField));

    public async Task RunAsync(NetworkStream osStream, CancellationToken cancellationToken)
    {
        _osStream = osStream;
        byte[] synOptions = FastTcpPacketWriter.BuildSynOptions((int)_mss, 7, true);
        Send(FastTcpFlags.Syn, _clientIsn, 0, default, synOptions, 65535);
        for (int attempt = 0; ; attempt++)
        {
            Task completed = await Task.WhenAny(_handshake.Task, Task.Delay(400, cancellationToken)).ConfigureAwait(false);
            if (completed == _handshake.Task)
            {
                break;
            }

            if (attempt >= 25)
            {
                throw new TimeoutException("FastTcp loopback handshake timed out.");
            }

            Send(FastTcpFlags.Syn, _clientIsn, 0, default, synOptions, 65535);
        }

        await _handshake.Task.ConfigureAwait(false);
        lock (_gate)
        {
            _seq = unchecked(_clientIsn + 1);
            _sendUna = _seq;
            _established = true;
        }

        Send(FastTcpFlags.Ack, _seq, _ack);

        Task readerTask = Task.Run(ReadOsAndSendAsync);
        using CancellationTokenSource retransmitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task retransmitTask = Task.Run(() => RetransmitLoopAsync(retransmitCts.Token));
        try
        {
            while (true)
            {
                Task[] waiters = [readerTask, retransmitTask, Task.Delay(Timeout.Infinite, cancellationToken)];
                Task completed = await Task.WhenAny(waiters).ConfigureAwait(false);
                if (completed == readerTask)
                {
                    await readerTask.ConfigureAwait(false);
                    LoopbackTlsServer.DebugLog($"peer {_clientPort}: OS reader finished");
                    break;
                }

                if (completed == retransmitTask)
                {
                    await retransmitTask.ConfigureAwait(false);
                    break;
                }

                cancellationToken.ThrowIfCancellationRequested();
            }

            lock (_gate)
            {
                if (_error is not null)
                {
                    throw new IOException(_error.Message, _error);
                }
            }

            // Keep serving server ACKs and data until both directions have closed, bounded by cancellation.
            await WaitForBothClosedAsync(cancellationToken).ConfigureAwait(false);
            LoopbackTlsServer.DebugLog($"peer {_clientPort}: both directions closed");
            retransmitCts.Cancel();
            try
            {
                await retransmitTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
        finally
        {
            try
            {
                await Task.WhenAny(Task.WhenAll(readerTask, retransmitTask), Task.Delay(1000, CancellationToken.None)).ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
    }

    private async Task WaitForBothClosedAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            lock (_gate)
            {
                if (_serverFinDelivered && _localFinSent && SeqDiff(_sendUna, _seq) >= 0)
                {
                    return;
                }
            }

            await Task.Delay(20, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task ReadOsAndSendAsync()
    {
        byte[] buffer = new byte[16384];
        try
        {
            while (!_cancellationToken.IsCancellationRequested)
            {
                int read = await _osStream!.ReadAsync(buffer, _cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                for (int offset = 0; offset < read; offset += (int)_mss)
                {
                    int count = Math.Min((int)_mss, read - offset);
                    byte[] chunk = buffer.AsSpan(offset, count).ToArray();
                    await SendDataAsync(chunk).ConfigureAwait(false);
                }
            }

            await SendFinAsync().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (IOException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private async Task WaitForSendWindowAsync(int length)
    {
        while (true)
        {
            Task waitTask;
            lock (_gate)
            {
                if (_error is not null)
                {
                    throw new IOException(_error.Message, _error);
                }

                long outstanding = unchecked((int)(_seq - _sendUna));
                long allowed = Math.Min(_peerWindowBytes, 4L << 20);
                if (_localFinSent || outstanding + length <= allowed)
                {
                    return;
                }

                waitTask = _windowSignal.Task;
            }

            await waitTask.WaitAsync(_cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task SendDataAsync(byte[] data)
    {
        await WaitForSendWindowAsync(data.Length).ConfigureAwait(false);
        PeerSegment segment = new();
        uint seq;
        lock (_gate)
        {
            seq = _seq;
            _seq = unchecked(_seq + (uint)data.Length);
            segment.Seq = seq;
            segment.Data = data;
            segment.LastSentMs = Environment.TickCount64;
            segment.RetryAtMs = segment.LastSentMs + 260;
            segment.Sends = 1;
            _sent.Add(segment);
            _unackedBytes += data.Length;
        }

        Send(FastTcpFlags.Ack | FastTcpFlags.Psh, seq, _ack, data);
    }

    private async Task SendFinAsync()
    {
        await WaitForSendWindowAsync(0).ConfigureAwait(false);
        PeerSegment segment = new();
        lock (_gate)
        {
            if (_localFinSent)
            {
                return;
            }

            _localFinSent = true;
            uint seq = _seq;
            _seq = unchecked(_seq + 1);
            segment.Seq = seq;
            segment.Fin = true;
            segment.LastSentMs = Environment.TickCount64;
            segment.RetryAtMs = segment.LastSentMs + 260;
            segment.Sends = 1;
            _sent.Add(segment);
        }

        Send(FastTcpFlags.Ack | FastTcpFlags.Fin, segment.Seq, _ack);
    }

    private void SignalWindowLocked()
    {
        TaskCompletionSource signal = _windowSignal;
        _windowSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        signal.TrySetResult();
    }

    private async Task RetransmitLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            await Task.Delay(40, token).ConfigureAwait(false);
            List<byte[]> resend = [];
            lock (_gate)
            {
                long now = Environment.TickCount64;
                foreach (PeerSegment segment in _sent)
                {
                    if (now >= segment.RetryAtMs)
                    {
                        if (segment.Sends > 32)
                        {
                            _error = new IOException("peer retransmission limit");
                            SignalWindowLocked();
                            return;
                        }

                        segment.Sends++;
                        segment.LastSentMs = now;
                        long backoff = Math.Min(250L << Math.Min(segment.Sends - 1, 4), 3000);
                        segment.RetryAtMs = now + backoff;
                        resend.Add(BuildPacket(
                            FastTcpFlags.Ack | (segment.Fin ? FastTcpFlags.Fin : FastTcpFlags.Psh),
                            segment.Seq,
                            _ack,
                            segment.Data,
                            default,
                            _peerWindowField));
                        break; // one retransmission at a time per peer
                    }
                }
            }

            foreach (byte[] raw in resend)
            {
                _link!.SendPeerPacket(raw);
            }
        }
    }

    public async Task ReceiveServerPacketAsync(byte[] raw)
    {
        if (!FastTcpPacketCodec.TryParse(raw, out FastTcpPacket packet, out _))
        {
            return;
        }

        bool sendAck = false;
        List<byte[]> deliverToOs = [];
        List<FastTcpSackBlock> sackBlocks = [];
        lock (_gate)
        {
            if (packet.HasFlag(FastTcpFlags.Rst))
            {
                _error = new IOException("server reset");
                _handshake.TrySetException(_error);
                SignalWindowLocked();
                return;
            }

            if (!_established)
            {
                if (packet.HasFlag(FastTcpFlags.Syn) && packet.HasFlag(FastTcpFlags.Ack))
                {
                    _serverIss = packet.SequenceNumber;
                    _ack = unchecked(packet.SequenceNumber + 1);
                    _serverWindowScale = packet.WindowScale >= 0 ? (uint)Math.Min(packet.WindowScale, 14) : 0;
                    _peerWindowBytes = packet.Window; // SYN/SYN-ACK window fields are never scaled.
                    _handshake.TrySetResult(true);
                }
                else if (packet.HasFlag(FastTcpFlags.Rst))
                {
                    _handshake.TrySetException(new IOException("server refused handshake"));
                }

                return;
            }

            if (packet.HasFlag(FastTcpFlags.Ack))
            {
                uint ack = packet.AcknowledgmentNumber;
                while (_sent.Count > 0)
                {
                    PeerSegment first = _sent[0];
                    uint end = unchecked(first.Seq + (uint)first.Data.Length + (first.Fin ? 1u : 0u));
                    if (SeqDiff(ack, end) >= 0)
                    {
                        _sent.RemoveAt(0);
                        _unackedBytes -= first.Data.Length;
                    }
                    else if (SeqDiff(ack, first.Seq) > 0)
                    {
                        int trim = SeqDiff(ack, first.Seq);
                        int consumed = Math.Min(trim, first.Data.Length);
                        first.Seq = unchecked(first.Seq + (uint)consumed);
                        first.Data = first.Data[consumed..];
                        _unackedBytes -= consumed;
                        break;
                    }
                    else
                    {
                        break;
                    }
                }

                if (SeqDiff(ack, _sendUna) > 0)
                {
                    _sendUna = ack;
                }

                _peerWindowBytes = ((uint)packet.Window) << (int)_serverWindowScale;
                SignalWindowLocked();
            }

            ReadOnlySpan<byte> payload = packet.Payload.Span;
            uint sequence = packet.SequenceNumber;
            if (!payload.IsEmpty)
            {
                if (SeqDiff(sequence, _ack) == 0)
                {
                    deliverToOs.Add(payload.ToArray());
                    _ack = unchecked(_ack + (uint)payload.Length);
                    while (_outOfOrder.Remove(_ack, out byte[]? next))
                    {
                        deliverToOs.Add(next);
                        _ack = unchecked(_ack + (uint)next.Length);
                    }
                }
                else if (SeqDiff(sequence, _ack) > 0 && !_outOfOrder.ContainsKey(sequence))
                {
                    _outOfOrder.Add(sequence, payload.ToArray());
                }

                sendAck = true;
            }

            if (packet.HasFlag(FastTcpFlags.Fin))
            {
                uint finSeq = unchecked(sequence + (uint)payload.Length);
                if (SeqDiff(finSeq, _ack) >= 0)
                {
                    _serverFinReceived = true;
                    _serverFinSeq = finSeq;
                }

                sendAck = true;
            }

            if (_serverFinReceived && !_serverFinDelivered && _serverFinSeq == _ack)
            {
                _serverFinDelivered = true;
                _ack = unchecked(_ack + 1);
            }

            if (sendAck)
            {
                uint? blockStart = null;
                uint blockEnd = 0;
                foreach (KeyValuePair<uint, byte[]> pair in _outOfOrder)
                {
                    uint start = pair.Key;
                    uint end = unchecked(pair.Key + (uint)pair.Value.Length);
                    if (blockStart is null)
                    {
                        blockStart = start;
                        blockEnd = end;
                    }
                    else if (SeqDiff(start, blockEnd) <= 0)
                    {
                        if (SeqDiff(end, blockEnd) > 0)
                        {
                            blockEnd = end;
                        }
                    }
                    else
                    {
                        sackBlocks.Add(new FastTcpSackBlock(blockStart.Value, blockEnd));
                        if (sackBlocks.Count == 4)
                        {
                            break;
                        }

                        blockStart = start;
                        blockEnd = end;
                    }
                }

                if (blockStart is not null && sackBlocks.Count < 4)
                {
                    sackBlocks.Add(new FastTcpSackBlock(blockStart.Value, blockEnd));
                }
            }
        }

        if (sendAck)
        {
            Send(FastTcpFlags.Ack, _seq, _ack, default, FastTcpPacketWriter.BuildSackOptions(sackBlocks));
        }

        foreach (byte[] chunk in deliverToOs)
        {
            try
            {
                await _osStream!.WriteAsync(chunk, _cancellationToken).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // The OS client may have closed after receiving its response; cancellation cleans up.
            }
        }

        bool shutdownSend;
        lock (_gate)
        {
            shutdownSend = _serverFinDelivered;
        }

        if (shutdownSend)
        {
            try
            {
                _osStream!.Socket.Shutdown(SocketShutdown.Send);
            }
            catch (Exception)
            {
            }
        }
    }
}
