using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.ServerHost;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;
using Xunit.Abstractions;

namespace Lingran.UdpLane.Tests;

/// <summary>
/// Real-socket loopback benchmarks and regression checks for the native StreamCore UDP association path.
/// The client and exit run in one process against a real <see cref="StreamCoreServerHost"/> and real OS UDP sockets.
/// </summary>
public sealed class StreamCoreRealLoopbackBenchmarkTests
{
    private const string TransportLabel = "real-loopback-udp-sockets";
    private const int StreamCoreWireOverheadBytes = 67;
    private static readonly int[] PayloadSizes = [64, 512, 1200, 1400];
    private static readonly object OutputGate = new();
    private readonly ITestOutputHelper _output;

    public StreamCoreRealLoopbackBenchmarkTests(ITestOutputHelper output) => _output = output;

    private void Emit(string line)
    {
        _output.WriteLine(line);
        string? path = Environment.GetEnvironmentVariable("LINGRAN_BENCH_OUTPUT");
        lock (OutputGate)
        {
            Console.WriteLine(line);
            if (!string.IsNullOrEmpty(path))
            {
                string? directory = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
                File.AppendAllText(path, line + Environment.NewLine);
            }
        }
    }

    private static double Percentile(double[] sorted, double percentile)
    {
        if (sorted.Length == 0) return 0;
        int index = (int)Math.Ceiling(percentile * sorted.Length) - 1;
        return sorted[Math.Clamp(index, 0, sorted.Length - 1)];
    }

    private static long Delta(long after, long before) => after - before;

    private sealed class LoopbackUdpEchoServer : IAsyncDisposable
    {
        private readonly Socket _socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        private readonly CancellationTokenSource _cts = new();
        private readonly Thread _thread;

        public LoopbackUdpEchoServer()
        {
            _socket.ReceiveBufferSize = 8 << 20;
            _socket.SendBufferSize = 8 << 20;
            _socket.ReceiveTimeout = 200;
            _socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            Port = ((IPEndPoint)_socket.LocalEndPoint!).Port;
            _thread = new Thread(Loop) { IsBackground = true, Name = "UdpLaneEcho" };
            _thread.Start();
        }

        public int Port { get; }

        private void Loop()
        {
            byte[] buffer = new byte[65535];
            EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    int received;
                    try { received = _socket.ReceiveFrom(buffer, ref remote); }
                    catch (SocketException exception) when (exception.SocketErrorCode == SocketError.TimedOut) { continue; }
                    try { _socket.SendTo(buffer, 0, received, SocketFlags.None, remote); }
                    catch (SocketException) { }
                }
            }
            catch (Exception)
            {
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            try { _socket.Dispose(); } catch (Exception) { }
            try { await Task.Run(() => _thread.Join(TimeSpan.FromSeconds(2))).ConfigureAwait(false); } catch (Exception) { }
            _cts.Dispose();
        }
    }

    private sealed class LoopbackUdpSinkServer : IAsyncDisposable
    {
        private readonly Socket _socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        private readonly CancellationTokenSource _cts = new();
        private readonly Thread _thread;
        private long _received;
        private long _bytes;

        public LoopbackUdpSinkServer()
        {
            _socket.ReceiveBufferSize = 8 << 20;
            _socket.ReceiveTimeout = 200;
            _socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            Port = ((IPEndPoint)_socket.LocalEndPoint!).Port;
            _thread = new Thread(Loop) { IsBackground = true, Name = "UdpLaneSink" };
            _thread.Start();
        }

        public int Port { get; }
        public long Received => Interlocked.Read(ref _received);
        public long Bytes => Interlocked.Read(ref _bytes);

        private void Loop()
        {
            byte[] buffer = new byte[65535];
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    int received;
                    try { received = _socket.Receive(buffer); }
                    catch (SocketException exception) when (exception.SocketErrorCode == SocketError.TimedOut) { continue; }
                    Interlocked.Increment(ref _received);
                    Interlocked.Add(ref _bytes, received);
                }
            }
            catch (Exception)
            {
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            try { _socket.Dispose(); } catch (Exception) { }
            try { await Task.Run(() => _thread.Join(TimeSpan.FromSeconds(2))).ConfigureAwait(false); } catch (Exception) { }
            _cts.Dispose();
        }
    }

    private sealed class TestAuthority : IDisposable
    {
        private readonly RSA _key;

        private TestAuthority(RSA key, X509Certificate2 certificate)
        {
            _key = key;
            Certificate = certificate;
        }

        public X509Certificate2 Certificate { get; }

        public static TestAuthority CreateRoot()
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            RSA key = RSA.Create(2048);
            var request = new CertificateRequest(new X500DistinguishedName("CN=Lingran Udp Lane Bench Root"), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            return new TestAuthority(key, request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30)));
        }

        public TestLeaf IssueLeaf(string dnsName)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            RSA key = RSA.Create(2048);
            try
            {
                var request = new CertificateRequest(new X500DistinguishedName("CN=" + dnsName), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
                request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
                var names = new SubjectAlternativeNameBuilder();
                names.AddDnsName(dnsName);
                request.CertificateExtensions.Add(names.Build());
                byte[] serial = new byte[12];
                RandomNumberGenerator.Fill(serial);
                serial[0] &= 0x7F;
                if (serial.All(static b => b == 0)) serial[^1] = 1;
                using X509Certificate2 publicOnly = request.Create(Certificate, now.AddHours(-1), now.AddDays(30), serial);
                X509Certificate2 certificate = publicOnly.CopyWithPrivateKey(key);
                return new TestLeaf(certificate, key);
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }

        public void Dispose()
        {
            Certificate.Dispose();
            _key.Dispose();
        }
    }

    private sealed class TestLeaf : IDisposable
    {
        private readonly RSA _key;

        public TestLeaf(X509Certificate2 certificate, RSA key)
        {
            Certificate = certificate;
            _key = key;
            CertificatePem = certificate.ExportCertificatePem();
            PrivateKeyPem = key.ExportPkcs8PrivateKeyPem();
        }

        public X509Certificate2 Certificate { get; }
        public string CertificatePem { get; }
        public string PrivateKeyPem { get; }

        public void Dispose()
        {
            Certificate.Dispose();
            _key.Dispose();
        }
    }

    private sealed class TempWorkspace : IDisposable
    {
        public TempWorkspace()
        {
            Root = Path.Combine(Path.GetTempPath(), "lingran-udp-lane-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Root);
        }

        public string Root { get; }
        public string PathOf(string name) => Path.Combine(Root, name);

        public void Dispose()
        {
            try { Directory.Delete(Root, recursive: true); } catch (Exception) { }
        }
    }

    private sealed class RealEnvironment : IAsyncDisposable
    {
        public required StreamCoreServerHost Host { get; init; }
        public required LoopbackUdpEchoServer Echo { get; init; }
        public required LoopbackUdpSinkServer Sink { get; init; }
        public required TestAuthority Authority { get; init; }
        public required TestLeaf Leaf { get; init; }
        public required X509Certificate2 TrustRoot { get; init; }
        public required TempWorkspace Workspace { get; init; }
        public required string Token { get; init; }

        public async ValueTask DisposeAsync()
        {
            try { await Host.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            await Echo.DisposeAsync().ConfigureAwait(false);
            await Sink.DisposeAsync().ConfigureAwait(false);
            Leaf.Dispose();
            Authority.Dispose();
            TrustRoot.Dispose();
            Workspace.Dispose();
        }
    }

    private static async Task<RealEnvironment> CreateEnvironmentAsync()
    {
        var workspace = new TempWorkspace();
        var echo = new LoopbackUdpEchoServer();
        var sink = new LoopbackUdpSinkServer();
        TestAuthority authority = TestAuthority.CreateRoot();
        TestLeaf leaf = authority.IssueLeaf("cover.example");
        X509Certificate2? trustRoot = null;
        StreamCoreServerHost? host = null;
        try
        {
            string certificatePath = workspace.PathOf("cover.pem");
            File.WriteAllText(certificatePath, leaf.CertificatePem.TrimEnd() + "\n" + authority.Certificate.ExportCertificatePem().TrimEnd() + "\n");
            string keyPath = workspace.PathOf("cover-key.pem");
            File.WriteAllText(keyPath, leaf.PrivateKeyPem);
            string store = workspace.PathOf("tokens");
            Directory.CreateDirectory(store);
            var service = new BearerTokenService(new JsonFileBearerTokenStore(store));
            using IssuedBearerToken issued = await service.IssueAsync("udp-lane-bench", TimeSpan.FromMinutes(30)).ConfigureAwait(false);
            string token = issued.RevealSecret();
            trustRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
            var allow = new JsonArray
            {
                new JsonObject { ["cidr"] = "127.0.0.1/32", ["ports"] = new JsonArray(echo.Port, sink.Port) },
                new JsonObject { ["cidr"] = "::1/128", ["ports"] = new JsonArray(1) },
            };
            var serverDocument = new JsonObject
            {
                ["version"] = 1,
                ["domains"] = new JsonArray("cover.example"),
                ["listeners"] = new JsonArray(new JsonObject { ["id"] = "primary", ["bind"] = "127.0.0.1", ["port"] = 18443 }),
                ["certificate"] = new JsonObject
                {
                    ["kind"] = "manualPem",
                    ["certificate"] = new JsonObject { ["path"] = certificatePath },
                    ["privateKey"] = new JsonObject { ["path"] = keyPath },
                },
                ["cover"] = new JsonObject
                {
                    ["mode"] = "welcome",
                    ["welcome"] = new JsonObject { ["brandName"] = "UDP Lane Benchmark" },
                },
                ["quicStream"] = new JsonObject
                {
                    ["bind"] = "127.0.0.1",
                    ["port"] = 443,
                    ["profile"] = "streamCore",
                    ["tlsBackend"] = "portable",
                    ["tokenStoreDirectory"] = store,
                    ["allow"] = allow,
                },
            };
            ConfigResult<ServerConfig> parsed = ConfigCodec.ParseServer(serverDocument.ToJsonString());
            if (!parsed.IsValid) throw new InvalidOperationException("Server config rejected: " + string.Join("; ", parsed.Diagnostics.Select(static d => d.ToString())));
            ServerConfig config = parsed.GetDocumentOrThrow();
            var hostOptions = new ServerHostOptions
            {
                AllowExternalCertificateFiles = true,
                UseEphemeralPortsForTesting = true,
            };
            var associationOptions = new StreamCoreUdpAssociationServerOptions
            {
                MaxQueuedDatagrams = 32768,
                MaxPacketsPerSecond = 1_000_000,
                MaxAssociations = 64,
                MaxAssociationsPerIp = 64,
                IdleTimeout = TimeSpan.FromMinutes(5),
            };
            host = await StreamCoreServerHost.StartAsync(config, hostOptions, null, associationOptions, CancellationToken.None).ConfigureAwait(false);
            var environment = new RealEnvironment
            {
                Host = host,
                Echo = echo,
                Sink = sink,
                Authority = authority,
                Leaf = leaf,
                TrustRoot = trustRoot,
                Workspace = workspace,
                Token = token,
            };
            host = null;
            trustRoot = null;
            return environment;
        }
        catch
        {
            if (host is not null) { try { await host.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
            await echo.DisposeAsync().ConfigureAwait(false);
            await sink.DisposeAsync().ConfigureAwait(false);
            leaf.Dispose();
            authority.Dispose();
            trustRoot?.Dispose();
            workspace.Dispose();
            throw;
        }
    }

    private static async Task<(StreamCoreExitSession Session, LingranCredential Credential)> CreateSessionAsync(
        RealEnvironment environment, int queueCapacity, CancellationToken cancellationToken)
    {
        LingranCredential credential = LingranCredential.FromToken(
            "node-a", environment.Token, "udp-bench", DateTimeOffset.UtcNow.AddMinutes(30));
        try
        {
            var options = new StreamCoreClientOptions
            {
                TrustRoots = [environment.TrustRoot],
                HandshakeTimeout = TimeSpan.FromSeconds(20),
                AdmissionTimeout = TimeSpan.FromSeconds(20),
                TlsBackend = StreamCoreTlsBackend.Portable,
                DatagramSendQueueCapacity = queueCapacity,
                DatagramReceiveQueueCapacity = queueCapacity,
                IcmpEchoTimeout = TimeSpan.FromSeconds(2),
                MaxPendingIcmpEchoes = 16,
            };
            var endpoint = new Uri("https://127.0.0.1:" + environment.Host.TunnelEndpoint.Port.ToString(CultureInfo.InvariantCulture) + "/");
            var session = new StreamCoreExitSession("node-a", endpoint, "cover.example", credential, options);
            await session.StartAsync(cancellationToken).ConfigureAwait(false);
            if (session.State != ClientRuntimeState.Connected)
            {
                await session.DisposeAsync().ConfigureAwait(false);
                throw new InvalidOperationException("The StreamCore client session failed to start (" + session.State + ").");
            }
            return (session, credential);
        }
        catch
        {
            credential.Dispose();
            throw;
        }
    }

    [Fact]
    public async Task Real_loopback_native_udp_echo_preserves_payloads()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        await using RealEnvironment environment = await CreateEnvironmentAsync();
        (StreamCoreExitSession session, LingranCredential credential) = await CreateSessionAsync(environment, 2048, cts.Token);
        using var credentialLifetime = credential;
        await using var sessionLifetime = session;
        await using IEntryUdpFlow flow = await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, environment.Echo.Port), cts.Token);
        int[] sizes = [0, 1, 64, 512, 1200, 1400];
        foreach (int size in sizes)
        {
            byte[] payload = RandomNumberGenerator.GetBytes(size);
            await flow.SendAsync(payload, cts.Token);
            EntryDatagram? reply = await flow.ReceiveAsync(cts.Token);
            Assert.NotNull(reply);
            Assert.Equal(payload, reply!.Value.Payload.ToArray());
        }
        const int mixed = 256;
        var expected = new byte[mixed][];
        for (int i = 0; i < mixed; i++)
        {
            int size = PayloadSizes[i % PayloadSizes.Length];
            byte[] payload = RandomNumberGenerator.GetBytes(size);
            BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(0, 4), i);
            expected[i] = payload;
            await flow.SendAsync(payload, cts.Token);
        }
        for (int i = 0; i < mixed; i++)
        {
            EntryDatagram? reply = await flow.ReceiveAsync(cts.Token);
            Assert.NotNull(reply);
            byte[] received = reply!.Value.Payload.ToArray();
            int id = BinaryPrimitives.ReadInt32BigEndian(received.AsSpan(0, 4));
            Assert.Equal(expected[id], received);
        }
        StreamCoreDatagramStats stats = session.GetDatagramStats();
        Assert.Equal(0, stats.DroppedAuthenticationFailed);
        Assert.Equal(0, stats.DroppedReplay);
        Assert.Equal(0, stats.DroppedMalformed);
        Assert.Equal(0, stats.DroppedOversized);
        Assert.Equal(0, stats.SendFailures);
    }

    [Fact]
    public async Task Native_udp_real_loopback_benchmark()
    {
        bool full = Environment.GetEnvironmentVariable("LINGRAN_UDP_BENCH") == "1";
        int count = full
            ? (int.TryParse(Environment.GetEnvironmentVariable("LINGRAN_UDP_BENCH_COUNT"), out int configured) && configured > 0 ? configured : 12000)
            : 1000;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        await using RealEnvironment environment = await CreateEnvironmentAsync();
        (StreamCoreExitSession sinkSession, LingranCredential sinkCredential) = await CreateSessionAsync(environment, 4096, cts.Token);
        (StreamCoreExitSession echoSession, LingranCredential echoCredential) = await CreateSessionAsync(environment, 32768, cts.Token);
        using var sinkCredentialLifetime = sinkCredential;
        using var echoCredentialLifetime = echoCredential;
        await using var sinkSessionLifetime = sinkSession;
        await using var echoSessionLifetime = echoSession;
        await using IEntryUdpFlow echoFlow = await echoSession.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, environment.Echo.Port), cts.Token);
        await using IEntryUdpFlow sinkFlow = await sinkSession.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, environment.Sink.Port), cts.Token);
        Emit("META|protocol=streamcore|transport=" + TransportLabel + "|mode=" + (full ? "matrix" : "quick") + "|count=" + count
            + "|sizes=64,512,1200,1400|runtime=" + Environment.Version + "|cores=" + Environment.ProcessorCount
            + "|arch=" + RuntimeInformation.ProcessArchitecture + "|os=" + RuntimeInformation.OSDescription.Trim());
        byte[] warmupPayload = new byte[64];
        for (int i = 0; i < 100; i++)
        {
            await echoFlow.SendAsync(warmupPayload, cts.Token);
            EntryDatagram? warmupReply = await echoFlow.ReceiveAsync(cts.Token);
            Assert.NotNull(warmupReply);
        }
        Process process = Process.GetCurrentProcess();

        async Task RunOneWayAsync(string label, Func<int, int> sizeFor, int datagrams)
        {
            byte[] payload = new byte[1400];
            StreamCoreDatagramStats clientBefore = sinkSession.GetDatagramStats();
            StreamCoreUdpAssociationStats serverBefore = environment.Host.GetUdpAssociationStats() ?? throw new InvalidOperationException("Server association stats are unavailable.");
            long sinkBefore = environment.Sink.Received;
            long sinkBytesBefore = environment.Sink.Bytes;
            process.Refresh();
            TimeSpan cpuBefore = process.TotalProcessorTime;
            Stopwatch watch = Stopwatch.StartNew();
            for (int i = 0; i < datagrams; i++)
            {
                int size = sizeFor(i);
                BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(0, 4), i);
                await sinkFlow.SendAsync(payload.AsMemory(0, size), cts.Token);
            }
            long sendTicks = watch.ElapsedTicks;
            long target = sinkBefore + datagrams;
            long lastSink = environment.Sink.Received;
            long lastProgress = watch.ElapsedTicks;
            while (environment.Sink.Received < target)
            {
                await Task.Delay(2, cts.Token);
                long current = environment.Sink.Received;
                if (current != lastSink)
                {
                    lastSink = current;
                    lastProgress = watch.ElapsedTicks;
                }
                else if ((watch.ElapsedTicks - lastProgress) * 1000.0 / Stopwatch.Frequency >= 500.0)
                {
                    break;
                }
            }
            watch.Stop();
            process.Refresh();
            TimeSpan cpu = process.TotalProcessorTime - cpuBefore;
            StreamCoreDatagramStats clientAfter = sinkSession.GetDatagramStats();
            StreamCoreUdpAssociationStats serverAfter = environment.Host.GetUdpAssociationStats() ?? throw new InvalidOperationException("Server association stats are unavailable.");
            long delivered = environment.Sink.Received - sinkBefore;
            long deliveredBytes = environment.Sink.Bytes - sinkBytesBefore;
            double seconds = watch.Elapsed.TotalSeconds;
            double sendSeconds = sendTicks / (double)Stopwatch.Frequency;
            long clientSent = Delta(clientAfter.DatagramsSent, clientBefore.DatagramsSent);
            long serverFromClient = Delta(serverAfter.DatagramsFromClient, serverBefore.DatagramsFromClient);
            long serverToExit = Delta(serverAfter.DatagramsToExit, serverBefore.DatagramsToExit);
            double appMbps = deliveredBytes * 8.0 / 1_000_000.0 / seconds;
            double appMiBps = deliveredBytes / (1024.0 * 1024.0) / seconds;
            double wireMbps = (deliveredBytes + delivered * (double)StreamCoreWireOverheadBytes) * 8.0 / 1_000_000.0 / seconds;
            Emit("BENCH|protocol=streamcore|transport=" + TransportLabel + "|mode=one-way-sink|payload=" + label
                + "|attempted=" + datagrams + "|delivered=" + delivered + "|loss=" + (datagrams - delivered)
                + "|seconds=" + seconds.ToString("F4", CultureInfo.InvariantCulture)
                + "|sendSeconds=" + sendSeconds.ToString("F4", CultureInfo.InvariantCulture)
                + "|appMiBps=" + appMiBps.ToString("F2", CultureInfo.InvariantCulture)
                + "|appMbps=" + appMbps.ToString("F2", CultureInfo.InvariantCulture)
                + "|wireEquivMbps=" + wireMbps.ToString("F2", CultureInfo.InvariantCulture)
                + "|cpuMs=" + cpu.TotalMilliseconds.ToString("F1", CultureInfo.InvariantCulture)
                + "|cores=" + (cpu.TotalSeconds / seconds).ToString("F2", CultureInfo.InvariantCulture)
                + "|clientSent=" + clientSent + "|clientSentBytes=" + Delta(clientAfter.SentPayloadBytes, clientBefore.SentPayloadBytes)
                + "|clientSendDrops=" + Delta(clientAfter.DroppedSendQueueFull, clientBefore.DroppedSendQueueFull)
                + "|serverFromClient=" + serverFromClient + "|serverToExit=" + serverToExit + "|serverBytesToExit=" + Delta(serverAfter.BytesToExit, serverBefore.BytesToExit)
                + "|serverQueueDrops=" + Delta(serverAfter.DroppedQueueFull, serverBefore.DroppedQueueFull)
                + "|serverRateLimited=" + Delta(serverAfter.DroppedRateLimited, serverBefore.DroppedRateLimited)
                + "|serverMalformed=" + Delta(serverAfter.DroppedMalformed, serverBefore.DroppedMalformed)
                + "|peakClientSendQueue=" + clientAfter.PeakSendQueueDepth + "|peakClientReceiveQueue=" + clientAfter.PeakReceiveQueueDepth
                + "|peakServerExitQueue=" + serverAfter.PeakQueuedDatagrams);
        }

        async Task RunEchoAsync(string label, Func<int, int> sizeFor, int datagrams)
        {
            var buffers = new Dictionary<int, byte[]>();
            for (int i = 0; i < 4; i++)
            {
                int size = sizeFor(i);
                if (!buffers.ContainsKey(size)) buffers[size] = new byte[size];
            }
            var seen = new bool[datagrams];
            double[] latencies = new double[datagrams];
            int received = 0;
            StreamCoreDatagramStats clientBefore = echoSession.GetDatagramStats();
            StreamCoreUdpAssociationStats serverBefore = environment.Host.GetUdpAssociationStats() ?? throw new InvalidOperationException("Server association stats are unavailable.");
            process.Refresh();
            TimeSpan cpuBefore = process.TotalProcessorTime;
            Stopwatch watch = Stopwatch.StartNew();
            for (int i = 0; i < datagrams; i++)
            {
                int size = sizeFor(i);
                byte[] payload = buffers[size];
                BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(0, 4), i);
                BinaryPrimitives.WriteInt64BigEndian(payload.AsSpan(4, 8), Stopwatch.GetTimestamp());
                await echoFlow.SendAsync(payload, cts.Token);
            }
            long sendTicks = watch.ElapsedTicks;
            using var idle = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            while (received < datagrams)
            {
                idle.CancelAfter(TimeSpan.FromMilliseconds(750));
                EntryDatagram? reply;
                try { reply = await echoFlow.ReceiveAsync(idle.Token); }
                catch (OperationCanceledException) when (!cts.Token.IsCancellationRequested) { break; }
                if (reply is null) break;
                ReadOnlySpan<byte> replyPayload = reply.Value.Payload.Span;
                if (replyPayload.Length >= 12)
                {
                    int id = BinaryPrimitives.ReadInt32BigEndian(replyPayload[..4]);
                    long sentAt = BinaryPrimitives.ReadInt64BigEndian(replyPayload.Slice(4, 8));
                    if ((uint)id < (uint)datagrams && !seen[id])
                    {
                        seen[id] = true;
                        latencies[received] = (Stopwatch.GetTimestamp() - sentAt) * 1000.0 / Stopwatch.Frequency;
                    }
                }
                received++;
            }
            watch.Stop();
            process.Refresh();
            TimeSpan cpu = process.TotalProcessorTime - cpuBefore;
            StreamCoreDatagramStats clientAfter = echoSession.GetDatagramStats();
            StreamCoreUdpAssociationStats serverAfter = environment.Host.GetUdpAssociationStats() ?? throw new InvalidOperationException("Server association stats are unavailable.");
            double seconds = watch.Elapsed.TotalSeconds;
            double sendSeconds = sendTicks / (double)Stopwatch.Frequency;
            long unique = 0;
            for (int i = 0; i < datagrams; i++) if (seen[i]) unique++;
            double[] sorted = latencies[..received];
            Array.Sort(sorted);
            double p50 = Percentile(sorted, 0.50);
            double p95 = Percentile(sorted, 0.95);
            long receivedBytes = Delta(clientAfter.ReceivedPayloadBytes, clientBefore.ReceivedPayloadBytes);
            long sentBytes = Delta(clientAfter.SentPayloadBytes, clientBefore.SentPayloadBytes);
            double roundTripPayloadMbps = (sentBytes + receivedBytes) * 8.0 / 1_000_000.0 / seconds;
            double oneWayMbps = receivedBytes * 8.0 / 1_000_000.0 / seconds;
            double oneWayMiBps = receivedBytes / (1024.0 * 1024.0) / seconds;
            double wireMbps = ((sentBytes + receivedBytes) + 2.0 * unique * StreamCoreWireOverheadBytes) * 8.0 / 1_000_000.0 / seconds;
            Emit("BENCH|protocol=streamcore|transport=" + TransportLabel + "|mode=echo-bidirectional|payload=" + label
                + "|attempted=" + datagrams + "|delivered=" + unique + "|loss=" + (datagrams - unique)
                + "|seconds=" + seconds.ToString("F4", CultureInfo.InvariantCulture)
                + "|sendSeconds=" + sendSeconds.ToString("F4", CultureInfo.InvariantCulture)
                + "|appMiBps=" + oneWayMiBps.ToString("F2", CultureInfo.InvariantCulture)
                + "|appMbps=" + oneWayMbps.ToString("F2", CultureInfo.InvariantCulture)
                + "|bidirectionalPayloadMbps=" + roundTripPayloadMbps.ToString("F2", CultureInfo.InvariantCulture)
                + "|wireEquivMbps=" + wireMbps.ToString("F2", CultureInfo.InvariantCulture)
                + "|p50ms=" + p50.ToString("F3", CultureInfo.InvariantCulture)
                + "|p95ms=" + p95.ToString("F3", CultureInfo.InvariantCulture)
                + "|cpuMs=" + cpu.TotalMilliseconds.ToString("F1", CultureInfo.InvariantCulture)
                + "|cores=" + (cpu.TotalSeconds / seconds).ToString("F2", CultureInfo.InvariantCulture)
                + "|clientSent=" + Delta(clientAfter.DatagramsSent, clientBefore.DatagramsSent)
                + "|clientReceived=" + Delta(clientAfter.DatagramsReceived, clientBefore.DatagramsReceived)
                + "|clientSendDrops=" + Delta(clientAfter.DroppedSendQueueFull, clientBefore.DroppedSendQueueFull)
                + "|clientReceiveDrops=" + Delta(clientAfter.DroppedReceiveQueueFull, clientBefore.DroppedReceiveQueueFull)
                + "|serverFromClient=" + Delta(serverAfter.DatagramsFromClient, serverBefore.DatagramsFromClient)
                + "|serverFromExit=" + Delta(serverAfter.DatagramsFromExit, serverBefore.DatagramsFromExit)
                + "|serverQueueDrops=" + Delta(serverAfter.DroppedQueueFull, serverBefore.DroppedQueueFull)
                + "|serverRateLimited=" + Delta(serverAfter.DroppedRateLimited, serverBefore.DroppedRateLimited)
                + "|serverMalformed=" + Delta(serverAfter.DroppedMalformed, serverBefore.DroppedMalformed)
                + "|peakClientSendQueue=" + clientAfter.PeakSendQueueDepth + "|peakClientReceiveQueue=" + clientAfter.PeakReceiveQueueDepth
                + "|peakServerExitQueue=" + serverAfter.PeakQueuedDatagrams);
        }

        if (full)
        {
            await RunOneWayAsync("64", static _ => 64, count);
            await RunOneWayAsync("512", static _ => 512, count);
            await RunOneWayAsync("1200", static _ => 1200, count);
            await RunOneWayAsync("1400", static _ => 1400, count);
            await RunOneWayAsync("mixed", static i => PayloadSizes[i % PayloadSizes.Length], count);
            await RunEchoAsync("64", static _ => 64, count);
            await RunEchoAsync("512", static _ => 512, count);
            await RunEchoAsync("1200", static _ => 1200, count);
            await RunEchoAsync("1400", static _ => 1400, count);
            await RunEchoAsync("mixed", static i => PayloadSizes[i % PayloadSizes.Length], count);
        }
        else
        {
            await RunOneWayAsync("1200", static _ => 1200, count);
            await RunEchoAsync("512", static _ => 512, count);
            await RunEchoAsync("mixed", static i => PayloadSizes[i % PayloadSizes.Length], count);
        }
    }
}
