using System.Diagnostics;
using System.Globalization;
using System.Collections;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.ServerHost;
using Lingran.StreamCore;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.FastTcp.Experiment;

/// <summary>
/// Real-product raw packet lab over Linux TUN: actual StreamCoreServerHost + Kestrel cover front door + HTTPS
/// bootstrap + bearer store + FastTcpRawServerRuntime + ClientHost bootstrap + FastTcpRawExitSession, both
/// explicitly selecting the lossyWan profile (shared TunnelCore mux + AdaptiveFlowWindow). Lab netem measurements,
/// never WAN or WinDivert evidence.
/// </summary>
internal static class ProductRawTunExperiment
{
    private const int ChunkBytes = FastTcpWeakNetBench.ChunkBytes;
    private const string Domain = "cover.example";
    private const string CoverIp = "10.88.0.2";
    private const double TailSkipPercent = 25.0;

    public static async Task<int> RunRoleAsync(string[] args)
    {
        string role = "";
        string runDir = "";
        string iface = "t2tun";
        string serverIpText = "10.77.0.2";
        string clientIpText = "10.77.0.1";
        int rawPort = 18443, coverPort = 19443;
        int totalMib = 32, warmupMib = 8, flows = 1, timeoutSeconds = 120;
        ulong seed = 7;
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            string Value() => i + 1 < args.Length ? args[++i] : throw new ArgumentException("Missing value after " + arg);
            switch (arg)
            {
                case "--role": role = Value().ToLowerInvariant(); break;
                case "--run-dir": runDir = Value(); break;
                case "--interface": iface = Value(); break;
                case "--server-ip": serverIpText = Value(); break;
                case "--client-ip": clientIpText = Value(); break;
                case "--port": rawPort = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--cover-port": coverPort = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--bytes-mib": totalMib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--warmup-mib": warmupMib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--flows": flows = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--seed": seed = ulong.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--timeout-seconds": timeoutSeconds = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                default: throw new ArgumentException("Unknown product-raw-tun argument: " + arg);
            }
        }
        if (role is not ("server" or "client")) throw new ArgumentException("--role must be server or client.");
        if (string.IsNullOrWhiteSpace(runDir)) throw new ArgumentException("--run-dir is required.");
        if (!OperatingSystem.IsLinux()) { Console.Error.WriteLine("product-raw-tun requires Linux TUN and root/CAP_NET_ADMIN; nothing was opened."); return 3; }
        if (totalMib < 1 || warmupMib < 1 || warmupMib >= totalMib || totalMib * 1024 * 1024 % ChunkBytes != 0 || warmupMib * 1024 * 1024 % ChunkBytes != 0)
            throw new ArgumentException("--bytes-mib/--warmup-mib must be positive, 64KiB aligned and warmup < total.");
        if (flows is < 1 or > 8) throw new ArgumentException("--flows must be 1..8.");
        if (rawPort is < 1 or > 65535 || coverPort is < 1 or > 65535 || rawPort == coverPort) throw new ArgumentException("Invalid raw/cover port.");
        runDir = Path.GetFullPath(runDir);
        Directory.CreateDirectory(runDir);
        IPAddress serverIp = IPAddress.Parse(serverIpText), clientIp = IPAddress.Parse(clientIpText);
        try
        {
            if (role == "server") await RunServerAsync(runDir, iface, serverIp, clientIp, rawPort, coverPort, totalMib, warmupMib, flows, seed, timeoutSeconds).ConfigureAwait(false);
            else await RunClientAsync(runDir, iface, serverIp, clientIp, rawPort, totalMib, warmupMib, flows, seed, timeoutSeconds).ConfigureAwait(false);
            return 0;
        }
        catch (Exception exception)
        {
            try { File.WriteAllText(Path.Combine(runDir, role + "-error.txt"), exception.ToString()); } catch (Exception) { }
            Console.Error.WriteLine("PRODUCT_RAW_TUN_ERROR " + exception);
            return 1;
        }
    }

    private static async Task RunServerAsync(string runDir, string iface, IPAddress serverIp, IPAddress clientIp, int rawPort, int coverPort,
        int totalMib, int warmupMib, int flows, ulong seed, int timeoutSeconds)
    {
        long totalBytes = (long)totalMib * 1024 * 1024;
        int chunkCount = (int)(totalBytes / ChunkBytes);
        int warmupChunks = (int)((long)warmupMib * 1024 * 1024 / ChunkBytes);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
        string certPath = Path.Combine(runDir, "cover.pem"), keyPath = Path.Combine(runDir, "cover-key.pem");
        using var pki = CreatePki();
        File.WriteAllText(certPath, pki.CertificatePem);
        File.WriteAllText(keyPath, pki.PrivateKeyPem);
        if (!OperatingSystem.IsWindows())
        {
            UnixFileMode privateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            File.SetUnixFileMode(certPath, privateMode);
            File.SetUnixFileMode(keyPath, privateMode);
        }
        string storeDir = Path.Combine(runDir, "bearer-store");
        Directory.CreateDirectory(storeDir);
        var bearerStore = new JsonFileBearerTokenStore(storeDir);
        var bearerService = new BearerTokenService(bearerStore);
        using IssuedBearerToken issued = await bearerService.IssueAsync("product-raw-tun-client", TimeSpan.FromMinutes(30)).ConfigureAwait(false);
        string bearer = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var authority = new FakeTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
        string configJson = BuildServerConfigJson(certPath, keyPath, storeDir, serverIp.ToString(), rawPort, CoverIp, coverPort, backendPort);
        ConfigResult<ServerConfig> parsed = ConfigCodec.ParseServer(configJson);
        if (!parsed.IsValid) throw new InvalidOperationException("Generated ServerHost config was rejected: " + string.Join(" | ", parsed.Diagnostics.Select(d => d.Code + " " + d.Path + ": " + d.Message)));
        ServerConfig config = parsed.GetDocumentOrThrow();
        var options = new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            FastTcpBootstrap = new ServerHostFastTcpBootstrapOptions
            {
                Authority = authority,
                TargetPort = rawPort,
                BearerTokenStore = bearerStore,
            },
            FastTcpRaw = new ServerHostFastTcpRawOptions
            {
                Device = new FastTcpRawDeviceOptions { LinuxTunInterface = iface, ReceiveBatchSize = 32, PollMilliseconds = 20 },
                AdmissionKey = admissionKey,
                Authority = authority,
                OsTemplate = FakeTcpAppearanceOsTemplate.Linux,
                ProtocolProfile = FastTcpRawProtocolProfile.LossyWan,
                MaxConcurrentSessions = 8,
            },
        };
        StreamCoreServerHost? host = null;
        Task<(FlowServerResult[] Flows, TimeSpan CpuStart, TimeSpan CpuEnd)>? backendTask = null;
        try
        {
            host = await StreamCoreServerHost.StartAsync(config, options, timeout.Token).ConfigureAwait(false);
            backendTask = Task.Run(() => RunBackendAsync(backend, flows, totalBytes, warmupChunks, chunkCount, timeout.Token), timeout.Token);
            var fixtures = new Dictionary<string, object?>
            {
                ["rootDerBase64"] = Convert.ToBase64String(pki.Root.RawData),
                ["admissionKeyBase64"] = Convert.ToBase64String(admissionKey),
                ["bearer"] = bearer,
                ["serverIp"] = serverIp.ToString(),
                ["clientIp"] = clientIp.ToString(),
                ["rawPort"] = rawPort,
                ["coverIp"] = CoverIp,
                ["coverPort"] = coverPort,
            };
            File.WriteAllText(Path.Combine(runDir, "client-fixtures.json"), JsonSerializer.Serialize(fixtures));
            File.WriteAllText(Path.Combine(runDir, "ready.json"), JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["pid"] = Environment.ProcessId,
                ["backendPort"] = backendPort,
                ["serverPort"] = rawPort,
                ["coverPort"] = coverPort,
                ["serverIp"] = serverIp.ToString(),
                ["clientIp"] = clientIp.ToString(),
            }));
            Console.WriteLine("PRODUCT_RAW_SERVER_READY pid=" + Environment.ProcessId + " backendPort=" + backendPort + " interface=" + iface);
            (FlowServerResult[] flowResults, TimeSpan cpuStart, TimeSpan cpuEnd) = await backendTask.WaitAsync(timeout.Token).ConfigureAwait(false);
            long maxElapsedEnd = flowResults.Max(f => f.CompletionTicks[^1]);
            long minElapsedStart = flowResults.Min(f => f.CompletionTicks[0]);
            FastTcpRawListener listener = host.FastTcpRaw!.Listener;
            TunnelServerSessionStats? tunnel = host.FastTcpRaw.MuxServer?.GetStats();
            Dictionary<string, object?>? serverStreamCore = ReadServerStreamCoreStats(host.FastTcpRaw.MuxServer);
            var result = new Dictionary<string, object?>
            {
                ["role"] = "server",
                ["transportMode"] = "product-lossywan-mux",
                ["totalBytes"] = totalBytes,
                ["expectedChunks"] = chunkCount,
                ["flows"] = flows,
                ["flowResults"] = flowResults.Select(f => new Dictionary<string, object?>
                {
                    ["bytesReceived"] = f.BytesReceived,
                    ["actualSha256"] = f.ActualSha256,
                    ["completionTicks"] = f.CompletionTicks,
                }).ToArray(),
                ["bytesReceived"] = flowResults.Sum(f => f.BytesReceived),
                ["cpuSeconds"] = (cpuEnd - cpuStart).TotalSeconds,
                ["cpuAccounting"] = "server process CPU from when the last flow crossed the warmup boundary to the final backend read across all flows",
                ["elapsedSeconds"] = (maxElapsedEnd - minElapsedStart) / (double)Stopwatch.Frequency,
                ["bootstrapRedeemed"] = authority.RedeemedTokenCount,
                ["bootstrapOutstanding"] = authority.OutstandingTokenCount,
                ["runtimeAcceptedSessions"] = host.FastTcpRaw.AcceptedSessions,
                ["lastAcceptError"] = host.FastTcpRaw.LastAcceptError?.Message,
                ["lastSessionError"] = host.FastTcpRaw.LastSessionError?.Message,
                ["streamCore"] = serverStreamCore,
                ["listener"] = new Dictionary<string, object?>
                {
                    ["packetsSent"] = listener.PacketsSent, ["packetsReceived"] = listener.PacketsReceived,
                    ["bytesSent"] = listener.BytesSent, ["bytesReceived"] = listener.BytesReceived,
                    ["sendBatches"] = listener.SendBatches, ["receiveBatches"] = listener.ReceiveBatches,
                    ["outboundDroppedPackets"] = listener.OutboundDroppedPackets,
                },
                ["appearance"] = new Dictionary<string, object?>
                {
                    ["bootstrapTokensAccepted"] = listener.Appearance.BootstrapTokensAccepted,
                    ["bootstrapTokenRejections"] = listener.Appearance.BootstrapTokenRejections,
                    ["acceptedSessions"] = listener.Appearance.AcceptedSessions,
                    ["coverBackendConnections"] = listener.Appearance.CoverBackendConnections,
                    ["coverResponses"] = listener.Appearance.CoverResponses,
                },
                ["tunnel"] = tunnel is null ? null : new Dictionary<string, object?>
                {
                    ["acceptedSessions"] = tunnel.AcceptedSessions,
                    ["activeSessions"] = tunnel.ActiveSessions,
                    ["refusedSessions"] = tunnel.RefusedSessions,
                    ["handshakeFailures"] = tunnel.HandshakeFailures,
                    ["admissionFailures"] = tunnel.AdmissionFailures,
                    ["protocolViolations"] = tunnel.ProtocolViolations,
                    ["transportFailures"] = tunnel.TransportFailures,
                    ["flowsOpened"] = tunnel.FlowsOpened,
                    ["flowsRefused"] = tunnel.FlowsRefused,
                    ["activeFlows"] = tunnel.ActiveFlows,
                    ["bytesToExit"] = tunnel.BytesToExit,
                    ["bytesToClient"] = tunnel.BytesToClient,
                    ["flowWindowStalls"] = tunnel.FlowWindowStalls,
                    ["flowWindowStallMilliseconds"] = tunnel.FlowWindowStallMilliseconds,
                },
            };
            File.WriteAllText(Path.Combine(runDir, "server-result.json"), JsonSerializer.Serialize(result));
            Console.WriteLine("PRODUCT_RAW_SERVER_DONE bytes=" + result["bytesReceived"] + " flows=" + flows);
        }
        finally
        {
            timeout.Cancel();
            if (host is not null) { try { await host.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
            try { backend.Stop(); } catch (Exception) { }
            if (backendTask is not null) { try { await Task.WhenAny(backendTask, Task.Delay(500)).ConfigureAwait(false); } catch (Exception) { } }
        }
    }

    private static async Task<(FlowServerResult[] Flows, TimeSpan CpuStart, TimeSpan CpuEnd)> RunBackendAsync(
        TcpListener backend, int flows, long totalBytes, int warmupChunks, int chunkCount, CancellationToken cancellationToken)
    {
        var results = new FlowServerResult[flows];
        var warmupCpu = new TimeSpan[flows];
        var readers = new Task[flows];
        object cpuGate = new();
        Process process = Process.GetCurrentProcess();
        for (int index = 0; index < flows; index++)
        {
            TcpClient client = await backend.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            int flowIndex = index;
            readers[index] = Task.Run(async () =>
            {
                using (client)
                {
                    NetworkStream stream = client.GetStream();
                    byte[] buffer = new byte[ChunkBytes];
                    using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    long received = 0;
                    int boundary = 0;
                    long[] completionTicks = new long[chunkCount];
                    while (received < totalBytes)
                    {
                        int read = await stream.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
                        if (read == 0) throw new EndOfStreamException("TcpExit backend ended after " + received + " bytes.");
                        hash.AppendData(buffer, 0, read);
                        received += read;
                        long now = Stopwatch.GetTimestamp();
                        while (boundary < chunkCount && received >= (long)(boundary + 1) * ChunkBytes)
                        {
                            completionTicks[boundary] = now;
                            boundary++;
                            if (boundary == warmupChunks) { lock (cpuGate) { process.Refresh(); warmupCpu[flowIndex] = process.TotalProcessorTime; } }
                        }
                    }
                    results[flowIndex] = new FlowServerResult(received, Convert.ToHexString(hash.GetHashAndReset()), completionTicks);
                }
            }, cancellationToken);
        }
        await Task.WhenAll(readers).WaitAsync(cancellationToken).ConfigureAwait(false);
        process.Refresh();
        TimeSpan cpuEnd = process.TotalProcessorTime;
        TimeSpan cpuStart = warmupCpu.Max();
        return (results, cpuStart, cpuEnd);
    }

    private static async Task RunClientAsync(string runDir, string iface, IPAddress serverIp, IPAddress clientIp, int rawPort,
        int totalMib, int warmupMib, int flows, ulong seed, int timeoutSeconds)
    {
        long totalBytes = (long)totalMib * 1024 * 1024;
        int chunkCount = (int)(totalBytes / ChunkBytes);
        int warmupChunks = (int)((long)warmupMib * 1024 * 1024 / ChunkBytes);
        await WaitForFileAsync(Path.Combine(runDir, "ready.json"), timeoutSeconds, "server ready.json").ConfigureAwait(false);
        using JsonDocument ready = JsonDocument.Parse(File.ReadAllText(Path.Combine(runDir, "ready.json")));
        int backendPort = ready.RootElement.GetProperty("backendPort").GetInt32();
        using JsonDocument fixturesDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(runDir, "client-fixtures.json")));
        JsonElement fixtures = fixturesDoc.RootElement;
        using var root = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(fixtures.GetProperty("rootDerBase64").GetString()!));
        byte[] admissionKey = Convert.FromBase64String(fixtures.GetProperty("admissionKeyBase64").GetString()!);
        string bearer = fixtures.GetProperty("bearer").GetString()!;
        string coverIp = fixtures.GetProperty("coverIp").GetString()!;
        int coverPort = fixtures.GetProperty("coverPort").GetInt32();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
        var handler = new ReusableTrustingHttpHandler(root, IPAddress.Parse(coverIp), coverPort);
        FastTcpRawExitSession? rawExit = null;
        IEntryTcpFlow[] opened = new IEntryTcpFlow[flows];
        try
        {
            var bootstrap = new ClientHostFastTcpBootstrapOptions
            {
                CoverBaseUri = new Uri($"https://{Domain}:{coverPort}/"),
                BearerToken = bearer,
                TargetPort = rawPort,
                HttpHandler = handler,
                LocalAddress = clientIp,
                ServerEndPoint = new IPEndPoint(serverIp, rawPort),
                AdmissionKey = admissionKey,
                OsTemplate = FakeTcpAppearanceOsTemplate.Linux,
            };
            ClientHostFastTcpBootstrapContext context = await ClientHostFastTcpBootstrap.AcquireAsync(bootstrap, timeout.Token).ConfigureAwait(false);
            rawExit = new FastTcpRawExitSession("product-raw-node", new FastTcpRawExitOptions
            {
                NodeId = "product-raw-node",
                ServerName = Domain,
                TrustRoots = [root],
                Device = new FastTcpRawDeviceOptions { LinuxTunInterface = iface, ReceiveBatchSize = 32, PollMilliseconds = 20 },
                TlsBackend = StreamCoreTlsBackend.Portable,
                HandshakeTimeout = TimeSpan.FromSeconds(30),
                AdmissionTimeout = TimeSpan.FromSeconds(30),
                ProtocolProfile = FastTcpRawProtocolProfile.LossyWan,
            });
            await rawExit.ConfigureFastTcpAsync(context, timeout.Token).ConfigureAwait(false);
            await rawExit.StartAsync(timeout.Token).ConfigureAwait(false);
            await Task.WhenAll(Enumerable.Range(0, flows).Select(async flowIndex =>
                opened[flowIndex] = await rawExit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, backendPort), timeout.Token).ConfigureAwait(false))).ConfigureAwait(false);
            Process process = Process.GetCurrentProcess();
            long[][] submitTicks = new long[flows][];
            TimeSpan[] warmupCpu = new TimeSpan[flows];
            object cpuGate = new();
            process.Refresh();
            TimeSpan cpuBefore = process.TotalProcessorTime;
            var writers = new Task[flows];
            for (int f = 0; f < flows; f++)
            {
                int flowIndex = f;
                ulong flowSeed = FlowSeed(seed, flowIndex);
                writers[f] = Task.Run(async () =>
                {
                    byte[] chunk = new byte[ChunkBytes];
                    long[] ticks = new long[chunkCount];
                    long startTick = Stopwatch.GetTimestamp();
                    for (int i = 0; i < chunkCount; i++)
                    {
                        FastTcpWeakNetBench.FillChunk(chunk, i, flowSeed);
                        ticks[i] = Stopwatch.GetTimestamp();
                        await opened[flowIndex].WriteAsync(chunk, timeout.Token).ConfigureAwait(false);
                        if (i + 1 == warmupChunks) { lock (cpuGate) { process.Refresh(); warmupCpu[flowIndex] = process.TotalProcessorTime; } }
                    }
                    await opened[flowIndex].CompleteWritesAsync(timeout.Token).ConfigureAwait(false);
                    submitTicks[flowIndex] = ticks;
                }, timeout.Token);
            }
            await Task.WhenAll(writers).WaitAsync(timeout.Token).ConfigureAwait(false);
            process.Refresh();
            TimeSpan cpuAfter = process.TotalProcessorTime;
            TimeSpan cpuWarmupEnd = warmupCpu.Max();
            await WaitForFileAsync(Path.Combine(runDir, "server-result.json"), timeoutSeconds, "server-result.json").ConfigureAwait(false);
            Dictionary<string, object?>? clientStreamCore = ReadClientStreamCoreStats(opened);
            var result = new Dictionary<string, object?>
            {
                ["role"] = "client",
                ["transportMode"] = "product-lossywan-mux",
                ["totalBytes"] = totalBytes,
                ["expectedChunks"] = chunkCount,
                ["flows"] = flows,
                ["flowSubmitTicks"] = submitTicks,
                ["bootstrapHttpRequests"] = handler.Requests,
                ["streamCore"] = clientStreamCore,
                ["cpuSecondsTotal"] = (cpuAfter - cpuBefore).TotalSeconds,
                ["cpuSecondsWarmupAndSetup"] = (cpuWarmupEnd - cpuBefore).TotalSeconds,
                ["cpuSecondsAfterWarmup"] = (cpuAfter - cpuWarmupEnd).TotalSeconds,
                ["cpuAccounting"] = "client process CPU from before first flow write to after all flows CompleteWritesAsync; warmup boundary sampled when the last flow completes its warmup chunks",
            };
            File.WriteAllText(Path.Combine(runDir, "client-result.json"), JsonSerializer.Serialize(result));
            Console.WriteLine("PRODUCT_RAW_CLIENT_DONE bytesPerFlow=" + totalBytes + " flows=" + flows + " cpu=" + (cpuAfter - cpuBefore).TotalSeconds.ToString("F3", CultureInfo.InvariantCulture));
        }
        finally
        {
            timeout.Cancel();
            foreach (IEntryTcpFlow? flow in opened) { if (flow is not null) { try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } } }
            if (rawExit is not null) { try { await rawExit.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
            handler.DisposeInner();
        }
    }

    private static async Task WaitForFileAsync(string path, int timeoutSeconds, string what)
    {
        long deadline = Stopwatch.GetTimestamp() + (long)(timeoutSeconds * Stopwatch.Frequency);
        while (!File.Exists(path))
        {
            if (Stopwatch.GetTimestamp() >= deadline) throw new TimeoutException("Timed out waiting for " + what + ": " + path);
            await Task.Delay(50).ConfigureAwait(false);
        }
    }

    private static string BuildServerConfigJson(string certPath, string keyPath, string storeDir, string rawIp, int rawPort, string coverIp, int coverPort, int backendPort)
    {
        var document = new JsonObject
        {
            ["version"] = 1,
            ["domains"] = new JsonArray { Domain },
            ["listeners"] = new JsonArray
            {
                new JsonObject { ["id"] = "primary", ["bind"] = coverIp, ["port"] = coverPort },
                new JsonObject { ["id"] = "cover-loopback", ["bind"] = "127.0.0.1", ["port"] = coverPort },
            },
            ["certificate"] = new JsonObject
            {
                ["kind"] = "manualPem",
                ["certificate"] = new JsonObject { ["path"] = certPath },
                ["privateKey"] = new JsonObject { ["path"] = keyPath },
            },
            ["cover"] = new JsonObject { ["mode"] = "welcome", ["welcome"] = new JsonObject { ["brandName"] = "Lingran Product Raw Lab" } },
            ["quicStream"] = new JsonObject
            {
                ["bind"] = rawIp,
                ["port"] = rawPort,
                ["tokenStoreDirectory"] = storeDir,
                ["allow"] = new JsonArray
                {
                    new JsonObject { ["cidr"] = "127.0.0.1/32", ["ports"] = new JsonArray { backendPort } },
                },
                ["profile"] = "streamCoreV1",
                ["tcpFallback"] = false,
                ["tlsBackend"] = "portable",
                ["maxConcurrentSessions"] = 8,
                ["maxConcurrentFlows"] = 16,
            },
        };
        return document.ToJsonString();
    }

    private sealed record PkiFixture(X509Certificate2 Root, string CertificatePem, string PrivateKeyPem) : IDisposable
    { public void Dispose() => Root.Dispose(); }

    private static PkiFixture CreatePki()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using RSA rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest("CN=Lingran Product Raw Lab Root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));
        using RSA leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest("CN=" + Domain, leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(Domain);
        leafRequest.CertificateExtensions.Add(san.Build());
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 issued = leafRequest.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(1), serial);
        using X509Certificate2 leaf = issued.CopyWithPrivateKey(leafKey);
        string certificatePem = leaf.ExportCertificatePem().TrimEnd() + "\n" + root.ExportCertificatePem().TrimEnd() + "\n";
        string privateKeyPem = leafKey.ExportPkcs8PrivateKeyPem();
        return new PkiFixture(root, certificatePem, privateKeyPem);
    }

    public static Task<int> RunSelfCheckAsync()
    {
        try
        {
            using PkiFixture pki = CreatePki();
            string fixtureRoot = Path.Combine(Path.GetTempPath(), "lingran-product-raw-selftest");
            string json = BuildServerConfigJson(Path.Combine(fixtureRoot, "cover.pem"), Path.Combine(fixtureRoot, "cover-key.pem"), Path.Combine(fixtureRoot, "tokens"), "10.77.0.2", 18443, "10.88.0.2", 19443, 5555);
            ConfigResult<ServerConfig> parsed = ConfigCodec.ParseServer(json);
            if (!parsed.IsValid) throw new InvalidOperationException("Generated config rejected: " + string.Join(" | ", parsed.Diagnostics.Select(d => d.Code + " " + d.Path + ": " + d.Message)));
            ServerConfig config = parsed.GetDocumentOrThrow();
            if (config.QuicStream is null || config.QuicStream.Profile != QuicStreamProfile.StreamCoreV1 || config.QuicStream.TcpFallbackEnabled || config.QuicStream.Bind != "10.77.0.2" || config.QuicStream.Port != 18443)
                throw new InvalidOperationException("Generated StreamCore raw host configuration did not preserve the expected bind/profile.");
            if (config.Listeners.Length != 2
                || !config.Listeners.Any(l => l.Id == "primary" && l.Bind == "10.88.0.2" && l.Port == 19443)
                || !config.Listeners.Any(l => l.Id == "cover-loopback" && l.Bind == "127.0.0.1" && l.Port == 19443))
                throw new InvalidOperationException("Generated cover listeners must expose both the veth bootstrap endpoint and the loopback cover backend endpoint.");
            using X509Certificate2 leaf = X509Certificate2.CreateFromPem(pki.CertificatePem);
            if (!string.Equals(leaf.GetNameInfo(X509NameType.DnsName, false), Domain, StringComparison.Ordinal) || !pki.PrivateKeyPem.Contains("BEGIN PRIVATE KEY", StringComparison.Ordinal))
                throw new InvalidOperationException("Generated PKI fixture is missing the expected DNS identity or PKCS#8 private key.");
            Console.WriteLine("PRODUCT_RAW_CONFIG_OK profile=streamCoreV1 bind=10.77.0.2:18443 tcpFallback=false certPemChain=2 pki=RSA2048");
            return Task.FromResult(0);
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("PRODUCT_RAW_CONFIG_FAILED " + exception.Message);
            return Task.FromResult(1);
        }
    }

    private sealed class ReusableTrustingHttpHandler : HttpMessageHandler
    {
        private readonly X509Certificate2 _root;
        private readonly SocketsHttpHandler _handler;
        private readonly HttpClient _client;
        private int _requests;

        public ReusableTrustingHttpHandler(X509Certificate2 root, IPAddress connectAddress, int connectPort)
        {
            _root = root;
            _handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                AutomaticDecompression = DecompressionMethods.None,
                ConnectCallback = async (context, cancellationToken) =>
                {
                    var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    try
                    {
                        await socket.ConnectAsync(new IPEndPoint(connectAddress, connectPort), cancellationToken).ConfigureAwait(false);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch
                    {
                        socket.Dispose();
                        throw;
                    }
                },
                SslOptions = new SslClientAuthenticationOptions
                {
                    EnabledSslProtocols = SslProtocols.Tls13,
                    RemoteCertificateValidationCallback = Validate,
                },
            };
            _client = new HttpClient(_handler, disposeHandler: false);
        }

        public int Requests => Volatile.Read(ref _requests);

        private bool Validate(object? sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
        {
            if (certificate is null || (errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) return false;
            using var leaf = new X509Certificate2(certificate);
            using var custom = new X509Chain();
            custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            custom.ChainPolicy.CustomTrustStore.Add(_root);
            custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            return custom.Build(leaf);
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requests);
            using var forwarded = new HttpRequestMessage(request.Method, request.RequestUri);
            foreach (var header in request.Headers) forwarded.Headers.TryAddWithoutValidation(header.Key, header.Value);
            return await _client.SendAsync(forwarded, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        }

        protected override void Dispose(bool disposing)
        {
            // FakeTcpBootstrapHttpClient disposes its handler after each fetch; the raw exit reuses the options for
            // later flows, so keep the pinned-root transport alive until DisposeInner at the end of the fixture.
        }

        public void DisposeInner()
        {
            _client.Dispose();
            _handler.Dispose();
        }
    }

    public static async Task<int> RunMatrixAsync(string[] args)
    {
        string runDir = "";
        string cells = "1/20;1/120;5/20;5/120";
        int totalMib = 32, warmupMib = 8, queueKib = 1024, reps = 1, timeoutSeconds = 120, flows = 1;
        double linkMbps = 100.0;
        ulong seed = 7;
        string? outPath = null;
        string prefix = "";
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            string Value() => i + 1 < args.Length ? args[++i] : throw new ArgumentException("Missing value after " + arg);
            switch (arg)
            {
                case "--run-dir": runDir = Value(); break;
                case "--cells": cells = Value(); break;
                case "--bytes-mib": totalMib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--warmup-mib": warmupMib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--queue-kib": queueKib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--link-mbps": linkMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--seed": seed = ulong.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--reps": reps = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--flows": flows = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--timeout-seconds": timeoutSeconds = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--out": outPath = Value(); break;
                case "--prefix": prefix = Value(); break;
                default: throw new ArgumentException("Unknown product-raw-matrix argument: " + arg);
            }
        }
        if (!OperatingSystem.IsLinux()) { Console.Error.WriteLine("product-raw-matrix requires Linux root, ip/tc netem and TUN support; nothing was changed."); return 3; }
        if (RawTunWeakNetExperiment.GetEffectiveUid() != 0) { Console.Error.WriteLine("product-raw-matrix requires root for its own network namespaces; nothing was changed."); return 1; }
        if (string.IsNullOrWhiteSpace(runDir)) throw new ArgumentException("--run-dir is required.");
        if (totalMib < 1 || warmupMib < 1 || warmupMib >= totalMib || flows is < 1 or > 8) throw new ArgumentException("Invalid bytes/warmup/flows.");
        runDir = Path.GetFullPath(runDir);
        if (Directory.Exists(runDir) && Directory.EnumerateFileSystemEntries(runDir).Any()) throw new ArgumentException("--run-dir must be empty/new: " + runDir);
        Directory.CreateDirectory(runDir);
        string suffix = Guid.NewGuid().ToString("N")[..6];
        if (string.IsNullOrEmpty(prefix)) prefix = "t2prod-" + suffix;
        string nsClient = prefix + "-c", nsServer = prefix + "-s";
        string existingNamespaces = await RawTunWeakNetExperiment.RunCaptureInternalAsync("ip", new[] { "netns", "list" }).ConfigureAwait(false);
        foreach (string line in existingNamespaces.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            string existing = line.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
            if (existing == nsClient || existing == nsServer) throw new InvalidOperationException("Refusing to touch existing network namespace '" + existing + "'.");
        }
        Console.WriteLine("PRODUCT_RAW_MATRIX_START runDir=" + runDir + " nsClient=" + nsClient + " nsServer=" + nsServer + " cells=" + cells + " reps=" + reps + " flows=" + flows);
        string vethClient = "vc" + suffix, vethServer = "vs" + suffix;
        string? host = Environment.ProcessPath;
        bool hostIsDotnet = host is not null && Path.GetFileNameWithoutExtension(host).Equals("dotnet", StringComparison.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(host)) throw new InvalidOperationException("Environment.ProcessPath is unavailable.");
        string hostAssembly = Path.Combine(AppContext.BaseDirectory, "Lingran.FastTcp.Experiment.dll");
        bool anyInvalid = false, stop = false;
        try
        {
            foreach (string cell in cells.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string[] parts = cell.Split('/', StringSplitOptions.TrimEntries);
                if (parts.Length != 2 || !double.TryParse(parts[0], NumberStyles.Float, CultureInfo.InvariantCulture, out double lossPct) ||
                    !double.TryParse(parts[1], NumberStyles.Float, CultureInfo.InvariantCulture, out double rttMs))
                    throw new ArgumentException("cell must look like lossPct/rttMs: " + cell);
                if (stop) break;
                for (int rep = 1; rep <= reps; rep++)
                {
                    if (stop) break;
                    string label = "product-loss" + lossPct.ToString(CultureInfo.InvariantCulture) + "-rtt" + rttMs.ToString(CultureInfo.InvariantCulture) + "-f" + flows + "-r" + rep;
                    string cellDir = Path.Combine(runDir, label);
                    Directory.CreateDirectory(cellDir);
                    string? failure = null;
                    Process? serverProcess = null, clientProcess = null;
                    Task<string>? serverOut = null, serverErr = null, clientOut = null, clientErr = null;
                    try
                    {
                        await RawTunWeakNetExperiment.SetupTopologyAsync(nsClient, nsServer, vethClient, vethServer, rttMs, lossPct, 0.0, linkMbps, queueKib).ConfigureAwait(false);
                        string sourceNat = await AddCoverSourceNatAsync(nsClient, vethClient).ConfigureAwait(false);
                        await RawTunWeakNetExperiment.DumpTopologyAsync(cellDir, nsClient, nsServer, vethClient, vethServer).ConfigureAwait(false);
                        await File.AppendAllTextAsync(Path.Combine(cellDir, "topology.txt"), "cover source NAT (client namespace only): " + sourceNat + Environment.NewLine + "server nonlocal bind: net.ipv4.ip_nonlocal_bind=1" + Environment.NewLine).ConfigureAwait(false);
                        List<string> baseArgs = new()
                        {
                            "--interface", "t2tun", "--server-ip", "10.77.0.2", "--client-ip", "10.77.0.1", "--port", "18443", "--cover-port", "19443",
                            "--bytes-mib", totalMib.ToString(CultureInfo.InvariantCulture), "--warmup-mib", warmupMib.ToString(CultureInfo.InvariantCulture),
                            "--flows", flows.ToString(CultureInfo.InvariantCulture), "--seed", seed.ToString(CultureInfo.InvariantCulture), "--timeout-seconds", timeoutSeconds.ToString(CultureInfo.InvariantCulture),
                        };
                        (serverProcess, serverOut, serverErr) = RawTunWeakNetExperiment.StartRole(host, hostIsDotnet, hostAssembly, nsServer, cellDir, "server", baseArgs, "product-raw-tun");
                        await RawTunWeakNetExperiment.WaitReadyOrExitAsync(Path.Combine(cellDir, "ready.json"), serverProcess, 25, serverOut, serverErr).ConfigureAwait(false);
                        (clientProcess, clientOut, clientErr) = RawTunWeakNetExperiment.StartRole(host, hostIsDotnet, hostAssembly, nsClient, cellDir, "client", baseArgs, "product-raw-tun");
                        bool serverOk = await RawTunWeakNetExperiment.WaitExitAsync(serverProcess, timeoutSeconds + 20).ConfigureAwait(false);
                        bool clientOk = await RawTunWeakNetExperiment.WaitExitAsync(clientProcess, timeoutSeconds + 20).ConfigureAwait(false);
                        if (!serverOk || !clientOk) failure = "role process timeout or exit failure: serverOk=" + serverOk + " clientOk=" + clientOk;
                        else if (serverProcess.ExitCode != 0 || clientProcess.ExitCode != 0) failure = "role exit codes server=" + serverProcess.ExitCode + " client=" + clientProcess.ExitCode;
                        if (failure is null)
                        {
                            string serverResultPath = Path.Combine(cellDir, "server-result.json");
                            string clientResultPath = Path.Combine(cellDir, "client-result.json");
                            if (!File.Exists(serverResultPath) || !File.Exists(clientResultPath)) failure = "missing role result JSON files";
                            else
                            {
                                using JsonDocument serverDoc = JsonDocument.Parse(File.ReadAllText(serverResultPath));
                                using JsonDocument clientDoc = JsonDocument.Parse(File.ReadAllText(clientResultPath));
                                string rawResult = BuildProductResult(label, lossPct, rttMs, linkMbps, totalMib, warmupMib, queueKib, flows, seed, serverDoc.RootElement, clientDoc.RootElement, serverProcess.ExitCode, clientProcess.ExitCode, vethClient, vethServer, nsClient, nsServer);
                                Console.WriteLine("WEAKNET_PRODUCT_RAW " + rawResult);
                                if (!string.IsNullOrEmpty(outPath))
                                {
                                    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
                                    File.AppendAllText(outPath, rawResult + Environment.NewLine);
                                }
                                using JsonDocument check = JsonDocument.Parse(rawResult);
                                if (!check.RootElement.GetProperty("valid").GetBoolean()) anyInvalid = true;
                            }
                        }
                    }
                    catch (Exception exception)
                    {
                        failure = exception.Message;
                        Console.Error.WriteLine("product-raw-matrix cell error " + label + ": " + exception);
                    }
                    finally
                    {
                        foreach (Process? p in new[] { serverProcess, clientProcess })
                        {
                            if (p is null) continue;
                            try { if (!p.HasExited) p.Kill(entireProcessTree: true); await p.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch (Exception) { }
                        }
                        await RawTunWeakNetExperiment.DumpRoleLogAsync(cellDir, "server.out", serverOut).ConfigureAwait(false);
                        await RawTunWeakNetExperiment.DumpRoleLogAsync(cellDir, "server.err", serverErr).ConfigureAwait(false);
                        await RawTunWeakNetExperiment.DumpRoleLogAsync(cellDir, "client.out", clientOut).ConfigureAwait(false);
                        await RawTunWeakNetExperiment.DumpRoleLogAsync(cellDir, "client.err", clientErr).ConfigureAwait(false);
                        try { serverProcess?.Dispose(); } catch (Exception) { }
                        try { clientProcess?.Dispose(); } catch (Exception) { }
                        try { await RawTunWeakNetExperiment.RunCheckedAsync("ip", new[] { "netns", "del", nsClient }, ignoreFailure: true).ConfigureAwait(false); } catch (Exception) { }
                        try { await RawTunWeakNetExperiment.RunCheckedAsync("ip", new[] { "netns", "del", nsServer }, ignoreFailure: true).ConfigureAwait(false); } catch (Exception) { }
                    }
                    if (failure is not null)
                    {
                        anyInvalid = true;
                        string errorLine = JsonSerializer.Serialize(new Dictionary<string, object?>
                        {
                            ["kind"] = "fasttcp-product-raw-tun", ["layer"] = "product", ["label"] = label, ["valid"] = false, ["error"] = failure,
                            ["lossPct"] = lossPct, ["rttMs"] = rttMs, ["linkMbps"] = linkMbps, ["flows"] = flows, ["seed"] = seed,
                        });
                        Console.WriteLine("WEAKNET_PRODUCT_RAW " + errorLine);
                        if (!string.IsNullOrEmpty(outPath))
                        {
                            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
                            File.AppendAllText(outPath, errorLine + Environment.NewLine);
                        }
                        stop = true;
                    }
                }
            }
        }
        finally
        {
            try { await RawTunWeakNetExperiment.RunCheckedAsync("ip", new[] { "netns", "del", nsClient }, ignoreFailure: true).ConfigureAwait(false); } catch (Exception) { }
            try { await RawTunWeakNetExperiment.RunCheckedAsync("ip", new[] { "netns", "del", nsServer }, ignoreFailure: true).ConfigureAwait(false); } catch (Exception) { }
        }
        return anyInvalid ? 1 : 0;
    }

    private static ulong FlowSeed(ulong seed, int flowIndex) => seed + (ulong)flowIndex * 1000003UL;

    // Harness-only read-only diagnostics: the shared TunnelCore engines keep the per-session stats provider private.
    // Reflection here adds no product hook or benchmark logic to src; stats are optional evidence, never validity gates.
    private static Delegate? FindStatsProvider(object? target, int depth = 0)
    {
        if (target is null || depth > 4) return null;
        Type type = target.GetType();
        FieldInfo? providerField = type.GetField("_statsProvider", BindingFlags.Instance | BindingFlags.NonPublic);
        if (providerField?.GetValue(target) is Delegate provider) return provider;
        foreach (string name in new[] { "_owner", "_flow" })
        {
            object? child = type.GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(target);
            Delegate? found = FindStatsProvider(child, depth + 1);
            if (found is not null) return found;
        }
        return null;
    }

    private static List<StreamCoreSessionStats> CollectStats(IEnumerable<Delegate> providers)
    {
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var stats = new List<StreamCoreSessionStats>();
        foreach (Delegate provider in providers)
        {
            if (provider.Target is not null && !seen.Add(provider.Target)) continue;
            try
            {
                if (provider.DynamicInvoke() is StreamCoreSessionStats snapshot) stats.Add(snapshot);
            }
            catch (Exception) { }
        }
        return stats;
    }

    private static Dictionary<string, object?>? ReadServerStreamCoreStats(TunnelSessionServer? server)
    {
        if (server is null) return null;
        try
        {
            object? active = typeof(TunnelSessionServer).GetField("_activeMuxes", BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(server);
            if (active is not IEnumerable muxes) return null;
            var providers = new List<Delegate>();
            foreach (object? entry in muxes)
            {
                object? mux = entry;
                Type? entryType = entry?.GetType();
                if (entryType is { IsGenericType: true } && entryType.GetGenericTypeDefinition() == typeof(KeyValuePair<,>))
                    mux = entryType.GetProperty("Key")?.GetValue(entry);
                if (mux is not null && FindStatsProvider(mux) is { } provider) providers.Add(provider);
            }
            return SummarizeStreamCore(CollectStats(providers));
        }
        catch (Exception) { return null; }
    }

    private static Dictionary<string, object?>? ReadClientStreamCoreStats(IEnumerable<IEntryTcpFlow> flows)
    {
        try
        {
            var providers = new List<Delegate>();
            foreach (IEntryTcpFlow flow in flows)
            {
                if (FindStatsProvider(flow) is { } provider) providers.Add(provider);
            }
            return SummarizeStreamCore(CollectStats(providers));
        }
        catch (Exception) { return null; }
    }

    private static Dictionary<string, object?> SummarizeStreamCore(IReadOnlyList<StreamCoreSessionStats> sessions)
    {
        long Sum(Func<StreamCoreSessionStats, long> selector) => sessions.Sum(selector);
        return new Dictionary<string, object?>
        {
            ["sessionSnapshots"] = sessions.Count,
            ["sessions"] = sessions.ToArray(),
            ["appBytesSent"] = Sum(s => s.AppBytesSent),
            ["appBytesReceived"] = Sum(s => s.AppBytesReceived),
            ["datagramsSent"] = Sum(s => s.DatagramsSent),
            ["datagramsReceived"] = Sum(s => s.DatagramsReceived),
            ["reportsBuilt"] = Sum(s => s.ReportsBuilt),
            ["reportsReceived"] = Sum(s => s.ReportsReceived),
            ["invalidReports"] = Sum(s => s.InvalidReports),
            ["replayReports"] = Sum(s => s.ReplayReports),
            ["blocksSent"] = Sum(s => s.BlocksSent),
            ["blocksReceived"] = Sum(s => s.BlocksReceived),
            ["blocksRecoveredWithFec"] = Sum(s => s.BlocksRecoveredWithFec),
            ["blocksCompletedDirect"] = Sum(s => s.BlocksCompletedDirect),
            ["blocksSealedPartial"] = Sum(s => s.BlocksSealedPartial),
            ["blocksSealedWithZeroParity"] = Sum(s => s.BlocksSealedWithZeroParity),
            ["decodeFailures"] = Sum(s => s.DecodeFailures),
            ["harqRedundantRepairs"] = Sum(s => s.HarqRedundantRepairs),
            ["harqRepairPacketsSent"] = Sum(s => s.HarqRepairPacketsSent),
            ["harqRepairPacketsReceived"] = Sum(s => s.HarqRepairPacketsReceived),
            ["extraRepairRowsSent"] = Sum(s => s.ExtraRepairRowsSent),
            ["extraRepairPacketsReceived"] = Sum(s => s.ExtraRepairPacketsReceived),
            ["repairQueueDropped"] = Sum(s => s.RepairQueueDropped),
            ["repairBytesRateLimited"] = Sum(s => s.RepairBytesRateLimited),
            ["repairBytesReportLimited"] = Sum(s => s.RepairBytesReportLimited),
            ["windowEvictions"] = Sum(s => s.WindowEvictions),
            ["controlCongestionEvents"] = Sum(s => s.ControlCongestionEvents),
            ["controlProbes"] = Sum(s => s.ControlProbes),
            ["reportAuthenticationEnabledAll"] = sessions.Count > 0 && sessions.All(s => s.ReportAuthenticationEnabled),
            ["reportAuthenticationFailures"] = Sum(s => s.ReportAuthenticationFailures),
            ["reportAuthenticationPreKeyRejections"] = Sum(s => s.ReportAuthenticationPreKeyRejections),
            ["peerSupportsWireV3All"] = sessions.Count > 0 && sessions.All(s => s.PeerSupportsWireV3),
            ["v3PacketsSent"] = Sum(s => s.V3PacketsSent),
            ["v3PacketsReceived"] = Sum(s => s.V3PacketsReceived),
            ["controlStates"] = sessions.Select(s => s.ControlState).Distinct().ToArray(),
        };
    }

    private static long NestedLong(JsonElement root, string parent, string child)
    {
        if (root.TryGetProperty(parent, out JsonElement p) && p.ValueKind == JsonValueKind.Object && p.TryGetProperty(child, out JsonElement v) && v.ValueKind == JsonValueKind.Number) return v.GetInt64();
        return 0;
    }

    private static bool NestedBool(JsonElement root, string parent, string child)
    {
        if (root.TryGetProperty(parent, out JsonElement p) && p.ValueKind == JsonValueKind.Object && p.TryGetProperty(child, out JsonElement v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False) return v.GetBoolean();
        return false;
    }

    private static async Task<string> AddCoverSourceNatAsync(string nsClient, string vethClient)
    {
        // The one-time bootstrap token is bound to the HTTPS connection's source address and later redeemed by
        // the raw appearance packet's source address. Real clients use the same public IP for both; this lab has
        // an underlay veth IP, so source-NAT only cover-port TCP inside our own client namespace to the virtual
        // raw client IP. Raw appearance packets use destination port 18443 and are never matched.
        var errors = new List<string>();
        foreach (string binary in new[] { "iptables", "iptables-nft", "iptables-legacy" })
        {
            try
            {
                string[] rule = { "-t", "nat", "-A", "POSTROUTING", "-o", vethClient, "-p", "tcp", "--dport", "19443", "-j", "SNAT", "--to-source", "10.77.0.1" };
                await RawTunWeakNetExperiment.RunCheckedAsync("ip", new[] { "netns", "exec", nsClient, binary }.Concat(rule).ToArray()).ConfigureAwait(false);
                return binary + " -t nat -A POSTROUTING -o " + vethClient + " -p tcp --dport 19443 -j SNAT --to-source 10.77.0.1";
            }
            catch (Exception exception) { errors.Add(binary + ": " + exception.Message); }
        }
        try
        {
            string[] prefixes = { "ip", "netns", "exec", nsClient, "nft" };
            await RawTunWeakNetExperiment.RunCheckedAsync(prefixes[0], prefixes.Concat(new[] { "add", "table", "ip", "t2prod_nat" }).ToArray()).ConfigureAwait(false);
            await RawTunWeakNetExperiment.RunCheckedAsync(prefixes[0], prefixes.Concat(new[] { "add", "chain", "ip", "t2prod_nat", "postrouting", "{ type nat hook postrouting priority srcnat; policy accept; }" }).ToArray()).ConfigureAwait(false);
            string rule = "add rule ip t2prod_nat postrouting oifname " + vethClient + " tcp dport 19443 snat to 10.77.0.1";
            await RawTunWeakNetExperiment.RunCheckedAsync(prefixes[0], prefixes.Concat(new[] { "add", "rule", "ip", "t2prod_nat", "postrouting", "oifname", vethClient, "tcp", "dport", "19443", "snat", "to", "10.77.0.1" }).ToArray()).ConfigureAwait(false);
            return "nft: " + rule;
        }
        catch (Exception exception) { errors.Add("nft: " + exception.Message); }
        throw new InvalidOperationException("product-raw-matrix needs netfilter NAT inside its own client namespace for cover-only source NAT. No global rule was changed. " + string.Join(" || ", errors));
    }

    private static string BuildProductResult(string label, double lossPct, double rttMs, double linkMbps, int totalMib, int warmupMib, int queueKib, int flows, ulong seed,
        JsonElement server, JsonElement client, int serverExit, int clientExit, string vethClient, string vethServer, string nsClient, string nsServer)
    {
        int chunkCount = (int)((long)totalMib * 1024 * 1024 / ChunkBytes);
        int warmupChunks = (int)((long)warmupMib * 1024 * 1024 / ChunkBytes);
        int measuredChunks = chunkCount - warmupChunks;
        long totalBytes = server.GetProperty("totalBytes").GetInt64();
        long windowBytes = totalBytes - (long)warmupMib * 1024 * 1024;
        double freq = Stopwatch.Frequency;
        string[] expectedHex = Enumerable.Range(0, flows).Select(i => Convert.ToHexString(FastTcpWeakNetBench.ExpectedHash(chunkCount, FlowSeed(seed, i)))).ToArray();
        JsonElement[] serverFlows = server.GetProperty("flowResults").EnumerateArray().ToArray();
        JsonElement[] submitArrays = client.GetProperty("flowSubmitTicks").EnumerateArray().ToArray();
        int[] matchedServer = new int[flows];
        for (int i = 0; i < flows; i++)
        {
            matchedServer[i] = -1;
            for (int s = 0; s < serverFlows.Length; s++)
                if (string.Equals(serverFlows[s].GetProperty("actualSha256").GetString(), expectedHex[i], StringComparison.OrdinalIgnoreCase)) { matchedServer[i] = s; break; }
        }
        int skipChunks = (int)(measuredChunks * TailSkipPercent / 100.0);
        int tailBoundaryIndex = warmupChunks + skipChunks - 1;
        int tailChunks = chunkCount - (tailBoundaryIndex + 1);
        bool exact = serverFlows.Length == flows, shaMatch = serverFlows.Length == flows;
        var allLat = new List<double>();
        var perFlow = new List<Dictionary<string, object?>>();
        long endTick = 0, goodStart = long.MaxValue, postStart = long.MaxValue, tailStart = long.MaxValue;
        for (int i = 0; i < flows; i++)
        {
            if (matchedServer[i] < 0 || i >= submitArrays.Length) { exact = false; shaMatch = false; perFlow.Add(new Dictionary<string, object?> { ["flowIndex"] = i, ["matched"] = false }); continue; }
            JsonElement sf = serverFlows[matchedServer[i]];
            long[] submit = submitArrays[i].EnumerateArray().Select(x => x.GetInt64()).ToArray();
            long[] completion = sf.GetProperty("completionTicks").EnumerateArray().Select(x => x.GetInt64()).ToArray();
            long bytesReceived = sf.GetProperty("bytesReceived").GetInt64();
            string actual = sf.GetProperty("actualSha256").GetString() ?? "";
            bool flowExact = bytesReceived == totalBytes && completion.Length == chunkCount && submit.Length == chunkCount && completion[^1] > 0;
            bool flowSha = string.Equals(expectedHex[i], actual, StringComparison.OrdinalIgnoreCase);
            exact &= flowExact; shaMatch &= flowSha;
            double flowGood = 0, flowPost = 0, flowTail = 0, p50 = 0, p95 = 0, p99 = 0, pMax = 0;
            if (completion.Length == chunkCount && submit.Length == chunkCount && completion[^1] > 0)
            {
                long flowEnd = completion[^1];
                double goodSeconds = (flowEnd - submit[warmupChunks]) / freq;
                double postSeconds = (flowEnd - completion[warmupChunks - 1]) / freq;
                double tailSeconds = (flowEnd - completion[tailBoundaryIndex]) / freq;
                flowGood = windowBytes * 8.0 / goodSeconds / 1e6;
                flowPost = windowBytes * 8.0 / postSeconds / 1e6;
                flowTail = (double)tailChunks * ChunkBytes * 8.0 / tailSeconds / 1e6;
                var lat = new double[measuredChunks];
                for (int j = 0; j < measuredChunks; j++) { lat[j] = (completion[warmupChunks + j] - submit[warmupChunks + j]) * 1000.0 / freq; allLat.Add(lat[j]); }
                var sorted = (double[])lat.Clone(); Array.Sort(sorted);
                p50 = Quantile(sorted, 0.50); p95 = Quantile(sorted, 0.95); p99 = Quantile(sorted, 0.99); pMax = sorted[^1];
                endTick = Math.Max(endTick, flowEnd);
                goodStart = Math.Min(goodStart, submit[warmupChunks]);
                postStart = Math.Min(postStart, completion[warmupChunks - 1]);
                tailStart = Math.Min(tailStart, completion[tailBoundaryIndex]);
            }
            perFlow.Add(new Dictionary<string, object?>
            {
                ["flowIndex"] = i, ["matched"] = true, ["serverFlowIndex"] = matchedServer[i], ["bytesReceived"] = bytesReceived,
                ["actualSha256"] = actual, ["expectedSha256"] = expectedHex[i], ["exactBytes"] = flowExact, ["sha256Match"] = flowSha,
                ["goodputMbps"] = Math.Round(flowGood, 3), ["postWarmupMbps"] = Math.Round(flowPost, 3), ["tailMbps"] = Math.Round(flowTail, 3),
                ["latencyP50Ms"] = Math.Round(p50, 4), ["latencyP95Ms"] = Math.Round(p95, 4), ["latencyP99Ms"] = Math.Round(p99, 4), ["latencyMaxMs"] = Math.Round(pMax, 4),
            });
        }
        double windowSeconds = endTick > 0 && goodStart != long.MaxValue ? (endTick - goodStart) / freq : 0;
        double postWarmupSeconds = endTick > 0 && postStart != long.MaxValue ? (endTick - postStart) / freq : 0;
        double tailSecondsAgg = endTick > 0 && tailStart != long.MaxValue ? (endTick - tailStart) / freq : 0;
        double goodput = windowSeconds > 0 ? flows * windowBytes * 8.0 / windowSeconds / 1e6 : 0;
        double postWarmup = postWarmupSeconds > 0 ? flows * windowBytes * 8.0 / postWarmupSeconds / 1e6 : 0;
        double tailMbps = tailSecondsAgg > 0 ? flows * (double)tailChunks * ChunkBytes * 8.0 / tailSecondsAgg / 1e6 : 0;
        allLat.Sort();
        double p50All = allLat.Count > 0 ? Quantile(allLat.ToArray(), 0.50) : 0;
        double p90All = allLat.Count > 0 ? Quantile(allLat.ToArray(), 0.90) : 0;
        double p95All = allLat.Count > 0 ? Quantile(allLat.ToArray(), 0.95) : 0;
        double p99All = allLat.Count > 0 ? Quantile(allLat.ToArray(), 0.99) : 0;
        double maxAll = allLat.Count > 0 ? allLat[^1] : 0;
        double serverCpu = server.GetProperty("cpuSeconds").GetDouble();
        double clientCpu = client.GetProperty("cpuSecondsTotal").GetDouble();
        double clientPostCpu = client.GetProperty("cpuSecondsAfterWarmup").GetDouble();
        double cpuSeconds = serverCpu + clientCpu;
        double cpuAligned = serverCpu + clientPostCpu;
        double windowGib = flows * (double)windowBytes / (1L << 30);
        JsonElement listener = server.GetProperty("listener");
        long wireBytesForward = listener.GetProperty("bytesReceived").GetInt64();
        long wireBytesReverse = listener.GetProperty("bytesSent").GetInt64();
        long wirePackets = listener.GetProperty("packetsReceived").GetInt64() + listener.GetProperty("packetsSent").GetInt64();
        JsonElement appearance = server.GetProperty("appearance");
        long bootstrapAccepted = appearance.GetProperty("bootstrapTokensAccepted").GetInt64();
        long bootstrapRejected = appearance.GetProperty("bootstrapTokenRejections").GetInt64();
        long coverBackendConnections = appearance.GetProperty("coverBackendConnections").GetInt64();
        long runtimeAccepted = server.GetProperty("runtimeAcceptedSessions").GetInt64();
        long bootstrapHttpRequests = client.GetProperty("bootstrapHttpRequests").GetInt64();
        long bootstrapRedeemed = server.GetProperty("bootstrapRedeemed").GetInt64();
        long appearanceAccepted = appearance.GetProperty("acceptedSessions").GetInt64();
        JsonElement tunnel = server.TryGetProperty("tunnel", out JsonElement tv) && tv.ValueKind == JsonValueKind.Object ? tv : default;
        long flowsOpened = tunnel.ValueKind == JsonValueKind.Object ? tunnel.GetProperty("flowsOpened").GetInt64() : 0;
        long tunnelAccepted = tunnel.ValueKind == JsonValueKind.Object ? tunnel.GetProperty("acceptedSessions").GetInt64() : 0;
        long tunnelActive = tunnel.ValueKind == JsonValueKind.Object ? tunnel.GetProperty("activeSessions").GetInt64() : 0;
        long tunnelActiveFlows = tunnel.ValueKind == JsonValueKind.Object ? tunnel.GetProperty("activeFlows").GetInt64() : 0;
        long flowWindowStalls = tunnel.ValueKind == JsonValueKind.Object ? tunnel.GetProperty("flowWindowStalls").GetInt64() : 0;
        double flowWindowStallMs = tunnel.ValueKind == JsonValueKind.Object ? tunnel.GetProperty("flowWindowStallMilliseconds").GetDouble() : 0;
        const long expectedSharedSessions = 1;
        bool valid = exact && shaMatch && serverExit == 0 && clientExit == 0 && bootstrapAccepted == expectedSharedSessions && bootstrapRedeemed == expectedSharedSessions && bootstrapHttpRequests == expectedSharedSessions && bootstrapRejected == 0 && coverBackendConnections == 0 && flowsOpened == flows && runtimeAccepted == expectedSharedSessions && appearanceAccepted == expectedSharedSessions && tunnelAccepted == expectedSharedSessions;
        var rawConfig = new Dictionary<string, object?>
        {
            ["protocolProfile"] = "lossyWan",
            ["rawTransportMode"] = "product-lossywan-mux",
            ["transport"] = "linux-tun",
            ["tlsBackend"] = "portable",
            ["recordLook"] = true,
            ["rawPacketIo"] = true,
            ["lossPct"] = lossPct, ["reverseLossPct"] = 0.0, ["rttMs"] = rttMs, ["linkMbps"] = linkMbps,
            ["bytesMiB"] = totalMib, ["warmupMiB"] = warmupMib, ["chunkKiB"] = ChunkBytes / 1024, ["queueKiB"] = queueKib,
            ["flows"] = flows, ["seed"] = seed,
            ["flowReceiveWindowBytes"] = 4 * 1024 * 1024, ["adaptiveFlowWindow"] = true,
            ["adaptiveFlowWindowMinBytes"] = 1024 * 1024, ["adaptiveFlowWindowBdpFactor"] = 2.0, ["adaptiveFlowWindowUpgradeMbps"] = 35.0,
            ["topology"] = "two netns, real ServerHost+Kestrel cover/bootstrap + product raw TUN lossyWan mux; veth " + vethClient + "/" + vethServer + ", tc netem on both veth egress",
            ["namespaces"] = nsClient + "," + nsServer,
        };
        var result = new Dictionary<string, object?>
        {
            ["kind"] = "fasttcp-product-raw-tun",
            ["layer"] = "product",
            ["label"] = label,
            ["valid"] = valid,
            ["exactBytes"] = exact,
            ["sha256Match"] = shaMatch,
            ["sha256Skipped"] = false,
            ["expectedSha256"] = expectedHex,
            ["bytesRead"] = server.GetProperty("bytesReceived").GetInt64(),
            ["totalBytes"] = totalBytes,
            ["flows"] = flows,
            ["warmupBytes"] = (long)warmupMib * 1024 * 1024,
            ["windowBytes"] = windowBytes,
            ["chunkBytes"] = ChunkBytes,
            ["windowSeconds"] = Math.Round(windowSeconds, 6),
            ["postWarmupSeconds"] = Math.Round(postWarmupSeconds, 6),
            ["tailSeconds"] = Math.Round(tailSecondsAgg, 6),
            ["goodputMbps"] = Math.Round(goodput, 3),
            ["postWarmupMbps"] = Math.Round(postWarmup, 3),
            ["tailMbps"] = Math.Round(tailMbps, 3),
            ["tailSkipPercent"] = TailSkipPercent,
            ["tailChunks"] = tailChunks,
            ["cpuSeconds"] = Math.Round(cpuSeconds, 6),
            ["cpuSecondsPerGiB"] = Math.Round(cpuSeconds / windowGib, 3),
            ["cpuAccounting"] = "APPROXIMATE two-process CPU: server warmup-boundary->all backend reads + client before first write->after all CompleteWrites; includes client setup/warmup",
            ["serverCpuSeconds"] = Math.Round(serverCpu, 6),
            ["clientCpuWarmupAndSetupSeconds"] = Math.Round(client.GetProperty("cpuSecondsWarmupAndSetup").GetDouble(), 6),
            ["clientCpuAfterWarmupSeconds"] = Math.Round(clientPostCpu, 6),
            ["cpuMeasuredAlignedSeconds"] = Math.Round(cpuAligned, 6),
            ["cpuMeasuredAlignedSecondsPerGiB"] = Math.Round(cpuAligned / windowGib, 3),
            ["latencyP50Ms"] = Math.Round(p50All, 4),
            ["latencyP90Ms"] = Math.Round(p90All, 4),
            ["latencyP95Ms"] = Math.Round(p95All, 4),
            ["latencyP99Ms"] = Math.Round(p99All, 4),
            ["latencyMaxMs"] = Math.Round(maxAll, 4),
            ["perFlow"] = perFlow,
            ["wireBytes"] = wireBytesForward + wireBytesReverse,
            ["wireBytesForward"] = wireBytesForward,
            ["wireBytesReverse"] = wireBytesReverse,
            ["wireTotalPackets"] = wirePackets,
            ["wireTotalPps"] = windowSeconds > 0 ? Math.Round(wirePackets / windowSeconds, 2) : 0,
            ["bootstrapAccepted"] = bootstrapAccepted,
            ["bootstrapRejected"] = bootstrapRejected,
            ["bootstrapRedeemed"] = bootstrapRedeemed,
            ["bootstrapHttpRequests"] = bootstrapHttpRequests,
            ["runtimeAcceptedSessions"] = runtimeAccepted,
            ["appearanceAcceptedSessions"] = appearanceAccepted,
            ["tunnelAcceptedSessions"] = tunnelAccepted,
            ["tunnelActiveSessions"] = tunnelActive,
            ["tunnelActiveFlows"] = tunnelActiveFlows,
            ["expectedSharedSessions"] = expectedSharedSessions,
            ["coverBackendConnections"] = coverBackendConnections,
            ["harqRepairPacketsSent"] = NestedLong(client, "streamCore", "harqRepairPacketsSent"),
            ["harqRepairPacketsReceived"] = NestedLong(server, "streamCore", "harqRepairPacketsReceived"),
            ["extraRepairRowsSent"] = NestedLong(client, "streamCore", "extraRepairRowsSent"),
            ["extraRepairPacketsReceived"] = NestedLong(server, "streamCore", "extraRepairPacketsReceived"),
            ["decodeFailures"] = NestedLong(client, "streamCore", "decodeFailures") + NestedLong(server, "streamCore", "decodeFailures"),
            ["serverDecodeFailures"] = NestedLong(server, "streamCore", "decodeFailures"),
            ["clientDecodeFailures"] = NestedLong(client, "streamCore", "decodeFailures"),
            ["serverReportAuthenticationEnabled"] = NestedBool(server, "streamCore", "reportAuthenticationEnabledAll"),
            ["clientReportAuthenticationEnabled"] = NestedBool(client, "streamCore", "reportAuthenticationEnabledAll"),
            ["serverReportAuthenticationFailures"] = NestedLong(server, "streamCore", "reportAuthenticationFailures"),
            ["clientReportAuthenticationFailures"] = NestedLong(client, "streamCore", "reportAuthenticationFailures"),
            ["tlsVersion"] = "TLS1.3 enforced by StreamCoreTlsSecurity/Kestrel cover; portable backend for StreamCore",
            ["alpn"] = "ts1-streamcore/1 enforced",
            ["reportAuthNegotiated"] = NestedBool(server, "streamCore", "reportAuthenticationEnabledAll") && NestedBool(client, "streamCore", "reportAuthenticationEnabledAll"),
            ["streamCore"] = new Dictionary<string, object?>
            {
                ["server"] = server.TryGetProperty("streamCore", out JsonElement serverSc) ? serverSc.Clone() : null,
                ["client"] = client.TryGetProperty("streamCore", out JsonElement clientSc) ? clientSc.Clone() : null,
            },
            ["flowsOpened"] = flowsOpened,
            ["flowWindowStalls"] = flowWindowStalls,
            ["flowWindowStallMilliseconds"] = Math.Round(flowWindowStallMs, 2),
            ["config"] = rawConfig,
            ["serverExitCode"] = serverExit,
            ["clientExitCode"] = clientExit,
            ["notes"] = "Real product raw lab: StreamCoreServerHost + Kestrel cover front door + real HTTPS bootstrap + bearer store + FastTcpRawServerRuntime over Linux TUN; ClientHostFastTcpBootstrap + FastTcpRawExitSession over Linux TUN; both explicitly lossyWan (shared TunnelCore mux + AdaptiveFlowWindow). Lab netem, NOT WAN; not WinDivert.",
            ["cleanup"] = "owned netns deleted in per-cell finally after role exit; authoritative residual check in driver poststate.txt",
            ["server"] = server.Clone(),
            ["client"] = client.Clone(),
        };
        return JsonSerializer.Serialize(result);
    }

    private static double Quantile(double[] sorted, double quantile)
    {
        if (sorted.Length == 0) return 0;
        int index = (int)Math.Ceiling(sorted.Length * quantile) - 1;
        return sorted[Math.Clamp(index, 0, sorted.Length - 1)];
    }

    private sealed record FlowServerResult(long BytesReceived, string ActualSha256, long[] CompletionTicks);
}
