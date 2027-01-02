using System.Diagnostics;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using Lingran.FairBench;

namespace Lingran.FairBench.Tests;

public sealed class FairBenchTests
{
    [Fact]
    public void PayloadGenerator_IsIndependentOfFillBoundaries()
    {
        var whole = new PayloadGenerator(42);
        byte[] big = new byte[100_003];
        whole.Fill(big);
        var pieces = new PayloadGenerator(42);
        var collected = new List<byte>();
        byte[] small = new byte[13];
        while (collected.Count < big.Length)
        {
            int n = Math.Min(small.Length, big.Length - collected.Count);
            pieces.Fill(small.AsSpan(0, n));
            collected.AddRange(small.AsSpan(0, n).ToArray());
        }
        Assert.Equal(big, collected.ToArray());
        Assert.Equal(ChunkIo.ComputeExpectedHash(42, big.Length, 4096), ChunkIo.ComputeExpectedHash(42, big.Length, 65536));
        var other = new PayloadGenerator(43);
        byte[] otherBytes = new byte[64];
        other.Fill(otherBytes);
        Assert.NotEqual(big.AsSpan(0, 64).ToArray(), otherBytes);
    }

    [Fact]
    public void RunState_RoundTripsAcrossHandles()
    {
        string name = Path.Combine(Path.GetTempPath(), "LingranFairBenchTest_" + Guid.NewGuid().ToString("N") + ".bin");
        using var creator = RunState.Create(name, 1024 * 1024, 64 * 1024, 64 * 1024);
        using var opener = RunState.Open(name);
        opener.SetSubmitTick(10, 123456789);
        opener.SetCompletionTick(10, 123456999);
        Assert.Equal(123456789, creator.GetSubmitTick(10));
        Assert.Equal(123456999, creator.GetCompletionTick(10));
        byte[] hash = Enumerable.Repeat((byte)7, 32).ToArray();
        creator.SetExpectedHash(hash);
        Assert.Equal(hash, opener.GetExpectedHash());
        creator.SetDone();
        Assert.True(opener.IsDone);
        opener.Dispose();
        creator.Dispose();
        try { File.Delete(name); } catch (IOException) { }
    }

    [Fact]
    public void Percentile_UsesNearestRank()
    {
        double[] values = [1, 2, 3, 4, 100];
        Assert.Equal(3, ArgUtil.Percentile(values, 0.50));
        Assert.Equal(100, ArgUtil.Percentile(values, 0.95));
        Assert.Equal(100, ArgUtil.Percentile(values, 1.0));
    }

    [Fact]
    public async Task Shaper_AppliesRttAndForwardLoss()
    {
        string benchDll = LocateBenchDll();
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
        string tmp = Path.Combine(Path.GetTempPath(), "lingran-fairbench-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmp);
        int[] ports = AllocatePorts(5);
        int echoPort = ports[0], listenA = ports[1], bindA = ports[2], listenB = ports[3], bindB = ports[4];
        Child? shaper = null, lossyShaper = null, echo = null;
        try
        {
            echo = new Child(host, benchDll, "udp-echo", "--listen", "127.0.0.1:" + echoPort.ToString(System.Globalization.CultureInfo.InvariantCulture));
            await echo.WaitForStdoutAsync("UDP_ECHO_READY");
            string statsA = Path.Combine(tmp, "shaper-a.json");
            shaper = new Child(host, benchDll, "shaper", "--listen", "127.0.0.1:" + listenA.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--bind", "127.0.0.1:" + bindA.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--server", "127.0.0.1:" + echoPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--rtt-ms", "40", "--loss-pct", "0", "--mbps", "100", "--seed", "7", "--stats", statsA);
            await shaper.WaitForStdoutAsync("SHAPER_READY");
            string probeA = Path.Combine(tmp, "probe-a.json");
            await RunToolAsync(host, benchDll, "probe", "--target", "127.0.0.1:" + listenA.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--count", "12", "--interval-ms", "25", "--timeout-ms", "500", "--out", probeA);
            using (JsonDocument probe = JsonDocument.Parse(File.ReadAllText(probeA)))
            {
                JsonElement ping = probe.RootElement.GetProperty("ping");
                Assert.Equal(12, ping.GetProperty("received").GetInt32());
                Assert.Equal(0.0, ping.GetProperty("lossFraction").GetDouble());
                double mean = ping.GetProperty("rttMs").GetProperty("mean").GetDouble();
                Assert.InRange(mean, 34.0, 90.0);
            }
            shaper.StdinLine("stop");
            Assert.True(shaper.WaitForExit(5000));
            using (JsonDocument stats = JsonDocument.Parse(File.ReadAllText(statsA)))
            {
                JsonElement forward = stats.RootElement.GetProperty("forward");
                Assert.True(forward.GetProperty("PacketsIn").GetInt64() >= 12);
                Assert.Equal(0, forward.GetProperty("RandomLossPackets").GetInt64());
                Assert.Equal(0, forward.GetProperty("QueueDropPackets").GetInt64());
                Assert.True(stats.RootElement.GetProperty("reverse").GetProperty("PacketsOut").GetInt64() >= 12);
            }

            string statsB = Path.Combine(tmp, "shaper-b.json");
            lossyShaper = new Child(host, benchDll, "shaper", "--listen", "127.0.0.1:" + listenB.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--bind", "127.0.0.1:" + bindB.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--server", "127.0.0.1:" + echoPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--rtt-ms", "20", "--loss-pct", "100", "--mbps", "100", "--seed", "7", "--stats", statsB);
            await lossyShaper.WaitForStdoutAsync("SHAPER_READY");
            string probeB = Path.Combine(tmp, "probe-b.json");
            await RunToolAsync(host, benchDll, "probe", "--target", "127.0.0.1:" + listenB.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--count", "5", "--interval-ms", "10", "--timeout-ms", "150", "--out", probeB);
            using (JsonDocument probe = JsonDocument.Parse(File.ReadAllText(probeB)))
            {
                JsonElement ping = probe.RootElement.GetProperty("ping");
                Assert.Equal(0, ping.GetProperty("received").GetInt32());
                Assert.Equal(1.0, ping.GetProperty("lossFraction").GetDouble());
            }
            lossyShaper.StdinLine("stop");
            Assert.True(lossyShaper.WaitForExit(5000));
            using (JsonDocument stats = JsonDocument.Parse(File.ReadAllText(statsB)))
            {
                Assert.True(stats.RootElement.GetProperty("forward").GetProperty("RandomLossPackets").GetInt64() >= 5);
            }
        }
        finally
        {
            shaper?.Dispose();
            lossyShaper?.Dispose();
            echo?.Dispose();
            try { Directory.Delete(tmp, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Shaper_GilbertElliottBurstLoss_IsDeterministicAndBursty()
    {
        string benchDll = LocateBenchDll();
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
        string tmp = Path.Combine(Path.GetTempPath(), "lingran-fairbench-ge-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmp);
        int[] ports = AllocatePorts(5);
        int echoPort = ports[0], listenA = ports[1], bindA = ports[2], listenB = ports[3], bindB = ports[4];
        Child? echo = null;
        try
        {
            echo = new Child(host, benchDll, "udp-echo", "--listen", "127.0.0.1:" + echoPort.ToString(System.Globalization.CultureInfo.InvariantCulture));
            await echo.WaitForStdoutAsync("UDP_ECHO_READY");
            async Task<string> RunOneAsync(string name, int listen, int bind, string statsPath, string probePath)
            {
                Child shaper = new(host, benchDll, "shaper", "--listen", "127.0.0.1:" + listen.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    "--bind", "127.0.0.1:" + bind.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    "--server", "127.0.0.1:" + echoPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    "--rtt-ms", "20", "--loss-pct", "5", "--loss-ge-burst-mean", "4", "--mbps", "100", "--seed", "7",
                    "--queue-kib", "1024", "--stats", statsPath);
                try
                {
                    await shaper.WaitForStdoutAsync("SHAPER_READY");
                    await RunToolAsync(host, benchDll, "probe", "--target", "127.0.0.1:" + listen.ToString(System.Globalization.CultureInfo.InvariantCulture),
                        "--count", "400", "--interval-ms", "0", "--timeout-ms", "10", "--out", probePath);
                    shaper.StdinLine("stop");
                    Assert.True(shaper.WaitForExit(5000));
                    return File.ReadAllText(statsPath);
                }
                finally { shaper.Dispose(); }
            }
            string statsAText = await RunOneAsync("a", listenA, bindA, Path.Combine(tmp, "shaper-a.json"), Path.Combine(tmp, "probe-a.json"));
            string statsBText = await RunOneAsync("b", listenB, bindB, Path.Combine(tmp, "shaper-b.json"), Path.Combine(tmp, "probe-b.json"));
            using JsonDocument statsA = JsonDocument.Parse(statsAText);
            using JsonDocument statsB = JsonDocument.Parse(statsBText);
            JsonElement root = statsA.RootElement;
            Assert.Equal(4.0, root.GetProperty("config").GetProperty("lossGeBurstMeanPackets").GetDouble());
            Assert.Contains("Gilbert-Elliott", root.GetProperty("config").GetProperty("model").GetString());
            Assert.True(root.GetProperty("elapsedSeconds").GetDouble() > 0);
            JsonElement forwardA = root.GetProperty("forward");
            Assert.Equal("gilbert-elliott", forwardA.GetProperty("lossModel").GetString());
            Assert.Equal(400, forwardA.GetProperty("PacketsIn").GetInt64());
            Assert.InRange(forwardA.GetProperty("RandomLossPackets").GetInt64(), 1, 80);
            Assert.True(forwardA.GetProperty("lossBursts").GetInt64() > 0);
            Assert.True(forwardA.GetProperty("maxLossBurstPackets").GetInt64() >= 2);
            JsonElement forwardB = statsB.RootElement.GetProperty("forward");
            Assert.Equal(forwardA.GetProperty("RandomLossPackets").GetInt64(), forwardB.GetProperty("RandomLossPackets").GetInt64());
            Assert.Equal(forwardA.GetProperty("lossBursts").GetInt64(), forwardB.GetProperty("lossBursts").GetInt64());
            Assert.Equal(forwardA.GetProperty("maxLossBurstPackets").GetInt64(), forwardB.GetProperty("maxLossBurstPackets").GetInt64());
        }
        finally
        {
            echo?.Dispose();
            try { Directory.Delete(tmp, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Shaper_MultiEndpoint_RelaysDistinctClientSocketsThroughDistinctServerFacingPorts()
    {
        string benchDll = LocateBenchDll();
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
        string tmp = Path.Combine(Path.GetTempPath(), "lingran-fairbench-multi-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmp);
        int[] ports = AllocatePorts(3);
        int echoPort = ports[0], listenPort = ports[1], bindPort = ports[2];
        Child? shaper = null;
        using var echo = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        echo.Bind(new IPEndPoint(IPAddress.Loopback, echoPort));
        using var cts = new CancellationTokenSource();
        var serverSideSources = new ConcurrentDictionary<string, byte>();
        Task echoTask = Task.Run(async () =>
        {
            byte[] buffer = new byte[2048];
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    EndPoint replyTo = new IPEndPoint(IPAddress.Any, 0);
                    SocketReceiveFromResult result = await echo.ReceiveFromAsync(buffer, SocketFlags.None, replyTo, cts.Token);
                    serverSideSources[result.RemoteEndPoint.ToString()!] = 1;
                    await echo.SendToAsync(buffer.AsMemory(0, result.ReceivedBytes), SocketFlags.None, result.RemoteEndPoint, cts.Token);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (SocketException) when (cts.IsCancellationRequested) { }
        });
        try
        {
            string statsPath = Path.Combine(tmp, "shaper-multi.json");
            shaper = new Child(host, benchDll, "shaper", "--listen", "127.0.0.1:" + listenPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--bind", "127.0.0.1:" + bindPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--server", "127.0.0.1:" + echoPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--rtt-ms", "20", "--loss-pct", "0", "--mbps", "100", "--seed", "3", "--multi-endpoint", "--stats", statsPath);
            await shaper.WaitForStdoutAsync("SHAPER_READY");
            using var c1 = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            using var c2 = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            c1.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            c2.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            c1.ReceiveTimeout = 5000;
            c2.ReceiveTimeout = 5000;
            var target = new IPEndPoint(IPAddress.Loopback, listenPort);
            string Exchange(Socket client, string text)
            {
                byte[] payload = System.Text.Encoding.ASCII.GetBytes(text);
                client.SendTo(payload, target);
                byte[] reply = new byte[2048];
                EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                int received = client.ReceiveFrom(reply, ref from);
                return System.Text.Encoding.ASCII.GetString(reply, 0, received);
            }
            Assert.Equal("alpha-1", Exchange(c1, "alpha-1"));
            Assert.Equal("beta-1", Exchange(c2, "beta-1"));
            Assert.Equal("alpha-2", Exchange(c1, "alpha-2"));
            Assert.Equal("beta-2", Exchange(c2, "beta-2"));
            Assert.Equal(2, serverSideSources.Count);
            shaper.StdinLine("stop");
            Assert.True(shaper.WaitForExit(5000));
            using JsonDocument stats = JsonDocument.Parse(File.ReadAllText(statsPath));
            JsonElement config = stats.RootElement.GetProperty("config");
            Assert.True(config.GetProperty("multiEndpoint").GetBoolean());
            Assert.Equal(2, config.GetProperty("clientEndpointCount").GetInt32());
            JsonElement[] endpoints = stats.RootElement.GetProperty("clientEndpoints").EnumerateArray().ToArray();
            Assert.Equal(2, endpoints.Length);
            Assert.Equal(2, endpoints.Select(endpoint => endpoint.GetProperty("serverFacing").GetString()).Distinct().Count());
            Assert.True(stats.RootElement.GetProperty("forward").GetProperty("PacketsIn").GetInt64() >= 4);
            Assert.True(stats.RootElement.GetProperty("reverse").GetProperty("PacketsOut").GetInt64() >= 4);
        }
        finally
        {
            cts.Cancel();
            echo.Close();
            shaper?.Dispose();
            try { await echoTask.WaitAsync(TimeSpan.FromSeconds(3)); } catch { }
            try { Directory.Delete(tmp, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void PkiFixture_GeneratesVerifiableSyntheticChain()
    {
        string dir = Path.Combine(Path.GetTempPath(), "lingran-pki-" + Guid.NewGuid().ToString("N"));
        try
        {
            var spec = new RunnerPki
            {
                Root = Path.Combine(dir, "root.pem"),
                Certificate = Path.Combine(dir, "nested", "chain.pem"),
                PrivateKey = Path.Combine(dir, "nested", "key.pem"),
                CommonName = "localhost",
                SubjectAlternativeNames = ["localhost", "127.0.0.1"],
            };
            PkiFixture.Generate(spec);
            using X509Certificate2 root = X509Certificate2.CreateFromPem(File.ReadAllText(spec.Root));
            using X509Certificate2 leaf = X509Certificate2.CreateFromPem(File.ReadAllText(spec.Certificate), File.ReadAllText(spec.PrivateKey));
            Assert.True(leaf.HasPrivateKey);
            Assert.Contains("localhost", leaf.Subject);
            string extensionText = string.Join("\n", leaf.Extensions.Cast<X509Extension>().Select(extension => extension.Format(false)));
            Assert.Contains("localhost", extensionText);
            Assert.Contains("127.0.0.1", extensionText);
            Assert.True(root.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(root);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            Assert.True(chain.Build(leaf), string.Join("; ", chain.ChainStatus.Select(s => s.Status + ": " + s.StatusInformation)));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void RunnerSpec_LoadsProductFixturesEnvironmentAndReadyLogs()
    {
        string dir = Path.Combine(Path.GetTempPath(), "lingran-runner-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "runner.json");
        try
        {
            File.WriteAllText(path, """
                {
                  // comments and trailing commas are tolerated
                  "name": "product", "targetHost": "{exitHost}",
                  "fixtures": {
                    "pki": { "root": "{runDir}/root.pem", "certificate": "{runDir}/chain.pem", "privateKey": "{runDir}/key.pem", "subjectAlternativeNames": ["localhost", "127.0.0.1"], },
                    "bearerTokenStore": "{runDir}/tokens",
                  },
                  "server": { "exe": "server.exe", "args": ["serve"], "readyLogs": ["serve: listening", "carrier: QUIC-STREAM/1"], "readyLog": "quic-stream:" },
                  "client": { "exe": "client.exe", "args": ["run"], "env": { "EDGE_TOKEN": "{credential}" }, "readyLogs": ["carrier: QUIC-STREAM/1"] },
                  "socks5": { "port": "{socksPort}" },
                }
                """);
            RunnerSpec spec = RunnerSpec.Load(path);
            Assert.Equal("product", spec.Name);
            Assert.Equal("{exitHost}", spec.TargetHost);
            Assert.Equal(2, spec.Server.ReadyLogs.Count);
            Assert.Equal("quic-stream:", spec.Server.ReadyLog);
            Assert.Equal("{credential}", spec.Client.Env["EDGE_TOKEN"]);
            Assert.Equal("{runDir}/tokens", spec.Fixtures.BearerTokenStore);
            Assert.Equal(2, spec.Fixtures.Pki!.SubjectAlternativeNames.Count);
            Assert.Equal("localhost", spec.Fixtures.Pki.CommonName);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void NetemShaping_BuildTcCommands_ShapesOnlyProxyPortBothWays()
    {
        List<string[]> commands = NetemShaping.BuildTcCommands(43210, 120, 5, 0, 100, 1024);
        List<string> lines = commands.Select(command => string.Join(" ", command)).ToList();
        Assert.Equal(8, commands.Count);
        Assert.Equal(700, NetemShaping.QueuePackets(1024));
        Assert.Contains(lines, line => line.StartsWith("qdisc add dev lo root handle 1: prio bands 3 priomap ", StringComparison.Ordinal));
        Assert.Contains(lines, line => line.Contains("parent 1:2", StringComparison.Ordinal)
            && line.Contains("delay 60ms", StringComparison.Ordinal) && line.Contains("rate 100mbit", StringComparison.Ordinal)
            && line.Contains("limit 700", StringComparison.Ordinal) && line.Contains("loss 5%", StringComparison.Ordinal));
        Assert.Contains(lines, line => line.Contains("parent 1:3", StringComparison.Ordinal)
            && line.Contains("delay 60ms", StringComparison.Ordinal) && line.Contains("rate 100mbit", StringComparison.Ordinal)
            && line.Contains("limit 700", StringComparison.Ordinal) && !line.Contains("loss", StringComparison.Ordinal));
        Assert.Contains(lines, line => line.EndsWith("match ip dport 43210 0xffff flowid 1:2", StringComparison.Ordinal));
        Assert.Contains(lines, line => line.EndsWith("match ip sport 43210 0xffff flowid 1:3", StringComparison.Ordinal));
        Assert.Equal(2, lines.Count(line => line.Contains(" match ip ", StringComparison.Ordinal)));
        Assert.Equal(2, lines.Count(line => line.StartsWith("filter add ", StringComparison.Ordinal)));
    }

    [Fact]
    public void NetemShaping_BuildReexecArguments_PreservesRunSubcommand()
    {
        List<string> dotnet = NetemShaping.BuildReexecArguments("dotnet", "/tmp/fair/Lingran.FairBench.dll", "lfair-test",
            ["--arm", "proxy", "--transport-shape", "tcp-netem"]);
        Assert.Equal(["netns", "exec", "lfair-test", "dotnet", "/tmp/fair/Lingran.FairBench.dll", "run", "--arm", "proxy", "--transport-shape", "tcp-netem"], dotnet);
        List<string> direct = NetemShaping.BuildReexecArguments("/tmp/Lingran.FairBench", "/unused.dll", "lfair-test", ["--arm", "proxy"]);
        Assert.Equal(["netns", "exec", "lfair-test", "/tmp/Lingran.FairBench", "run", "--arm", "proxy"], direct);
    }

    [Fact]
    public void RealityKeyFixture_GeneratesEphemeralX25519Pair()
    {
        (string privateKey, string publicKey) = RealityKeyFixture.Generate();
        (string secondPrivateKey, string secondPublicKey) = RealityKeyFixture.Generate();
        Assert.Equal(43, privateKey.Length);
        Assert.Equal(43, publicKey.Length);
        Assert.DoesNotContain('=', privateKey);
        Assert.DoesNotContain('+', publicKey);
        Assert.DoesNotContain('/', publicKey);
        Assert.NotEqual(privateKey, publicKey);
        Assert.NotEqual(privateKey, secondPrivateKey);
        Assert.NotEqual(publicKey, secondPublicKey);
    }

    [Fact]
    public void NetemShaping_RoutedTopologyBuildersCreateVethNatAndHostsFile()
    {
        NetemShaping.ValidateResolveHostname("www.microsoft.com");
        Assert.Throws<ArgumentException>(() => NetemShaping.ValidateResolveHostname("bad host"));
        Assert.Throws<ArgumentException>(() => NetemShaping.ValidateResolveHostname("bad/host"));
        List<string[]> setup = NetemShaping.BuildRoutedSetupCommands("lfair-12345678", "lfh12345678", "lfn12345678", "192.0.2.1/30", "192.0.2.2/30", "192.0.2.1");
        Assert.Equal(7, setup.Count);
        Assert.DoesNotContain(setup, c => c.SequenceEqual(["netns", "add", "lfair-12345678"]));
        Assert.Contains(setup, c => c.SequenceEqual(["link", "add", "lfh12345678", "type", "veth", "peer", "name", "lfn12345678"]));
        Assert.Contains(setup, c => c.SequenceEqual(["link", "set", "lfn12345678", "netns", "lfair-12345678"]));
        Assert.Contains(setup, c => c.SequenceEqual(["addr", "add", "192.0.2.1/30", "dev", "lfh12345678"]));
        Assert.Contains(setup, c => c.SequenceEqual(["netns", "exec", "lfair-12345678", "ip", "addr", "add", "192.0.2.2/30", "dev", "lfn12345678"]));
        Assert.Contains(setup, c => c.SequenceEqual(["netns", "exec", "lfair-12345678", "ip", "route", "add", "default", "via", "192.0.2.1", "dev", "lfn12345678"]));
        List<string[]> iptAdd = NetemShaping.BuildRoutedNatCommands(true, "lfair_12345678", "lfh12345678", "eth0", "192.0.2.2", add: true);
        List<string[]> iptDel = NetemShaping.BuildRoutedNatCommands(true, "lfair_12345678", "lfh12345678", "eth0", "192.0.2.2", add: false);
        Assert.Equal(3, iptAdd.Count);
        Assert.Equal(3, iptDel.Count);
        Assert.Contains(iptAdd, c => c.Contains("MASQUERADE") && c.Contains("192.0.2.2/32") && c.Contains("eth0"));
        Assert.Contains(iptAdd, c => c.Contains("FORWARD") && c.Contains("lfh12345678") && c.Contains("ACCEPT"));
        Assert.All(iptDel, c => Assert.Contains("-D", c));
        List<string[]> nftAdd = NetemShaping.BuildRoutedNatCommands(false, "lfair_12345678", "lfh12345678", "eth0", "192.0.2.2", add: true);
        List<string[]> nftDel = NetemShaping.BuildRoutedNatCommands(false, "lfair_12345678", "lfh12345678", "eth0", "192.0.2.2", add: false);
        Assert.Contains(nftAdd, c => c.SequenceEqual(["add", "table", "inet", "lfair_12345678"]));
        Assert.Contains(nftAdd, c => c.Contains("masquerade") && c.Contains("192.0.2.2/32") && c.Contains("eth0"));
        Assert.Contains(nftAdd, c => c.Contains("hook") && c.Contains("forward"));
        Assert.Single(nftDel);
        Assert.Equal(["delete", "table", "inet", "lfair_12345678"], nftDel[0]);
        string hosts = NetemShaping.BuildRoutedHostsContent(["203.0.113.7", "not-an-ip", "203.0.113.7", "2001:db8::1"], "www.microsoft.com");
        Assert.Equal("127.0.0.1 localhost\n203.0.113.7 www.microsoft.com\n", hosts);
        Assert.Throws<InvalidOperationException>(() => NetemShaping.BuildRoutedHostsContent(["2001:db8::1"], "www.microsoft.com"));
    }

    [Fact]
    public void CommittedHysteriaFairBbrRunners_DisableBandwidthAndDeclareTopologyFlags()
    {
        string bench = LocateBenchDll();
        string root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(bench)!, "..", "..", "..", "..", ".."));
        string examples = Path.Combine(root, "tests", "Lingran.FairBench", "examples");
        RunnerSpec multi = RunnerSpec.Load(Path.Combine(examples, "hysteria2-v2.14.1-bbr.linux-arm64.runner.json"));
        RunnerSpec single = RunnerSpec.Load(Path.Combine(examples, "hysteria2-v2.14.1-bbr-single.linux-arm64.runner.json"));
        Assert.True(multi.MultiEndpoint);
        Assert.False(single.MultiEndpoint);
        Assert.Equal("hysteria-linux-arm64", multi.Client.Exe);
        string clientText = multi.Files.Single(file => file.Path == "{runDir}/client.yaml").Content;
        Assert.DoesNotContain("bandwidth:", clientText);
        Assert.Contains("server: 127.0.0.1:{shaperClientPort}", clientText);
    }

    [Fact]
    public void CommittedProductRunners_LoadWithExpectedFixtures()
    {
        string bench = LocateBenchDll();
        string root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(bench)!, "..", "..", "..", "..", ".."));
        string examples = Path.Combine(root, "tests", "Lingran.FairBench", "examples");
        RunnerSpec thin = RunnerSpec.Load(Path.Combine(examples, "thin-quic.product.runner.json"));
        Assert.NotNull(thin.Fixtures.Pki);
        Assert.NotNull(thin.Fixtures.BearerTokenStore);
        Assert.Equal("{exitHost}", thin.TargetHost);
        Assert.Equal(3, thin.Server.ReadyLogs.Count);
        Assert.Equal(2, thin.Files.Count);
        RunnerSpec xrayLinux = RunnerSpec.Load(Path.Combine(examples, "xray-vless-reality.linux-arm64.runner.json"));
        RunnerSpec xrayWindows = RunnerSpec.Load(Path.Combine(examples, "xray-vless-reality.windows-amd64.runner.json"));
        Assert.True(xrayLinux.Fixtures.X25519KeyPair);
        Assert.True(xrayWindows.Fixtures.X25519KeyPair);
        Assert.Equal("linux-arm64/xray", xrayLinux.Client.Exe);
        Assert.Equal("windows-64/xray.exe", xrayWindows.Server.Exe);
    }

    [Fact]
    public void CommittedStreamCoreV1Runner_UsesMultiEndpointAndRateArgsToken()
    {
        string bench = LocateBenchDll();
        string root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(bench)!, "..", "..", "..", "..", ".."));
        string examples = Path.Combine(root, "tests", "Lingran.FairBench", "examples");
        RunnerSpec streamCore = RunnerSpec.Load(Path.Combine(examples, "streamcore-v1.product.linux-arm64.runner.json"));
        Assert.True(streamCore.MultiEndpoint);
        Assert.Equal("cli/lingran", streamCore.Client.Exe);
        Assert.Equal("server/Lingran.ServerHost", streamCore.Server.Exe);
        Assert.NotNull(streamCore.Fixtures.Pki);
        Assert.NotNull(streamCore.Fixtures.BearerTokenStore);
        Assert.Equal("{exitHost}", streamCore.TargetHost);
        Assert.Contains("{streamcoreRateArgs}", streamCore.Server.Args);
        Assert.Contains("{streamcoreRateArgs}", streamCore.Client.Args);
        Assert.Equal(4, streamCore.Server.ReadyLogs.Count);
        Assert.Contains("carrier: StreamCoreV1", streamCore.Client.ReadyLogs);
        string serverText = streamCore.Files.Single(file => file.Path == "{runDir}/server.json").Content;
        string clientText = streamCore.Files.Single(file => file.Path == "{runDir}/client.json").Content;
        Assert.Contains("\"profile\": \"streamCoreV1\"", serverText);
        Assert.Contains("\"profile\": \"streamCoreV1\"", clientText);
        Assert.Contains("\"port\": {serverPort}", serverText);
        Assert.Contains("{proxyPort}", clientText);
        using JsonDocument serverJson = JsonDocument.Parse(ResolveConfigPlaceholders(serverText));
        using JsonDocument clientJson = JsonDocument.Parse(ResolveConfigPlaceholders(clientText));
        Assert.Equal("streamCoreV1", serverJson.RootElement.GetProperty("quicStream").GetProperty("profile").GetString());
        Assert.Equal("streamCoreV1", clientJson.RootElement.GetProperty("quicStream").GetProperty("profile").GetString());
        Assert.Equal(54321, serverJson.RootElement.GetProperty("quicStream").GetProperty("port").GetInt32());
        Assert.Contains("https://127.0.0.1:54321/", clientJson.RootElement.GetProperty("nodes")[0].GetProperty("endpoint").GetString());
    }

    [Fact]
    public void CommittedStreamCoreV1RunnerVariants_SelectExpectedTlsBackendsAndPlatforms()
    {
        string bench = LocateBenchDll();
        string root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(bench)!, "..", "..", "..", "..", ".."));
        string examples = Path.Combine(root, "tests", "Lingran.FairBench", "examples");
        foreach ((string file, string? expectedBackend, bool windows) in new[]
        {
            ("streamcore-v1.product.windows-amd64.runner.json", (string?)null, true),
            ("streamcore-v1.product.linux-arm64.runner.json", (string?)null, false),
            ("streamcore-v1.product.linux-arm64.platform.runner.json", "platform", false),
            ("streamcore-v1.product.linux-arm64.portable.runner.json", "portable", false),
        })
        {
            RunnerSpec spec = RunnerSpec.Load(Path.Combine(examples, file));
            Assert.True(spec.MultiEndpoint);
            Assert.Equal(windows ? "cli/lingran.exe" : "cli/lingran", spec.Client.Exe);
            Assert.Equal(windows ? "server/Lingran.ServerHost.exe" : "server/Lingran.ServerHost", spec.Server.Exe);
            Assert.Contains("{streamcoreRateArgs}", spec.Server.Args);
            Assert.Contains("{streamcoreRateArgs}", spec.Client.Args);
            string serverText = spec.Files.Single(item => item.Path == "{runDir}/server.json").Content;
            string clientText = spec.Files.Single(item => item.Path == "{runDir}/client.json").Content;
            using JsonDocument serverJson = JsonDocument.Parse(ResolveConfigPlaceholders(serverText));
            using JsonDocument clientJson = JsonDocument.Parse(ResolveConfigPlaceholders(clientText));
            JsonElement serverQuic = serverJson.RootElement.GetProperty("quicStream");
            JsonElement clientQuic = clientJson.RootElement.GetProperty("quicStream");
            Assert.Equal("streamCoreV1", serverQuic.GetProperty("profile").GetString());
            Assert.Equal("streamCoreV1", clientQuic.GetProperty("profile").GetString());
            if (expectedBackend is null)
            {
                Assert.False(serverQuic.TryGetProperty("tlsBackend", out _));
                Assert.False(clientQuic.TryGetProperty("tlsBackend", out _));
            }
            else
            {
                Assert.Equal(expectedBackend, serverQuic.GetProperty("tlsBackend").GetString());
                Assert.Equal(expectedBackend, clientQuic.GetProperty("tlsBackend").GetString());
            }
        }
    }

    [Fact]
    public void CommittedT1ProductRunners_UseTlsTcpProfileAndShapedEndpointPlaceholder()
    {
        string bench = LocateBenchDll();
        string root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(bench)!, "..", "..", "..", "..", ".."));
        string examples = Path.Combine(root, "tests", "Lingran.FairBench", "examples");
        RunnerSpec win = RunnerSpec.Load(Path.Combine(examples, "t1.product.windows-amd64.runner.json"));
        RunnerSpec linux = RunnerSpec.Load(Path.Combine(examples, "t1.product.linux-arm64.runner.json"));
        Assert.Equal("cli/lingran.exe", win.Client.Exe);
        Assert.Equal("server/Lingran.ServerHost.exe", win.Server.Exe);
        Assert.Equal("cli/lingran", linux.Client.Exe);
        Assert.Equal("server/Lingran.ServerHost", linux.Server.Exe);
        foreach (RunnerSpec spec in new[] { win, linux })
        {
            Assert.NotNull(spec.Fixtures.Pki);
            Assert.NotNull(spec.Fixtures.BearerTokenStore);
            Assert.Equal("{exitHost}", spec.TargetHost);
            Assert.Equal(4, spec.Server.ReadyLogs.Count);
            Assert.Contains("carrier: T1/TLS-TCP", spec.Client.ReadyLogs);
            Assert.Equal(2, spec.Files.Count);
            Assert.DoesNotContain(spec.Server.Args, argument => argument.Contains("ephemeral", StringComparison.Ordinal));
            string serverText = spec.Files.Single(file => file.Path == "{runDir}/server.json").Content;
            string clientText = spec.Files.Single(file => file.Path == "{runDir}/client.json").Content;
            Assert.Contains("\"profile\": \"tlsTcpV1\"", serverText);
            Assert.Contains("\"port\": {serverPort}", serverText);
            Assert.DoesNotContain("\"port\": \"{serverPort}\"", serverText);
            Assert.Contains("{proxyPort}", clientText);
            Assert.DoesNotContain("{shaperClientPort}", clientText);
            using JsonDocument serverJson = JsonDocument.Parse(ResolveConfigPlaceholders(serverText));
            using JsonDocument clientJson = JsonDocument.Parse(ResolveConfigPlaceholders(clientText));
            JsonElement serverQuic = serverJson.RootElement.GetProperty("quicStream");
            Assert.Equal("tlsTcpV1", serverQuic.GetProperty("profile").GetString());
            Assert.Equal(54321, serverQuic.GetProperty("port").GetInt32());
            Assert.False(serverQuic.TryGetProperty("congestionControl", out _));
            Assert.False(serverQuic.TryGetProperty("streamReceiveWindowBytes", out _));
            Assert.False(serverQuic.TryGetProperty("connectionFlowControlWindowBytes", out _));
            JsonElement clientQuic = clientJson.RootElement.GetProperty("quicStream");
            Assert.Equal("tlsTcpV1", clientQuic.GetProperty("profile").GetString());
            Assert.False(clientQuic.TryGetProperty("congestionControl", out _));
            Assert.False(clientQuic.TryGetProperty("streamReceiveWindowBytes", out _));
            Assert.False(clientQuic.TryGetProperty("connectionFlowControlWindowBytes", out _));
            Assert.Contains("https://127.0.0.1:54321/", clientJson.RootElement.GetProperty("nodes")[0].GetProperty("endpoint").GetString());
        }
    }

    [Fact]
    public void UdpRelayDatagram_HeaderRoundTripsAndRejectsMalformedFrames()
    {
        byte[] frame = new byte[12 + 64];
        UdpRelayCommand.WriteHeader(frame, 0xFFFFFFFFu, 64);
        Assert.True(UdpRelayCommand.TryParseDatagram(frame, out uint sequence, out ushort payloadLength));
        Assert.Equal(0xFFFFFFFFu, sequence);
        Assert.Equal((ushort)64, payloadLength);
        byte[] trailing = new byte[frame.Length + 1];
        frame.CopyTo(trailing, 0);
        Assert.False(UdpRelayCommand.TryParseDatagram(trailing, out _, out _));
        byte[] shortFrame = new byte[11];
        Assert.False(UdpRelayCommand.TryParseDatagram(shortFrame, out _, out _));
        byte[] badMagic = (byte[])frame.Clone();
        badMagic[0] ^= 1;
        Assert.False(UdpRelayCommand.TryParseDatagram(badMagic, out _, out _));
        byte[] badReserved = (byte[])frame.Clone();
        badReserved[10] = 1;
        Assert.False(UdpRelayCommand.TryParseDatagram(badReserved, out _, out _));
        byte[] badLength = (byte[])frame.Clone();
        badLength[8] = 63;
        Assert.False(UdpRelayCommand.TryParseDatagram(badLength, out _, out _));
    }

    [Fact]
    public void CommittedTsubasaRunners_DeclareRelayAndFullStackModes()
    {
        string bench = LocateBenchDll();
        string root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(bench)!, "..", "..", "..", "..", ".."));
        string examples = Path.Combine(root, "tests", "Lingran.FairBench", "examples");
        foreach (string file in new[] { "tsubasa-udp-relay.windows-amd64.runner.json", "tsubasa-udp-relay.linux-arm64.runner.json", "tsubasa-udp-relay.windows-amd64.fec.runner.json", "tsubasa-udp-relay.linux-arm64.fec.runner.json" })
        {
            RunnerSpec relay = RunnerSpec.Load(Path.Combine(examples, file));
            Assert.True(relay.UdpRelay);
            Assert.Equal("127.0.0.1", relay.TargetHost);
            Assert.Equal("{credential}", relay.Server.Env["TSUBASA_PASSWORD"]);
            Assert.Equal("{credential}", relay.Client.Env["TSUBASA_PASSWORD"]);
            Assert.Contains("-upstream", relay.Server.Args);
            Assert.Contains("127.0.0.1:{targetPort}", relay.Server.Args);
            Assert.Contains("-server", relay.Client.Args);
            Assert.Contains("127.0.0.1:{proxyPort}", relay.Client.Args);
            Assert.DoesNotContain("-password", relay.Server.Args);
            Assert.DoesNotContain("-password", relay.Client.Args);
            if (file.Contains("fec", StringComparison.Ordinal))
            {
                Assert.Contains("-fec", relay.Server.Args);
                Assert.Contains("-fec", relay.Client.Args);
            }
            Assert.NotEmpty(relay.Server.ReadyLogs);
            Assert.NotEmpty(relay.Client.ReadyLogs);
        }
        foreach (string file in new[] { "tsubasa-yamabiko-full-stack.linux-arm64.udp.runner.json", "tsubasa-yamabiko-full-stack.linux-arm64.faketcp.runner.json", "tsubasa-yamabiko-full-stack.windows-amd64.udp.runner.json", "tsubasa-yamabiko-full-stack.windows-amd64.faketcp.runner.json" })
        {
            RunnerSpec full = RunnerSpec.Load(Path.Combine(examples, file));
            bool fakeTcp = file.Contains("faketcp", StringComparison.Ordinal);
            Assert.False(full.UdpRelay);
            Assert.Equal("{exitHost}", full.TargetHost);
            Assert.EndsWith("tsubasa-tun" + (file.Contains("windows", StringComparison.Ordinal) ? ".exe" : ""), full.Server.Exe);
            Assert.EndsWith("yamabiko" + (file.Contains("windows", StringComparison.Ordinal) ? ".exe" : ""), full.Client.Exe);
            Assert.Contains("-streams", full.Server.Args);
            Assert.Contains("-transport", full.Server.Args);
            Assert.Contains(fakeTcp ? "auto" : "udp", full.Server.Args);
            Assert.Equal("{socksPort}", full.Socks5.Port);
            Assert.Equal("127.0.0.1:{socksPort}", full.Client.ReadyTcp);
            Assert.Equal("{credential}", full.Server.Env["TSUBASA_PASSWORD"]);
            Assert.Equal("{credential}", full.Client.Env["TSUBASA_PASSWORD"]);
            string toml = full.Files.Single(item => item.Path == "yamabiko.toml").Content;
            Assert.Contains("mode = \"proxy\"", toml);
            Assert.Contains("exits = [\"home=127.0.0.1:{proxyPort}\"]", toml);
            Assert.Contains("socks-listen = \"127.0.0.1:{socksPort}\"", toml);
            Assert.Contains("transport = \"" + (fakeTcp ? "faketcp-auto" : "udp") + "\"", toml);
            Assert.DoesNotContain("password", toml, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void RunnerObservations_EvaluateAndJsonFieldMap_RecordSwitchSequenceAndNestedValues()
    {
        var entries = new[]
        {
            new LogEntry(12.34, "carrier=StreamCoreV1 transport=udp state=Connected"),
            new LogEntry(2400.5, "t2-switch from=udp to=faketcp reason=goodput_improved"),
            new LogEntry(5100.25, "t2-switch from=faketcp to=udp reason=recovered"),
        };
        var patterns = new[]
        {
            new RunnerLogPattern { Name = "switches", Pattern = @"t2-switch from=(\w+) to=(\w+)", Regex = true, Required = true },
            new RunnerLogPattern { Name = "missing", Pattern = "never-present", Required = true },
            new RunnerLogPattern { Name = "udp", Pattern = "transport=UDP", IgnoreCase = true, Required = false },
        };
        List<ObservedLogMatch> matches = RunnerObservationEvaluator.Evaluate(entries, patterns);
        Assert.Equal(2, matches[0].Count);
        Assert.InRange(matches[0].FirstElapsedMs!.Value, 2400.4, 2400.6);
        Assert.InRange(matches[0].LastElapsedMs!.Value, 5100.2, 5100.3);
        Assert.Equal(2, matches[0].Occurrences.Count);
        Assert.Contains("to=faketcp", matches[0].Occurrences[0].Line);
        Assert.Equal(1, matches[2].Count);
        Assert.Equal(new[] { "client:missing" }, RunnerObservationEvaluator.MissingRequired(matches, "client"));
        using JsonDocument document = JsonDocument.Parse("{\"session\":{\"carrier\":\"faketcp\",\"flows\":[{\"goodputMbps\":88.5},{\"goodputMbps\":12.25}]}}");
        Assert.True(JsonFieldMap.TrySelect(document.RootElement, "session.flows[1].goodputMbps", out JsonElement selected));
        Assert.Equal(12.25, selected.GetDouble());
        Assert.True(JsonFieldMap.TrySelect(document.RootElement, "$.SESSION.CARRIER", out JsonElement caseInsensitive));
        Assert.Equal("faketcp", caseInsensitive.GetString());
        Dictionary<string, object?> mapped = JsonFieldMap.Map(document.RootElement, new Dictionary<string, string>
        {
            ["carrier"] = "session.carrier",
            ["secondGoodput"] = "session.flows[1].goodputMbps",
            ["absent"] = "session.nope",
        });
        Assert.Equal("faketcp", ((JsonElement)mapped["carrier"]!).GetString());
        Assert.Equal(12.25, ((JsonElement)mapped["secondGoodput"]!).GetDouble());
        Assert.Null(mapped["absent"]);
    }

    [Fact]
    public void CommittedLinuxX64Runners_MapArchitectureSpecificExesAndProfiles()
    {
        string bench = LocateBenchDll();
        string root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(bench)!, "..", "..", "..", "..", ".."));
        string examples = Path.Combine(root, "tests", "Lingran.FairBench", "examples");
        RunnerSpec hysteria = RunnerSpec.Load(Path.Combine(examples, "hysteria2.linux-amd64.runner.json"));
        Assert.Contains("linux-amd64", hysteria.Name);
        Assert.Equal("hysteria-linux-amd64", hysteria.Server.Exe);
        Assert.Equal("hysteria-linux-amd64", hysteria.Client.Exe);
        RunnerSpec xray = RunnerSpec.Load(Path.Combine(examples, "xray-vless-reality.linux-x64.runner.json"));
        Assert.Contains("linux-x64", xray.Name);
        Assert.Equal("linux-64/xray", xray.Server.Exe);
        Assert.Equal("linux-64/xray", xray.Client.Exe);
        Assert.True(xray.Fixtures.X25519KeyPair);
        RunnerSpec t1 = RunnerSpec.Load(Path.Combine(examples, "t1.product.linux-x64.runner.json"));
        Assert.Contains("linux-x64", t1.Name);
        Assert.Contains("\"profile\": \"tlsTcpV1\"", t1.Files.Single(file => file.Path == "{runDir}/server.json").Content);
        foreach ((string file, string? expectedBackend) in new[]
        {
            ("streamcore-v1.product.linux-x64.runner.json", (string?)null),
            ("streamcore-v1.product.linux-x64.platform.runner.json", "platform"),
            ("streamcore-v1.product.linux-x64.portable.runner.json", "portable"),
        })
        {
            RunnerSpec streamCore = RunnerSpec.Load(Path.Combine(examples, file));
            Assert.True(streamCore.MultiEndpoint);
            Assert.Equal("cli/lingran", streamCore.Client.Exe);
            Assert.Equal("server/Lingran.ServerHost", streamCore.Server.Exe);
            string serverText = streamCore.Files.Single(item => item.Path == "{runDir}/server.json").Content;
            if (expectedBackend is null) Assert.DoesNotContain("tlsBackend", serverText);
            else Assert.Contains("\"tlsBackend\": \"" + expectedBackend + "\"", serverText);
        }
        foreach ((string file, bool fec) in new[] { ("tsubasa-udp-relay.linux-amd64.runner.json", false), ("tsubasa-udp-relay.linux-amd64.fec.runner.json", true) })
        {
            RunnerSpec relay = RunnerSpec.Load(Path.Combine(examples, file));
            Assert.True(relay.UdpRelay);
            Assert.Contains("linux-amd64/tsubasa-314.72-linux-amd64/tsubasa-server", relay.Server.Exe);
            Assert.Contains("linux-amd64/tsubasa-314.72-linux-amd64/tsubasa-client", relay.Client.Exe);
            Assert.Equal(fec, relay.Server.Args.Contains("-fec"));
            Assert.Equal(fec, relay.Client.Args.Contains("-fec"));
        }
        foreach (string transport in new[] { "udp", "faketcp" })
        {
            RunnerSpec full = RunnerSpec.Load(Path.Combine(examples, "tsubasa-yamabiko-full-stack.linux-amd64." + transport + ".runner.json"));
            Assert.Equal("{exitHost}", full.TargetHost);
            Assert.Contains("linux-amd64/tsubasa-314.72-linux-amd64/tsubasa-tun", full.Server.Exe);
            Assert.Contains("linux-amd64/yamabiko-314.72-linux-amd64/yamabiko", full.Client.Exe);
            Assert.Contains(transport == "udp" ? "udp" : "auto", full.Server.Args);
        }
    }

    [Fact]
    public void T2TemplateRunners_ExposeGenericAdapterSchemaWithoutGuessingCliKeys()
    {
        string bench = LocateBenchDll();
        string root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(bench)!, "..", "..", "..", "..", ".."));
        string examples = Path.Combine(root, "tests", "Lingran.FairBench", "examples");
        foreach ((string file, bool linux) in new[]
        {
            ("t2-fasttcp.template.linux-x64.runner.json", true),
            ("t2-fasttcp.template.windows-amd64.runner.json", false),
        })
        {
            RunnerSpec spec = RunnerSpec.Load(Path.Combine(examples, file));
            Assert.Contains("T2-FastTCP-template", spec.Name);
            Assert.Equal("{exitHost}", spec.TargetHost);
            Assert.StartsWith("REPLACE_WITH_", spec.Server.Exe);
            Assert.StartsWith("REPLACE_WITH_", spec.Client.Exe);
            Assert.NotEmpty(spec.Server.ReadyRegexes);
            Assert.NotEmpty(spec.Client.ReadyRegexes);
            Assert.NotEmpty(spec.Observations.Client);
            Assert.True(spec.Observations.Client[0].Regex);
            Assert.True(spec.Observations.Client[0].Required);
            Assert.Equal("{runDir}/REPLACE_WITH_T2_CLIENT_STATS_JSON", spec.Stats.ClientPath);
            foreach (string field in new[] { "carrier", "state", "goodputMbps", "loss", "retrans", "srttMs", "cwndBytes", "upstreamBytes", "downstreamBytes", "selectionReason", "transitions" })
                Assert.True(spec.Stats.Fields.ContainsKey(field), file + " missing stats mapping " + field);
            Assert.Contains("carrier", spec.Stats.RequiredFields);
            Assert.NotEmpty(spec.Triggers);
            Assert.True(spec.Triggers[0].Required);
            Assert.NotEmpty(spec.EvidenceFiles);
            Assert.Equal(linux, spec.Setup.Count > 0);
            Assert.Equal(linux, spec.Cleanup.Count > 0);
            Assert.Equal(linux, spec.Shaping.Shaped);
            if (linux)
            {
                Assert.Equal("runner", spec.Shaping.Owner);
                Assert.Equal("tc-netem", spec.Shaping.Kind);
                Assert.True(spec.Shaping.KernelSoftirqCpuExcluded);
                Assert.NotEmpty(spec.Shaping.Commands);
                Assert.Contains("REPLACE_WITH_", spec.Shaping.Topology);
                Assert.Contains("REPLACE_WITH_", spec.Shaping.CpuAccounting);
                Assert.NotEmpty(spec.Shaping.Limitations);
            }
            else
            {
                Assert.Equal("none", spec.Shaping.Owner);
                Assert.Null(spec.Shaping.KernelSoftirqCpuExcluded);
                Assert.Empty(spec.Shaping.Commands);
            }
        }
    }

    [Fact]
    public void RunnerShapingValidation_RequiresExplicitMetadataAndRejectsDoubleShaping()
    {
        RunnerShaping valid = new()
        {
            Owner = "runner",
            Kind = "tc-netem",
            Shaped = true,
            Topology = "two netns each with TUN plus veth pair",
            Commands = new List<string> { "tc qdisc add dev lfair0 root netem delay 10ms" },
            KernelSoftirqCpuExcluded = true,
            CpuAccounting = "endpoint processes included; kernel softirq excluded",
        };
        RunnerShapingValidation.Validate(valid, false);
        Assert.Throws<ArgumentException>(() => RunnerShapingValidation.Validate(valid, true));
        Assert.Throws<ArgumentException>(() => RunnerShapingValidation.Validate(new RunnerShaping { Shaped = true, Owner = "none", Kind = "tc-netem", Topology = "x", Commands = new List<string> { "cmd" }, KernelSoftirqCpuExcluded = true, CpuAccounting = "x" }, false));
        Assert.Throws<ArgumentException>(() => RunnerShapingValidation.Validate(new RunnerShaping { Shaped = true, Owner = "runner", Kind = "none", Topology = "x", Commands = new List<string> { "cmd" }, KernelSoftirqCpuExcluded = true, CpuAccounting = "x" }, false));
        Assert.Throws<ArgumentException>(() => RunnerShapingValidation.Validate(new RunnerShaping { Shaped = true, Owner = "runner", Kind = "tc-netem", Topology = "", Commands = new List<string> { "cmd" }, KernelSoftirqCpuExcluded = true, CpuAccounting = "x" }, false));
        Assert.Throws<ArgumentException>(() => RunnerShapingValidation.Validate(new RunnerShaping { Shaped = true, Owner = "runner", Kind = "tc-netem", Topology = "x", Commands = new List<string>(), KernelSoftirqCpuExcluded = true, CpuAccounting = "x" }, false));
        Assert.Throws<ArgumentException>(() => RunnerShapingValidation.Validate(new RunnerShaping { Shaped = true, Owner = "runner", Kind = "tc-netem", Topology = "x", Commands = new List<string> { "cmd" }, KernelSoftirqCpuExcluded = null, CpuAccounting = "x" }, false));
        Assert.Throws<ArgumentException>(() => RunnerShapingValidation.Validate(new RunnerShaping { Shaped = true, Owner = "runner", Kind = "tc-netem", Topology = "x", Commands = new List<string> { "cmd" }, KernelSoftirqCpuExcluded = true, CpuAccounting = "" }, false));
        Assert.Throws<ArgumentException>(() => RunnerShapingValidation.Validate(new RunnerShaping { Shaped = false, Owner = "runner", Kind = "tc-netem" }, false));
        RunnerShapingValidation.Validate(new RunnerShaping { Shaped = false, Owner = "none", Kind = "none" }, false);
    }

    [Fact]
    public void GoodputWindow_DeepWarmupBacklog_BiasesOfficialButAuxiliaryRecoversRate()
    {
        string name = Path.Combine(Path.GetTempPath(), "LingranFairBenchSteadyTest_" + Guid.NewGuid().ToString("N") + ".bin");
        try
        {
            const int chunkBytes = 4096, totalChunks = 32, warmupChunks = 8;
            using var state = RunState.Create(name, totalChunks * (long)chunkBytes, warmupChunks * (long)chunkBytes, chunkBytes);
            const long baseTick = 100_000, step = 1000;
            // Model a deep client buffer: warmup is drained strictly after the first measured WriteAsync call.
            for (int k = 0; k < totalChunks; k++)
            {
                state.SetCompletionTick(k, baseTick + (k + 1) * step);
                if (k >= warmupChunks) state.SetSubmitTick(k, baseTick + 10 + (k - warmupChunks) * step);
            }
            state.SetWarmupDone(state.GetCompletionTick(warmupChunks - 1));
            state.SetWindowEndTicks(state.GetCompletionTick(totalChunks - 1));
            state.SetDone();
            double frequency = Stopwatch.Frequency;
            double steadyRate = chunkBytes * 8.0 / (step / frequency) / 1e6;
            double officialWindow = (state.GetWindowEndTicks() - state.GetSubmitTick(warmupChunks)) / frequency;
            double officialGoodput = (totalChunks - warmupChunks) * (double)chunkBytes * 8.0 / officialWindow / 1e6;
            Assert.InRange(officialGoodput / steadyRate, 0.749, 0.751);

            SteadyStateWindows windows = GoodputWindow.Measure(state, 25.0);
            Assert.True(windows.Available);
            Assert.Equal(6, windows.SkipMeasuredChunks);
            Assert.Equal(24, windows.PostWarmup.CountedChunks);
            Assert.Equal(18, windows.Tail.CountedChunks);
            Assert.Equal(18L * chunkBytes, windows.Tail.MeasuredBytes);
            Assert.InRange(windows.PostWarmup.GoodputMbps / steadyRate, 0.999, 1.001);
            Assert.InRange(windows.Tail.GoodputMbps / steadyRate, 0.999, 1.001);
            Assert.True(windows.PostWarmup.WindowSeconds < officialWindow);
            Assert.InRange(windows.WarmupDrainInsideOfficialWindowSeconds, (8 * step - 10) / frequency * 0.999, (8 * step - 10) / frequency * 1.001);
        }
        finally
        {
            try { File.Delete(name); } catch (IOException) { }
        }
    }

    [Fact]
    public void GoodputWindow_SkipPercentValidationAndUnavailableStates()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => GoodputWindow.ValidateSkipPercent(-0.1));
        Assert.Throws<ArgumentOutOfRangeException>(() => GoodputWindow.ValidateSkipPercent(100.0));
        Assert.Throws<ArgumentOutOfRangeException>(() => GoodputWindow.ValidateSkipPercent(double.NaN));
        Assert.Throws<ArgumentOutOfRangeException>(() => GoodputWindow.ValidateSkipPercent(double.PositiveInfinity));
        Assert.Equal(3, GoodputWindow.SkipChunkCount(10, 30.0));
        Assert.Equal(9, GoodputWindow.SkipChunkCount(10, 99.9));
        Assert.Equal(0, GoodputWindow.SkipChunkCount(1, 50.0));

        string name = Path.Combine(Path.GetTempPath(), "LingranFairBenchSteadyTest_" + Guid.NewGuid().ToString("N") + ".bin");
        try
        {
            const int chunkBytes = 4096, totalChunks = 16, warmupChunks = 4;
            using var state = RunState.Create(name, totalChunks * (long)chunkBytes, warmupChunks * (long)chunkBytes, chunkBytes);
            SteadyStateWindows incomplete = GoodputWindow.Measure(state, 25.0);
            Assert.False(incomplete.Available);
            Assert.False(incomplete.PostWarmup.Available);
            Assert.False(incomplete.Tail.Available);
            Assert.NotNull(incomplete.UnavailableReason);

            const long baseTick = 100_000, step = 1000;
            for (int k = 0; k < totalChunks; k++) state.SetCompletionTick(k, baseTick + (k + 1) * step);
            state.SetWarmupDone(state.GetCompletionTick(warmupChunks - 1));
            state.SetWindowEndTicks(state.GetCompletionTick(totalChunks - 1));
            state.SetDone();
            double frequency = Stopwatch.Frequency;
            double steadyRate = chunkBytes * 8.0 / (step / frequency) / 1e6;
            SteadyStateWindows skip30 = GoodputWindow.Measure(state, 30.0);
            Assert.True(skip30.Available);
            Assert.Equal(12, skip30.MeasuredChunks);
            Assert.Equal(3, skip30.SkipMeasuredChunks);
            Assert.Equal(9, skip30.Tail.CountedChunks);
            Assert.Equal(6, skip30.Tail.StartAfterChunkIndex);
            Assert.Equal(9L * chunkBytes, skip30.Tail.MeasuredBytes);
            Assert.InRange(skip30.Tail.WindowSeconds, 9 * step / frequency * 0.999, 9 * step / frequency * 1.001);
            Assert.InRange(skip30.Tail.GoodputMbps / steadyRate, 0.999, 1.001);
            Assert.Equal(12, skip30.PostWarmup.CountedChunks);
            Assert.Equal(12L * chunkBytes, skip30.PostWarmup.MeasuredBytes);

            SteadyStateWindows skipZero = GoodputWindow.Measure(state, 0.0);
            Assert.True(skipZero.Available);
            Assert.Equal(12, skipZero.Tail.CountedChunks);
            Assert.Equal(warmupChunks - 1, skipZero.Tail.StartAfterChunkIndex);
            Assert.Equal(skipZero.PostWarmup.WindowSeconds, skipZero.Tail.WindowSeconds, 9);
            Assert.Equal(skipZero.PostWarmup.MeasuredBytes, skipZero.Tail.MeasuredBytes);

            state.SetWarmupDone(state.GetCompletionTick(warmupChunks - 2));
            SteadyStateWindows corrupt = GoodputWindow.Measure(state, 10.0);
            Assert.False(corrupt.Available);
            Assert.False(corrupt.PostWarmup.Available);
            Assert.False(corrupt.Tail.Available);
            Assert.Contains("warmup-boundary", corrupt.UnavailableReason);
        }
        finally
        {
            try { File.Delete(name); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task DirectRun_SteadyStateFlagIsAdditiveAndLeavesOfficialWindowUntouched()
    {
        string benchDll = LocateBenchDll();
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
        string tmp = Path.Combine(Path.GetTempPath(), "lingran-fairbench-steady-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmp);
        try
        {
            string outPath = Path.Combine(tmp, "with-steady.json");
            await RunToolAsync(host, benchDll, "run", "--arm", "direct", "--bytes-mib", "8", "--warmup-mib", "2", "--chunk-kib", "64",
                "--seed", "1", "--timeout-seconds", "30", "--steady-state", "--run-dir", Path.Combine(tmp, "run-with"), "--out", outPath);
            using (JsonDocument document = JsonDocument.Parse(File.ReadAllText(outPath)))
            {
                JsonElement root = document.RootElement;
                Assert.True(root.GetProperty("valid").GetBoolean());
                JsonElement result = root.GetProperty("result");
                Assert.Equal(6L * 1024 * 1024, result.GetProperty("measuredBytes").GetInt64());
                Assert.True(result.GetProperty("goodputMbps").GetDouble() > 0);
                Assert.True(result.GetProperty("windowSeconds").GetDouble() > 0);
                JsonElement steady = result.GetProperty("steadyState");
                Assert.True(steady.GetProperty("available").GetBoolean());
                Assert.Equal(25.0, steady.GetProperty("requestedSkipPercent").GetDouble());
                Assert.Equal(24, steady.GetProperty("skipMeasuredChunks").GetInt32());
                Assert.True(steady.GetProperty("officialUnchanged").GetBoolean());
                JsonElement post = steady.GetProperty("postWarmup");
                JsonElement tail = steady.GetProperty("tail");
                Assert.True(post.GetProperty("available").GetBoolean());
                Assert.True(tail.GetProperty("available").GetBoolean());
                Assert.Equal(6L * 1024 * 1024, post.GetProperty("measuredBytes").GetInt64());
                Assert.Equal(72, tail.GetProperty("countedChunks").GetInt32());
                Assert.Equal(4_718_592L, tail.GetProperty("measuredBytes").GetInt64());
                Assert.True(post.GetProperty("goodputMbps").GetDouble() > 0);
                Assert.True(tail.GetProperty("goodputMbps").GetDouble() > 0);
                Assert.Equal(31, post.GetProperty("startAfterChunkIndex").GetInt32());
                Assert.Equal(55, tail.GetProperty("startAfterChunkIndex").GetInt32());
                Assert.Equal(127, tail.GetProperty("endChunkIndex").GetInt32());
                JsonElement config = root.GetProperty("config");
                Assert.True(config.GetProperty("steadyStateRequested").GetBoolean());
                Assert.Equal(25.0, config.GetProperty("steadyStateSkipPercent").GetDouble());
                Assert.Contains("any warmup backlog ahead of the first measured chunk stays inside the window", config.GetProperty("goodputDefinition").GetString());
            }

            string plainPath = Path.Combine(tmp, "without-steady.json");
            await RunToolAsync(host, benchDll, "run", "--arm", "direct", "--bytes-mib", "8", "--warmup-mib", "2", "--chunk-kib", "64",
                "--seed", "1", "--timeout-seconds", "30", "--run-dir", Path.Combine(tmp, "run-without"), "--out", plainPath);
            using (JsonDocument document = JsonDocument.Parse(File.ReadAllText(plainPath)))
            {
                JsonElement root = document.RootElement;
                Assert.True(root.GetProperty("valid").GetBoolean());
                Assert.False(root.GetProperty("result").TryGetProperty("steadyState", out _));
                Assert.False(root.GetProperty("config").TryGetProperty("steadyStateRequested", out _));
                Assert.Contains("any warmup backlog ahead of the first measured chunk stays inside the window", root.GetProperty("config").GetProperty("goodputDefinition").GetString());
            }
        }
        finally
        {
            try { Directory.Delete(tmp, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void CommittedLossPriorityMatrixRecipe_SeparatesLossRowsAndRequiresRateControl()
    {
        string bench = LocateBenchDll();
        string root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(bench)!, "..", "..", "..", "..", ".."));
        string examples = Path.Combine(root, "tests", "Lingran.FairBench", "examples");
        using JsonDocument document = JsonDocument.Parse(File.ReadAllText(Path.Combine(examples, "loss-priority.matrix-recipe.json")));
        JsonElement recipe = document.RootElement;
        Assert.Equal("lingran-fair-matrix-recipe", recipe.GetProperty("kind").GetString());
        var profiles = recipe.GetProperty("profiles").EnumerateArray().ToDictionary(p => p.GetProperty("id").GetString()!, p => p);
        Assert.Equal(10, profiles.Count);
        foreach (string zero in new[] { "R0-20", "R0-120" })
        {
            Assert.Equal("zero-loss-reference", profiles[zero].GetProperty("category").GetString());
            Assert.Equal(0, profiles[zero].GetProperty("lossPctForward").GetInt32());
            Assert.Equal(0, profiles[zero].GetProperty("lossPctReverse").GetInt32());
        }
        foreach (string one in new[] { "L1-20", "L1-120" })
        {
            Assert.Equal("loss-priority-1pct", profiles[one].GetProperty("category").GetString());
            Assert.Equal(1, profiles[one].GetProperty("lossPctForward").GetInt32());
            Assert.Equal(0, profiles[one].GetProperty("lossPctReverse").GetInt32());
        }
        foreach (string five in new[] { "L5-20", "L5-120" })
        {
            Assert.Equal("loss-priority-5pct", profiles[five].GetProperty("category").GetString());
            Assert.Equal(5, profiles[five].GetProperty("lossPctForward").GetInt32());
            Assert.Equal(0, profiles[five].GetProperty("lossPctReverse").GetInt32());
        }
        Assert.Equal(20, profiles["L5-20"].GetProperty("rttMs").GetInt32());
        Assert.Equal(120, profiles["L5-120"].GetProperty("rttMs").GetInt32());
        foreach (string bidir in new[] { "L1-20-bi", "L1-120-bi", "L5-20-bi", "L5-120-bi" })
        {
            int loss = profiles[bidir].GetProperty("lossPctForward").GetInt32();
            Assert.Equal(loss, profiles[bidir].GetProperty("lossPctReverse").GetInt32());
            Assert.Contains("bidirectional", profiles[bidir].GetProperty("category").GetString());
        }

        JsonElement rate = recipe.GetProperty("common").GetProperty("rateControlRequired");
        Assert.Equal("streamcore-v1", rate.GetProperty("appliesTo").GetString());
        Assert.Equal("fate", rate.GetProperty("defaultIfNoFlags").GetString());
        Assert.Contains("mode", rate.GetProperty("requiredFields").EnumerateArray().Select(e => e.GetString()));
        Assert.Contains("brutalRateMbps", rate.GetProperty("requiredFields").EnumerateArray().Select(e => e.GetString()));
        var arms = recipe.GetProperty("arms").EnumerateArray().ToList();
        JsonElement streamCore = arms.Single(a => a.GetProperty("id").GetString() == "streamcore-v1");
        Assert.True(streamCore.GetProperty("rateControl").GetProperty("required").GetBoolean());
        Assert.Equal("fate", streamCore.GetProperty("rateControl").GetProperty("defaultWhenOmitted").GetString());
        foreach (JsonElement arm in arms)
        {
            var runnerPaths = new List<string>();
            if (arm.TryGetProperty("runners", out JsonElement runners))
                foreach (JsonProperty property in runners.EnumerateObject()) runnerPaths.Add(property.Value.GetString()!);
            if (arm.TryGetProperty("runner", out JsonElement singleRunner)) runnerPaths.Add(singleRunner.GetString()!);
            Assert.NotEmpty(runnerPaths);
            foreach (string runnerPath in runnerPaths)
                Assert.True(File.Exists(Path.Combine(examples, Path.GetFileName(runnerPath))), "missing runner " + runnerPath);
        }
        JsonElement t2 = arms.Single(a => a.GetProperty("id").GetString() == "t2-fasttcp");
        Assert.True(t2.GetProperty("runnerIsTemplate").GetBoolean());
        Assert.Contains("placeholder", t2.GetProperty("status").GetString());
        JsonElement fakeTcpReference = arms.Single(a => a.GetProperty("id").GetString() == "tsubasa-yamabiko-faketcp");
        Assert.Equal(70.522, fakeTcpReference.GetProperty("referenceA1Mbps").GetProperty("A").GetDouble());
        Assert.Equal(63.001, fakeTcpReference.GetProperty("referenceA1Mbps").GetProperty("B").GetDouble());
        Assert.Equal(59.152, fakeTcpReference.GetProperty("referenceA1Mbps").GetProperty("C").GetDouble());
        Assert.True(recipe.GetProperty("tablesKeptSeparate").GetArrayLength() >= 5);
    }

    private static string ResolveConfigPlaceholders(string content) =>
        Regex.Replace(content, "\\{([A-Za-z]+)\\}", match =>
            match.Groups[1].Value is "listenerPort" or "serverPort" or "targetPort" or "socksPort" or "proxyPort"
                ? "54321"
                : "fixture-placeholder");

    private static string LocateBenchDll()
    {
        string? overridePath = Environment.GetEnvironmentVariable("LINGRAN_FAIRBENCH_DLL");
        if (!string.IsNullOrWhiteSpace(overridePath)) return Path.GetFullPath(overridePath);
        string assembly = typeof(PayloadGenerator).Assembly.Location;
        string directory = Path.GetDirectoryName(assembly)!;
        string configuration = directory.Contains(Path.DirectorySeparatorChar + "Release" + Path.DirectorySeparatorChar, StringComparison.Ordinal) ? "Release" : "Debug";
        string root = Path.GetFullPath(Path.Combine(directory, "..", "..", "..", ".."));
        string candidate = Path.Combine(root, "Lingran.FairBench", "bin", configuration, "net11.0", "Lingran.FairBench.dll");
        if (!File.Exists(candidate)) throw new FileNotFoundException("FairBench.dll not found; set LINGRAN_FAIRBENCH_DLL", candidate);
        return candidate;
    }

    private static int[] AllocatePorts(int count)
    {
        var used = new HashSet<int>();
        int[] result = new int[count];
        for (int i = 0; i < count; i++)
        {
            while (true)
            {
                using var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                listener.Stop();
                if (used.Add(port)) { result[i] = port; break; }
            }
        }
        return result;
    }

    private static async Task RunToolAsync(string host, string benchDll, params string[] args)
    {
        var startInfo = new ProcessStartInfo(host)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        startInfo.ArgumentList.Add(benchDll);
        foreach (string argument in args) startInfo.ArgumentList.Add(argument);
        using Process? process = Process.Start(startInfo);
        Assert.NotNull(process);
        string stdout = await process.StandardOutput.ReadToEndAsync();
        string stderr = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        Assert.True(process.ExitCode == 0, "tool failed: " + stdout + Environment.NewLine + stderr);
    }

    private sealed class Child : IDisposable
    {
        private readonly Process _process;

        public Child(string host, string benchDll, params string[] args)
        {
            var startInfo = new ProcessStartInfo(host)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true,
                CreateNoWindow = true,
            };
            startInfo.ArgumentList.Add(benchDll);
            foreach (string argument in args) startInfo.ArgumentList.Add(argument);
            _process = Process.Start(startInfo) ?? throw new InvalidOperationException("failed to start test child");
        }

        public void StdinLine(string line)
        {
            _process.StandardInput.Write(line);
            _process.StandardInput.Write('\n');
            _process.StandardInput.Flush();
        }

        public async Task WaitForStdoutAsync(string prefix, int timeoutMs = 15000)
        {
            using var cts = new CancellationTokenSource(timeoutMs);
            while (true)
            {
                string? line = await _process.StandardOutput.ReadLineAsync(cts.Token);
                if (line is null) throw new InvalidOperationException("child exited before logging " + prefix);
                if (line.StartsWith(prefix, StringComparison.Ordinal)) return;
            }
        }

        public bool WaitForExit(int timeoutMs) => _process.WaitForExit(timeoutMs);

        public void Dispose()
        {
            try
            {
                if (!_process.HasExited)
                {
                    _process.Kill(entireProcessTree: true);
                    _process.WaitForExit(3000);
                }
            }
            catch (InvalidOperationException)
            {
            }
            _process.Dispose();
        }
    }
}
