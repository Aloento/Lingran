using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.TunnelHost;

namespace TsubasaSharp.Protocol.Tests;

/// <summary>v0.7 client scorecard and opt-in application-datagram pacing wiring.</summary>
public sealed partial class CliServerProductTests
{
    [Fact]
    public void SocksAndHttpCli_ReportAndCc_AreStrictOptInFlags()
    {
        RunOptions socks = CommandLine.Parse(new[] { "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:443", "--password", "pw", "--report", "250ms", "--cc", "on" });
        Assert.Equal(TimeSpan.FromMilliseconds(250), socks.ReportInterval);
        Assert.True(socks.CongestionControl);
        RunOptions http = CommandLine.Parse(new[] { "http", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:443", "--password", "pw", "--report=0", "--cc=off" });
        Assert.Null(http.ReportInterval);
        Assert.False(http.CongestionControl);
        RunOptions defaults = CommandLine.Parse(new[] { "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:443", "--password", "pw" });
        Assert.Null(defaults.ReportInterval);
        Assert.False(defaults.CongestionControl);
        string[] good = { "socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:443", "--password", "pw" };
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(good.Concat(new[] { "--cc", "yes" }).ToArray()));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(good.Concat(new[] { "--cc", "on", "--cc", "off" }).ToArray()));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(good.Concat(new[] { "--report" }).ToArray()));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(good.Concat(new[] { "--report", "bogus" }).ToArray()));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[] { "relay", "--listen", "127.0.0.1:0", "--report", "1s" }));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[] { "relay", "--listen", "127.0.0.1:0", "--cc", "on" }));
        using var socksHelp = new StringWriter();
        CommandLine.WriteSocks5(socksHelp);
        Assert.Contains("--report INTERVAL", socksHelp.ToString(), StringComparison.Ordinal);
        Assert.Contains("--cc on|off", socksHelp.ToString(), StringComparison.Ordinal);
        using var httpHelp = new StringWriter();
        CommandLine.WriteHttp(httpHelp);
        Assert.Contains("--report INTERVAL", httpHelp.ToString(), StringComparison.Ordinal);
        Assert.Contains("--cc on|off", httpHelp.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Socks5Proxy_ReportAndCc_PrintMeasuredScorecardWithoutPollutingControlJson()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        ServerConfigFile config = LatestTestConfig();
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        byte[] psk = PasswordKeyDerivation.DerivePsk(LatestTestPassword);
        await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials, congestionControl: true);
        await gateway.StartAsync(timeout.Token);
        await using var echo = new TcpLoopbackEchoServer(IPAddress.Loopback);
        var control = new V07BufferStream();
        var report = new CapturingTextWriter();
        using var proxyCts = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        Task<int> proxyTask = Task.Run(() => StreamRelayRuntime.RunSocks5Async(
            new IPEndPoint(IPAddress.Loopback, 0), gateway.LocalEndPoint, psk, proxyCts.Token,
            carrier: CarrierSelectionMode.Udp, control: true, controlStream: control,
            reportInterval: TimeSpan.FromMilliseconds(250), congestionControl: true, reportOutput: report));
        try
        {
            await WaitUntilCliAsync(() => control.Text.Contains("\"event\":\"ready\"", StringComparison.Ordinal), "socks5 scorecard ready", 15000);
            string readyLine = control.Text.Split('\n').First(line => line.Contains("\"event\":\"ready\"", StringComparison.Ordinal));
            using JsonDocument ready = JsonDocument.Parse(readyLine);
            IPEndPoint listen = IPEndPoint.Parse(ready.RootElement.GetProperty("listen").GetString()!);
            Assert.Equal(gateway.LocalEndPoint.ToString(), ready.RootElement.GetProperty("server").GetString());
            await WaitUntilCliAsync(() => gateway.Sessions.Any(session => session.IsEstablished), "congestion-controlled gateway session", 15000);
            Assert.True(gateway.IsCongestionControlEnabled(gateway.Sessions.First(session => session.IsEstablished).SessionId));
            byte[] payload = new byte[32768];
            for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 17 + 3);
            using (TcpClient client = await V07ConnectSocks5Async(listen.Port, echo.Port, timeout.Token))
            {
                NetworkStream stream = client.GetStream();
                await stream.WriteAsync(payload, timeout.Token);
                byte[] echoed = new byte[payload.Length];
                await stream.ReadExactlyAsync(echoed, timeout.Token);
                Assert.Equal(payload, echoed);
            }
            await WaitUntilCliAsync(() => report.Text.Contains("tsubasa scorecard", StringComparison.Ordinal) &&
                Regex.IsMatch(report.Text, @"SCORE [0-9]+/100"), "measured socks5 scorecard", 15000);
            string cards = report.Text;
            Assert.Contains("path 0*", cards, StringComparison.Ordinal);
            Assert.Contains("available ", cards, StringComparison.Ordinal);
            Assert.DoesNotContain("tsubasa scorecard", control.Text, StringComparison.Ordinal);
            Assert.DoesNotContain("SCORE ", control.Text, StringComparison.Ordinal);
            foreach (string line in control.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                using JsonDocument json = JsonDocument.Parse(line);
                Assert.True(json.RootElement.TryGetProperty("event", out _));
            }
            await proxyCts.CancelAsync();
            Assert.Equal(0, await proxyTask.WaitAsync(TimeSpan.FromSeconds(20), timeout.Token));
            Assert.Contains("stopped", control.Text, StringComparison.Ordinal);
        }
        finally
        {
            if (!proxyTask.IsCompleted)
            {
                await proxyCts.CancelAsync();
                try { await proxyTask.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            }
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task RelayClient_CcOption_ReachesTransportAndExposesMeasuredCongestionAccount()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        ServerConfigFile config = LatestTestConfig();
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        byte[] psk = PasswordKeyDerivation.DerivePsk(LatestTestPassword);
        await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials, congestionControl: true);
        await gateway.StartAsync(timeout.Token);
        await using var echo = new TcpLoopbackEchoServer(IPAddress.Loopback);
        try
        {
            await using (RelayStreamClient off = await RelayStreamClient.ConnectAsync(gateway.LocalEndPoint, psk,
                options: new RelayStreamClientOptions { Carrier = CarrierSelectionMode.Udp, HandshakeTimeout = TimeSpan.FromSeconds(10) }, ct: timeout.Token))
            {
                Assert.False(off.CongestionControlEnabled);
                Assert.False(off.CongestionStatistics.Enabled);
            }
            await using RelayStreamClient on = await RelayStreamClient.ConnectAsync(gateway.LocalEndPoint, psk,
                options: new RelayStreamClientOptions { Carrier = CarrierSelectionMode.Udp, HandshakeTimeout = TimeSpan.FromSeconds(10), CongestionControlEnabled = true }, ct: timeout.Token);
            Assert.True(on.CongestionControlEnabled);
            Assert.True(on.CongestionStatistics.Enabled);
            await AssertRelayTcpEchoAsync(on, echo.Port, 4096, 73, timeout.Token);
            await WaitUntilCliAsync(() => on.CongestionStatistics.Paths.Any(path => path.HasReport), "relay congestion report", 10000);
            Assert.NotEmpty(on.PathStatistics);
            Assert.NotNull(on.Statistics);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    private static async Task<TcpClient> V07ConnectSocks5Async(int proxyPort, int targetPort, CancellationToken ct)
    {
        var client = new TcpClient();
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, proxyPort, ct);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, ct);
            byte[] greeting = new byte[2];
            await stream.ReadExactlyAsync(greeting, ct);
            Assert.Equal(new byte[] { 5, 0 }, greeting);
            byte[] request = { 5, 1, 0, 1, 127, 0, 0, 1, (byte)(targetPort >> 8), (byte)(targetPort & 0xFF) };
            await stream.WriteAsync(request, ct);
            byte[] reply = new byte[10];
            await stream.ReadExactlyAsync(reply, ct);
            Assert.Equal(new byte[] { 5, 0, 0, 1 }, reply[..4]);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private sealed class V07BufferStream : Stream
    {
        private readonly MemoryStream _buffer = new();
        private readonly object _gate = new();
        public string Text { get { lock (_gate) return Encoding.UTF8.GetString(_buffer.ToArray()); } }
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) { lock (_gate) _buffer.Write(buffer, offset, count); }
        public override void Write(ReadOnlySpan<byte> buffer) { lock (_gate) _buffer.Write(buffer); }
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            Write(buffer, offset, count);
            return Task.CompletedTask;
        }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }
    }
}
