using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.V1.Diagnostics.Host.Tests;

public sealed class LocalProxyProbeTests
{
    private const string Prefix = "net.local-proxy.";

    [Fact]
    public async Task Socks5NoAuthGreeting_IsMeasuredIndeterminateListenerOnly()
    {
        var received = new byte[3];
        await using var server = new LoopbackTestServer(IPAddress.Loopback, async (stream, token) =>
        {
            await stream.ReadExactlyAsync(received, token);
            await stream.WriteAsync(new byte[] { 0x05, 0x00 }, token);
        });
        var probe = new LocalProxyDiagnosticProbe(Options(IPAddress.Loopback, server.Port));

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);
        await server.Completion;

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("socks5", EvidenceValue(result, "protocol"));
        Assert.Equal("greeting-accepted", EvidenceValue(result, "outcome"));
        Assert.Equal("no-auth", EvidenceValue(result, "socks5-method"));
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "listener-only"));
        Assert.Equal(new byte[] { 0x05, 0x01, 0x00 }, received);
    }

    [Theory]
    [InlineData(0xFF, "none-acceptable")]
    [InlineData(0x01, "username-password")]
    [InlineData(0x02, "gssapi")]
    [InlineData(0x7F, "other")]
    public async Task Socks5NoAcceptableMethod_DoesNotSelectOrSendCredentials(byte replyMethod, string methodToken)
    {
        var received = new byte[3];
        await using var server = new LoopbackTestServer(IPAddress.Loopback, async (stream, token) =>
        {
            await stream.ReadExactlyAsync(received, token);
            await stream.WriteAsync(new byte[] { 0x05, replyMethod }, token);
        });
        var probe = new LocalProxyDiagnosticProbe(Options(IPAddress.Loopback, server.Port));

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);
        await server.Completion;

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("no-acceptable-method", EvidenceValue(result, "outcome"));
        Assert.Equal(methodToken, EvidenceValue(result, "socks5-method"));
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "listener-only"));
        Assert.Equal(new byte[] { 0x05, 0x01, 0x00 }, received);
    }

    [Fact]
    public async Task Socks5UnexpectedProtocol_IsMeasuredButDoesNotLogResponseBytes()
    {
        await using var server = new LoopbackTestServer(IPAddress.Loopback, async (stream, token) =>
        {
            var greeting = new byte[3];
            await stream.ReadExactlyAsync(greeting, token);
            await stream.WriteAsync(new byte[] { 0x04, 0x99 }, token);
        });
        var probe = new LocalProxyDiagnosticProbe(Options(IPAddress.Loopback, server.Port));

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("unexpected-protocol", EvidenceValue(result, "outcome"));
        Assert.Null(EvidenceValue(result, "socks5-method"));
        Assert.DoesNotContain("99", string.Join(" ", result.Evidence.Select(e => e.Value)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task HttpStatusLineWithoutReasonPhrase_IsParsed()
    {
        byte[] request = [];
        await using var server = new LoopbackTestServer(IPAddress.Loopback, async (stream, token) =>
        {
            request = await ReadHttpRequestAsync(stream, token);
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200\r\n\r\n"), token);
        });
        var probe = new LocalProxyDiagnosticProbe(Options(IPAddress.Loopback, server.Port, LocalProxyProtocol.Http));

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);
        await server.Completion;

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("http", EvidenceValue(result, "protocol"));
        Assert.Equal("http-response", EvidenceValue(result, "outcome"));
        Assert.Equal("200", EvidenceValue(result, "http-status"));
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "listener-only"));
        Assert.Equal("OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", Encoding.ASCII.GetString(request));
    }

    [Fact]
    public async Task Http407_IsMeasuredIndeterminateAndDoesNotRetainResponseHeaders()
    {
        byte[] request = [];
        await using var server = new LoopbackTestServer(IPAddress.Loopback, async (stream, token) =>
        {
            request = await ReadHttpRequestAsync(stream, token);
            var response = "HTTP/1.1 407 Proxy Authentication Required\r\n" +
                "Proxy-Authenticate: Basic realm=\"do-not-log-this-sentinel\"\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(response), token);
        });
        var probe = new LocalProxyDiagnosticProbe(Options(IPAddress.Loopback, server.Port, LocalProxyProtocol.Http));

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);
        await server.Completion;

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("http-response", EvidenceValue(result, "outcome"));
        Assert.Equal("407", EvidenceValue(result, "http-status"));
        var evidenceText = string.Join(" ", result.Evidence.Select(e => e.Value));
        Assert.DoesNotContain("do-not-log-this-sentinel", evidenceText, StringComparison.Ordinal);
        Assert.DoesNotContain("Proxy-Authenticate", evidenceText, StringComparison.Ordinal);
        Assert.DoesNotContain("Proxy-Authorization", Encoding.ASCII.GetString(request), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task HttpMalformedStatusLine_IsMeasuredUnexpectedResponse()
    {
        await using var server = new LoopbackTestServer(IPAddress.Loopback, async (stream, token) =>
        {
            await ReadHttpRequestAsync(stream, token);
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 20x\r\n"), token);
        });
        var probe = new LocalProxyDiagnosticProbe(Options(IPAddress.Loopback, server.Port, LocalProxyProtocol.Http));

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("unexpected-response", EvidenceValue(result, "outcome"));
        Assert.Null(EvidenceValue(result, "http-status"));
    }

    [Fact]
    public async Task ResponseTimeout_IsUnavailableIndeterminate()
    {
        await using var server = new LoopbackTestServer(IPAddress.Loopback, async (stream, token) =>
        {
            await ReadHttpRequestAsync(stream, token);
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
        });
        var options = Options(IPAddress.Loopback, server.Port, LocalProxyProtocol.Http) with
        {
            ResponseTimeout = TimeSpan.FromMilliseconds(100),
            TotalTimeout = TimeSpan.FromSeconds(2),
        };
        var probe = new LocalProxyDiagnosticProbe(options);

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        Assert.Equal(MeasurementState.Unavailable, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("http", EvidenceValue(result, "protocol"));
        Assert.Equal("response-timed-out", EvidenceValue(result, "outcome"));
        Assert.Equal("response", EvidenceValue(result, "stage"));
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "listener-only"));
    }

    [Fact]
    public async Task TotalTimeout_BoundsAStageWithALongerTimeout()
    {
        await using var server = new LoopbackTestServer(IPAddress.Loopback, async (stream, token) =>
        {
            await ReadHttpRequestAsync(stream, token);
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
        });
        var options = Options(IPAddress.Loopback, server.Port, LocalProxyProtocol.Http) with
        {
            ConnectTimeout = TimeSpan.FromSeconds(30),
            ResponseTimeout = TimeSpan.FromSeconds(30),
            TotalTimeout = TimeSpan.FromMilliseconds(150),
        };
        var probe = new LocalProxyDiagnosticProbe(options);
        long started = Stopwatch.GetTimestamp();

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(started);

        Assert.Equal(MeasurementState.Unavailable, result.State);
        // Under a loaded runner the small total budget can expire during loopback connect
        // instead of during the response read. Both outcomes prove the total bound is active;
        // neither individual stage is allowed to run for its much longer configured limit.
        string? outcome = EvidenceValue(result, "outcome");
        Assert.True(outcome is "connect-timed-out" or "response-timed-out", $"Unexpected timeout outcome: {outcome}");
        Assert.Equal(outcome == "connect-timed-out" ? "connect" : "response", EvidenceValue(result, "stage"));
        Assert.True(elapsed < TimeSpan.FromSeconds(5), $"The probe took {elapsed.TotalSeconds:F3}s; the total timeout did not bound the stage.");
    }

    [Fact]
    public async Task CallerCancellation_DuringResponseRead_PropagatesOperationCancelled()
    {
        var requestSeen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var server = new LoopbackTestServer(IPAddress.Loopback, async (stream, token) =>
        {
            await ReadHttpRequestAsync(stream, token);
            requestSeen.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
        });
        var probe = new LocalProxyDiagnosticProbe(Options(IPAddress.Loopback, server.Port, LocalProxyProtocol.Http));
        using var cancellation = new CancellationTokenSource();
        var running = probe.ProbeAsync(Context(), cancellation.Token).AsTask();
        await requestSeen.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running);
    }

    [Fact]
    public async Task PreCancelledToken_PropagatesOperationCancelled()
    {
        var probe = new LocalProxyDiagnosticProbe(Options(IPAddress.Loopback, 1));
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => probe.ProbeAsync(Context(), cancellation.Token).AsTask());
    }

    [Fact]
    public async Task ClosedLoopbackPort_IsUnavailableAtConnectStage()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        var options = Options(IPAddress.Loopback, port) with { ConnectTimeout = TimeSpan.FromMilliseconds(300) };
        var probe = new LocalProxyDiagnosticProbe(options);

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        Assert.Equal(MeasurementState.Unavailable, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        var outcome = EvidenceValue(result, "outcome");
        Assert.True(outcome is "connect-failed" or "connect-timed-out", $"Unexpected outcome: {outcome}");
        Assert.Equal("connect", EvidenceValue(result, "stage"));
        if (outcome == "connect-failed")
        {
            Assert.Equal("SocketException", EvidenceValue(result, "error-type"));
            Assert.NotNull(EvidenceValue(result, "socket-error"));
        }
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "listener-only"));
    }

    [Fact]
    public async Task IPv6LoopbackEndpoint_IsAllowedAndProbed()
    {
        var received = new byte[3];
        await using var server = new LoopbackTestServer(IPAddress.IPv6Loopback, async (stream, token) =>
        {
            await stream.ReadExactlyAsync(received, token);
            await stream.WriteAsync(new byte[] { 0x05, 0x00 }, token);
        });
        var probe = new LocalProxyDiagnosticProbe(Options(IPAddress.IPv6Loopback, server.Port));

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal("greeting-accepted", EvidenceValue(result, "outcome"));
        Assert.Equal(new byte[] { 0x05, 0x01, 0x00 }, received);
    }

    [Fact]
    public void Constructor_RejectsNonLoopbackAddresses()
    {
        var invalid = new[]
        {
            HostProbeTestData.V4(1, 1, 1, 1),
            HostProbeTestData.V4(10, 0, 0, 1),
            HostProbeTestData.V6(0x20, 0x01, 0x0d, 0xb8),
            IPAddress.Any,
            IPAddress.IPv6Any,
        };
        foreach (var address in invalid)
        {
            var options = Options(address, 1080);
            Assert.ThrowsAny<ArgumentException>(() => new LocalProxyDiagnosticProbe(options));
        }
    }

    [Fact]
    public void Constructor_RejectsOutOfRangePortAndTimeouts()
    {
        var valid = Options(IPAddress.Loopback, 1080);
        var invalid = new[]
        {
            valid with { Port = 0 },
            valid with { Port = 65536 },
            valid with { ConnectTimeout = TimeSpan.Zero },
            valid with { ResponseTimeout = TimeSpan.FromSeconds(31) },
            valid with { TotalTimeout = TimeSpan.FromSeconds(61) },
            valid with { MaxResponseBytes = 0 },
            valid with { MaxResponseBytes = 8193 },
        };
        foreach (var options in invalid)
            Assert.ThrowsAny<ArgumentException>(() => new LocalProxyDiagnosticProbe(options));
    }

    private static LocalProxyProbeOptions Options(IPAddress address, int port, LocalProxyProtocol protocol = LocalProxyProtocol.Socks5) => new()
    {
        Address = address,
        Port = port,
        Protocol = protocol,
        ConnectTimeout = TimeSpan.FromSeconds(2),
        ResponseTimeout = TimeSpan.FromSeconds(2),
        TotalTimeout = TimeSpan.FromSeconds(4),
        MaxResponseBytes = 512,
    };

    private static DiagnosticProbeContext Context() =>
        HostProbeTestData.CreateProbeContext(HostProbeRegistration.LocalProxyCheckId);

    private static string? EvidenceValue(DiagnosticProbeResult result, string suffix) =>
        HostProbeTestData.EvidenceValue(result.Evidence, Prefix + suffix);

    private static async Task<byte[]> ReadHttpRequestAsync(Stream stream, CancellationToken cancellationToken)
    {
        var buffer = new byte[4096];
        var count = 0;
        while (count < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(count), cancellationToken);
            if (read == 0) break;
            count += read;
            if (buffer.AsSpan(0, count).IndexOf("\r\n\r\n"u8) >= 0) break;
        }

        return buffer[..count];
    }

    private sealed class LoopbackTestServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly Func<NetworkStream, CancellationToken, Task> _handler;
        private readonly CancellationTokenSource _cancellation = new(TimeSpan.FromSeconds(30));
        private readonly Task _completion;
        private TcpClient? _client;

        public LoopbackTestServer(
            IPAddress address,
            Func<NetworkStream, CancellationToken, Task> handler)
        {
            _handler = handler;
            _listener = new TcpListener(address, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _completion = RunAsync();
        }

        public int Port { get; }

        public Task Completion => _completion;

        private async Task RunAsync()
        {
            try
            {
                _client = await _listener.AcceptTcpClientAsync(_cancellation.Token).ConfigureAwait(false);
                using var stream = _client.GetStream();
                await _handler(stream, _cancellation.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (IOException)
            {
            }
            catch (SocketException)
            {
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cancellation.Cancel();
            _listener.Stop();
            _client?.Dispose();
            try
            {
                await _completion.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (TimeoutException)
            {
            }
            _cancellation.Dispose();
        }
    }
}
