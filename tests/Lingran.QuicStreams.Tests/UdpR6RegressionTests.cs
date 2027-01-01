using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Lingran.Entry;
using Lingran.Exit;

namespace Lingran.QuicStreams.Tests;

public sealed class UdpR6RegressionTests
{
    [Fact]
    public async Task Queue_TryReceiveOne_drains_queued_datagrams_without_waiting()
    {
        var queue = new UdpDatagramQueue(4);
        Assert.True(queue.TryEnqueue("one"u8));
        Assert.True(queue.TryEnqueue("two"u8));
        Assert.True(queue.TryEnqueue("three"u8));
        EntryDatagram? first = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(first);
        Assert.Equal("one", System.Text.Encoding.UTF8.GetString(first!.Value.Payload.Span));
        Assert.True(queue.TryReceiveOne(out EntryDatagram second));
        Assert.Equal("two", System.Text.Encoding.UTF8.GetString(second.Payload.Span));
        Assert.True(queue.TryReceiveOne(out EntryDatagram third));
        Assert.Equal("three", System.Text.Encoding.UTF8.GetString(third.Payload.Span));
        Assert.False(queue.TryReceiveOne(out _));
        queue.Complete();
        Assert.Null(await queue.ReceiveAsync(CancellationToken.None));
    }

    [Fact]
    public void Telemetry_environment_config_is_inert_for_blank_values_and_clamps_interval()
    {
        Assert.Equal("LINGRAN_UDP_TELEMETRY", UdpRuntimeTelemetry.EnvironmentVariableName);
        Assert.Equal("LINGRAN_UDP_TELEMETRY_INTERVAL_MS", UdpRuntimeTelemetry.IntervalEnvironmentVariableName);
        Assert.Null(UdpRuntimeTelemetry.ResolvePath(null));
        Assert.Null(UdpRuntimeTelemetry.ResolvePath("   "));
        Assert.Equal("/tmp/udp.jsonl", UdpRuntimeTelemetry.ResolvePath("  /tmp/udp.jsonl  "));
        Assert.Equal(500, UdpRuntimeTelemetry.ResolveIntervalMs(null));
        Assert.Equal(500, UdpRuntimeTelemetry.ResolveIntervalMs("not-a-number"));
        Assert.Equal(100, UdpRuntimeTelemetry.ResolveIntervalMs("1"));
        Assert.Equal(5000, UdpRuntimeTelemetry.ResolveIntervalMs("999999"));
        Assert.Equal(750, UdpRuntimeTelemetry.ResolveIntervalMs("750"));
    }

    [Fact]
    public void Telemetry_sample_has_v1_schema_rss_and_all_udp_sections()
    {
        using JsonDocument document = JsonDocument.Parse(UdpRuntimeTelemetry.CreateSampleJson(123));
        JsonElement root = document.RootElement;
        Assert.Equal("lingran.udp-runtime-telemetry.v1", root.GetProperty("schema").GetString());
        Assert.Equal(123, root.GetProperty("tMs").GetInt64());
        Assert.True(root.GetProperty("process").GetProperty("rssBytes").GetInt64() > 0);
        Assert.True(root.GetProperty("process").GetProperty("workingSetBytes").GetInt64() > 0);
        foreach (string section in new[] { "entryRelay", "exitSockets", "quicStreamUdp" })
            Assert.Equal(JsonValueKind.Object, root.GetProperty(section).ValueKind);
        Assert.Equal(JsonValueKind.Array, root.GetProperty("connections").ValueKind);
        Assert.True(root.GetProperty("entryRelay").TryGetProperty("headerCacheHits", out _));
        Assert.True(root.GetProperty("entryRelay").TryGetProperty("linuxBatchFallbacks", out _));
        Assert.True(root.GetProperty("exitSockets").TryGetProperty("sendAsyncFallbacks", out _));
        Assert.True(root.GetProperty("exitSockets").TryGetProperty("sendCanceled", out _));
        Assert.True(root.GetProperty("entryRelay").TryGetProperty("linuxBatchSendBackpressureTimeouts", out _));
        Assert.True(root.GetProperty("entryRelay").TryGetProperty("rawCleanupTimeouts", out _));
        Assert.True(root.GetProperty("entryRelay").TryGetProperty("linuxBatchAbandoned", out _));
        Assert.True(root.GetProperty("exitSockets").TryGetProperty("linuxBatchRecvmmsgCalls", out _));
        Assert.True(root.GetProperty("quicStreamUdp").TryGetProperty("clientQueueDropped", out _));
        Assert.True(root.GetProperty("quicStreamUdp").TryGetProperty("serverPoolFullDropped", out _));
        Assert.True(root.GetProperty("quicStreamUdp").TryGetProperty("serverExitDropped", out _));
    }

    [Fact]
    public void AppendSample_writes_one_json_line_to_an_explicit_path()
    {
        string directory = Path.Combine(Path.GetTempPath(), "lingran-udp-telemetry-" + Guid.NewGuid().ToString("N"));
        string path = Path.Combine(directory, "client.jsonl");
        try
        {
            UdpRuntimeTelemetry.AppendSample(path);
            string[] lines = File.ReadAllLines(path);
            Assert.Single(lines);
            using JsonDocument document = JsonDocument.Parse(lines[0]);
            Assert.Equal("lingran.udp-runtime-telemetry.v1", document.RootElement.GetProperty("schema").GetString());
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void Linux_exit_batch_receiver_falls_back_on_non_linux_without_throwing()
    {
        if (OperatingSystem.IsLinux()) return;
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        Assert.Null(LinuxUdpExitBatchReceiver.TryCreate(socket, UdpExitProtocol.MaxDatagramPayloadBytes));
        Assert.True(LinuxUdpExitNative.AbiSupported);
    }

    [Fact]
    public async Task Exit_send_is_cancellable_async_and_counts_exact_payload_bytes()
    {
        using var receiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        receiver.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        receiver.ReceiveTimeout = 5000;
        int port = ((IPEndPoint)receiver.LocalEndPoint!).Port;
        var connector = new SocketUdpExitConnector();
        long sendCallsBefore = Interlocked.Read(ref UdpExitTelemetryCounters.SendCalls);
        long sendBytesBefore = Interlocked.Read(ref UdpExitTelemetryCounters.SendBytes);
        long canceledBefore = Interlocked.Read(ref UdpExitTelemetryCounters.SendCanceled);
        await using IUdpExitConnection connection = await connector.ConnectAsync(new UdpExitRequest(IPAddress.Loopback, port));

        using (var cts = new CancellationTokenSource())
        {
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
                await connection.SendAsync(new byte[64], cts.Token));
        }
        Assert.Equal(canceledBefore + 1, Interlocked.Read(ref UdpExitTelemetryCounters.SendCanceled));

        byte[] payload = new byte[1234];
        await connection.SendAsync(payload, CancellationToken.None);
        byte[] received = new byte[2048];
        int n = receiver.Receive(received);
        Assert.Equal(payload.Length, n);
        Assert.Equal(sendCallsBefore + 2, Interlocked.Read(ref UdpExitTelemetryCounters.SendCalls));
        Assert.Equal(sendBytesBefore + payload.Length, Interlocked.Read(ref UdpExitTelemetryCounters.SendBytes));
    }

    [Fact]
    public async Task Exit_fast_receive_counts_payload_length_not_one_and_disposes_canceled_receive()
    {
        using var receiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        receiver.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)receiver.LocalEndPoint!).Port;
        var connector = new SocketUdpExitConnector();
        await using IUdpExitConnection connection = await connector.ConnectAsync(new UdpExitRequest(IPAddress.Loopback, port));
        byte[] payload = new byte[1234];
        receiver.SendTo(payload, connection.LocalEndPoint);

        IUdpExitFastConnection fast = Assert.IsAssignableFrom<IUdpExitFastConnection>(connection);
        byte[] buffer = new byte[UdpExitProtocol.MaxDatagramPayloadBytes];
        long receiveBytesBefore = Interlocked.Read(ref UdpExitTelemetryCounters.ReceiveBytes);
        long oversizedBefore = Interlocked.Read(ref UdpExitTelemetryCounters.ReceiveOversized);
        UdpExitReceiveResult? result = fast.TryReceiveFast(buffer, CancellationToken.None);
        for (int retry = 0; result is null && retry < 20; retry++)
        {
            await Task.Delay(10);
            result = fast.TryReceiveFast(buffer, CancellationToken.None);
        }
        Assert.NotNull(result);
        Assert.Equal(payload.Length, result!.Value.Length);
        Assert.Equal(receiveBytesBefore + payload.Length, Interlocked.Read(ref UdpExitTelemetryCounters.ReceiveBytes));
        Assert.Equal(oversizedBefore, Interlocked.Read(ref UdpExitTelemetryCounters.ReceiveOversized));

        using var cts = new CancellationTokenSource();
        ValueTask<UdpExitReceiveResult> pending = connection.ReceiveAsync(new byte[128], cts.Token);
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await pending);
    }

    [Fact]
    public void Exit_receive_eintr_retry_is_bounded_by_deadline_and_cancellation()
    {
        long deadline = 1000 + LinuxUdpExitBatchReceiver.WaitTimeoutMs;
        Assert.True(LinuxUdpExitBatchReceiver.ShouldRetryReceiveError(LinuxUdpExitNative.EINTR, 1000, deadline, CancellationToken.None));
        Assert.True(LinuxUdpExitBatchReceiver.ShouldRetryReceiveError(LinuxUdpExitNative.EINTR, deadline - 1, deadline, CancellationToken.None));
        Assert.False(LinuxUdpExitBatchReceiver.ShouldRetryReceiveError(LinuxUdpExitNative.EINTR, deadline, deadline, CancellationToken.None));
        Assert.False(LinuxUdpExitBatchReceiver.ShouldRetryReceiveError(LinuxUdpExitNative.EINTR, deadline + 100, deadline, CancellationToken.None));
        Assert.False(LinuxUdpExitBatchReceiver.ShouldRetryReceiveError(LinuxUdpExitNative.EAGAIN, 1000, deadline, CancellationToken.None));
        long now = 1000;
        int attempts = 0;
        while (LinuxUdpExitBatchReceiver.ShouldRetryReceiveError(LinuxUdpExitNative.EINTR, now, deadline, CancellationToken.None))
        {
            attempts++;
            Assert.InRange(attempts, 1, LinuxUdpExitBatchReceiver.WaitTimeoutMs + 1);
            now++;
        }
        Assert.Equal(deadline, now);
        Assert.Equal(LinuxUdpExitBatchReceiver.WaitTimeoutMs, attempts);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() =>
            LinuxUdpExitBatchReceiver.ShouldRetryReceiveError(LinuxUdpExitNative.EINTR, 1000, deadline, cts.Token));
        Assert.Throws<OperationCanceledException>(() =>
            LinuxUdpExitBatchReceiver.ShouldRetryReceiveError(LinuxUdpExitNative.EINTR, deadline + 100, deadline, cts.Token));
    }

    [Fact]
    public async Task Exit_fast_receive_counts_oversized_message_once()
    {
        if (!Socket.OSSupportsIPv6) return;
        using var receiver = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp);
        try { receiver.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0)); }
        catch (SocketException) { return; }
        int port = ((IPEndPoint)receiver.LocalEndPoint!).Port;
        var connector = new SocketUdpExitConnector();
        await using IUdpExitConnection connection = await connector.ConnectAsync(new UdpExitRequest(IPAddress.IPv6Loopback, port));
        IUdpExitFastConnection fast = Assert.IsAssignableFrom<IUdpExitFastConnection>(connection);
        byte[] oversizedPayload;
        try { oversizedPayload = new byte[UdpExitProtocol.MaxDatagramPayloadBytes + 1]; }
        catch (OutOfMemoryException) { return; }
        receiver.SendTo(oversizedPayload, connection.LocalEndPoint);
        byte[] buffer = new byte[UdpExitProtocol.MaxDatagramPayloadBytes];
        long receiveBytesBefore = Interlocked.Read(ref UdpExitTelemetryCounters.ReceiveBytes);
        long oversizedBefore = Interlocked.Read(ref UdpExitTelemetryCounters.ReceiveOversized);
        UdpExitReceiveResult? result = fast.TryReceiveFast(buffer, CancellationToken.None);
        for (int retry = 0; result is null && retry < 20; retry++)
        {
            await Task.Delay(10);
            result = fast.TryReceiveFast(buffer, CancellationToken.None);
        }
        Assert.NotNull(result);
        Assert.True(result!.Value.Oversized);
        Assert.Equal(0, result.Value.Length);
        Assert.Equal(receiveBytesBefore, Interlocked.Read(ref UdpExitTelemetryCounters.ReceiveBytes));
        Assert.Equal(oversizedBefore + 1, Interlocked.Read(ref UdpExitTelemetryCounters.ReceiveOversized));
    }
}
