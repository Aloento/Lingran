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
}
