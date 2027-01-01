using System.Net;
using Lingran.Exit;
using Lingran.TunnelCore;

namespace Lingran.TunnelCore.Tests;

public sealed class WindowUpdateThresholdTests
{
    private static byte[] OpenPayload() => TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, 8080));

    private static async Task EchoRelayAsync(TunnelFlow flow, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[64 * 1024];
        try
        {
            while (true)
            {
                int read = await flow.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read == 0) { await flow.CompleteWritesAsync(cancellationToken).ConfigureAwait(false); return; }
                await flow.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }
        }
        catch (IOException) { }
        catch (OperationCanceledException) { }
    }

    private static ValueTask<TunnelServerOpenOutcome> OpenAsync(TunnelFlow flow, uint flowId, TcpExitRequest request)
        => ValueTask.FromResult(new TunnelServerOpenOutcome(TcpExitStatus.Success, EchoRelayAsync));

    [Fact]
    public void Options_validate_window_update_threshold_bounds()
    {
        new TunnelFlowMuxOptions { FlowReceiveWindowBytes = 16384, WindowUpdateThresholdBytes = 0 }.Validate();
        new TunnelFlowMuxOptions { FlowReceiveWindowBytes = 16384, WindowUpdateThresholdBytes = 16384 }.Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => new TunnelFlowMuxOptions { FlowReceiveWindowBytes = 16384, WindowUpdateThresholdBytes = -1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new TunnelFlowMuxOptions { FlowReceiveWindowBytes = 16384, WindowUpdateThresholdBytes = 16385 }.Validate());
    }

    [Fact]
    public async Task Consuming_configured_threshold_returns_window_credit()
    {
        var options = new TunnelFlowMuxOptions { FlowReceiveWindowBytes = 16384, WindowUpdateThresholdBytes = 1024, MaxConcurrentFlows = 8 };
        (Stream a, Stream b) = DuplexStream.CreatePair();
        var tap = new TapStream(a);
        await using var server = new TunnelFlowMuxConnection(b, isClient: false, options, OpenAsync);
        await using var client = new TunnelFlowMuxConnection(tap, isClient: true, options);
        server.Start();
        client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TunnelFlow flow = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
        int baseline = tap.Writes.Length;
        byte[] payload = new byte[2048];
        Task write = flow.WriteAsync(payload, timeout.Token).AsTask();
        byte[] echoed = new byte[payload.Length];
        int total = 0;
        while (total < echoed.Length)
        {
            int read = await flow.ReadAsync(echoed.AsMemory(total), timeout.Token);
            Assert.True(read > 0);
            total += read;
        }
        await write;
        uint credit = 0;
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (DateTime.UtcNow < deadline && credit < payload.Length)
        {
            uint flowId = flow.FlowId;
            credit = tap.Writes.Skip(baseline).Where(w => w.Type == (byte)TunnelFrameType.WindowUpdate && w.FlowId == flowId).Aggregate(0u, static (sum, w) => sum + w.Credit);
            if (credit < payload.Length) await Task.Delay(20);
        }
        Assert.Equal((uint)payload.Length, credit);
    }

    [Fact]
    public async Task Consuming_below_default_quarter_window_defers_credit()
    {
        var options = new TunnelFlowMuxOptions { FlowReceiveWindowBytes = 16384, MaxConcurrentFlows = 8 };
        (Stream a, Stream b) = DuplexStream.CreatePair();
        var tap = new TapStream(a);
        await using var server = new TunnelFlowMuxConnection(b, isClient: false, options, OpenAsync);
        await using var client = new TunnelFlowMuxConnection(tap, isClient: true, options);
        server.Start();
        client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TunnelFlow flow = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
        int baseline = tap.Writes.Length;
        byte[] payload = new byte[2048];
        Task write = flow.WriteAsync(payload, timeout.Token).AsTask();
        byte[] echoed = new byte[payload.Length];
        int total = 0;
        while (total < echoed.Length)
        {
            int read = await flow.ReadAsync(echoed.AsMemory(total), timeout.Token);
            Assert.True(read > 0);
            total += read;
        }
        await write;
        // Default threshold is window/4 = 4096; 2048 consumed must not trigger a WindowUpdate.
        await Task.Delay(300, timeout.Token);
        Assert.DoesNotContain(tap.Writes.Skip(baseline), static w => w.Type == (byte)TunnelFrameType.WindowUpdate);
        await flow.DisposeAsync();
    }
}
