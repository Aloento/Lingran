using System.Net;
using Lingran.Exit;
using Lingran.TunnelCore;

namespace Lingran.TunnelCore.Tests;

public sealed class FlowWindowStallTelemetryTests
{
    private static byte[] OpenPayload() => TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, 8080));

    [Fact]
    public async Task Fixed_effective_window_stall_is_recorded_by_mux_telemetry()
    {
        var options = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 16384,
            WindowUpdateThresholdBytes = 1024,
            MaxConcurrentFlows = 8,
            EffectiveSendWindow = TunnelEffectiveWindowSettings.Fixed(4096),
        };
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        ValueTask<TunnelServerOpenOutcome> OpenHeldAsync(TunnelFlow flow, uint flowId, TcpExitRequest request)
        {
            async Task RelayAsync(TunnelFlow relayFlow, CancellationToken cancellationToken)
            {
                await release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
                byte[] buffer = new byte[8192];
                int total = 0;
                while (total < buffer.Length)
                {
                    int read = await relayFlow.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                    if (read == 0) break;
                    total += read;
                }
            }
            return ValueTask.FromResult(new TunnelServerOpenOutcome(TcpExitStatus.Success, RelayAsync));
        }
        (Stream a, Stream b) = DuplexStream.CreatePair();
        await using var server = new TunnelFlowMuxConnection(b, isClient: false, options, OpenHeldAsync);
        await using var client = new TunnelFlowMuxConnection(a, isClient: true, options);
        server.Start();
        client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TunnelFlow flow = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
        Task write = flow.WriteAsync(new byte[8192], timeout.Token).AsTask();
        await Task.Delay(300, timeout.Token);
        Assert.True(client.FlowWindowStalls > 0);
        release.TrySetResult();
        await write;
        Assert.True(client.FlowWindowStallMilliseconds > 0);
        await flow.DisposeAsync();
    }
}
