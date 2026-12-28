using TsubasaSharp.ClientHost.H3;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.H3Client.Tests;

public sealed class H3ClientBulkReliableFlowTests
{
    [H3IntegrationFact]
    public async Task Large_reliable_flow_echo_completes_across_flow_windows()
    {
        await using H3Loopback loop = await H3Loopback.StartAsync("ts1");
        var plan = H3ClientTestSupport.Plan(loop.BaseEndpoint);
        using var secrets = await H3ClientTestSupport.ResolveSecretsAsync(plan, loop.Bearer);
        var binding = Assert.Single(H3ClientHostComposer.Bind(plan, secrets, H3ClientTestSupport.HostOptions(loop)));
        await using var runtime = H3ClientTestSupport.CreateRuntime(binding);
        await runtime.StartAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Ts1Flow flow = await runtime.OpenReliableBytesAsync().WaitAsync(TimeSpan.FromSeconds(10));
        await flow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(10));

        // Several times the default 2 MiB TS1 flow receive window and one-way
        // write window. The helper must keep draining QUIC datagrams faster
        // than its stdout pipe consumer can acknowledge them.
        const int total = 8 * 1024 * 1024;
        byte[] payload = new byte[total];
        for (int i = 0; i < total; i++) payload[i] = (byte)((i * 31) + 23);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(120));
        Task writer = Task.Run(async () =>
        {
            int sent = 0;
            while (sent < total)
            {
                int n = await flow.WriteAsync(payload.AsMemory(sent), cts.Token);
                if (n == 0)
                {
                    if (flow.IsClosed) throw new InvalidOperationException("flow closed while writing");
                    await Task.Delay(2, cts.Token);
                    continue;
                }
                sent += n;
            }
        });
        Task<byte[]> reader = Task.Run(async () =>
        {
            byte[] received = new byte[total];
            int read = 0;
            while (read < total)
            {
                int n = await flow.ReadAsync(received.AsMemory(read), cts.Token);
                if (n == 0)
                {
                    if (flow.IsClosed) throw new InvalidOperationException("flow closed while reading");
                    await Task.Delay(2, cts.Token);
                    continue;
                }
                read += n;
            }
            return received;
        });
        await Task.WhenAll(writer, reader).WaitAsync(TimeSpan.FromSeconds(110), cts.Token);
        Assert.Equal(payload, await reader);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);

        await flow.FinishAsync();
        await flow.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.True(flow.ClosedNormally);
        await runtime.CloseAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(Ts1RuntimeState.Closed, runtime.Status.State);
    }
}
