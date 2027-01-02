using System.Net;
using System.Net.Sockets;
using System.Text;
using Lingran.Exit;
using TlsTcpMuxConnection = Lingran.TunnelCore.TunnelFlowMuxConnection;
using TlsTcpMuxFlow = Lingran.TunnelCore.TunnelFlow;
using TlsTcpMuxOptions = Lingran.TunnelCore.TunnelFlowMuxOptions;
using TlsTcpServerOpenOutcome = Lingran.TunnelCore.TunnelServerOpenOutcome;
using TlsTcpProtocolException = Lingran.TunnelCore.TunnelProtocolException;

namespace Lingran.TlsTcp.Tests;

public sealed class TlsTcpMuxTests
{
    private static TlsTcpMuxOptions Options(int maxFlows = 64, int window = 64 * 1024, TimeSpan? openTimeout = null) => new()
    {
        FlowReceiveWindowBytes = window,
        MaxConcurrentFlows = maxFlows,
        FlowOpenTimeout = openTimeout ?? TimeSpan.FromSeconds(5),
        IdleTimeout = TimeSpan.FromSeconds(30),
    };

    private static byte[] OpenPayload() => TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, 8080));

    private static async Task EchoRelayAsync(TlsTcpMuxFlow flow, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[8192];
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

    private static ValueTask<TlsTcpServerOpenOutcome> EchoOpen(TlsTcpMuxFlow flow, uint flowId, TcpExitRequest request) =>
        ValueTask.FromResult(new TlsTcpServerOpenOutcome(TcpExitStatus.Success, EchoRelayAsync));

    [Fact]
    public async Task Mux_multiplexes_concurrent_large_flows_exactly_with_credit_window()
    {
        var options = Options(maxFlows: 8, window: 16 * 1024);
        (Stream a, Stream b) = DuplexStream.CreatePair();
        var server = new TlsTcpMuxConnection(b, isClient: false, options, EchoOpen);
        var client = new TlsTcpMuxConnection(a, isClient: true, options);
        server.Start(); client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try
        {
            Task[] flows = Enumerable.Range(0, 4).Select(async i =>
            {
                TlsTcpMuxFlow flow = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
                byte[] payload = TlsTcpTestData.Payload(180 * 1024 + i * 7919, (byte)(i + 1));
                Task write = Task.Run(async () =>
                {
                    await TlsTcpTestData.WriteAllFlowAsync(flow, payload, timeout.Token);
                    await flow.CompleteWritesAsync(timeout.Token);
                }, timeout.Token);
                byte[] echoed = await TlsTcpTestData.ReadExactlyFlowAsync(flow, payload.Length, timeout.Token);
                await write;
                Assert.Equal(payload, echoed);
                int eof = await flow.ReadAsync(new byte[1], timeout.Token);
                Assert.Equal(0, eof);
                await flow.DisposeAsync();
            }).ToArray();
            await Task.WhenAll(flows);
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Mux_rejects_flow_beyond_the_per_connection_limit_and_keeps_existing_flows()
    {
        var options = Options(maxFlows: 2);
        (Stream a, Stream b) = DuplexStream.CreatePair();
        var server = new TlsTcpMuxConnection(b, false, options, EchoOpen);
        var client = new TlsTcpMuxConnection(a, true, options);
        server.Start(); client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            TlsTcpMuxFlow first = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
            TlsTcpMuxFlow second = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
            Lingran.TunnelCore.TunnelOpenRejectedException rejected = await Assert.ThrowsAsync<Lingran.TunnelCore.TunnelOpenRejectedException>(
                async () => { await client.OpenClientFlowAsync(OpenPayload(), timeout.Token); });
            Assert.Equal(TcpExitStatus.LimitExceeded, rejected.Status);
            byte[] payload = Encoding.ASCII.GetBytes("still-works");
            await first.WriteAsync(payload, timeout.Token);
            Assert.Equal(payload, await TlsTcpTestData.ReadExactlyFlowAsync(first, payload.Length, timeout.Token));
            await second.DisposeAsync();
            // A slot released by reset is reusable for a new flow id.
            TlsTcpMuxFlow replacement = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
            await replacement.WriteAsync(payload, timeout.Token);
            Assert.Equal(payload, await TlsTcpTestData.ReadExactlyFlowAsync(replacement, payload.Length, timeout.Token));
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Mux_fails_closed_on_unknown_frame_type_and_reports_protocol_exception()
    {
        var options = Options();
        (Stream a, Stream b) = DuplexStream.CreatePair();
        var closed = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = new TlsTcpMuxConnection(a, false, options, EchoOpen, onClosed: ex => closed.TrySetResult(ex));
        server.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            byte[] malformed = [0x7f, 0, 0, 0, 0, 1, 0, 0, 0, 0];
            await b.WriteAsync(malformed, timeout.Token);
            Exception? exception = await closed.Task.WaitAsync(timeout.Token);
            Assert.IsType<TlsTcpProtocolException>(exception);
            await server.Completion.WaitAsync(timeout.Token);
        }
        finally
        {
            await server.DisposeAsync();
        }
    }

    [Theory]
    [InlineData(new byte[] { 0x03, 0x01, 0, 0, 0, 1, 0, 0, 0, 0 })] // nonzero reserved flags on DATA
    [InlineData(new byte[] { 0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0 })] // flow id zero
    [InlineData(new byte[] { 0x03, 0x00, 0, 0, 0, 2, 0, 0x10, 0x00, 0x00 })] // DATA before OPEN / unknown flow
    [InlineData(new byte[] { 0x06, 0x00, 0, 0, 0, 1, 0, 0, 0, 1, 0x00 })] // RESET with payload
    public async Task Mux_rejects_malformed_frames(byte[] malformed)
    {
        var options = Options();
        (Stream a, Stream b) = DuplexStream.CreatePair();
        var closed = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = new TlsTcpMuxConnection(a, false, options, EchoOpen, onClosed: ex => closed.TrySetResult(ex));
        server.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            await b.WriteAsync(malformed, timeout.Token);
            Exception? exception = await closed.Task.WaitAsync(timeout.Token);
            Assert.IsType<TlsTcpProtocolException>(exception);
        }
        finally
        {
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Mux_open_timeout_abandons_flow_and_ignores_late_open_result()
    {
        var clientOptions = Options(openTimeout: TimeSpan.FromMilliseconds(150));
        var serverOptions = Options(openTimeout: TimeSpan.FromSeconds(5));
        (Stream a, Stream b) = DuplexStream.CreatePair();
        int calls = 0;
        async ValueTask<TlsTcpServerOpenOutcome> SlowFirst(TlsTcpMuxFlow flow, uint flowId, TcpExitRequest request)
        {
            if (Interlocked.Increment(ref calls) == 1) await Task.Delay(600).ConfigureAwait(false);
            return new TlsTcpServerOpenOutcome(TcpExitStatus.Success, EchoRelayAsync);
        }
        var server = new TlsTcpMuxConnection(b, false, serverOptions, SlowFirst);
        var client = new TlsTcpMuxConnection(a, true, clientOptions);
        server.Start(); client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            await Assert.ThrowsAsync<TimeoutException>(async () => { await client.OpenClientFlowAsync(OpenPayload(), timeout.Token); });
            await Task.Delay(800, timeout.Token);
            TlsTcpMuxFlow second = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
            byte[] payload = Encoding.ASCII.GetBytes("next-flow-ok");
            await second.WriteAsync(payload, timeout.Token);
            Assert.Equal(payload, await TlsTcpTestData.ReadExactlyFlowAsync(second, payload.Length, timeout.Token));
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Mux_rejects_open_payload_that_is_not_a_valid_tcp_exit_request()
    {
        (Stream a, Stream b) = DuplexStream.CreatePair();
        var options = Options();
        var client = new TlsTcpMuxConnection(a, true, options);
        var server = new TlsTcpMuxConnection(b, false, options, EchoOpen);
        client.Start(); server.Start();
        try
        {
            await Assert.ThrowsAsync<ArgumentException>(async () =>
                { await client.OpenClientFlowAsync(new byte[3], CancellationToken.None); });
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Mux_idle_watchdog_closes_an_inactive_session()
    {
        var options = new TlsTcpMuxOptions
        {
            FlowReceiveWindowBytes = 64 * 1024,
            MaxConcurrentFlows = 4,
            FlowOpenTimeout = TimeSpan.FromSeconds(5),
            IdleTimeout = TimeSpan.FromMilliseconds(200),
        };
        (Stream a, Stream _) = DuplexStream.CreatePair();
        var closed = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = new TlsTcpMuxConnection(a, false, options, EchoOpen, onClosed: exception => closed.TrySetResult(exception));
        server.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            Exception? exception = await closed.Task.WaitAsync(timeout.Token);
            IOException idle = Assert.IsType<IOException>(exception);
            Assert.Contains("idle timeout", idle.Message, StringComparison.Ordinal);
            await server.Completion.WaitAsync(timeout.Token);
        }
        finally
        {
            await server.DisposeAsync();
        }
    }
}
