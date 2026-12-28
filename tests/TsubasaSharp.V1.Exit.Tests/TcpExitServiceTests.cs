using System.Net;
using System.Net.Sockets;
using System.Text;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit.Tests;

public sealed class TcpExitServiceTests
{
    private static TcpExitRequest DefaultRequest() => new(IPAddress.Parse("203.0.113.10"), 443);

    private static RecordingTcpExitAuthorizer AllowAllAuthorizer() => new()
    {
        Policy = static (_, _) => ValueTask.FromResult(true),
    };

    private static async Task<TcpExitStatus> ReadTerminalStatusAsync(
        Ts1Flow flow, FlowReader reader, CancellationToken cancellationToken)
    {
        TcpExitStatus status = await FlowTestHelpers.ReadStatusAsync(reader, cancellationToken);
        await flow.FinishAsync(cancellationToken);
        await FlowTestHelpers.WaitForFlowClosedAsync(flow, cancellationToken);
        return status;
    }

    private static async Task EventuallyCompletedAsync(TestServiceRun run, long expectedCompleted)
    {
        await FlowTestHelpers.AssertEventuallyAsync(
            () => run.Service.Statistics.CompletedFlows == expectedCompleted
                && run.Service.Statistics.ActiveFlows == 0,
            $"The exit service did not finish {expectedCompleted} flow(s).");
    }

    [Fact]
    public async Task Malformed_requests_are_rejected_without_authorization_or_connect()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        byte[][] invalid =
        [
            [],
            [1, 1, 4],
            [1, 1, 4, 0, 80, 127, 0, 0],
            [1, 1, 6, 0, 80],
            [2, 1, 4, 0, 80, 127, 0, 0, 1],
            [1, 2, 4, 0, 80, 127, 0, 0, 1],
            [1, 1, 5, 0, 80],
            [1, 1, 4, 0, 0, 127, 0, 0, 1],
            [1, 1, 4, 0, 80, 0, 0, 0, 0],
            [1, 1, 4, 0, 80, 224, 0, 0, 1],
            [1, 1, 4, 0, 80, 255, 255, 255, 255],
            [1, 1, 6, 0, 80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ];

        var pair = ExitTestPair.Create();
        var authorizer = new RecordingTcpExitAuthorizer();
        var connector = new FakeTcpExitConnector();
        await using var run = TestServiceRun.Start(
            pair, authorizer, connector,
            new TcpExitServiceOptions { CleanupTimeout = TimeSpan.FromSeconds(1), PollInterval = TimeSpan.FromMilliseconds(2) });

        for (int index = 0; index < invalid.Length; index++)
        {
            Ts1Flow flow = await FlowTestHelpers.OpenFlowAsync(pair, ct);
            var reader = new FlowReader(flow);
            await FlowTestHelpers.WriteAllAsync(flow, invalid[index], ct);
            await flow.FinishAsync(ct);
            TcpExitStatus status = await FlowTestHelpers.ReadStatusAsync(reader, ct);
            Assert.True(status == TcpExitStatus.InvalidRequest, $"Malformed case {index} returned {status}.");
            await FlowTestHelpers.WaitForFlowClosedAsync(flow, ct);
        }

        await EventuallyCompletedAsync(run, invalid.Length);
        Assert.Empty(authorizer.Calls);
        Assert.Equal(0, connector.Calls);
        Assert.Equal((long)invalid.Length, run.Service.Statistics.AcceptedFlows);
        Assert.Equal(0L, run.Service.Statistics.RefusedFlows);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Incomplete_request_hits_header_deadline_and_returns_timeout()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingTcpExitAuthorizer();
        var connector = new FakeTcpExitConnector();
        await using var run = TestServiceRun.Start(
            pair, authorizer, connector,
            new TcpExitServiceOptions
            {
                HeaderReadTimeout = TimeSpan.FromMilliseconds(150),
                CleanupTimeout = TimeSpan.FromSeconds(1),
                PollInterval = TimeSpan.FromMilliseconds(2),
            });

        Ts1Flow flow = await FlowTestHelpers.OpenFlowAsync(pair, ct);
        var reader = new FlowReader(flow);
        await FlowTestHelpers.WriteAllAsync(flow, new byte[] { 1, 1, 4 }, ct);

        TcpExitStatus status = await ReadTerminalStatusAsync(flow, reader, ct);
        Assert.Equal(TcpExitStatus.Timeout, status);
        await EventuallyCompletedAsync(run, 1);
        Assert.Empty(authorizer.Calls);
        Assert.Equal(0, connector.Calls);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Default_authorizer_denies_with_context_and_no_connector_call()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingTcpExitAuthorizer();
        var connector = new FakeTcpExitConnector();
        await using var run = TestServiceRun.Start(pair, authorizer, connector);
        TcpExitRequest request = DefaultRequest();

        var (flow, reader) = await FlowTestHelpers.OpenRequestAsync(pair, request, ct);
        TcpExitStatus status = await ReadTerminalStatusAsync(flow, reader, ct);

        Assert.Equal(TcpExitStatus.Denied, status);
        TcpExitAuthorizationContext call = Assert.Single(authorizer.Calls);
        Assert.Equal(flow.FlowId, call.FlowId);
        Assert.Equal(request, call.Request);
        Assert.Same(pair.ServerSession, call.Session);
        Assert.Equal(0, connector.Calls);
        await EventuallyCompletedAsync(run, 1);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Authorizer_exception_is_treated_as_denial()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingTcpExitAuthorizer
        {
            Policy = static (_, _) => throw new InvalidOperationException("Synthetic authorizer failure."),
        };
        var connector = new FakeTcpExitConnector();
        await using var run = TestServiceRun.Start(pair, authorizer, connector);

        var (flow, reader) = await FlowTestHelpers.OpenRequestAsync(pair, DefaultRequest(), ct);
        TcpExitStatus status = await ReadTerminalStatusAsync(flow, reader, ct);

        Assert.Equal(TcpExitStatus.Denied, status);
        Assert.Equal(0, connector.Calls);
        await EventuallyCompletedAsync(run, 1);
        Assert.Null(run.Service.LastError);
    }

    [Theory]
    [InlineData(SocketError.ConnectionRefused, TcpExitStatus.ConnectionRefused)]
    [InlineData(SocketError.TimedOut, TcpExitStatus.Timeout)]
    [InlineData(SocketError.HostUnreachable, TcpExitStatus.ConnectFailed)]
    [InlineData(SocketError.NetworkUnreachable, TcpExitStatus.ConnectFailed)]
    public async Task Connector_socket_failure_maps_to_protocol_status(
        SocketError socketError, TcpExitStatus expected)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = AllowAllAuthorizer();
        var connector = new FakeTcpExitConnector
        {
            Handler = (_, _) => ValueTask.FromException<ITcpExitConnection>(
                new SocketException((int)socketError)),
        };
        await using var run = TestServiceRun.Start(pair, authorizer, connector);

        var (flow, reader) = await FlowTestHelpers.OpenRequestAsync(pair, DefaultRequest(), ct);
        TcpExitStatus status = await ReadTerminalStatusAsync(flow, reader, ct);

        Assert.Equal(expected, status);
        Assert.Equal(1, connector.Calls);
        Assert.Single(authorizer.Calls);
        await EventuallyCompletedAsync(run, 1);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Connector_exception_maps_to_ConnectFailed()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connector = new FakeTcpExitConnector
        {
            Handler = (_, _) => ValueTask.FromException<ITcpExitConnection>(
                new InvalidOperationException("Synthetic connector failure.")),
        };
        await using var run = TestServiceRun.Start(pair, AllowAllAuthorizer(), connector);

        var (flow, reader) = await FlowTestHelpers.OpenRequestAsync(pair, DefaultRequest(), ct);
        TcpExitStatus status = await ReadTerminalStatusAsync(flow, reader, ct);

        Assert.Equal(TcpExitStatus.ConnectFailed, status);
        Assert.Equal(1, connector.Calls);
        await EventuallyCompletedAsync(run, 1);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Connector_that_observes_cancellation_reports_a_connect_timeout()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connector = new FakeTcpExitConnector
        {
            Handler = async (_, cancellationToken) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                return null!;
            },
        };
        await using var run = TestServiceRun.Start(
            pair, AllowAllAuthorizer(), connector,
            new TcpExitServiceOptions
            {
                ConnectTimeout = TimeSpan.FromMilliseconds(150),
                CleanupTimeout = TimeSpan.FromSeconds(1),
                PollInterval = TimeSpan.FromMilliseconds(2),
            });

        var (flow, reader) = await FlowTestHelpers.OpenRequestAsync(pair, DefaultRequest(), ct);
        TcpExitStatus status = await ReadTerminalStatusAsync(flow, reader, ct);

        Assert.Equal(TcpExitStatus.Timeout, status);
        Assert.Equal(1, connector.Calls);
        await EventuallyCompletedAsync(run, 1);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Lifetime_cancellation_during_connect_cancels_the_pending_connector()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connector = new FakeTcpExitConnector();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        connector.Handler = async (_, cancellationToken) =>
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return null!;
        };
        await using var run = TestServiceRun.Start(pair, AllowAllAuthorizer(), connector);

        var (flow, _) = await FlowTestHelpers.OpenRequestAsync(pair, DefaultRequest(), ct);
        await entered.Task.WaitAsync(ct);
        run.Lifetime.Cancel();
        await run.RunTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await FlowTestHelpers.WaitForFlowClosedAsync(flow, ct);

        Assert.Equal(1, connector.Calls);
        await EventuallyCompletedAsync(run, 1);
        Assert.Equal(1L, run.Service.Statistics.AcceptedFlows);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Flow_limit_refuses_excess_flow_and_lifetime_cancellation_disposes_active_relay()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connector = new FakeTcpExitConnector();
        var connections = new List<HoldingExitConnection>();
        connector.Handler = (_, _) =>
        {
            var connection = new HoldingExitConnection();
            connections.Add(connection);
            return ValueTask.FromResult<ITcpExitConnection>(connection);
        };
        await using var run = TestServiceRun.Start(
            pair, AllowAllAuthorizer(), connector,
            new TcpExitServiceOptions
            {
                MaxConcurrentFlows = 1,
                CleanupTimeout = TimeSpan.FromSeconds(1),
                PollInterval = TimeSpan.FromMilliseconds(2),
            });

        var (first, firstReader) = await FlowTestHelpers.OpenRequestAsync(pair, DefaultRequest(), ct);
        Assert.Equal(TcpExitStatus.Success, await FlowTestHelpers.ReadStatusAsync(firstReader, ct));
        Assert.Single(connections);
        Assert.Equal(1, connector.Calls);
        await FlowTestHelpers.AssertEventuallyAsync(
            () => run.Service.Statistics.ActiveFlows == 1,
            "The first admitted flow did not become active.");

        Ts1Flow refused = await pair.ClientSession.OpenReliableBytesAsync(cancellationToken: ct);
        Ts1SessionException error = await Assert.ThrowsAsync<Ts1SessionException>(
            () => refused.WaitUntilEstablishedAsync(ct));
        Assert.Equal((ushort)Ts1ErrorCode.Busy, error.Ts1Code);
        await FlowTestHelpers.AssertEventuallyAsync(
            () => run.Service.Statistics.RefusedFlows == 1,
            "The exit service did not refuse the excess pending flow.");
        Assert.Equal(1L, run.Service.Statistics.AcceptedFlows);
        Assert.Equal(1, connector.Calls);
        Assert.False(first.IsClosed);

        run.Lifetime.Cancel();
        await run.RunTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await FlowTestHelpers.WaitForFlowClosedAsync(first, ct);
        await EventuallyCompletedAsync(run, 1);
        Assert.True(connections[0].IsDisposed);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Closing_the_server_session_tears_down_active_relays_and_the_service_loop()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connector = new FakeTcpExitConnector();
        var connections = new List<HoldingExitConnection>();
        connector.Handler = (_, _) =>
        {
            var connection = new HoldingExitConnection();
            connections.Add(connection);
            return ValueTask.FromResult<ITcpExitConnection>(connection);
        };
        await using var run = TestServiceRun.Start(
            pair, AllowAllAuthorizer(), connector,
            new TcpExitServiceOptions { CleanupTimeout = TimeSpan.FromSeconds(1), PollInterval = TimeSpan.FromMilliseconds(2) });

        var (flow, reader) = await FlowTestHelpers.OpenRequestAsync(pair, DefaultRequest(), ct);
        Assert.Equal(TcpExitStatus.Success, await FlowTestHelpers.ReadStatusAsync(reader, ct));
        Assert.Single(connections);

        await pair.ServerSession.CloseAsync(ct);
        await run.RunTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await FlowTestHelpers.WaitForFlowClosedAsync(flow, ct);

        await EventuallyCompletedAsync(run, 1);
        Assert.True(connections[0].IsDisposed);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Pipelined_payload_waits_for_connector_success_and_is_not_written_early()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        HoldingExitConnection? accepted = null;
        var connector = new FakeTcpExitConnector
        {
            Handler = async (_, cancellationToken) =>
            {
                await gate.Task.WaitAsync(cancellationToken);
                accepted = new HoldingExitConnection();
                return accepted;
            },
        };
        await using var run = TestServiceRun.Start(
            pair, AllowAllAuthorizer(), connector,
            new TcpExitServiceOptions
            {
                CleanupTimeout = TimeSpan.FromSeconds(1),
                PollInterval = TimeSpan.FromMilliseconds(2),
            });

        byte[] header = TcpExitProtocol.EncodeRequest(DefaultRequest());
        byte[] payload = new byte[1500];
        for (int index = 0; index < payload.Length; index++)
            payload[index] = (byte)(index % 251);
        byte[] combined = new byte[header.Length + payload.Length];
        header.CopyTo(combined, 0);
        payload.CopyTo(combined, header.Length);

        Ts1Flow flow = await FlowTestHelpers.OpenFlowAsync(pair, ct);
        var reader = new FlowReader(flow);
        await FlowTestHelpers.WriteAllAsync(flow, combined, ct);
        await FlowTestHelpers.AssertEventuallyAsync(
            () => connector.Calls == 1,
            "The exit did not begin connecting after decoding the request header.");
        await Task.Delay(100, ct);
        Assert.Null(accepted);
        Assert.Equal(0, flow.ReadableBytes);

        gate.TrySetResult();
        Assert.Equal(TcpExitStatus.Success, await FlowTestHelpers.ReadStatusAsync(reader, ct));
        HoldingExitConnection connection = Assert.IsType<HoldingExitConnection>(accepted);
        await FlowTestHelpers.AssertEventuallyAsync(
            () => connection.WrittenBytes == payload.Length,
            "The pipelined payload was not forwarded after a successful connect.");
        Assert.Equal(payload.Length, connection.WrittenBytes);

        await flow.FinishAsync(ct);
        await FlowTestHelpers.AssertEventuallyAsync(
            () => connection.CompleteWritesCount == 1,
            "The client half-close did not complete upstream writes.");

        run.Lifetime.Cancel();
        await run.RunTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await FlowTestHelpers.WaitForFlowClosedAsync(flow, ct);
        await EventuallyCompletedAsync(run, 1);
        Assert.True(connection.IsDisposed);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Socket_connector_relays_loopback_echo_and_preserves_half_close()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            byte[] banner = Encoding.ASCII.GetBytes("UPSTREAM-BANNER|");
            byte[] tail = Encoding.ASCII.GetBytes("|UPSTREAM-TAIL-AFTER-FIN");
            byte[] payload = new byte[8197];
            for (int index = 0; index < payload.Length; index++)
                payload[index] = (byte)(index % 251);

            async Task<byte[]> ServeUpstreamAsync()
            {
                using Socket upstream = await listener.AcceptSocketAsync(ct);
                await SendAllAsync(upstream, banner, ct);
                using var received = new MemoryStream();
                byte[] buffer = new byte[1024];
                while (true)
                {
                    int read = await upstream.ReceiveAsync(buffer, SocketFlags.None, ct);
                    if (read == 0)
                        break;
                    received.Write(buffer, 0, read);
                    await SendAllAsync(upstream, buffer.AsMemory(0, read), ct);
                }
                await SendAllAsync(upstream, tail, ct);
                upstream.Shutdown(SocketShutdown.Send);
                return received.ToArray();
            }

            Task<byte[]> upstreamTask = ServeUpstreamAsync();
            var pair = ExitTestPair.Create();
            var authorizer = new RecordingTcpExitAuthorizer
            {
                Policy = (context, _) => ValueTask.FromResult(
                    context.Request.DestinationAddress.Equals(IPAddress.Loopback)
                    && context.Request.DestinationPort == port),
            };
            await using var run = TestServiceRun.Start(
                pair, authorizer, new SocketTcpExitConnector(),
                new TcpExitServiceOptions
                {
                    StreamBufferSize = 1024,
                    CleanupTimeout = TimeSpan.FromSeconds(1),
                    PollInterval = TimeSpan.FromMilliseconds(2),
                });
            var request = new TcpExitRequest(IPAddress.Loopback, port);

            var (flow, reader) = await FlowTestHelpers.OpenRequestAsync(pair, request, ct);
            Assert.Equal(TcpExitStatus.Success, await FlowTestHelpers.ReadStatusAsync(reader, ct));
            Assert.Equal(banner, await reader.ReadExactlyAsync(banner.Length, ct));
            await FlowTestHelpers.WriteAllAsync(flow, payload, ct);
            Assert.Equal(payload, await reader.ReadExactlyAsync(payload.Length, ct));

            await flow.FinishAsync(ct);
            Assert.Equal(tail, await reader.ReadExactlyAsync(tail.Length, ct));
            await FlowTestHelpers.WaitForFlowClosedAsync(flow, ct);
            Assert.Equal(payload, await upstreamTask.WaitAsync(ct));

            await EventuallyCompletedAsync(run, 1);
            TcpExitAuthorizationContext call = Assert.Single(authorizer.Calls);
            Assert.Equal(request, call.Request);
            Assert.Equal(1L, run.Service.Statistics.AcceptedFlows);
            Assert.Null(run.Service.LastError);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task Socket_connector_reports_connection_refused_for_closed_loopback_port()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        int port;
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        try
        {
            port = ((IPEndPoint)probe.LocalEndpoint).Port;
        }
        finally
        {
            probe.Stop();
        }

        var pair = ExitTestPair.Create();
        await using var run = TestServiceRun.Start(
            pair, AllowAllAuthorizer(), new SocketTcpExitConnector(),
            new TcpExitServiceOptions
            {
                ConnectTimeout = TimeSpan.FromSeconds(5),
                CleanupTimeout = TimeSpan.FromSeconds(1),
                PollInterval = TimeSpan.FromMilliseconds(2),
            });
        var request = new TcpExitRequest(IPAddress.Loopback, port);

        var (flow, reader) = await FlowTestHelpers.OpenRequestAsync(pair, request, ct);
        TcpExitStatus status = await ReadTerminalStatusAsync(flow, reader, ct);

        Assert.Equal(TcpExitStatus.ConnectionRefused, status);
        await EventuallyCompletedAsync(run, 1);
        Assert.Null(run.Service.LastError);
    }

    private static async Task SendAllAsync(Socket socket, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        while (!data.IsEmpty)
        {
            int sent = await socket.SendAsync(data, SocketFlags.None, cancellationToken);
            if (sent == 0)
                throw new IOException("The test upstream socket stopped accepting bytes.");
            data = data[sent..];
        }
    }
}
