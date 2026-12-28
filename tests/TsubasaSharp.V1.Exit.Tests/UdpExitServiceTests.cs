using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit.Tests;

public sealed class UdpExitServiceTests
{
    private static UdpExitRequest DefaultRequest() => new(IPAddress.Parse("203.0.113.10"), 443);

    private static RecordingUdpExitAuthorizer AllowAllAuthorizer() => new()
    {
        Policy = static (_, _) => ValueTask.FromResult(true),
    };

    private static async Task EventuallyCompletedAsync(UdpExitTestRun run, long expectedCompleted, CancellationToken ct)
    {
        await UdpExitTestHelpers.WaitUntilAsync(
            () =>
            {
                UdpExitServiceStatistics statistics = run.Service.Statistics;
                return statistics.CompletedFlows == expectedCompleted && statistics.ActiveFlows == 0;
            },
            $"The UDP exit did not finish {expectedCompleted} flow(s).",
            ct);
    }

    private static async Task<Ts1Flow> OpenSuccessfulAsync(
        ExitTestPair pair, UdpExitRequest request, CancellationToken ct)
    {
        Ts1Flow flow = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeOpen(request), ct);
        UdpExitServerMessage message = await UdpExitTestHelpers.ReceiveServerMessageAsync(flow, ct);
        var status = Assert.IsType<UdpExitServerMessage.StatusMessage>(message);
        Assert.Equal(UdpExitStatus.Success, status.Status);
        return flow;
    }

    [Fact]
    public async Task Malformed_open_messages_are_rejected_without_authorization_or_connect()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        byte[][] invalid =
        [
            [],
            [1],
            [1, 1],
            [1, 1, 4, 0, 53],
            [1, 1, 4, 0, 53, 192, 0, 2, 1, 0],
            [1, 1, 4, 0, 0, 192, 0, 2, 1],
            [1, 1, 4, 0, 53, 0, 0, 0, 0],
            [1, 1, 4, 0, 53, 224, 0, 0, 1],
            [1, 1, 5, 0, 53, 192, 0, 2, 1],
            [1, 2, 1],
            [1, 3],
            [2, 1, 4, 0, 53, 192, 0, 2, 1],
        ];

        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer();
        var connector = new FakeUdpExitConnector();
        // These sequential malformed opens all exercise protocol validation, not OpenTimeout.
        // Keep the deadline generous under concurrent test-host scheduling; the dedicated
        // deadline tests cover short timeouts and the already-queued-message boundary.
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.OpenTimeout = TimeSpan.FromSeconds(2);
        });
        await using var run = UdpExitTestRun.Start(pair, authorizer, connector, options);

        for (int index = 0; index < invalid.Length; index++)
        {
            Ts1Flow flow = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
            await UdpExitTestHelpers.SendAsync(flow, invalid[index], ct);
            UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);
            Assert.True(status == UdpExitStatus.InvalidRequest, $"Malformed open case {index} returned {status}.");
        }

        await EventuallyCompletedAsync(run, invalid.Length, ct);
        Assert.Empty(authorizer.CallList);
        Assert.Equal(0, connector.Calls);
        Assert.Equal((long)invalid.Length, run.Service.Statistics.AcceptedFlows);
        Assert.Equal(0L, run.Service.Statistics.RefusedFlows);
        Assert.Equal(0L, run.Service.Statistics.RejectedFlows);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Denied_request_returns_denied_and_never_calls_connector()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer();
        var connector = new FakeUdpExitConnector();
        await using var run = UdpExitTestRun.Start(pair, authorizer, connector, UdpExitTestHelpers.FastOptions());
        UdpExitRequest request = DefaultRequest();

        Ts1Flow flow = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeOpen(request), ct);
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(UdpExitStatus.Denied, status);
        UdpExitAuthorizationContext call = Assert.Single(authorizer.CallList);
        Assert.Equal(flow.FlowId, call.FlowId);
        Assert.Equal(request, call.Request);
        Assert.Same(pair.ServerSession, call.Session);
        Assert.Equal(0, connector.Calls);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Authorizer_exception_is_treated_as_denial()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer
        {
            Policy = static (_, _) => throw new InvalidOperationException("Synthetic authorizer failure."),
        };
        var connector = new FakeUdpExitConnector();
        await using var run = UdpExitTestRun.Start(pair, authorizer, connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeOpen(DefaultRequest()), ct);
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(UdpExitStatus.Denied, status);
        Assert.Single(authorizer.CallList);
        Assert.Equal(0, connector.Calls);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Authorization_timeout_is_treated_as_denial()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer
        {
            Policy = static async (_, token) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                return true;
            },
        };
        var connector = new FakeUdpExitConnector();
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.AuthorizationTimeout = TimeSpan.FromMilliseconds(150);
            builder.OpenTimeout = TimeSpan.FromSeconds(2);
            builder.ConnectTimeout = TimeSpan.FromSeconds(2);
        });
        await using var run = UdpExitTestRun.Start(pair, authorizer, connector, options);

        Ts1Flow flow = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeOpen(DefaultRequest()), ct);
        var watch = Stopwatch.StartNew();
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(UdpExitStatus.Denied, status);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(4));
        Assert.Single(authorizer.CallList);
        Assert.Equal(0, connector.Calls);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.Null(run.Service.LastError);
    }

    [Theory]
    [InlineData(SocketError.ConnectionRefused, UdpExitStatus.ConnectFailed)]
    [InlineData(SocketError.TimedOut, UdpExitStatus.Timeout)]
    [InlineData(SocketError.HostUnreachable, UdpExitStatus.ConnectFailed)]
    [InlineData(SocketError.NetworkUnreachable, UdpExitStatus.ConnectFailed)]
    public async Task Connector_socket_failure_maps_to_terminal_status(SocketError socketError, UdpExitStatus expected)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connector = new FakeUdpExitConnector
        {
            Handler = (_, _) => ValueTask.FromException<IUdpExitConnection>(new SocketException((int)socketError)),
        };
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeOpen(DefaultRequest()), ct);
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(expected, status);
        Assert.Equal(1, connector.Calls);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Connector_exception_maps_to_ConnectFailed()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connector = new FakeUdpExitConnector
        {
            Handler = (_, _) => ValueTask.FromException<IUdpExitConnection>(
                new InvalidOperationException("Synthetic connector failure.")),
        };
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeOpen(DefaultRequest()), ct);
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(UdpExitStatus.ConnectFailed, status);
        Assert.Equal(1, connector.Calls);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Connector_returning_null_maps_to_ConnectFailed()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connector = new FakeUdpExitConnector
        {
            Handler = static (_, _) => ValueTask.FromResult<IUdpExitConnection>(null!),
        };
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeOpen(DefaultRequest()), ct);
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(UdpExitStatus.ConnectFailed, status);
        Assert.Equal(1, connector.Calls);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Connector_that_never_completes_reports_timeout()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connector = new FakeUdpExitConnector
        {
            Handler = async (_, token) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                return null!;
            },
        };
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.ConnectTimeout = TimeSpan.FromMilliseconds(150);
            builder.AuthorizationTimeout = TimeSpan.FromSeconds(2);
            builder.OpenTimeout = TimeSpan.FromSeconds(2);
        });
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, options);

        Ts1Flow flow = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeOpen(DefaultRequest()), ct);
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(UdpExitStatus.Timeout, status);
        Assert.Equal(1, connector.Calls);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Flow_without_an_open_message_hits_the_open_deadline()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer();
        var connector = new FakeUdpExitConnector();
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.OpenTimeout = TimeSpan.FromMilliseconds(150);
            builder.AuthorizationTimeout = TimeSpan.FromSeconds(2);
            builder.ConnectTimeout = TimeSpan.FromSeconds(2);
        });
        await using var run = UdpExitTestRun.Start(pair, authorizer, connector, options);

        Ts1Flow flow = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(UdpExitStatus.Timeout, status);
        Assert.Empty(authorizer.CallList);
        Assert.Equal(0, connector.Calls);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Terminal_status_respects_peer_fin_then_bounds_cleanup_without_one()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer();
        var connector = new FakeUdpExitConnector();
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.CleanupTimeout = TimeSpan.FromMilliseconds(400);
            builder.OpenTimeout = TimeSpan.FromSeconds(2);
            builder.AuthorizationTimeout = TimeSpan.FromSeconds(2);
            builder.ConnectTimeout = TimeSpan.FromSeconds(2);
        });
        await using var run = UdpExitTestRun.Start(pair, authorizer, connector, options);

        Ts1Flow flow = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeOpen(DefaultRequest()), ct);
        var message = Assert.IsType<UdpExitServerMessage.StatusMessage>(
            await UdpExitTestHelpers.ReceiveServerMessageAsync(flow, ct));
        Assert.Equal(UdpExitStatus.Denied, message.Status);
        Assert.False(flow.IsClosed, "The server must wait for the peer FIN or its cleanup deadline.");

        await UdpExitTestHelpers.WaitUntilAsync(
            () => flow.IsClosed,
            "A terminal flow was not reset after the bounded cleanup wait when no peer FIN arrived.",
            ct);
        Assert.False(flow.ClosedNormally);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.Equal(0, connector.Calls);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Idle_timeout_is_terminal_and_disposes_the_destination_connection()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connections = new ConcurrentQueue<FakeUdpExitConnection>();
        var connector = new FakeUdpExitConnector();
        connector.Handler = (_, _) =>
        {
            var connection = new FakeUdpExitConnection();
            connections.Enqueue(connection);
            return ValueTask.FromResult<IUdpExitConnection>(connection);
        };
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.IdleTimeout = TimeSpan.FromMilliseconds(150);
            builder.MaxFlowLifetime = TimeSpan.FromSeconds(30);
        });
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, options);

        Ts1Flow flow = await OpenSuccessfulAsync(pair, DefaultRequest(), ct);
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(UdpExitStatus.Timeout, status);
        await EventuallyCompletedAsync(run, 1, ct);
        FakeUdpExitConnection connection = Assert.Single(connections);
        Assert.True(connection.IsDisposed);
        Assert.Equal(0, connection.ActiveReceiveCalls);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Max_flow_lifetime_is_a_hard_cap_with_a_longer_idle_timeout()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connector = new FakeUdpExitConnector
        {
            Handler = static (_, _) => ValueTask.FromResult<IUdpExitConnection>(new FakeUdpExitConnection()),
        };
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.IdleTimeout = TimeSpan.FromSeconds(10);
            builder.MaxFlowLifetime = TimeSpan.FromMilliseconds(200);
        });
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, options);

        Ts1Flow flow = await OpenSuccessfulAsync(pair, DefaultRequest(), ct);
        var watch = Stopwatch.StartNew();
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(UdpExitStatus.Timeout, status);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), "The maximum flow lifetime was not enforced.");
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Inbound_and_outbound_datagram_limits_end_the_flow_with_LimitExceeded()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connections = new ConcurrentQueue<FakeUdpExitConnection>();
        var connector = new FakeUdpExitConnector();
        connector.Handler = (_, _) =>
        {
            var connection = new FakeUdpExitConnection();
            connections.Enqueue(connection);
            return ValueTask.FromResult<IUdpExitConnection>(connection);
        };
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.MaxDatagramPayloadBytes = 32;
        });
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, options);

        Ts1Flow inbound = await OpenSuccessfulAsync(pair, DefaultRequest(), ct);
        await UdpExitTestHelpers.SendAsync(inbound, UdpExitProtocol.EncodeData(new byte[33]), ct);
        UdpExitStatus inboundStatus = await UdpExitTestHelpers.ReadTerminalStatusAsync(inbound, ct);
        Assert.Equal(UdpExitStatus.LimitExceeded, inboundStatus);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.True(connections.TryDequeue(out FakeUdpExitConnection? firstConnection));
        Assert.Empty(firstConnection.Sent);

        Ts1Flow outbound = await OpenSuccessfulAsync(pair, DefaultRequest(), ct);
        Assert.True(connections.TryDequeue(out FakeUdpExitConnection? secondConnection));
        secondConnection.EnqueueOversized();
        UdpExitStatus outboundStatus = await UdpExitTestHelpers.ReadTerminalStatusAsync(outbound, ct);
        Assert.Equal(UdpExitStatus.LimitExceeded, outboundStatus);
        await EventuallyCompletedAsync(run, 2, ct);

        UdpExitServiceStatistics statistics = run.Service.Statistics;
        Assert.Equal(2L, statistics.AcceptedFlows);
        Assert.Equal(0L, statistics.DatagramsToDestination);
        Assert.Equal(0L, statistics.DatagramsFromDestination);
        Assert.True(firstConnection.IsDisposed);
        Assert.True(secondConnection.IsDisposed);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Peer_message_limit_too_small_for_status_is_rejected_before_authorization()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer();
        var connector = new FakeUdpExitConnector();
        await using var run = UdpExitTestRun.Start(pair, authorizer, connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await pair.ClientSession.OpenUnreliableMessagesAsync(
            receiveParameters: new FlowReceiveParameters(0, 0, 0, 0, 2, 60_000), cancellationToken: ct);
        try
        {
            await flow.WaitUntilEstablishedAsync(ct);
        }
        catch (Ts1SessionException)
        {
        }

        await UdpExitTestHelpers.WaitUntilAsync(
            () => flow.IsClosed && run.Service.Statistics.RejectedFlows == 1,
            "A peer message limit below the protocol status size was not rejected.",
            ct);
        Assert.Empty(authorizer.CallList);
        Assert.Equal(0, connector.Calls);
        Assert.Equal(0L, run.Service.Statistics.AcceptedFlows);
        Assert.Equal(0L, run.Service.Statistics.ActiveFlows);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Second_open_after_success_is_an_invalid_request_and_is_not_forwarded()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connection = new FakeUdpExitConnection();
        var connector = new FakeUdpExitConnector
        {
            Handler = (_, _) => ValueTask.FromResult<IUdpExitConnection>(connection),
        };
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await OpenSuccessfulAsync(pair, DefaultRequest(), ct);
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeOpen(DefaultRequest()), ct);
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(UdpExitStatus.InvalidRequest, status);
        Assert.Empty(connection.Sent);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.True(connection.IsDisposed);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Reliable_bytes_flow_is_reset_without_authorization_or_connect()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer();
        var connector = new FakeUdpExitConnector();
        await using var run = UdpExitTestRun.Start(pair, authorizer, connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await pair.ClientSession.OpenReliableBytesAsync(cancellationToken: ct);
        try
        {
            await flow.WaitUntilEstablishedAsync(ct);
        }
        catch (Ts1SessionException)
        {
        }

        await UdpExitTestHelpers.WaitUntilAsync(
            () => flow.IsClosed && run.Service.Statistics.RejectedFlows == 1,
            "The reliable-bytes flow was not rejected by the UDP exit.",
            ct);
        Assert.Empty(authorizer.CallList);
        Assert.Equal(0, connector.Calls);
        Assert.Equal(0L, run.Service.Statistics.AcceptedFlows);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Flow_limit_refuses_excess_flow_and_lifetime_cancellation_cleans_up()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer();
        var connector = new FakeUdpExitConnector();
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.MaxConcurrentFlows = 1;
            builder.OpenTimeout = TimeSpan.FromSeconds(2);
        });
        await using var run = UdpExitTestRun.Start(pair, authorizer, connector, options);

        Ts1Flow first = await UdpExitTestHelpers.OpenFlowAsync(pair, ct);
        await UdpExitTestHelpers.WaitUntilAsync(
            () => run.Service.Statistics.ActiveFlows == 1,
            "The first flow was not admitted.",
            ct);

        Ts1Flow refused = await pair.ClientSession.OpenUnreliableMessagesAsync(cancellationToken: ct);
        Ts1SessionException error = await Assert.ThrowsAsync<Ts1SessionException>(
            () => refused.WaitUntilEstablishedAsync(ct));
        Assert.Equal((ushort)Ts1ErrorCode.Busy, error.Ts1Code);
        await UdpExitTestHelpers.WaitUntilAsync(
            () => run.Service.Statistics.RefusedFlows == 1,
            "The UDP exit did not refuse the excess flow.",
            ct);

        Assert.Equal(1L, run.Service.Statistics.AcceptedFlows);
        Assert.Equal(0, connector.Calls);
        Assert.Empty(authorizer.CallList);

        run.Lifetime.Cancel();
        await run.RunTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await UdpExitTestHelpers.WaitClosedAsync(first, ct);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.True(first.IsClosed);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Client_reset_tears_down_the_flow_and_disposes_connection()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connection = new FakeUdpExitConnection();
        var connector = new FakeUdpExitConnector
        {
            Handler = (_, _) => ValueTask.FromResult<IUdpExitConnection>(connection),
        };
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await OpenSuccessfulAsync(pair, DefaultRequest(), ct);
        await flow.ResetAsync(cancellationToken: ct);
        await UdpExitTestHelpers.WaitClosedAsync(flow, ct);
        await EventuallyCompletedAsync(run, 1, ct);

        Assert.True(connection.IsDisposed);
        Assert.Equal(0, connection.ActiveReceiveCalls);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Closing_server_session_stops_service_and_tears_down_active_flow()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connection = new FakeUdpExitConnection();
        var connector = new FakeUdpExitConnector
        {
            Handler = (_, _) => ValueTask.FromResult<IUdpExitConnection>(connection),
        };
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await OpenSuccessfulAsync(pair, DefaultRequest(), ct);
        await pair.ServerSession.CloseAsync(ct);
        await run.RunTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await UdpExitTestHelpers.WaitClosedAsync(flow, ct);
        await EventuallyCompletedAsync(run, 1, ct);

        Assert.True(connection.IsDisposed);
        Assert.Equal(0, connection.ActiveReceiveCalls);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Disposing_service_ends_run_and_disposes_active_connection()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connection = new FakeUdpExitConnection();
        var connector = new FakeUdpExitConnector
        {
            Handler = (_, _) => ValueTask.FromResult<IUdpExitConnection>(connection),
        };
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await OpenSuccessfulAsync(pair, DefaultRequest(), ct);
        await run.Service.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct);
        await run.RunTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await UdpExitTestHelpers.WaitClosedAsync(flow, ct);
        await EventuallyCompletedAsync(run, 1, ct);

        Assert.True(connection.IsDisposed);
        Assert.Equal(0, connection.ActiveReceiveCalls);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Datagram_boundaries_and_flow_isolation_are_preserved()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connections = new ConcurrentDictionary<int, FakeUdpExitConnection>();
        var connector = new FakeUdpExitConnector();
        connector.Handler = (request, _) =>
        {
            var connection = new FakeUdpExitConnection();
            if (!connections.TryAdd(request.DestinationPort, connection))
                throw new InvalidOperationException("Unexpected duplicate destination port in test.");
            return ValueTask.FromResult<IUdpExitConnection>(connection);
        };
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, UdpExitTestHelpers.FastOptions());

        var requestA = new UdpExitRequest(IPAddress.Parse("192.0.2.10"), 41001);
        var requestB = new UdpExitRequest(IPAddress.Parse("2001:db8::20"), 41002);
        Ts1Flow flowA = await OpenSuccessfulAsync(pair, requestA, ct);
        Ts1Flow flowB = await OpenSuccessfulAsync(pair, requestB, ct);
        FakeUdpExitConnection connectionA = connections[41001];
        FakeUdpExitConnection connectionB = connections[41002];

        byte[] payloadA = Encoding.ASCII.GetBytes("flow-a-datagram");
        byte[] payloadB = Encoding.ASCII.GetBytes("flow-b-datagram");
        await UdpExitTestHelpers.SendAsync(flowA, UdpExitProtocol.EncodeData(payloadA), ct);
        await UdpExitTestHelpers.SendAsync(flowB, UdpExitProtocol.EncodeData(payloadB), ct);
        await UdpExitTestHelpers.WaitUntilAsync(
            () => connectionA.Sent.Count == 1 && connectionB.Sent.Count == 1,
            "The destination did not receive one datagram per flow.",
            ct);
        Assert.Equal(payloadA, Assert.Single(connectionA.Sent));
        Assert.Equal(payloadB, Assert.Single(connectionB.Sent));

        byte[] replyA = Encoding.ASCII.GetBytes("reply-a");
        byte[] replyB = Encoding.ASCII.GetBytes("reply-b");
        connectionA.Enqueue(replyA);
        connectionB.Enqueue(replyB);
        var messageA = Assert.IsType<UdpExitServerMessage.Data>(
            await UdpExitTestHelpers.ReceiveServerMessageAsync(flowA, ct));
        var messageB = Assert.IsType<UdpExitServerMessage.Data>(
            await UdpExitTestHelpers.ReceiveServerMessageAsync(flowB, ct));
        Assert.Equal(replyA, messageA.Payload.ToArray());
        Assert.Equal(replyB, messageB.Payload.ToArray());

        await UdpExitTestHelpers.SendAsync(flowA, UdpExitProtocol.EncodeClose(), ct);
        await UdpExitTestHelpers.SendAsync(flowB, UdpExitProtocol.EncodeClose(), ct);
        await flowA.FinishAsync(ct);
        await flowB.FinishAsync(ct);
        await UdpExitTestHelpers.WaitClosedAsync(flowA, ct);
        await UdpExitTestHelpers.WaitClosedAsync(flowB, ct);
        await UdpExitTestHelpers.WaitUntilAsync(
            () =>
            {
                UdpExitServiceStatistics statistics = run.Service.Statistics;
                return statistics.CompletedFlows == 2
                    && statistics.DatagramsToDestination == 2
                    && statistics.DatagramsFromDestination == 2;
            },
            "The two isolated flows did not finish with matching datagram counters.",
            ct);
        Assert.Equal(0L, run.Service.Statistics.DroppedDatagrams);
        Assert.Equal(0, connectionA.ActiveReceiveCalls);
        Assert.Equal(0, connectionB.ActiveReceiveCalls);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Full_outbound_queue_drops_datagrams_without_blocking_client_data()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connection = new FakeUdpExitConnection();
        for (int index = 0; index < 600; index++)
            connection.Enqueue([(byte)index, (byte)(index >> 8)]);
        var connector = new FakeUdpExitConnector
        {
            Handler = (_, _) => ValueTask.FromResult<IUdpExitConnection>(connection),
        };
        UdpExitServiceOptions options = UdpExitTestHelpers.FastOptions(builder =>
        {
            builder.MaxPendingDatagramsPerFlow = 1;
            builder.IdleTimeout = TimeSpan.FromSeconds(10);
            builder.MaxFlowLifetime = TimeSpan.FromSeconds(30);
        });
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, options);

        Ts1Flow flow = await OpenSuccessfulAsync(pair, DefaultRequest(), ct);
        await UdpExitTestHelpers.WaitUntilAsync(
            () =>
            {
                UdpExitServiceStatistics current = run.Service.Statistics;
                return current.DroppedDatagrams > 0 && current.DatagramsFromDestination > 0;
            },
            "The bounded outbound queue did not report drops after saturation.",
            ct);
        UdpExitServiceStatistics afterFlood = run.Service.Statistics;
        Assert.True(afterFlood.DroppedDatagrams > 0);
        Assert.True(afterFlood.DatagramsFromDestination > 0);
        Assert.Equal(1L, afterFlood.AcceptedFlows);
        Assert.Equal(1, afterFlood.ActiveFlows);
        Assert.Null(run.Service.LastError);

        byte[] probe = [0x51, 0x56, 0x17, 0x1B];
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeData(probe), ct);
        await UdpExitTestHelpers.WaitUntilAsync(
            () => connection.Sent.Any(sent => sent.AsSpan().SequenceEqual(probe)),
            "A saturated outbound queue blocked client-to-destination datagrams.",
            ct);
        Assert.True(run.Service.Statistics.DatagramsToDestination >= 1);
        Assert.Null(run.Service.LastError);

        run.Lifetime.Cancel();
        await run.RunTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await UdpExitTestHelpers.WaitClosedAsync(flow, ct);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.True(connection.IsDisposed);
        Assert.Equal(0, connection.ActiveReceiveCalls);
        Assert.Null(run.Service.LastError);
    }

    [Theory]
    [InlineData(SocketError.ConnectionReset, UdpExitStatus.Unreachable)]
    [InlineData(SocketError.ConnectionRefused, UdpExitStatus.Unreachable)]
    [InlineData(SocketError.NetworkDown, UdpExitStatus.SocketFailed)]
    [InlineData(SocketError.TimedOut, UdpExitStatus.Timeout)]
    public async Task Destination_receive_socket_failure_maps_to_terminal_status(SocketError socketError, UdpExitStatus expected)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connection = new FakeUdpExitConnection();
        var connector = new FakeUdpExitConnector
        {
            Handler = (_, _) => ValueTask.FromResult<IUdpExitConnection>(connection),
        };
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await OpenSuccessfulAsync(pair, DefaultRequest(), ct);
        connection.FailNextReceive(new SocketException((int)socketError));
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(expected, status);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.True(connection.IsDisposed);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Destination_send_IOException_maps_to_SocketFailed()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var pair = ExitTestPair.Create();
        var connection = new FakeUdpExitConnection();
        var connector = new FakeUdpExitConnector
        {
            Handler = (_, _) => ValueTask.FromResult<IUdpExitConnection>(connection),
        };
        await using var run = UdpExitTestRun.Start(pair, AllowAllAuthorizer(), connector, UdpExitTestHelpers.FastOptions());

        Ts1Flow flow = await OpenSuccessfulAsync(pair, DefaultRequest(), ct);
        connection.NextSendFailure = new IOException("Synthetic destination write failure.");
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeData([1, 2, 3]), ct);
        UdpExitStatus status = await UdpExitTestHelpers.ReadTerminalStatusAsync(flow, ct);

        Assert.Equal(UdpExitStatus.SocketFailed, status);
        Assert.Empty(connection.Sent);
        await EventuallyCompletedAsync(run, 1, ct);
        Assert.True(connection.IsDisposed);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Socket_connector_relays_loopback_ipv4_echo_end_to_end()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        await using LoopbackUdpEchoServer echo = LoopbackUdpEchoServer.Start(IPAddress.Loopback);
        await LoopbackRoundTripAsync(echo, ct);
    }

    [Fact]
    public async Task Socket_connector_relays_loopback_ipv6_echo_end_to_end_when_supported()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        if (!Socket.OSSupportsIPv6)
            return;
        LoopbackUdpEchoServer echo;
        try
        {
            echo = LoopbackUdpEchoServer.Start(IPAddress.IPv6Loopback);
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.AddressFamilyNotSupported
            or SocketError.ProtocolNotSupported or SocketError.AddressNotAvailable)
        {
            return;
        }
        await using (echo)
            await LoopbackRoundTripAsync(echo, ct);
    }

    private static async Task LoopbackRoundTripAsync(LoopbackUdpEchoServer echo, CancellationToken ct)
    {
        IPAddress destination = echo.EndPoint.Address;
        var pair = ExitTestPair.Create();
        var authorizer = new RecordingUdpExitAuthorizer
        {
            Policy = (context, _) => ValueTask.FromResult(
                context.Request.DestinationAddress.Equals(destination)
                && context.Request.DestinationPort == echo.EndPoint.Port),
        };
        await using var run = UdpExitTestRun.Start(
            pair, authorizer, new SocketUdpExitConnector(), UdpExitTestHelpers.FastOptions());
        var request = new UdpExitRequest(destination, echo.EndPoint.Port);

        Ts1Flow flow = await OpenSuccessfulAsync(pair, request, ct);
        byte[] payload = Encoding.ASCII.GetBytes("loopback-udp-echo-payload");
        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeData(payload), ct);
        var reply = Assert.IsType<UdpExitServerMessage.Data>(
            await UdpExitTestHelpers.ReceiveServerMessageAsync(flow, ct));
        Assert.Equal(payload, reply.Payload.ToArray());

        await UdpExitTestHelpers.SendAsync(flow, UdpExitProtocol.EncodeClose(), ct);
        await flow.FinishAsync(ct);
        await UdpExitTestHelpers.WaitClosedAsync(flow, ct);
        await EventuallyCompletedAsync(run, 1, ct);

        UdpExitServiceStatistics statistics = run.Service.Statistics;
        Assert.Equal(1L, statistics.AcceptedFlows);
        Assert.Equal(1L, statistics.DatagramsToDestination);
        Assert.Equal(1L, statistics.DatagramsFromDestination);
        Assert.Equal(0L, statistics.DroppedDatagrams);
        Assert.Equal(request, Assert.Single(authorizer.CallList).Request);
        Assert.Equal(1, authorizer.Calls);
        Assert.Null(run.Service.LastError);
    }

    [Fact]
    public async Task Socket_connector_binds_ephemeral_source_ports_and_requested_family()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var connector = new SocketUdpExitConnector();
        await using LoopbackUdpEchoServer ipv4Echo = LoopbackUdpEchoServer.Start(IPAddress.Loopback);
        await using IUdpExitConnection first = await connector.ConnectAsync(
            new UdpExitRequest(IPAddress.Loopback, ipv4Echo.EndPoint.Port), ct);
        var firstEndpoint = Assert.IsType<IPEndPoint>(first.LocalEndPoint);
        Assert.Equal(AddressFamily.InterNetwork, firstEndpoint.AddressFamily);
        Assert.InRange(firstEndpoint.Port, 1, ushort.MaxValue);

        await using IUdpExitConnection second = await connector.ConnectAsync(
            new UdpExitRequest(IPAddress.Loopback, ipv4Echo.EndPoint.Port), ct);
        var secondEndpoint = Assert.IsType<IPEndPoint>(second.LocalEndPoint);
        Assert.NotEqual(firstEndpoint.Port, secondEndpoint.Port);

        byte[] payload = [7, 8, 9, 10];
        await first.SendAsync(payload, ct);
        byte[] buffer = new byte[32];
        UdpExitReceiveResult received = await first.ReceiveAsync(buffer, ct);
        Assert.False(received.Oversized);
        Assert.Equal(payload.Length, received.Length);
        Assert.Equal(payload, buffer.AsSpan(0, received.Length).ToArray());

        if (!Socket.OSSupportsIPv6)
            return;
        LoopbackUdpEchoServer ipv6Echo;
        try
        {
            ipv6Echo = LoopbackUdpEchoServer.Start(IPAddress.IPv6Loopback);
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.AddressFamilyNotSupported
            or SocketError.ProtocolNotSupported or SocketError.AddressNotAvailable)
        {
            return;
        }
        await using (ipv6Echo)
        {
            await using IUdpExitConnection connection = await connector.ConnectAsync(
                new UdpExitRequest(IPAddress.IPv6Loopback, ipv6Echo.EndPoint.Port), ct);
            var endpoint = Assert.IsType<IPEndPoint>(connection.LocalEndPoint);
            Assert.Equal(AddressFamily.InterNetworkV6, endpoint.AddressFamily);
            Assert.InRange(endpoint.Port, 1, ushort.MaxValue);
            await connection.SendAsync(payload, ct);
            UdpExitReceiveResult ipv6Received = await connection.ReceiveAsync(buffer, ct);
            Assert.False(ipv6Received.Oversized);
            Assert.Equal(payload.Length, ipv6Received.Length);
            Assert.Equal(payload, buffer.AsSpan(0, ipv6Received.Length).ToArray());
        }
    }

    [Fact]
    public async Task Constructor_requires_injected_hooks_and_valid_bounds()
    {
        var pair = ExitTestPair.Create();
        try
        {
            var authorizer = new RecordingUdpExitAuthorizer();
            var connector = new FakeUdpExitConnector();
            Assert.Throws<ArgumentNullException>(() => new UdpExitService(pair.ServerSession, null!, connector));
            Assert.Throws<ArgumentNullException>(() => new UdpExitService(pair.ServerSession, authorizer, null!));
            var tooManyFlows = Assert.Throws<ArgumentOutOfRangeException>(() => new UdpExitService(
                pair.ServerSession, authorizer, connector, new UdpExitServiceOptions { MaxConcurrentFlows = 0 }));
            Assert.Equal("MaxConcurrentFlows", tooManyFlows.ParamName);
            var payload = Assert.Throws<ArgumentOutOfRangeException>(() => new UdpExitService(
                pair.ServerSession, authorizer, connector,
                new UdpExitServiceOptions { MaxDatagramPayloadBytes = UdpExitProtocol.MaxDatagramPayloadBytes + 1 }));
            Assert.Equal("MaxDatagramPayloadBytes", payload.ParamName);
            Assert.Throws<ArgumentOutOfRangeException>(() => new UdpExitService(
                pair.ServerSession, authorizer, connector, new UdpExitServiceOptions { MaxPendingDatagramsPerFlow = 0 }));
            Assert.Throws<ArgumentOutOfRangeException>(() => new UdpExitService(
                pair.ServerSession, authorizer, connector, new UdpExitServiceOptions { IdleTimeout = TimeSpan.Zero }));
            await Task.CompletedTask;
        }
        finally
        {
            await pair.DisposeAsync();
        }
    }
}
