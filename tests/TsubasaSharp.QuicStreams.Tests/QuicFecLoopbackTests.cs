using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.Nodes;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams.Tests;

[Collection(QuicStreamCollection.Name)]
public sealed class QuicFecLoopbackTests
{
    private static readonly TimeSpan ScenarioTimeout = TimeSpan.FromSeconds(60);
    private static readonly IPAddress DestinationAddress = IPAddress.Parse("203.0.113.10");

    private static QuicFecOptions FecOptions(int maxBlockK = 16, int maxSymbolBytes = 1200) => new()
    {
        Enabled = true,
        TcpFec = true,
        MaxBlockK = (byte)maxBlockK,
        MaxSymbolBytes = (ushort)maxSymbolBytes,
        BlockFlushMs = 5,
        ReportIntervalMs = 10,
    };

    private static TcpExitRequest Request() => new(DestinationAddress, 443);

    private static async Task<byte[]> ReadExactlyFlowAsync(IEntryTcpFlow flow, int count, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int read = await flow.ReadAsync(buffer.AsMemory(offset), cancellationToken);
            if (read == 0) throw new EndOfStreamException("FEC flow ended early at " + offset + " of " + count + " bytes.");
            offset += read;
        }
        return buffer;
    }

    private static async Task WriteChunkedAsync(IEntryTcpFlow flow, byte[] payload, CancellationToken cancellationToken)
    {
        const int chunk = 12_345;
        for (int offset = 0; offset < payload.Length; offset += chunk)
        {
            int take = Math.Min(chunk, payload.Length - offset);
            await flow.WriteAsync(payload.AsMemory(offset, take), cancellationToken);
        }
    }

    [ThinQuicFact]
    public async Task Fec_profile_relays_echo_over_real_msquic_datagrams_and_control_stream()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        QuicFecOptions fec = FecOptions();
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: true);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = fec }, connector: connector, cancellationToken: ct);
        QuicStreamClientOptions options = harness.ClientOptions(fec: FecOptions());
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: options);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        Assert.False(session.IsUdpEnabled);

        IEntryTcpFlow raw = await session.OpenTcpExitAsync(Request(), ct);
        QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
        byte[] payload = ThinQuicTestData.Payload(200_000 + 37);
        await WriteChunkedAsync(flow, payload, ct);
        byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ct);
        Assert.True(payload.AsSpan().SequenceEqual(echoed), "The FEC echo payload differs from the sent bytes.");
        await exit!.Written.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.True(flow.Flow.DataSymbolsSent > 0);
        Assert.True(flow.Flow.DataSymbolsReceived > 0);
        Assert.True(flow.Flow.BlocksCompleted > 0);
        Assert.Equal(0, flow.Flow.DirectRetransmits);
        QuicFecFlowStatistics clientFec = Assert.Single(session.GetFecFlowStatisticsSnapshots());
        Assert.Equal(flow.Flow.DataSymbolsSent, clientFec.DataSymbolsSent);
        Assert.Equal(flow.Flow.BlocksCompleted, clientFec.BlocksCompleted);
        QuicFecFlowStatistics serverFec = Assert.Single(harness.Server.GetFecFlowStatisticsSnapshots());
        Assert.True(serverFec.DataSymbolsSent > 0);
        Assert.Equal(1, harness.Server.Statistics.FecLiveFlows);
        Assert.Equal(serverFec.DataSymbolsSent, harness.Server.Statistics.FecDataSymbolsSent);

        await flow.CompleteWritesAsync(ct);
        await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        byte[] eof = new byte[1];
        Assert.Equal(0, await flow.ReadAsync(eof, ct));
        Assert.True(flow.Flow.IsSendingCompleted);
        Assert.True(flow.Flow.IsReceiveCompleted);
        await flow.DisposeAsync();

        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == 1, TimeSpan.FromSeconds(10)));
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.AcceptedConnections);
        Assert.Equal(1, stats.AcceptedFlows);
        Assert.Equal(0, stats.ClientAborts);
        Assert.Equal(0, stats.ExitIoErrors);
        await session.CloseAsync();
        Assert.Equal(ClientRuntimeState.Closed, session.State);
    }

    [ThinQuicFact]
    public async Task Fec_memory_dropped_delivery_cursor_is_repaired_after_shared_credit_is_released()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        QuicFecOptions fec = FecOptions();
        var connector = new TestConnector();
        connector.Handler = (_, _) => ValueTask.FromResult<ITcpExitConnection>(new ScriptedExitConnection(echo: true));
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = fec }, connector: connector, cancellationToken: ct);
        QuicStreamClientOptions options = harness.ClientOptions(fec: FecOptions());
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: options);
        await session.StartAsync(ct);

        IEntryTcpFlow raw = await session.OpenTcpExitAsync(Request(), ct);
        QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
        int reserved = new QuicFecOptions().ConnectionWindowBytes - 2048;
        Assert.Equal(reserved, flow.Flow.ReserveReceiveCreditForTesting(reserved));
        try
        {
            byte[] payload = ThinQuicTestData.Payload(100_000 + 53);
            await WriteChunkedAsync(flow, payload, ct);
            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () => session.GetFecFlowStatisticsSnapshots().Any(s => s.MemoryDrops > 0),
                TimeSpan.FromSeconds(15)), "Client receiver never dropped an echoed block under receive-credit pressure.");
            flow.Flow.ReleaseReceiveCreditForTesting(reserved);
            reserved = 0;

            byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ct);
            Assert.True(payload.AsSpan().SequenceEqual(echoed));
            QuicFecFlowStatistics[] serverFlows = [.. harness.Server.GetFecFlowStatisticsSnapshots()];
            Assert.Contains(serverFlows, s => s.HarqRepairSymbolsSent > 0 || s.DirectRetransmits > 0);
            Assert.Contains(session.GetFecFlowStatisticsSnapshots(), s => s.BlocksCompleted > 0);
        }
        finally
        {
            if (reserved > 0) flow.Flow.ReleaseReceiveCreditForTesting(reserved);
        }
    }

    [ThinQuicFact]
    public async Task Fec_adapter_bounds_paused_datagram_output_and_keeps_control_frames_moving()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        QuicFecOptions fec = FecOptions();
        var connector = new TestConnector();
        connector.Handler = (_, _) => ValueTask.FromResult<ITcpExitConnection>(new ScriptedExitConnection(echo: true));
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = fec }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: FecOptions()));
        await session.StartAsync(ct);
        IEntryTcpFlow raw = await session.OpenTcpExitAsync(Request(), ct);
        QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
        QuicFecFlowConnection connection = flow.Flow;
        // With clean, unbiased feedback the sender plans zero parity while output is paused and
        // no completed raw samples exist; use enough DATA symbols to reach the 256 high-water
        // mark without relying on previously mis-sampled live reports.
        byte[] payload = ThinQuicTestData.Payload(500_000);
        connection.PauseDatagramOutputPumpForTesting();
        try
        {
            Task writeTask = flow.WriteAsync(payload, ct).AsTask();
            bool reachedHighWater = await ThinQuicTestData.WaitUntilAsync(
                () => connection.BufferedDatagramOutputCount >= 256, TimeSpan.FromSeconds(15));
            Assert.True(reachedHighWater,
                $"Writer did not reach the datagram output high-water mark while the pump was paused: buffered={connection.BufferedDatagramOutputCount} writeCompleted={writeTask.IsCompleted} dataSent={connection.DataSymbolsSent} unacked={connection.UnackedBlocks} ctrl={connection.BufferedControlOutputCount} reports={connection.BufferedReportOutputCount}.");
            Assert.InRange(connection.BufferedDatagramOutputCount, 256, 2048);
            Assert.False(writeTask.IsCompleted, "Writer completed despite the bounded datagram output hold.");
            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () => connection.BufferedControlOutputCount == 0 && connection.BufferedReportOutputCount == 0,
                TimeSpan.FromSeconds(5)), "Control or report frames were blocked behind paused datagrams.");
            Assert.True(connection.BufferedDatagramOutputCount > 0);
            connection.ResumeDatagramOutputPumpForTesting();
            await writeTask.WaitAsync(TimeSpan.FromSeconds(30), ct);
        }
        finally
        {
            connection.ResumeDatagramOutputPumpForTesting();
        }
        byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ct);
        Assert.True(payload.AsSpan().SequenceEqual(echoed), "The FEC echo payload differs after resuming the paused output pump.");
        await flow.CompleteWritesAsync(ct);
        await flow.DisposeAsync();
    }

    [ThinQuicFact]
    public async Task Fec_bulk_echo_larger_than_flow_window_waits_for_reports_and_preserves_bytes()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        static QuicFecOptions WindowOptions()
        {
            QuicFecOptions options = FecOptions();
            options.FlowWindowBytes = 1024 * 1024;
            options.ConnectionWindowBytes = 1024 * 1024;
            return options;
        }
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: true);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = WindowOptions() }, connector: connector, cancellationToken: ct);
        QuicStreamClientOptions options = harness.ClientOptions(fec: WindowOptions());
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: options);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);

        IEntryTcpFlow raw = await session.OpenTcpExitAsync(Request(), ct);
        QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
        byte[] payload = ThinQuicTestData.Payload(3 * 1024 * 1024 + 123);
        await WriteChunkedAsync(flow, payload, ct);
        byte[] echoed;
        try
        {
            echoed = await ReadExactlyFlowAsync(flow, payload.Length, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            QuicStreamServerStatistics serverStats = harness.Server.Statistics;
            string diagnostic = $"serverActive={serverStats.ActiveFlows} serverCompleted={serverStats.CompletedFlows} exitIoErrors={serverStats.ExitIoErrors} clientAborts={serverStats.ClientAborts} serverRx={harness.Server.GetFecReceiveDiagnostics()} serverFlows=[{string.Join(" | ", harness.Server.GetFecFlowDiagnosticSnapshots())}] clientFlows=[{string.Join(" | ", session.GetFecFlowDiagnosticSnapshots())}]";
            Assert.Fail("Bulk FEC echo stalled: " + diagnostic);
            throw;
        }
        Assert.True(payload.AsSpan().SequenceEqual(echoed), "The FEC echo payload differs from the sent bytes.");
        Assert.True(flow.Flow.DataSymbolsSent > 0);
        Assert.True(flow.Flow.BlocksCompleted > 0);
        // Direct retransmission is a valid recovery path when scheduling delays run past a REPORT
        // deadline; keep a structural sanity bound rather than demanding zero under load. Exact
        // payload equality, clean completion and zero abort/exit-I/O errors below remain required.
        Assert.True(flow.Flow.DirectRetransmits <= flow.Flow.DataSymbolsSent);

        await flow.CompleteWritesAsync(ct);
        await exit!.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
        await flow.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == 1, TimeSpan.FromSeconds(10)));
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(1, stats.AcceptedFlows);
        Assert.Equal(0, stats.ClientAborts);
        Assert.Equal(0, stats.ExitIoErrors);
        await session.CloseAsync();
    }

    [ThinQuicFact]
    public async Task Fec_feedback_waits_for_started_outputs_while_the_datagram_pump_is_paused()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        QuicFecOptions fec = FecOptions(maxBlockK: 16, maxSymbolBytes: 1200);
        var connector = new TestConnector();
        connector.Handler = (_, _) => ValueTask.FromResult<ITcpExitConnection>(new ScriptedExitConnection(echo: true));
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = fec }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: FecOptions(maxBlockK: 16, maxSymbolBytes: 1200)));
        await session.StartAsync(ct);
        byte[] payload = ThinQuicTestData.Payload(500_000);
        harness.Server.PauseFecFlowOpenResponseForTesting();
        QuicFecFlowConnection? connection = null;
        try
        {
            IEntryTcpFlow raw = await session.OpenTcpExitAsync(Request(), ct);
            QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
            connection = flow.Flow;
            connection.PauseDatagramOutputPumpAfterStartedForTesting(3);
            Task writeTask = flow.WriteAsync(payload, ct).AsTask();
            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () => connection.BufferedDatagramOutputCount >= 32 && connection.DataSymbolsSent >= 32 && connection.UnackedBlocks > 0,
                TimeSpan.FromSeconds(15)),
                "Writer did not queue data while the datagram output pump was paused after three sends.");
            Assert.False(writeTask.IsCompleted);
            // The server holds its flow-open continuation after acknowledging the exit status.
            // DATA sent by the client in that window must already find its registered FEC flow
            // instead of being silently dropped by the server datagram pump.
            bool serverReceived = await ThinQuicTestData.WaitUntilAsync(
                () =>
                {
                    QuicFecFlowStatistics[] flows = [.. harness.Server.GetFecFlowStatisticsSnapshots()];
                    return flows.Length == 1 && flows[0].DataSymbolsReceived > 0;
                },
                TimeSpan.FromSeconds(15));
            QuicFecFlowStatistics[] serverFlows = [.. harness.Server.GetFecFlowStatisticsSnapshots()];
            Assert.True(serverReceived,
                $"Early client DATA was dropped while the server open-response continuation was held: serverFlows={serverFlows.Length} serverDataRx={(serverFlows.Length == 1 ? serverFlows[0].DataSymbolsReceived : -1)} buffered={connection.BufferedDatagramOutputCount} dataSent={connection.DataSymbolsSent} unacked={connection.UnackedBlocks}.");
            QuicFecFlowStatistics serverPaused = Assert.Single(serverFlows);
            Assert.InRange(serverPaused.DataSymbolsReceived, 1L, 15L);
            harness.Server.ResumeFecFlowOpenResponseForTesting();
            // Wait until the server's periodic REPORT_V2 actually reached the sender; then the
            // feedback-gating assertions below are known to have observed real feedback while the
            // datagram output pump was still paused after three started sends.
            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () => connection.GetStatistics().ReportsReceived > 0,
                TimeSpan.FromSeconds(15)), "No receiver feedback reached the sender while its datagram output pump was paused.");
            QuicFecFlowStatistics paused = connection.GetStatistics();
            Assert.True(paused.DataSymbolsSent >= 32, "The client sender did not emit the queued initial block symbols.");
            Assert.True(paused.UnackedBlocks > 0);
            Assert.Equal(0L, paused.LossSamplesObserved);
            Assert.Equal(0L, paused.CompletedEntrySamples);
            Assert.Equal(0L, paused.HarqRounds);
            Assert.Equal(0L, paused.HarqRepairSymbolsSent);
            Assert.Equal(0L, paused.DirectRetransmits);
            QuicFecFlowStatistics serverStillPaused = Assert.Single(harness.Server.GetFecFlowStatisticsSnapshots());
            Assert.InRange(serverStillPaused.DataSymbolsReceived, 1L, 15L);
            connection.ResumeDatagramOutputPumpForTesting();
            await writeTask.WaitAsync(TimeSpan.FromSeconds(30), ct);
            byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ct);
            Assert.True(payload.AsSpan().SequenceEqual(echoed), "The FEC echo payload differs after resuming started-output gating.");
            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () => connection.GetStatistics().CompletedEntrySamples > 0 && connection.GetStatistics().CompletedRawSamplesRecorded > 0,
                TimeSpan.FromSeconds(10)), "No authoritative completed raw samples flowed after the pause was released.");
            QuicFecFlowStatistics final = connection.GetStatistics();
            Assert.True(final.LossSamplesObserved > 0);
            Assert.Equal(0L, final.DirectRetransmits);
            Assert.Equal(0L, final.LossWindowLost);
            await flow.CompleteWritesAsync(ct);
            await flow.DisposeAsync();
        }
        finally
        {
            harness.Server.ResumeFecFlowOpenResponseForTesting();
            connection?.ResumeDatagramOutputPumpForTesting();
        }
    }

    [ThinQuicFact]
    public async Task Fec_server_registers_flow_before_acknowledging_open()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        QuicFecOptions fec = FecOptions();
        var connector = new TestConnector();
        connector.Handler = (_, _) => ValueTask.FromResult<ITcpExitConnection>(new ScriptedExitConnection(echo: true));
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = fec }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: FecOptions()));
        await session.StartAsync(ct);
        byte[] payload = ThinQuicTestData.Payload(4096);
        harness.Server.PauseFecFlowOpenResponseForTesting();
        try
        {
            IEntryTcpFlow raw = await session.OpenTcpExitAsync(Request(), ct);
            QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
            Task writeTask = flow.WriteAsync(payload, ct).AsTask();
            bool serverReceived = await ThinQuicTestData.WaitUntilAsync(
                () =>
                {
                    QuicFecFlowStatistics[] flows = [.. harness.Server.GetFecFlowStatisticsSnapshots()];
                    return flows.Length == 1 && flows[0].DataSymbolsReceived > 0;
                },
                TimeSpan.FromSeconds(15));
            QuicFecFlowStatistics[] serverFlows = [.. harness.Server.GetFecFlowStatisticsSnapshots()];
            Assert.True(serverReceived,
                $"The server dropped early DATA sent after acknowledging open while its continuation was held: serverFlows={serverFlows.Length} serverDataRx={(serverFlows.Length == 1 ? serverFlows[0].DataSymbolsReceived : -1)}.");
            harness.Server.ResumeFecFlowOpenResponseForTesting();
            await writeTask.WaitAsync(TimeSpan.FromSeconds(10), ct);
            byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ct);
            Assert.True(payload.AsSpan().SequenceEqual(echoed), "The FEC echo payload differs after holding the server open continuation.");
            await flow.CompleteWritesAsync(ct);
            await flow.DisposeAsync();
        }
        finally
        {
            harness.Server.ResumeFecFlowOpenResponseForTesting();
        }
    }

    [ThinQuicFact]
    public async Task Fec_server_first_data_survives_held_client_open_continuation()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        QuicFecOptions fec = FecOptions(maxBlockK: 16, maxSymbolBytes: 1200);
        byte[] payload = ThinQuicTestData.Payload(4096);
        var connector = new TestConnector();
        var exit = new ScriptedExitConnection(echo: false);
        exit.EnqueueData(payload);
        connector.Handler = (_, _) => ValueTask.FromResult<ITcpExitConnection>(exit);
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = fec }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: FecOptions(maxBlockK: 16, maxSymbolBytes: 1200)));
        await session.StartAsync(ct);
        session.PauseFecFlowOpenAfterResponseForTesting();
        try
        {
            Task<IEntryTcpFlow> openTask = session.OpenTcpExitAsync(Request(), ct).AsTask();
            bool serverFirstAccepted = await ThinQuicTestData.WaitUntilAsync(
                () =>
                {
                    QuicFecFlowStatistics[] flows = [.. session.GetFecFlowStatisticsSnapshots()];
                    // 4096 bytes require at least four DATA symbols (each symbol carries at
                    // most 1200 payload bytes). Observing them before StartPumps and while the
                    // open continuation is held proves the early server-first symbols arrived
                    // through the registered flow rather than being dropped.
                    return flows.Length == 1 && flows[0].DataSymbolsReceived >= 4;
                },
                TimeSpan.FromSeconds(15));
            QuicFecFlowStatistics[] clientFlows = [.. session.GetFecFlowStatisticsSnapshots()];
            Assert.True(serverFirstAccepted,
                $"Server-first DATA was dropped while the client open continuation was held: clientFlows={clientFlows.Length} clientDataRx={(clientFlows.Length == 1 ? clientFlows[0].DataSymbolsReceived : -1)} openCompleted={openTask.IsCompleted} serverFlows={harness.Server.GetFecFlowStatisticsSnapshots().Count}.");
            Assert.False(openTask.IsCompleted, "The client open completed while its post-response continuation was held.");
            session.ResumeFecFlowOpenAfterResponseForTesting();
            IEntryTcpFlow raw = await openTask.WaitAsync(TimeSpan.FromSeconds(10), ct);
            QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
            byte[] received = await ReadExactlyFlowAsync(flow, payload.Length, ct);
            Assert.True(payload.AsSpan().SequenceEqual(received), "The server-first FEC payload differs after holding the client open continuation.");
            exit.CompleteTargetWrites();
            await flow.CompleteWritesAsync(ct);
            Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
            await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            await flow.DisposeAsync();
        }
        finally
        {
            session.ResumeFecFlowOpenAfterResponseForTesting();
        }
    }

    [ThinQuicFact]
    public async Task Fec_paused_after_data_starts_discards_raw_sample_captured_before_initial_parity_starts()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        QuicFecOptions fec = FecOptions(maxBlockK: 16, maxSymbolBytes: 1200);
        var connector = new TestConnector();
        connector.Handler = (_, _) => ValueTask.FromResult<ITcpExitConnection>(new ScriptedExitConnection(echo: true));
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = fec }, connector: connector, cancellationToken: ct);
        await using var proxy = new LossyUdpProxy(harness.Server.LocalEndPoint);
        var endpoint = new Uri("https://127.0.0.1:" + proxy.FrontEndPoint.Port + "/", UriKind.Absolute);
        QuicStreamClientOptions options = harness.ClientOptions(fec: FecOptions(maxBlockK: 16, maxSymbolBytes: 1200));
        await using var session = new QuicStreamExitSession(
            ThinQuicTestData.NodeA, endpoint, ThinServerHarness.Hostname,
            Ts1Credential.FromToken(ThinQuicTestData.NodeA, harness.Token), options);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        proxy.SetDropEveryNth(17);
        IEntryTcpFlow raw = await session.OpenTcpExitAsync(Request(), ct);
        QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
        QuicFecFlowConnection connection = flow.Flow;
        int blockBytes = 16 * connection.SymbolBytes;

        // First establish a real nonzero loss estimate from completed raw samples under loss.
        byte[] seedPayload = ThinQuicTestData.Payload(20 * blockBytes);
        using var seedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        seedCts.CancelAfter(TimeSpan.FromSeconds(30));
        await WriteChunkedAsync(flow, seedPayload, seedCts.Token);
        byte[] seedEcho;
        try
        {
            seedEcho = await ReadExactlyFlowAsync(flow, seedPayload.Length, seedCts.Token);
        }
        catch (OperationCanceledException)
        {
            QuicFecFlowStatistics diagnostic = connection.GetStatistics();
            QuicFecFlowStatistics serverDiagnostic = Assert.Single(harness.Server.GetFecFlowStatisticsSnapshots());
            Assert.Fail($"seed echo stalled: dropped={proxy.Dropped} client dataSent={diagnostic.DataSymbolsSent} repair={diagnostic.RepairSymbolsSent} direct={diagnostic.DirectRetransmits} unacked={diagnostic.UnackedBlocks} samples={diagnostic.LossSamplesObserved} completed={diagnostic.CompletedEntrySamples} rawProcessed={diagnostic.CompletedRawSamplesProcessed} finished={connection.IsFinished} blocksCompleted={diagnostic.BlocksCompleted} rx={diagnostic.DataSymbolsReceived} serverDataRx={serverDiagnostic.DataSymbolsReceived} serverCompleted={serverDiagnostic.BlocksCompleted}");
            throw;
        }
        Assert.True(seedPayload.AsSpan().SequenceEqual(seedEcho), "The preliminary lossy FEC payload differed.");
        Assert.True(proxy.Dropped > 0, "The preliminary proxy phase dropped no client->server packets.");
        proxy.SetDropEveryNth(0);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => connection.UnackedBlocks == 0 && connection.BufferedDatagramOutputCount == 0 && connection.BufferedControlOutputCount == 0,
            TimeSpan.FromSeconds(15)), "The preliminary lossy flow did not become idle.");
        await Task.Delay(250, ct);
        QuicFecFlowStatistics baseline = connection.GetStatistics();
        Assert.True(baseline.LossSamplesObserved > 0, "No raw loss observations were applied during the preliminary phase.");
        Assert.True(baseline.CompletedRawSamplesProcessed >= 20, "The preliminary blocks did not all yield completed raw reports.");
        Assert.True(baseline.LossEstimate > 0.005, "The preliminary phase did not establish a nonzero loss estimate.");

        // Arm the pause after exactly the 16 DATA symbols of the next full block start. Its
        // deferred initial parity rows (the sender has a nonzero estimate now) remain queued.
        connection.PauseDatagramOutputPumpAfterStartedForTesting(16);
        byte[] blockPayload = ThinQuicTestData.Payload(blockBytes);
        try
        {
            Task writeTask = flow.WriteAsync(blockPayload, ct).AsTask();
            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () => connection.BufferedDatagramOutputCount > 0
                    && connection.GetStatistics().InitialRepairSymbolsSent > baseline.InitialRepairSymbolsSent,
                TimeSpan.FromSeconds(15)), "The block did not pause after DATA started with deferred initial parity queued.");
            Assert.False(writeTask.IsCompleted, "Writer completed although initial parity datagrams had not started.");
            QuicFecFlowStatistics queued = connection.GetStatistics();
            Assert.True(queued.RepairSymbolsSent > baseline.RepairSymbolsSent, "Initial parity jobs were not encoded/enqueued before the pause.");
            // Wait for the server receiver to settle and send its completed raw report (rawParity=0)
            // while this sender still has initial parity rows unstarted.
            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () => connection.GetStatistics().CompletedRawSamplesProcessed > baseline.CompletedRawSamplesProcessed,
                TimeSpan.FromSeconds(10)), "No completed raw report arrived while initial parity was still unstarted.");
            QuicFecFlowStatistics paused = connection.GetStatistics();
            Assert.Equal(baseline.CompletedRawSamplesProcessed + 1, paused.CompletedRawSamplesProcessed);
            Assert.Equal(baseline.LossSamplesObserved, paused.LossSamplesObserved);
            Assert.Equal(baseline.CompletedEntrySamples, paused.CompletedEntrySamples);
            Assert.Equal(baseline.LossWindowLost, paused.LossWindowLost);
            Assert.Equal(baseline.LossWindowTotal, paused.LossWindowTotal);
            Assert.Equal(baseline.HarqRounds, paused.HarqRounds);
            Assert.Equal(baseline.DirectRetransmits, paused.DirectRetransmits);
            Assert.True(paused.LossEstimate < baseline.LossEstimate + 0.05,
                "A raw sample captured before initial parity started was applied as loss.");
            connection.ResumeDatagramOutputPumpForTesting();
            await writeTask.WaitAsync(TimeSpan.FromSeconds(30), ct);
        }
        finally
        {
            connection.ResumeDatagramOutputPumpForTesting();
        }
        byte[] blockEcho = await ReadExactlyFlowAsync(flow, blockPayload.Length, ct);
        Assert.True(blockPayload.AsSpan().SequenceEqual(blockEcho), "The FEC block echo differed after resuming initial parity.");
        QuicFecFlowStatistics after = connection.GetStatistics();
        Assert.Equal(baseline.CompletedRawSamplesProcessed + 1, after.CompletedRawSamplesProcessed);
        Assert.Equal(baseline.LossSamplesObserved, after.LossSamplesObserved);
        Assert.Equal(baseline.LossWindowLost, after.LossWindowLost);
        Assert.Equal(baseline.LossWindowTotal, after.LossWindowTotal);
        // A subsequent normally-started block must produce a post-start raw report that is
        // accepted by the sender (the pre-start raw above was discarded, not held).
        byte[] postStartPayload = ThinQuicTestData.Payload(blockBytes);
        await flow.WriteAsync(postStartPayload, ct);
        byte[] postStartEcho = await ReadExactlyFlowAsync(flow, postStartPayload.Length, ct);
        Assert.True(postStartPayload.AsSpan().SequenceEqual(postStartEcho), "The post-start FEC block echo differed.");
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () =>
            {
                QuicFecFlowStatistics s = connection.GetStatistics();
                return s.LossSamplesObserved > baseline.LossSamplesObserved
                    && s.CompletedEntrySamples > baseline.CompletedEntrySamples
                    && s.LossWindowTotal > baseline.LossWindowTotal;
            },
            TimeSpan.FromSeconds(10)), "No post-start raw sample was applied after resuming initial parity output.");
        await flow.CompleteWritesAsync(ct);
        await flow.DisposeAsync();
    }

    [ThinQuicFact]
    public async Task Fec_last_data_symbol_recovered_by_parity_is_retransmitted_before_fin()
    {
        // A recovered last symbol has no length metadata: parity carries only bytes. Without
        // FIN or a later block the receiver must keep reporting that symbol missing so the
        // sender directly resends DATA. This deterministic single-packet loss reproduces the
        // CI stall (partial K=7 echo, sender unacked=0, direct=0) without waiting for FIN.
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        QuicFecOptions fec = FecOptions(maxBlockK: 8, maxSymbolBytes: 1200);
        var connector = new TestConnector();
        connector.Handler = (_, _) => ValueTask.FromResult<ITcpExitConnection>(new ScriptedExitConnection(echo: true));
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = fec }, connector: connector, cancellationToken: ct);
        QuicStreamClientOptions options = harness.ClientOptions(fec: FecOptions(maxBlockK: 8, maxSymbolBytes: 1200));
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: options);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        IEntryTcpFlow raw = await session.OpenTcpExitAsync(Request(), ct);
        QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
        QuicFecFlowConnection connection = flow.Flow;
        bool dropped = false;
        connection.DropMatchingDatagramOutputForTesting(header =>
        {
            if (dropped || header.Mode != FecDatagramMode.Tcp || header.Type != FecDatagramType.Data
                || header.BlockId != 0 || header.SymbolIndex != 7) return false;
            dropped = true;
            return true;
        });
        byte[] payload = ThinQuicTestData.Payload(8 * connection.SymbolBytes);
        Task writeTask = flow.WriteAsync(payload, ct).AsTask();
        byte[] echo = await ReadExactlyFlowAsync(flow, payload.Length, ct);
        await writeTask;
        Assert.Equal(payload, echo);
        Assert.True(dropped, "The deterministic loss hook did not drop the last DATA symbol of block 0.");
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () =>
            {
                QuicFecFlowStatistics s = connection.GetStatistics();
                return s.DirectRetransmits > 0 && s.UnackedBlocks == 0 && s.BlocksCompleted >= 1;
            },
            TimeSpan.FromSeconds(10)), "The sender did not directly resend the length-carrying DATA symbol and release the block.");
        await flow.CompleteWritesAsync(ct);
        await flow.DisposeAsync();
    }

    [ThinQuicFact]
    public async Task Fec_two_flows_share_connection_credit_without_deadlock_or_byte_loss()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        static QuicFecOptions SharedWindowOptions()
        {
            QuicFecOptions options = FecOptions();
            options.FlowWindowBytes = 1024 * 1024;
            options.ConnectionWindowBytes = 1024 * 1024;
            return options;
        }
        var connector = new TestConnector();
        connector.Handler = (_, _) => ValueTask.FromResult<ITcpExitConnection>(new ScriptedExitConnection(echo: true));
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = SharedWindowOptions() }, connector: connector, cancellationToken: ct);
        QuicStreamClientOptions options = harness.ClientOptions(fec: SharedWindowOptions());
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: options);
        await session.StartAsync(ct);

        IEntryTcpFlow first = await session.OpenTcpExitAsync(Request(), ct);
        IEntryTcpFlow second = await session.OpenTcpExitAsync(Request(), ct);
        byte[] firstPayload = ThinQuicTestData.Payload(2 * 1024 * 1024 + 77);
        byte[] secondPayload = ThinQuicTestData.Payload(2 * 1024 * 1024 + 311);
        Task writes = Task.WhenAll(WriteChunkedAsync(first, firstPayload, ct), WriteChunkedAsync(second, secondPayload, ct));
        Task<byte[]> firstRead = ReadExactlyFlowAsync(first, firstPayload.Length, ct);
        Task<byte[]> secondRead = ReadExactlyFlowAsync(second, secondPayload.Length, ct);
        await writes;
        byte[][] echoed;
        try
        {
            echoed = await Task.WhenAll(firstRead, secondRead);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            QuicStreamServerStatistics serverStats = harness.Server.Statistics;
            string diagnostic = $"firstRead={firstRead.Status} secondRead={secondRead.Status} serverActive={serverStats.ActiveFlows} serverCompleted={serverStats.CompletedFlows} exitIoErrors={serverStats.ExitIoErrors} clientAborts={serverStats.ClientAborts} serverRx={harness.Server.GetFecReceiveDiagnostics()} serverFlows=[{string.Join(" | ", harness.Server.GetFecFlowDiagnosticSnapshots())}] clientFlows=[{string.Join(" | ", session.GetFecFlowDiagnosticSnapshots())}]";
            Assert.Fail("Two-flow echo stalled after both writes completed: " + diagnostic);
            throw;
        }
        Assert.True(firstPayload.AsSpan().SequenceEqual(echoed[0]));
        Assert.True(secondPayload.AsSpan().SequenceEqual(echoed[1]));
        await first.CompleteWritesAsync(ct);
        await second.CompleteWritesAsync(ct);
        Assert.Equal(0, await first.ReadAsync(new byte[1], ct));
        Assert.Equal(0, await second.ReadAsync(new byte[1], ct));
        await first.DisposeAsync();
        await second.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == 2, TimeSpan.FromSeconds(10)));
        Assert.Equal(0, harness.Server.Statistics.ExitIoErrors);
        Assert.Equal(0, harness.Server.Statistics.ClientAborts);
        await session.CloseAsync();
    }
    [ThinQuicFact]
    public async Task Fec_flow_supports_empty_half_close_in_both_directions()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: false);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = FecOptions() }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: FecOptions()));
        await session.StartAsync(ct);
        IEntryTcpFlow flow = await session.OpenTcpExitAsync(Request(), ct);
        await exit!.ReadStarted.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        await flow.CompleteWritesAsync(ct);
        await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        exit.CompleteTargetWrites();
        byte[] eof = new byte[1];
        using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readCts.CancelAfter(TimeSpan.FromSeconds(10));
        Assert.Equal(0, await flow.ReadAsync(eof, readCts.Token));
        await flow.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => harness.Server.Statistics.CompletedFlows == 1, TimeSpan.FromSeconds(10)));
        Assert.Equal(0, harness.Server.Statistics.ExitIoErrors);
    }

    [ThinQuicFact]
    public async Task Fec_enabled_server_still_accepts_unchanged_plain_v1_sessions()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: true);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = FecOptions() }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        IEntryTcpFlow flow = await session.OpenTcpExitAsync(Request(), ct);
        Assert.IsType<QuicStreamTcpFlow>(flow);
        byte[] payload = ThinQuicTestData.Payload(64 * 1024 + 5);
        await flow.WriteAsync(payload, ct);
        byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ct);
        Assert.True(payload.AsSpan().SequenceEqual(echoed));
        await flow.CompleteWritesAsync(ct);
        await exit!.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
        await flow.DisposeAsync();
        await session.CloseAsync();
    }

    [ThinQuicFact]
    public async Task Fec_client_requires_explicit_plain_fallback_when_peer_refuses_fec_alpn()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: true);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec(), connector: connector, cancellationToken: ct);

        QuicFecOptions strict = FecOptions();
        await using (QuicStreamExitSession rejected = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: strict)))
        {
            await rejected.StartAsync(ct);
            Assert.Equal(ClientRuntimeState.Unavailable, rejected.State);
        }

        MsQuicException alpnFailure = await Assert.ThrowsAsync<MsQuicException>(async () =>
            await RawThinClient.ConnectAsync(harness.EndPoint, ThinServerHarness.Hostname, harness.Certificates.Root,
                QuicFecProtocol.AlpnText, ct, enableDatagrams: true));
        Assert.Equal(MsQuicError.HandshakeFailure, alpnFailure.Error);
        Assert.Equal(QuicStreamProtocol.NoApplicationProtocolTransportErrorCode, alpnFailure.TransportErrorCode);

        QuicFecOptions fallback = FecOptions();
        fallback.AllowPlainFallback = true;
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: fallback));
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        IEntryTcpFlow flow = await session.OpenTcpExitAsync(Request(), ct);
        Assert.IsType<QuicStreamTcpFlow>(flow);
        byte[] payload = ThinQuicTestData.Payload(20_000);
        await flow.WriteAsync(payload, ct);
        byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ct);
        Assert.True(payload.AsSpan().SequenceEqual(echoed));
        await flow.CompleteWritesAsync(ct);
        await exit!.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
        await flow.DisposeAsync();
        Assert.Equal(1, harness.Server.Statistics.AcceptedFlows);
    }

    [ThinQuicFact]
    public async Task Fec_admission_rejects_wrong_bearer_and_incompatible_capabilities()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = FecOptions() }, cancellationToken: ct);

        await using (RawThinClient wrongToken = await harness.ConnectRawAsync(
            alpn: QuicFecProtocol.AlpnText, enableDatagrams: true, cancellationToken: ct))
        {
            Assert.Equal(QuicFecProtocol.AlpnText, wrongToken.NegotiatedAlpn);
            MsQuicStream admission = await wrongToken.OpenBidiAsync(ct);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, ThinQuicTestData.SyntheticToken(77), ct);
            byte[] hello = new byte[6];
            Assert.True(FecOptions().ToCapabilities().TryEncode(hello, out _));
            await admission.WriteAsync(hello, completeWrites: true, ct);
            Assert.Equal(MsQuicHostProtocol.Rejected, Assert.Single(await RawIo.ReadExactlyAsync(admission, 1, ct)));
            MsQuicException closed = await wrongToken.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.AuthenticationRejectedCloseCode, closed.ApplicationErrorCode);
        }

        // Authentication must happen before any FEC hello is read: a bare admission preamble
        // with a wrong bearer is still rejected as authentication, not as a hello mismatch.
        await using (RawThinClient wrongBearerNoHello = await harness.ConnectRawAsync(
            alpn: QuicFecProtocol.AlpnText, enableDatagrams: true, cancellationToken: ct))
        {
            MsQuicStream admission = await wrongBearerNoHello.OpenBidiAsync(ct);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, ThinQuicTestData.SyntheticToken(78), ct);
            admission.CompleteWrites();
            Assert.Equal(MsQuicHostProtocol.Rejected, Assert.Single(await RawIo.ReadExactlyAsync(admission, 1, ct)));
            MsQuicException closed = await wrongBearerNoHello.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.AuthenticationRejectedCloseCode, closed.ApplicationErrorCode);
        }

        await using (RawThinClient incompatible = await harness.ConnectRawAsync(
            alpn: QuicFecProtocol.AlpnText, enableDatagrams: true, cancellationToken: ct))
        {
            MsQuicStream admission = await incompatible.OpenBidiAsync(ct);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, harness.Token, ct);
            byte[] hello = new byte[6];
            Assert.True(new FecCapabilities(QuicFecProtocol.Version, FecCapabilityFlags.UdpFec, 64, 96, 1400).TryEncode(hello, out _));
            await admission.WriteAsync(hello, completeWrites: true, ct);
            Assert.Equal(QuicFecProtocol.AdmissionCapabilityMismatch, Assert.Single(await RawIo.ReadExactlyAsync(admission, 1, ct)));
            MsQuicException closed = await incompatible.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
        }

        // A pre-FeedbackV2 peer used the same ALPN/version without the flag. It must be
        // rejected at admission rather than receive SYNC/REPORT_V2 frames it cannot decode.
        await using (RawThinClient legacy = await harness.ConnectRawAsync(
            alpn: QuicFecProtocol.AlpnText, enableDatagrams: true, cancellationToken: ct))
        {
            MsQuicStream admission = await legacy.OpenBidiAsync(ct);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, harness.Token, ct);
            byte[] hello = new byte[6];
            Assert.True(new FecCapabilities(QuicFecProtocol.Version, FecCapabilityFlags.TcpFec, 64, 96, 1400).TryEncode(hello, out _));
            await admission.WriteAsync(hello, completeWrites: true, ct);
            Assert.Equal(QuicFecProtocol.AdmissionCapabilityMismatch, Assert.Single(await RawIo.ReadExactlyAsync(admission, 1, ct)));
            MsQuicException closed = await legacy.WaitClosedAsync(ct);
            Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
        }
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
    }

    [ThinQuicFact]
    public async Task Fec_profile_fails_closed_for_udp_associations_without_authorizer_calls()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = FecOptions() }, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: FecOptions()));
        await session.StartAsync(ct);
        EntryFlowDispatchException failure = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await session.OpenUdpExitAsync(new UdpExitRequest(DestinationAddress, 5353), ct));
        Assert.Equal(EntryFlowFailure.Unavailable, failure.Failure);
        Assert.Equal(0, harness.UdpAuthorizer.Calls);
    }

    [ThinQuicFact]
    public async Task Fec_options_reject_udp_fec_and_missing_datagram_opt_in()
    {
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { Fec = new QuicFecOptions { Enabled = true } }.Validate());
        Assert.Throws<NotSupportedException>(() => new QuicStreamClientOptions
        {
            EnableDatagrams = true,
            Fec = new QuicFecOptions { Enabled = true, UdpFec = true },
        }.Validate());
        Assert.Throws<NotSupportedException>(() => new QuicStreamClientOptions
        {
            EnableDatagrams = true,
            Fec = new QuicFecOptions { Enabled = true, TcpFec = false, UdpFec = true },
        }.Validate());
        var disabled = new QuicStreamClientOptions();
        disabled.Validate();
        Assert.False(disabled.Fec.Enabled);
        await Task.CompletedTask;
    }

    [ThinQuicFact]
    public async Task Fec_recovers_bulk_echo_under_real_directional_packet_loss()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        QuicFecOptions fec = FecOptions(maxBlockK: 16, maxSymbolBytes: 1200);
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: true);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = fec }, connector: connector, cancellationToken: ct);
        await using var proxy = new LossyUdpProxy(harness.Server.LocalEndPoint);
        var endpoint = new Uri("https://127.0.0.1:" + proxy.FrontEndPoint.Port + "/", UriKind.Absolute);
        QuicStreamClientOptions options = harness.ClientOptions(fec: FecOptions(maxBlockK: 16, maxSymbolBytes: 1200));
        await using var session = new QuicStreamExitSession(
            ThinQuicTestData.NodeA, endpoint, ThinServerHarness.Hostname,
            Ts1Credential.FromToken(ThinQuicTestData.NodeA, harness.Token), options);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);

        // Drop every 17th client->server UDP packet (~6%) only after the handshake/admission completed.
        proxy.SetDropEveryNth(17);
        IEntryTcpFlow raw = await session.OpenTcpExitAsync(Request(), ct);
        QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
        byte[] payload = ThinQuicTestData.Payload(400_000 + 91);
        using var ioCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        ioCts.CancelAfter(TimeSpan.FromSeconds(30));
        await WriteChunkedAsync(flow, payload, ioCts.Token);
        byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ioCts.Token);
        Assert.True(payload.AsSpan().SequenceEqual(echoed), "The FEC payload differs after lossy recovery.");
        await exit!.Written.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.True(proxy.Dropped > 0, "The loss proxy did not drop any client->server packets.");
        Assert.True(flow.Flow.RepairSymbolsSent > 0 || flow.Flow.DirectRetransmits > 0,
            "No FEC repair or direct retransmission occurred under loss.");
        Assert.True(flow.Flow.DataSymbolsSent > 0 && flow.Flow.DataSymbolsReceived > 0);
        Assert.True(flow.Flow.BlocksCompleted > 0);

        await flow.CompleteWritesAsync(ioCts.Token);
        await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        byte[] eof = new byte[1];
        Assert.Equal(0, await flow.ReadAsync(eof, ioCts.Token));
        await flow.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.CompletedFlows == 1 && harness.Server.Statistics.ActiveFlows == 0,
            TimeSpan.FromSeconds(15)), "The FEC flow did not complete after loss recovery.");
        QuicStreamServerStatistics stats = harness.Server.Statistics;
        Assert.Equal(0, stats.ExitIoErrors);
        Assert.Equal(0, stats.ClientAborts);
    }

    [ThinQuicFact]
    public async Task Fec_raw_malformed_datagrams_are_dropped_without_killing_the_flow_pump()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        ScriptedExitConnection? exit = null;
        var connector = new TestConnector();
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: false);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = FecOptions() }, connector: connector, cancellationToken: ct);
        await using RawFecFlow raw = await OpenRawFecFlowAsync(harness, FecOptions(), ct);
        await exit!.ReadStarted.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        uint flowId = checked((uint)raw.Flow.Id);

        await raw.Client.Connection.SendDatagramAsync(new byte[] { 0x01, 0x01, 0x02 }, ct);
        var oversizedK = new FecDatagramHeader(
            QuicFecProtocol.Version, FecDatagramType.Data, FecDatagramMode.Tcp, 64,
            flowId, 0, 0, 64, 64, 0);
        byte[] oversized = new byte[oversizedK.TotalLength];
        FecDatagramCodec.Encode(oversizedK, new byte[64], oversized);
        await raw.Client.Connection.SendDatagramAsync(oversized, ct);
        var wrongMode = new FecDatagramHeader(
            QuicFecProtocol.Version, FecDatagramType.Data, FecDatagramMode.Udp, 1,
            flowId, 0, 0, 3, 3, 0);
        byte[] wrongModeDatagram = new byte[wrongMode.TotalLength];
        FecDatagramCodec.Encode(wrongMode, new byte[] { 0, 1, 9 }, wrongModeDatagram);
        await raw.Client.Connection.SendDatagramAsync(wrongModeDatagram, ct);
        var unknownFlow = new FecDatagramHeader(
            QuicFecProtocol.Version, FecDatagramType.Data, FecDatagramMode.Tcp, 1,
            flowId + 16, 0, 0, 3, 3, 0);
        byte[] unknownFlowDatagram = new byte[unknownFlow.TotalLength];
        FecDatagramCodec.Encode(unknownFlow, new byte[] { 8, 8, 8 }, unknownFlowDatagram);
        await raw.Client.Connection.SendDatagramAsync(unknownFlowDatagram, ct);

        byte[] body = "abc"u8.ToArray();
        var dataHeader = new FecDatagramHeader(
            QuicFecProtocol.Version, FecDatagramType.Data, FecDatagramMode.Tcp, 0,
            flowId, 0, 0, (ushort)body.Length, (ushort)body.Length, 0);
        byte[] dataDatagram = new byte[dataHeader.TotalLength];
        FecDatagramCodec.Encode(dataHeader, body, dataDatagram);
        await raw.Client.Connection.SendDatagramAsync(dataDatagram, ct);
        byte[] control = FecControlFrameCodec.Encode(new FecBlockFrame(0, 1, 0))
            .Concat(FecControlFrameCodec.Encode(new FecFinFrame(0, 0, (ushort)body.Length))).ToArray();
        await raw.Flow.WriteAsync(control, completeWrites: true, ct);

        await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal(body, exit.ReceivedBytes);
        exit.CompleteTargetWrites();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.CompletedFlows == 1 && harness.Server.Statistics.ActiveFlows == 0,
            TimeSpan.FromSeconds(10)), "The FEC flow did not complete after malformed datagrams were dropped.");
        Assert.Equal(0, harness.Server.Statistics.ExitIoErrors);
    }

    [ThinQuicFact]
    public async Task Fec_two_flows_charge_unread_chunks_to_the_shared_connection_ledger()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        const int flowWindow = 1024 * 1024;
        const int connectionWindow = 3 * 1024 * 1024;
        static QuicFecOptions LimitedOptions()
        {
            QuicFecOptions options = FecOptions();
            options.FlowWindowBytes = flowWindow;
            options.ConnectionWindowBytes = connectionWindow;
            return options;
        }
        var exits = new ConcurrentQueue<ScriptedExitConnection>();
        var unblockExitWrites = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var connector = new TestConnector();
        connector.Handler = (_, _) =>
        {
            var exit = new ScriptedExitConnection(echo: false)
            {
                OnWrite = (_, token) => new ValueTask(unblockExitWrites.Task.WaitAsync(token)),
            };
            exits.Enqueue(exit);
            return ValueTask.FromResult<ITcpExitConnection>(exit);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = LimitedOptions() }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(
            harness.Token, options: harness.ClientOptions(fec: LimitedOptions()));
        await session.StartAsync(ct);
        IEntryTcpFlow first = await session.OpenTcpExitAsync(Request(), ct);
        IEntryTcpFlow second = await session.OpenTcpExitAsync(Request(), ct);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(() => exits.Count == 2, TimeSpan.FromSeconds(10)));
        ScriptedExitConnection[] exitArray = exits.ToArray();
        byte[] firstPayload = ThinQuicTestData.Payload(900 * 1024 + 17);
        byte[] secondPayload = ThinQuicTestData.Payload(900 * 1024 + 53);
        try
        {
            Task writes = Task.WhenAll(WriteChunkedAsync(first, firstPayload, ct), WriteChunkedAsync(second, secondPayload, ct));
            await writes.WaitAsync(TimeSpan.FromSeconds(15), ct);
            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () =>
                {
                    QuicStreamSessionServer.FecReceiveDiagnostics current = harness.Server.GetFecReceiveDiagnostics();
                    return current.FlowsWithQueuedBytes >= 2 && current.QueuedReservedBytes >= 1_700_000;
                },
                TimeSpan.FromSeconds(15)), "The two flows did not queue unread application chunks as expected.");

            QuicStreamSessionServer.FecReceiveDiagnostics snapshot = default;
            bool settled = false;
            for (int attempt = 0; attempt < 40; attempt++)
            {
                QuicStreamSessionServer.FecReceiveDiagnostics current = harness.Server.GetFecReceiveDiagnostics();
                Assert.True(current.CreditUsed <= connectionWindow, "Shared receive credit exceeded the connection window.");
                await Task.Delay(50, ct);
                QuicStreamSessionServer.FecReceiveDiagnostics next = harness.Server.GetFecReceiveDiagnostics();
                if (next == current)
                {
                    snapshot = next;
                    settled = true;
                    break;
                }
            }
            Assert.True(settled, "The receive-memory diagnostics did not settle while exit writes were blocked.");
            Assert.Equal(2, snapshot.FlowCount);
            Assert.Equal(2, snapshot.FlowsWithQueuedBytes);
            Assert.True(snapshot.QueuedReservedBytes >= 1_700_000, "Unread chunk reservations were not reported.");
            Assert.Equal(snapshot.BlockRetainedBytes + snapshot.QueuedReservedBytes, snapshot.CreditUsed);
            Assert.True(snapshot.CreditUsed <= connectionWindow, "Shared receive credit exceeded the connection window.");
        }
        finally
        {
            unblockExitWrites.TrySetResult();
        }

        await first.CompleteWritesAsync(ct);
        await second.CompleteWritesAsync(ct);
        foreach (ScriptedExitConnection exit in exitArray)
            await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(15), ct);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => exitArray.Any(exit => exit.ReceivedBytes.AsSpan().SequenceEqual(firstPayload))
                && exitArray.Any(exit => exit.ReceivedBytes.AsSpan().SequenceEqual(secondPayload)),
            TimeSpan.FromSeconds(15)), "The target exits did not receive both payloads intact after unblocking reads.");
        foreach (ScriptedExitConnection exit in exitArray) exit.CompleteTargetWrites();
        using var eofCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        eofCts.CancelAfter(TimeSpan.FromSeconds(15));
        Assert.Equal(0, await first.ReadAsync(new byte[1], eofCts.Token));
        Assert.Equal(0, await second.ReadAsync(new byte[1], eofCts.Token));
        await first.DisposeAsync();
        await second.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveFlows == 0 && harness.Server.Statistics.CompletedFlows == 2,
            TimeSpan.FromSeconds(15)), "The two FEC flows did not complete.");
        await session.CloseAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () =>
            {
                QuicStreamSessionServer.FecReceiveDiagnostics final = harness.Server.GetFecReceiveDiagnostics();
                return final.CreditUsed == 0 && final.BlockRetainedBytes == 0 && final.QueuedReservedBytes == 0 && final.FlowCount == 0;
            },
            TimeSpan.FromSeconds(15)), "Receive credit was not returned after flow completion.");
    }

    [ThinQuicFact]
    public async Task Fec_disposing_flow_races_datagrams_and_returns_credit_for_sibling_flow()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        static QuicFecOptions SharedOptions()
        {
            QuicFecOptions options = FecOptions();
            options.FlowWindowBytes = 1024 * 1024;
            options.ConnectionWindowBytes = 2 * 1024 * 1024;
            return options;
        }
        var connector = new TestConnector();
        connector.Handler = (_, _) => ValueTask.FromResult<ITcpExitConnection>(new ScriptedExitConnection(echo: true));
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = SharedOptions() }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(
            harness.Token, options: harness.ClientOptions(fec: SharedOptions()));
        await session.StartAsync(ct);

        IEntryTcpFlow rawA = await session.OpenTcpExitAsync(Request(), ct);
        QuicFecTcpFlow flowA = Assert.IsType<QuicFecTcpFlow>(rawA);
        IEntryTcpFlow sibling = await session.OpenTcpExitAsync(Request(), ct);
        uint flowId = flowA.FlowId;
        byte[] payload = new byte[1200];
        new Random(0x51B1).NextBytes(payload);
        static byte[] MakeData(uint flowId, uint blockId, byte[] payload)
        {
            var header = new FecDatagramHeader(
                QuicFecProtocol.Version, FecDatagramType.Data, FecDatagramMode.Tcp, 1,
                flowId, blockId, 0, (ushort)payload.Length, (ushort)payload.Length, 0);
            byte[] datagram = new byte[header.TotalLength];
            FecDatagramCodec.Encode(header, payload, datagram);
            return datagram;
        }
        for (uint blockId = 0; blockId < 400; blockId++)
            flowA.Flow.OnDatagram(MakeData(flowId, blockId, payload), Environment.TickCount64);
        Assert.True(session.FecReceiveCreditUsed > 200_000, "Direct datagrams did not reserve shared receive credit.");
        Assert.True(session.FecReceiveCreditUsed <= 2 * 1024 * 1024);

        byte[][] racedDatagrams = Enumerable.Range(400, 48)
            .Select(blockId => MakeData(flowId, (uint)blockId, payload))
            .ToArray();
        using var barrier = new Barrier(2);
        Task<int> injector = Task.Run(() =>
        {
            barrier.SignalAndWait();
            int errors = 0;
            foreach (byte[] datagram in racedDatagrams)
            {
                try { flowA.Flow.OnDatagram(datagram, Environment.TickCount64); }
                catch (Exception) { errors++; }
            }
            return errors;
        });
        Task disposer = Task.Run(async () =>
        {
            barrier.SignalAndWait();
            try { await flowA.DisposeAsync(); }
            catch (Exception) { }
        });
        await Task.WhenAll(injector, disposer);

        Assert.Equal(0, await injector);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => session.FecReceiveCreditUsed == 0, TimeSpan.FromSeconds(10)),
            "Disposing the raced flow did not return all of its shared receive credit.");

        byte[] siblingPayload = ThinQuicTestData.Payload(100_000 + 37);
        await WriteChunkedAsync(sibling, siblingPayload, ct);
        byte[] echoed = await ReadExactlyFlowAsync(sibling, siblingPayload.Length, ct);
        Assert.True(siblingPayload.AsSpan().SequenceEqual(echoed), "The sibling FEC flow failed after the raced flow was disposed.");
        await sibling.CompleteWritesAsync(ct);
        using var eofCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        eofCts.CancelAfter(TimeSpan.FromSeconds(15));
        Assert.Equal(0, await sibling.ReadAsync(new byte[1], eofCts.Token));
        await sibling.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => session.FecReceiveCreditUsed == 0, TimeSpan.FromSeconds(10)),
            "The sibling flow did not release its shared receive credit after disposal.");
        await session.CloseAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveFlows == 0, TimeSpan.FromSeconds(15)),
            "Server FEC flows remained active after disposal.");
        QuicStreamSessionServer.FecReceiveDiagnostics final = harness.Server.GetFecReceiveDiagnostics();
        Assert.Equal(0, final.CreditUsed);
        Assert.Equal(0, final.BlockRetainedBytes);
        Assert.Equal(0, final.QueuedReservedBytes);
    }

    private sealed class RawFecFlow(RawThinClient client, MsQuicStream admission, MsQuicStream flow) : IAsyncDisposable
    {
        internal RawThinClient Client { get; } = client;
        internal MsQuicStream Admission { get; } = admission;
        internal MsQuicStream Flow { get; } = flow;

        public async ValueTask DisposeAsync()
        {
            try { await Flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { await Admission.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            await Client.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static async Task<RawFecFlow> OpenRawFecFlowAsync(ThinServerHarness harness, QuicFecOptions fec, CancellationToken ct)
    {
        RawThinClient client = await harness.ConnectRawAsync(
            alpn: QuicFecProtocol.AlpnText, enableDatagrams: true, cancellationToken: ct);
        MsQuicStream admission = await client.OpenBidiAsync(ct);
        await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, harness.Token, ct);
        byte[] hello = new byte[6];
        Assert.True(fec.ToCapabilities().TryEncode(hello, out _));
        await admission.WriteAsync(hello, completeWrites: true, ct);
        Assert.Equal(MsQuicHostProtocol.Accepted, Assert.Single(await RawIo.ReadExactlyAsync(admission, 1, ct)));
        Assert.Equal(6, (await RawIo.ReadExactlyAsync(admission, 6, ct)).Length);
        MsQuicStream flow = await client.OpenBidiAsync(ct);
        await flow.WriteAsync(TcpExitProtocol.EncodeRequest(Request()), ct);
        Assert.Equal(new byte[] { 1, 0 }, await RawIo.ReadExactlyAsync(flow, 2, ct));
        return new RawFecFlow(client, admission, flow);
    }

    [ThinQuicFact]
    public async Task Fec_peer_abort_and_malformed_control_frames_fail_flows_as_io_errors()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        foreach (bool sendAbort in new[] { true, false })
        {
            ScriptedExitConnection? exit = null;
            var connector = new TestConnector();
            connector.Handler = (_, _) =>
            {
                exit = new ScriptedExitConnection(echo: false);
                return ValueTask.FromResult<ITcpExitConnection>(exit!);
            };
            await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
                new ThinServerSpec { Fec = FecOptions() }, connector: connector, cancellationToken: ct);
            await using RawFecFlow raw = await OpenRawFecFlowAsync(harness, FecOptions(), ct);
            await exit!.ReadStarted.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

            byte[] frame = sendAbort
                ? FecControlFrameCodec.Encode(new FecAbortFrame(0x7777))
                : new byte[] { 0x00, 0x03, 0x03, 0x00, 0x00 };
            await raw.Flow.WriteAsync(frame, cancellationToken: ct);

            Assert.True(await ThinQuicTestData.WaitUntilAsync(
                () => harness.Server.Statistics.ExitIoErrors == 1 && harness.Server.Statistics.ActiveFlows == 0,
                TimeSpan.FromSeconds(15)), "The failed FEC flow did not surface as an exit I/O error.");
            Assert.Equal(0, harness.Server.Statistics.ExitIoErrors - 1);
            Assert.False(exit!.ClientFinSeen, "A peer failure must not be converted into a clean client FIN.");
            Assert.True(exit.Disposed.Task.IsCompleted);
        }
    }

    [ThinQuicFact]
    public async Task Fec_raw_peer_without_datagram_transport_is_closed_before_admission()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = FecOptions() }, cancellationToken: ct);
        await using RawThinClient client = await RawThinClient.ConnectAsync(
            harness.EndPoint, ThinServerHarness.Hostname, harness.Certificates.Root,
            QuicFecProtocol.AlpnText, ct, enableDatagrams: false);
        MsQuicException closed = await client.WaitClosedAsync(ct);
        Assert.Equal(QuicStreamProtocol.ProtocolViolationCloseCode, closed.ApplicationErrorCode);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.DeniedConnections >= 1, TimeSpan.FromSeconds(10)));
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
        Assert.Equal(0, harness.Server.Statistics.AcceptedFlows);
    }

    [ThinQuicFact]
    public async Task Fec_cancelled_complete_writes_does_not_suppress_the_fin_on_retry()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        ScriptedExitConnection? exit = null;
        var connector = new TestConnector();
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: false);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = FecOptions() }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: FecOptions()));
        await session.StartAsync(ct);
        IEntryTcpFlow flow = await session.OpenTcpExitAsync(Request(), ct);
        await exit!.ReadStarted.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        using (var cancelled = new CancellationTokenSource())
        {
            cancelled.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await flow.CompleteWritesAsync(cancelled.Token));
        }
        Assert.False(exit.ClientFinSeen);
        await flow.CompleteWritesAsync(ct);
        await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.True(((QuicFecTcpFlow)flow).Flow.IsSendingCompleted);
        await flow.DisposeAsync();
        await session.CloseAsync();
    }

    [ThinQuicFact]
    public async Task Fec_slow_consumer_applies_backpressure_without_receive_overflow_or_loss()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        static QuicFecOptions WindowOptions()
        {
            QuicFecOptions options = FecOptions();
            options.FlowWindowBytes = 1024 * 1024;
            options.ConnectionWindowBytes = 1024 * 1024;
            return options;
        }
        ScriptedExitConnection? exit = null;
        var connector = new TestConnector();
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: false);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = WindowOptions() }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(fec: WindowOptions()));
        await session.StartAsync(ct);
        IEntryTcpFlow flow = await session.OpenTcpExitAsync(Request(), ct);
        await exit!.ReadStarted.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        byte[] payload = ThinQuicTestData.Payload(3 * 1024 * 1024 + 17);
        exit.EnqueueData(payload);
        exit.CompleteTargetWrites();
        await Task.Delay(300, ct);
        using var ioCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        ioCts.CancelAfter(TimeSpan.FromSeconds(30));
        byte[] received = await ReadExactlyFlowAsync(flow, payload.Length, ioCts.Token);
        Assert.True(payload.AsSpan().SequenceEqual(received), "The slow-consumer FEC payload differs from the sent bytes.");
        Assert.Equal(0, await flow.ReadAsync(new byte[1], ioCts.Token));
        await flow.CompleteWritesAsync(ioCts.Token);
        await exit.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        await flow.DisposeAsync();
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.CompletedFlows == 1 && harness.Server.Statistics.ActiveFlows == 0,
            TimeSpan.FromSeconds(15)));
        Assert.Equal(0, harness.Server.Statistics.ExitIoErrors);
        Assert.Equal(0, harness.Server.Statistics.ClientAborts);
    }

    [ThinQuicFact]
    public async Task Fec_negotiates_asymmetric_capabilities_to_the_smaller_peer_limits()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        var connector = new TestConnector();
        ScriptedExitConnection? exit = null;
        connector.Handler = (_, _) =>
        {
            exit = new ScriptedExitConnection(echo: true);
            return ValueTask.FromResult<ITcpExitConnection>(exit!);
        };
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec { Fec = FecOptions(maxBlockK: 8, maxSymbolBytes: 1200) }, connector: connector, cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token,
            options: harness.ClientOptions(fec: FecOptions(maxBlockK: 32, maxSymbolBytes: 1400)));
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        IEntryTcpFlow raw = await session.OpenTcpExitAsync(Request(), ct);
        QuicFecTcpFlow flow = Assert.IsType<QuicFecTcpFlow>(raw);
        byte[] payload = ThinQuicTestData.Payload(150_000 + 9);
        await WriteChunkedAsync(flow, payload, ct);
        byte[] echoed = await ReadExactlyFlowAsync(flow, payload.Length, ct);
        Assert.True(payload.AsSpan().SequenceEqual(echoed));
        Assert.InRange(flow.Flow.SymbolBytes, 64, 1200);
        Assert.True(flow.Flow.DirectRetransmits == 0,
            $"A clean loopback flow must not blind-retransmit before settled feedback (direct={flow.Flow.DirectRetransmits}, directRounds={flow.Flow.DirectRetransmitRounds}, data={flow.Flow.DataSymbolsSent}, repair={flow.Flow.RepairSymbolsSent}, srt={flow.Flow.SrtMs}).");
        await flow.CompleteWritesAsync(ct);
        await exit!.ClientFin.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
        await flow.DisposeAsync();
        await session.CloseAsync();
    }
}

/// <summary>Loopback UDP relay that drops every Nth client->server packet after arming.</summary>
internal sealed class LossyUdpProxy : IAsyncDisposable
{
    private readonly Socket _front;
    private readonly Socket _back;
    private readonly IPEndPoint _server;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _toServer;
    private readonly Task _toClient;
    private EndPoint? _client;
    private int _dropEveryNth;
    private long _clientPackets;
    private int _dropped;

    internal LossyUdpProxy(IPEndPoint server)
    {
        _server = server;
        _front = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _back = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _front.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        _back.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        FrontEndPoint = (IPEndPoint)_front.LocalEndPoint!;
        _toServer = Task.Run(ClientToServerAsync);
        _toClient = Task.Run(ServerToClientAsync);
    }

    internal IPEndPoint FrontEndPoint { get; }
    internal int Dropped => Volatile.Read(ref _dropped);
    internal void SetDropEveryNth(int n) => Volatile.Write(ref _dropEveryNth, n);

    private async Task ClientToServerAsync()
    {
        byte[] buffer = new byte[65_535];
        EndPoint any = new IPEndPoint(IPAddress.Any, 0);
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                SocketReceiveFromResult received = await _front.ReceiveFromAsync(buffer, SocketFlags.None, any, _cts.Token);
                _client = received.RemoteEndPoint;
                int n = Volatile.Read(ref _dropEveryNth);
                if (n > 0 && Interlocked.Increment(ref _clientPackets) % n == 0)
                {
                    Interlocked.Increment(ref _dropped);
                    continue;
                }
                await _back.SendToAsync(buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None, _server, _cts.Token);
            }
        }
        catch (Exception)
        {
        }
    }

    private async Task ServerToClientAsync()
    {
        byte[] buffer = new byte[65_535];
        EndPoint any = new IPEndPoint(IPAddress.Any, 0);
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                SocketReceiveFromResult received = await _back.ReceiveFromAsync(buffer, SocketFlags.None, any, _cts.Token);
                while (_client is null && !_cts.IsCancellationRequested) await Task.Delay(1, _cts.Token);
                EndPoint? client = _client;
                if (client is null) continue;
                await _front.SendToAsync(buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None, client, _cts.Token);
            }
        }
        catch (Exception)
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _front.Dispose();
        _back.Dispose();
        try { await Task.WhenAll(_toServer, _toClient).WaitAsync(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        _cts.Dispose();
    }
}
