using System.Net;
using Lingran.Exit;
using Lingran.TunnelCore;

namespace Lingran.TunnelCore.Tests;

public sealed class AdaptiveEffectiveWindowTests
{
    private static byte[] OpenPayload() => TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, 8080));

    private static async Task HoldRelayAsync(TunnelFlow flow, CancellationToken cancellationToken)
    {
        try { await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        catch (IOException) { }
    }

    private static ValueTask<TunnelServerOpenOutcome> OpenHeldAsync(TunnelFlow flow, uint flowId, TcpExitRequest request)
        => ValueTask.FromResult(new TunnelServerOpenOutcome(TcpExitStatus.Success, HoldRelayAsync));

    private static Dictionary<string, string?> Env(params (string Key, string Value)[] pairs)
    {
        var env = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var (key, value) in pairs) env[key] = value;
        return env;
    }

    [Fact]
    public void Tuning_parses_default_fixed_adaptive_and_precedence()
    {
        var env = Env();
        Assert.Equal(TunnelEffectiveWindowMode.Off, TunnelEffectiveWindowTuning.FromEnvironment(k => env.GetValueOrDefault(k)).Mode);

        env[TunnelEffectiveWindowTuning.AdaptiveVariable] = "1";
        env[TunnelEffectiveWindowTuning.FloorVariable] = "2097152";
        env[TunnelEffectiveWindowTuning.StartVariable] = "1048576";
        TunnelEffectiveWindowSettings adaptive = TunnelEffectiveWindowTuning.FromEnvironment(k => env.GetValueOrDefault(k));
        Assert.Equal(TunnelEffectiveWindowMode.Adaptive, adaptive.Mode);
        Assert.Equal(2097152, adaptive.FloorBytes);
        Assert.Equal(1048576, adaptive.StartBytes);

        env[TunnelEffectiveWindowTuning.FixedVariable] = "8388608";
        TunnelEffectiveWindowSettings fixedWindow = TunnelEffectiveWindowTuning.FromEnvironment(k => env.GetValueOrDefault(k));
        Assert.Equal(TunnelEffectiveWindowMode.Fixed, fixedWindow.Mode);
        Assert.Equal(8388608, fixedWindow.FixedBytes);

        env[TunnelEffectiveWindowTuning.FixedVariable] = "4096";
        env[TunnelEffectiveWindowTuning.AdaptiveVariable] = "0";
        TunnelEffectiveWindowSettings fixedSmall = TunnelEffectiveWindowTuning.FromEnvironment(k => env.GetValueOrDefault(k));
        Assert.Equal(TunnelEffectiveWindowMode.Fixed, fixedSmall.Mode);
        Assert.Equal(4096, fixedSmall.FixedBytes);
        env[TunnelEffectiveWindowTuning.FixedVariable] = "2048";
        env[TunnelEffectiveWindowTuning.AdaptiveVariable] = "1";
        env.Remove(TunnelEffectiveWindowTuning.FloorVariable);
        env.Remove(TunnelEffectiveWindowTuning.StartVariable);
        TunnelEffectiveWindowSettings adaptiveDefault = TunnelEffectiveWindowTuning.FromEnvironment(k => env.GetValueOrDefault(k));
        Assert.Equal(TunnelEffectiveWindowMode.Adaptive, adaptiveDefault.Mode);
        Assert.Equal(TunnelEffectiveWindowTuning.DefaultFloorBytes, adaptiveDefault.FloorBytes);
        Assert.Equal(TunnelEffectiveWindowTuning.DefaultStartBytes, adaptiveDefault.StartBytes);
        env[TunnelEffectiveWindowTuning.FixedVariable] = "16777217";
        env[TunnelEffectiveWindowTuning.AdaptiveVariable] = "0";
        Assert.Equal(TunnelEffectiveWindowMode.Off, TunnelEffectiveWindowTuning.FromEnvironment(k => env.GetValueOrDefault(k)).Mode);
    }

    [Fact]
    public async Task Fixed_effective_window_caps_in_flight_and_unblocks_on_returned_credit()
    {
        var options = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 65536,
            WindowUpdateThresholdBytes = 4096,
            MaxConcurrentFlows = 8,
            EffectiveSendWindow = TunnelEffectiveWindowSettings.Fixed(8192),
        };
        (Stream a, Stream b) = DuplexStream.CreatePair();
        await using var server = new TunnelFlowMuxConnection(b, isClient: false, options, OpenHeldAsync);
        await using var client = new TunnelFlowMuxConnection(a, isClient: true, options);
        server.Start();
        client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TunnelFlow flow = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
        await Task.Delay(100, timeout.Token);
        Assert.Equal(8192, flow.EffectiveSendWindowBytes);

        Task write = flow.WriteAsync(new byte[16384], timeout.Token).AsTask();
        await Task.Delay(150, timeout.Token);
        Assert.False(write.IsCompleted);

        flow.OnWindowUpdate(8192);
        await write.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
        await flow.DisposeAsync();
    }

    [Fact]
    public async Task Adaptive_window_grows_with_returned_credit_rate_and_rtt()
    {
        var options = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 1024 * 1024,
            WindowUpdateThresholdBytes = 4096,
            MaxConcurrentFlows = 8,
            EffectiveSendWindow = TunnelEffectiveWindowSettings.Adaptive(4096, 4096),
        };
        (Stream left, Stream right) = DuplexStream.CreatePair();
        await using var server = new TunnelFlowMuxConnection(right, isClient: false, options, OpenHeldAsync);
        await using var client = new TunnelFlowMuxConnection(left, isClient: true, options);
        server.Start();
        client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TunnelFlow flow = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
        await Task.Delay(100, timeout.Token);
        Assert.Equal(4096, flow.EffectiveSendWindowBytes);

        // First flight establishes a large pre-update SRTT (so the starvation threshold is wide)
        // and exercises the temporary headroom open/withdraw path.
        Task warm = flow.WriteAsync(new byte[8192], timeout.Token).AsTask();
        await Task.Delay(140, timeout.Token);
        flow.OnWindowUpdate(4096);
        await warm.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
        await Task.Delay(100, timeout.Token);
        flow.OnWindowUpdate(4096);
        Assert.True(flow.EffectiveWindowWithdrawCount >= 1);
        Assert.Equal(4096, flow.EffectiveSendWindowBytes);
        int growthBefore = (int)flow.EffectiveWindowGrowthCount;

        // A 70ms credit return is below the starvation threshold but above the 50ms rate window,
        // so the BDP target grows the baseline window without opening recovery headroom.
        Task write = flow.WriteAsync(new byte[8192], timeout.Token).AsTask();
        await Task.Delay(70, timeout.Token);
        flow.OnWindowUpdate(4096);
        await write.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
        Assert.True(flow.EffectiveWindowGrowthCount > growthBefore);
        Assert.True(flow.EffectiveBaseWindowBytes > 4096);
        await flow.DisposeAsync();
    }

    [Fact]
    public async Task Reorder_stall_opens_headroom_and_next_credit_withdraws_it()
    {
        var options = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 1024 * 1024,
            WindowUpdateThresholdBytes = 4096,
            MaxConcurrentFlows = 8,
            EffectiveSendWindow = TunnelEffectiveWindowSettings.Adaptive(4096, 4096),
        };
        (Stream left, Stream right) = DuplexStream.CreatePair();
        var health = new HealthSignalStream(left);
        await using var server = new TunnelFlowMuxConnection(right, isClient: false, options, OpenHeldAsync);
        await using var client = new TunnelFlowMuxConnection(health, isClient: true, options);
        server.Start();
        client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TunnelFlow flow = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
        await Task.Delay(100, timeout.Token);

        Task write = flow.WriteAsync(new byte[8192], timeout.Token).AsTask();
        await Task.Delay(20, timeout.Token);
        health.SetReorderStallCount(1);
        flow.OnWindowUpdate(4096);
        await write.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
        Assert.True(flow.EffectiveWindowRecoveryCount >= 1);
        Assert.Equal(options.FlowReceiveWindowBytes, flow.EffectiveSendWindowBytes);
        Assert.Equal(0, flow.EffectiveWindowWithdrawCount);

        flow.OnWindowUpdate(4096);
        Assert.True(flow.EffectiveWindowWithdrawCount >= 1);
        Assert.True(flow.EffectiveSendWindowBytes < options.FlowReceiveWindowBytes);
        await flow.DisposeAsync();
    }

    [Fact]
    public async Task Timed_out_effective_window_wait_opens_headroom_on_credit_return()
    {
        var options = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 1024 * 1024,
            WindowUpdateThresholdBytes = 4096,
            MaxConcurrentFlows = 8,
            EffectiveSendWindow = TunnelEffectiveWindowSettings.Adaptive(4096, 4096),
        };
        (Stream left, Stream right) = DuplexStream.CreatePair();
        await using var server = new TunnelFlowMuxConnection(right, isClient: false, options, OpenHeldAsync);
        await using var client = new TunnelFlowMuxConnection(left, isClient: true, options);
        server.Start();
        client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TunnelFlow flow = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
        await Task.Delay(100, timeout.Token);

        Task write = flow.WriteAsync(new byte[8192], timeout.Token).AsTask();
        await Task.Delay(180, timeout.Token);
        Assert.False(write.IsCompleted);

        flow.OnWindowUpdate(4096);
        await write.WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
        Assert.True(flow.EffectiveWindowRecoveryCount >= 1);
        Assert.Equal(options.FlowReceiveWindowBytes, flow.EffectiveSendWindowBytes);

        flow.OnWindowUpdate(4096);
        Assert.True(flow.EffectiveWindowWithdrawCount >= 1);
        Assert.True(flow.EffectiveSendWindowBytes < options.FlowReceiveWindowBytes);
        await flow.DisposeAsync();
    }

    private sealed class HealthSignalStream(Stream inner) : Stream, ITunnelCarrierHealth
    {
        private long _reorderStalls;
        public long ReorderStallCount => Interlocked.Read(ref _reorderStalls);
        public void SetReorderStallCount(long value) => Interlocked.Exchange(ref _reorderStalls, value);
        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => inner.CanSeek;
        public override bool CanWrite => inner.CanWrite;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override int Read(Span<byte> buffer) => inner.Read(buffer);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => inner.ReadAsync(buffer, cancellationToken);
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => inner.ReadAsync(buffer, offset, count, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
        public override void SetLength(long value) => inner.SetLength(value);
        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
        public override void Write(ReadOnlySpan<byte> buffer) => inner.Write(buffer);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => inner.WriteAsync(buffer, cancellationToken);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => inner.WriteAsync(buffer, offset, count, cancellationToken);
        protected override void Dispose(bool disposing) { if (disposing) inner.Dispose(); base.Dispose(disposing); }
        public override ValueTask DisposeAsync() => inner.DisposeAsync();
    }
}
