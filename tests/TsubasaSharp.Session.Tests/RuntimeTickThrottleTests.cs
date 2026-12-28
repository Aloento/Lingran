using TsubasaSharp.TS1;
using Xunit;

namespace TsubasaSharp.Session.Tests;

public sealed class RuntimeTickThrottleTests
{
    [Fact]
    public async Task Positive_interval_defers_redundant_ticks_but_explicit_pulse_ticks_immediately()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        Ts1SessionRuntimeOptions options = SessionTestOps.FastNoProgressOptions(30_000) with
        {
            TickIntervalMs = 60_000,
        };
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), options, quic);
        await runtime.StartAsync();

        Ts1Session client = runtime.CurrentSession!;
        Assert.Equal(0, client.TickCount);

        // The first drive runs the initial tick. Further actions inside the same interval reuse it.
        await runtime.OpenReliableBytesAsync();
        Assert.Equal(1, client.TickCount);

        await client.OpenReliableBytesAsync();
        Assert.Equal(1, client.TickCount);

        clock.Advance(59_999);
        await client.OpenReliableBytesAsync();
        Assert.Equal(1, client.TickCount);

        // The clock reached the full interval: the next drive is allowed to tick again.
        clock.Advance(1);
        await client.OpenReliableBytesAsync();
        Assert.Equal(2, client.TickCount);

        await client.OpenReliableBytesAsync();
        Assert.Equal(2, client.TickCount);

        // Explicit pulses always run timers immediately, even when the interval has not elapsed.
        await client.PulseAsync();
        Assert.Equal(3, client.TickCount);
        await runtime.PulseAsync();
        Assert.Equal(4, client.TickCount);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
    }

    [Fact]
    public async Task Background_interval_still_ticks_an_idle_session_without_operations()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        Ts1SessionRuntimeOptions options = SessionTestOps.FastNoProgressOptions(30_000) with
        {
            TickIntervalMs = 25,
        };
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), options, quic);
        await runtime.StartAsync();
        Ts1Session client = runtime.CurrentSession!;

        await SessionTestOps.WaitForAsync(() => client.TickCount >= 2, 5_000);

        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.False(client.IsClosed);
    }

    [Fact]
    public async Task Zero_interval_retains_tick_on_every_drive()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic);
        await runtime.StartAsync();
        Ts1Session client = runtime.CurrentSession!;
        Assert.Equal(0, client.TickCount);

        await client.PulseAsync();
        Assert.Equal(1, client.TickCount);
        await client.PulseAsync();
        Assert.Equal(2, client.TickCount);
        await runtime.OpenReliableBytesAsync();
        Assert.Equal(3, client.TickCount);
        await runtime.PulseAsync();
        Assert.Equal(4, client.TickCount);
    }
}
