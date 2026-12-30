using System.Net;

namespace TsubasaSharp.L3.Tests;

public sealed class MemoryTunAndClockTests
{
    [Fact]
    public async Task MemoryTun_roundtrips_inbound_and_records_outbound_writes()
    {
        await using var tun = new L3MemoryTun("mem0", 1500, inboundQueueCapacity: 2);
        Assert.Equal("mem0", tun.Name);
        Assert.Equal(1500, tun.Mtu);
        byte[] packet = TestPackets.Ipv4();
        Assert.True(tun.EnqueueInbound(packet));
        byte[] buffer = new byte[1500];
        int read = await tun.ReadPacketAsync(buffer);
        Assert.Equal(packet.Length, read);
        Assert.Equal(packet, buffer[..read]);

        await tun.WritePacketAsync(packet);
        byte[] observed = await tun.ReadOutboundAsync();
        Assert.Equal(packet, observed);
        Assert.Equal(1, tun.OutboundWritten);
        Assert.Equal(1, tun.InboundEnqueued);
        Assert.Equal(0, tun.PendingOutbound);
    }

    [Fact]
    public async Task MemoryTun_drops_when_inbound_queue_is_full_and_reports_oversized_reads()
    {
        await using var full = new L3MemoryTun("mem-full", 1500, inboundQueueCapacity: 1);
        byte[] packet = TestPackets.Ipv4();
        Assert.True(full.EnqueueInbound(packet));
        Assert.False(full.EnqueueInbound(packet));
        Assert.Equal(1, full.InboundDropped);

        await using var tun = new L3MemoryTun("mem-small", 1500, inboundQueueCapacity: 2);
        byte[] small = TestPackets.Ipv4(totalLength: 100);
        Assert.True(tun.EnqueueInbound(packet));
        Assert.True(tun.EnqueueInbound(small));
        // The 1500-byte packet does not fit the 1400-byte read buffer and is dropped, not truncated.
        int read = await tun.ReadPacketAsync(new byte[1400]).AsTask().WaitAsync(TimeSpan.FromSeconds(1));
        Assert.Equal(small.Length, read);
        Assert.Equal(1, tun.InboundDropped);
    }

    [Fact]
    public async Task MemoryTun_validates_packet_lengths_and_completed_device_returns_zero()
    {
        await using var tun = new L3MemoryTun("mem0", 1280, inboundQueueCapacity: 4);
        Assert.Throws<ArgumentException>(() => tun.EnqueueInbound([]));
        Assert.Throws<ArgumentException>(() => tun.EnqueueInbound(new byte[1281]));
        var write = async () => await tun.WritePacketAsync(new byte[1281]);
        await Assert.ThrowsAsync<ArgumentException>(write);
        tun.CompleteInbound();
        Assert.Equal(0, await tun.ReadPacketAsync(new byte[1280]));
        await tun.DisposeAsync();
        Assert.True(tun.IsClosed);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await tun.WritePacketAsync(new byte[20]));
    }

    [Fact]
    public async Task ManualClock_TaskDelay_completes_only_after_advance()
    {
        var clock = new L3ManualClock(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        DateTimeOffset start = clock.GetUtcNow();
        Task delayed = Task.Delay(TimeSpan.FromSeconds(5), clock);
        clock.Advance(TimeSpan.FromSeconds(4));
        Assert.False(delayed.IsCompleted);
        Assert.Equal(start.AddSeconds(4), clock.GetUtcNow());
        clock.Advance(TimeSpan.FromSeconds(1));
        await delayed.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(start.AddSeconds(5), clock.GetUtcNow());
    }

    [Fact]
    public async Task ManualClock_fires_periodic_and_one_shot_timers_in_due_order()
    {
        var clock = new L3ManualClock();
        var events = new List<string>();
        using var periodic = clock.CreateTimer(_ => events.Add("periodic"), null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2));
        using var oneShot = clock.CreateTimer(_ => events.Add("one-shot"), null, TimeSpan.FromSeconds(2), Timeout.InfiniteTimeSpan);
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(["periodic"], events);
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(["periodic", "one-shot"], events);
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(["periodic", "one-shot", "periodic"], events);
        Assert.True(oneShot.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan));
        Assert.True(periodic.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan));
        clock.Advance(TimeSpan.FromSeconds(5));
        Assert.Equal(3, events.Count);
        await Task.CompletedTask;
    }

    [Fact]
    public void ManualClock_rejects_backwards_movement()
    {
        var clock = new L3ManualClock();
        Assert.Throws<ArgumentOutOfRangeException>(() => clock.Advance(TimeSpan.FromMilliseconds(-1)));
    }
}
