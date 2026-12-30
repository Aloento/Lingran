namespace TsubasaSharp.L3.Tests;

public sealed class CreditBucketTests
{
    private static readonly TimeSpan Ms = TimeSpan.FromMilliseconds(1);

    [Fact]
    public void Default_limits_match_baseline_and_start_full()
    {
        L3CreditBucket bucket = new();
        Assert.Equal(25_000, bucket.Limits.PacketsPerSecond);
        Assert.Equal(25_000_000, bucket.Limits.BytesPerSecond);
        Assert.Equal(4096, bucket.Limits.BurstPackets);
        Assert.Equal(1_048_576, bucket.Limits.BurstBytes);
        Assert.Equal(4096, bucket.AvailablePackets);
        Assert.Equal(1_048_576, bucket.AvailableBytes);
        Assert.Equal(L3CreditLimits.Default, bucket.Limits);
    }

    [Fact]
    public void Invalid_limits_are_rejected()
    {
        (long Pps, long Bps, int BurstPackets, int BurstBytes)[] invalid =
        [
            (0, 1, 1, 1),
            (-1, 1, 1, 1),
            (1, 0, 1, 1),
            (1, -1, 1, 1),
            (1, 1, 0, 1),
            (1, 1, -1, 1),
            (1, 1, 1, 0),
            (1, 1, 1, -1),
            (L3CreditLimits.MaxPacketsPerSecond + 1, 1, 1, 1),
            (1, L3CreditLimits.MaxBytesPerSecond + 1, 1, 1),
            (1, 1, L3CreditLimits.MaxBurstPackets + 1, 1),
            (1, 1, 1, L3CreditLimits.MaxBurstBytes + 1),
        ];
        foreach ((long pps, long bps, int bp, int bb) in invalid)
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new L3CreditLimits(pps, bps, bp, bb));
        }
        var atCaps = new L3CreditLimits(L3CreditLimits.MaxPacketsPerSecond, L3CreditLimits.MaxBytesPerSecond, L3CreditLimits.MaxBurstPackets, L3CreditLimits.MaxBurstBytes);
        Assert.Equal(L3CreditLimits.MaxBytesPerSecond, atCaps.BytesPerSecond);
    }

    [Fact]
    public void Burst_allows_n_packets_then_denies_and_refills_over_time()
    {
        L3CreditBucket bucket = new(new L3CreditLimits(10, 10_000, 3, 3000));
        Assert.True(bucket.TryConsume(1000, Ms * 0, out L3CreditDenyReason reason));
        Assert.Equal(L3CreditDenyReason.None, reason);
        Assert.True(bucket.TryConsume(1000, Ms * 0, out reason));
        Assert.True(bucket.TryConsume(1000, Ms * 0, out reason));
        Assert.Equal(0, bucket.AvailablePackets, 9);
        Assert.Equal(0, bucket.AvailableBytes, 9);
        Assert.False(bucket.TryConsume(1000, Ms * 0, out reason));
        Assert.Equal(L3CreditDenyReason.Both, reason);

        bucket.AdvanceTo(Ms * 100);
        Assert.Equal(1, bucket.AvailablePackets, 9);
        Assert.Equal(1000, bucket.AvailableBytes, 9);
        Assert.True(bucket.TryConsume(500, Ms * 100, out reason));
        Assert.False(bucket.TryConsume(500, Ms * 100, out reason));
        Assert.Equal(L3CreditDenyReason.PacketRate, reason);
        Assert.Equal(500, bucket.AvailableBytes, 9);

        bucket.AdvanceTo(Ms * 200);
        Assert.Equal(1, bucket.AvailablePackets, 9);
        Assert.Equal(1500, bucket.AvailableBytes, 9);
        Assert.True(bucket.TryConsume(1500, Ms * 200, out reason));
        Assert.False(bucket.TryConsume(1, Ms * 200, out reason));
        Assert.Equal(L3CreditDenyReason.Both, reason);
    }

    [Fact]
    public void Denied_packets_consume_neither_credit_and_report_the_right_reason()
    {
        L3CreditBucket bucket = new(new L3CreditLimits(10, 1000, 2, 1000));
        Assert.True(bucket.TryConsume(1000, Ms * 0, out _));
        Assert.False(bucket.TryConsume(100, Ms * 0, out L3CreditDenyReason reason));
        Assert.Equal(L3CreditDenyReason.ByteRate, reason);
        Assert.Equal(1, bucket.AvailablePackets, 9);
        Assert.Equal(0, bucket.AvailableBytes, 9);

        bucket.AdvanceTo(Ms * 100);
        Assert.Equal(2, bucket.AvailablePackets, 9);
        Assert.Equal(100, bucket.AvailableBytes, 9);
        Assert.True(bucket.TryConsume(100, Ms * 100, out _));
        Assert.False(bucket.TryConsume(1, Ms * 100, out reason));
        Assert.Equal(L3CreditDenyReason.ByteRate, reason);
        Assert.Equal(1, bucket.AvailablePackets, 9);

        bucket.AdvanceTo(Ms * 1200);
        Assert.Equal(2, bucket.AvailablePackets, 9);
        Assert.Equal(1000, bucket.AvailableBytes, 9);
        Assert.True(bucket.TryConsume(1, Ms * 1200, out _));
        Assert.True(bucket.TryConsume(1, Ms * 1200, out _));
        Assert.False(bucket.TryConsume(1, Ms * 1200, out reason));
        Assert.Equal(L3CreditDenyReason.PacketRate, reason);
        Assert.Equal(998, bucket.AvailableBytes, 9);
    }

    [Fact]
    public void Packet_larger_than_byte_burst_is_always_denied_without_consuming_packet_credit()
    {
        L3CreditBucket bucket = new(new L3CreditLimits(100, 1000, 5, 100));
        Assert.False(bucket.TryConsume(101, Ms * 0, out L3CreditDenyReason reason));
        Assert.Equal(L3CreditDenyReason.ByteRate, reason);
        Assert.Equal(5, bucket.AvailablePackets, 9);
        Assert.Equal(100, bucket.AvailableBytes, 9);
        bucket.AdvanceTo(TimeSpan.FromHours(1));
        Assert.Equal(5, bucket.AvailablePackets, 9);
        Assert.Equal(100, bucket.AvailableBytes, 9);
        Assert.True(bucket.TryConsume(100, TimeSpan.FromHours(1), out _));
        Assert.False(bucket.TryConsume(100, TimeSpan.FromHours(1), out reason));
        Assert.Equal(L3CreditDenyReason.ByteRate, reason);
        Assert.Equal(4, bucket.AvailablePackets, 9);
        Assert.Equal(0, bucket.AvailableBytes, 9);
        Assert.True(bucket.TryConsume(1, TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1), out _));
    }

    [Fact]
    public void Refill_caps_at_burst_and_does_not_accrue_when_time_moves_backwards()
    {
        L3CreditBucket bucket = new(new L3CreditLimits(10, 1000, 3, 3000));
        Assert.True(bucket.TryConsume(1000, Ms * 0, out _));
        Assert.Equal(2, bucket.AvailablePackets, 9);
        Assert.Equal(2000, bucket.AvailableBytes, 9);
        bucket.AdvanceTo(Ms * 500);
        Assert.Equal(3, bucket.AvailablePackets, 9);
        Assert.Equal(2500, bucket.AvailableBytes, 9);
        bucket.AdvanceTo(Ms * 400);
        Assert.Equal(3, bucket.AvailablePackets, 9);
        Assert.Equal(2500, bucket.AvailableBytes, 9);
        bucket.AdvanceTo(Ms * 500);
        Assert.Equal(3, bucket.AvailablePackets, 9);
        Assert.Equal(2500, bucket.AvailableBytes, 9);
        bucket.AdvanceTo(Ms * 1000);
        Assert.Equal(3, bucket.AvailablePackets, 9);
        Assert.Equal(3000, bucket.AvailableBytes, 9);
        bucket.AdvanceTo(TimeSpan.FromDays(1));
        Assert.Equal(3, bucket.AvailablePackets, 9);
        Assert.Equal(3000, bucket.AvailableBytes, 9);
    }

    [Fact]
    public void Buckets_are_independent_and_reject_invalid_inputs()
    {
        L3CreditBucket first = new(new L3CreditLimits(10, 1000, 2, 1000));
        L3CreditBucket second = new(new L3CreditLimits(10, 1000, 2, 1000));
        Assert.True(first.TryConsume(1000, Ms * 0, out _));
        Assert.Equal(1, first.AvailablePackets, 9);
        Assert.Equal(0, first.AvailableBytes, 9);
        Assert.Equal(2, second.AvailablePackets, 9);
        Assert.Equal(1000, second.AvailableBytes, 9);
        Assert.Throws<ArgumentOutOfRangeException>(() => first.TryConsume(0, Ms * 0, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => first.TryConsume(-1, Ms * 0, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => first.AdvanceTo(Ms * -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => first.TryConsume(1, Ms * -1, out _));
    }
}
