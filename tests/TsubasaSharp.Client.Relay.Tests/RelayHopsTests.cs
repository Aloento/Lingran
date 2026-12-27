using System.Buffers.Binary;
using System.Net;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.RelayPaths;
using TsubasaSharp.Transport;
using Xunit;

namespace TsubasaSharp.Client.Relay.Tests;

public sealed class RelayHopsTests
{
    private static HopStatus Hop(int hop, int rttMilliseconds, double loss, double rate, int low = 900, int high = 1300) =>
        new(hop, TimeSpan.FromMilliseconds(rttMilliseconds), loss, rate, low, high);

    [Fact]
    public void RequestAndReply_UseLatestTLVFields()
    {
        Assert.Equal(new byte[] { 0x03, 0x00 }, RelayHopFields.Request());
        Assert.True(RelayHopFields.ContainsRequest(RelayHopFields.Request()));
        Assert.False(RelayHopFields.ContainsRequest(RelayHopFields.Reply([Hop(0, 12, 0, 1000)])));
        byte[] hops = RelayHopFields.Reply([Hop(0, 12, 0.01, 1000), Hop(1, 34, 0.02, 750)]);
        Assert.Equal(0x04, hops[0]);
        Assert.Equal(2 * RelayWireConstants.HopStatusLength, hops[1]);
        Assert.Equal(2 + 2 * RelayWireConstants.HopStatusLength, hops.Length);
        Assert.True(RelayHopFields.TryReadReply(hops, out IReadOnlyList<HopStatus> decoded));
        Assert.Equal(2, decoded.Count);
        Assert.Equal(0, decoded[0].Hop);
        Assert.Equal(12, decoded[0].RoundTrip.TotalMilliseconds);
        Assert.InRange(decoded[0].Loss, 0.0099, 0.0101);
        Assert.Equal(1000, decoded[0].RateBytesPerSecond);
        Assert.Equal(900, decoded[0].WindowLow);
        Assert.Equal(1300, decoded[0].WindowHigh);
        Assert.Equal(1, decoded[1].Hop);
        Assert.Equal(34, decoded[1].RoundTrip.TotalMilliseconds);
        Assert.Equal(750, decoded[1].RateBytesPerSecond);
    }

    [Fact]
    public void Tracker_ShiftsRelayReportedHopsAndReplacesThem()
    {
        var tracker = new RelayHopTracker();
        tracker.SetOwn(Hop(0, 8, 0, 1000));
        tracker.ReplacePeerReply(RelayHopFields.Reply([Hop(0, 12, 0.01, 800), Hop(1, 34, 0.02, 750)]).AsSpan(2));
        IReadOnlyList<HopStatus> first = tracker.Snapshot();
        Assert.Equal(3, first.Count);
        Assert.Equal(0, first[0].Hop);
        Assert.Equal(8, first[0].RoundTrip.TotalMilliseconds);
        Assert.Equal(1, first[1].Hop);
        Assert.Equal(12, first[1].RoundTrip.TotalMilliseconds);
        Assert.Equal(2, first[2].Hop);
        Assert.Equal(34, first[2].RoundTrip.TotalMilliseconds);
        Assert.Equal(2, tracker.CachedBeyond);

        tracker.ReplacePeerReply(ReadOnlySpan<byte>.Empty);
        Assert.Single(tracker.Snapshot());
        Assert.Equal(0, tracker.CachedBeyond);
    }

    [Fact]
    public void Fields_ScanPastUnrelatedAndMalformedTrailers()
    {
        byte[] hops = RelayHopFields.Reply([Hop(0, 20, 0.03, 0)]);
        byte[] fields = [0x01, 0x02, 0xAA, 0xBB, .. RelayHopFields.Request(), .. hops, 0x09, 0x05, 0x01];
        Assert.True(RelayHopFields.ContainsRequest(fields));
        Assert.True(RelayHopFields.TryReadReply(fields, out IReadOnlyList<HopStatus> decoded));
        Assert.Single(decoded);
        Assert.Equal(20, decoded[0].RoundTrip.TotalMilliseconds);
        Assert.False(RelayHopFields.TryReadReply([0x04, 0x01, 0xFF], out _));
    }

    [Fact]
    public void Sampler_ReportsLivePathMetricsAndAbsolutePeerThroughput()
    {
        var sampler = new RelayHopSampler(1452);
        var start = new DateTime(2026, 12, 27, 3, 0, 0, DateTimeKind.Utc);
        var p0 = new TransportPathStatistics { Path = 0, Enabled = true, HasReport = true, RttMilliseconds = 14, Loss = 0.01, PeerReceivedBytes = 10_000 };
        var p1 = new TransportPathStatistics { Path = 1, Enabled = true, HasReport = true, RttMilliseconds = 20, Loss = 0.05, PeerReceivedBytes = 20_000 };
        HopStatus? first = sampler.Sample([p0, p1], start);
        Assert.NotNull(first);
        HopStatus measured = first.Value;
        Assert.Equal(0, measured.Hop);
        Assert.Equal(14, measured.RoundTrip.TotalMilliseconds);
        Assert.Equal(0.01, measured.Loss);
        Assert.Equal(0, measured.WindowLow);
        Assert.Equal(1452, measured.WindowHigh);
        var p0Later = p0 with { PeerReceivedBytes = 12_000 };
        HopStatus? second = sampler.Sample([p0Later, p1 with { Enabled = false }], start.AddSeconds(2));
        Assert.Equal(1000, second!.Value.RateBytesPerSecond, 6);
        Assert.Equal(1452, second.Value.WindowHigh);
        Assert.Null(sampler.Sample([p0 with { Dead = true }, p1 with { HasReport = false }], start.AddSeconds(4)));
    }
}