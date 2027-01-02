using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Lingran.TlsTcp.Tests;

public sealed class TlsTcpStripedStreamTests
{
    private static async Task<(Stream Client, Stream Server, TcpClient A, TcpClient B)> ConnectPairAsync()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var accept = listener.AcceptTcpClientAsync();
        var a = new TcpClient();
        await a.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
        TcpClient b = await accept;
        listener.Stop();
        a.NoDelay = true;
        b.NoDelay = true;
        return (a.GetStream(), b.GetStream(), a, b);
    }

    [Fact]
    public void Carrier_tuning_defaults_to_one_and_honours_bounded_override()
    {
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(static _ => null));
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(static _ => ""));
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(static _ => "1"));
        Assert.Equal(2, TlsTcpCarrierTuning.Carriers(static _ => "2"));
        Assert.Equal(8, TlsTcpCarrierTuning.Carriers(static _ => "8"));
        foreach (string invalid in new[] { "0", "9", "-1", "abc", "100" })
            Assert.Equal(1, TlsTcpCarrierTuning.Carriers(_ => invalid));
    }

    [Fact]
    public async Task Striped_stream_delivers_one_exact_ordered_byte_stream_across_three_carriers()
    {
        var pairs = new List<(Stream Client, Stream Server, TcpClient A, TcpClient B)>();
        for (int i = 0; i < 3; i++) pairs.Add(await ConnectPairAsync());
        await using var sender = new TlsTcpStripedStream(pairs.Select(static p => ((Stream)p.Client, (Action?)null)).ToArray());
        await using var receiver = new TlsTcpStripedStream(pairs.Select(static p => ((Stream)p.Server, (Action?)null)).ToArray());
        byte[] payload = new byte[300_000 + 123];
        RandomNumberGenerator.Fill(payload);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        Task write = sender.WriteAsync(payload, timeout.Token).AsTask();
        byte[] received = new byte[payload.Length];
        int offset = 0;
        while (offset < received.Length)
        {
            int read = await receiver.ReadAsync(received.AsMemory(offset), timeout.Token);
            Assert.True(read > 0);
            offset += read;
        }
        await write;
        Assert.Equal(payload, received);
        foreach (var pair in pairs) { pair.A.Dispose(); pair.B.Dispose(); }
    }

    [Fact]
    public async Task Closed_carrier_fails_the_whole_striped_stream_closed()
    {
        var pairs = new List<(Stream Client, Stream Server, TcpClient A, TcpClient B)>();
        for (int i = 0; i < 2; i++) pairs.Add(await ConnectPairAsync());
        await using var sender = new TlsTcpStripedStream(pairs.Select(static p => ((Stream)p.Client, (Action?)null)).ToArray());
        await using var receiver = new TlsTcpStripedStream(pairs.Select(static p => ((Stream)p.Server, (Action?)null)).ToArray());
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        byte[] first = new byte[20_000];
        await sender.WriteAsync(first, timeout.Token);
        byte[] received = new byte[first.Length];
        int offset = 0;
        while (offset < received.Length)
        {
            int read = await receiver.ReadAsync(received.AsMemory(offset), timeout.Token);
            Assert.True(read > 0);
            offset += read;
        }
        pairs[0].A.Dispose();
        await Assert.ThrowsAsync<IOException>(async () =>
        {
            byte[] probe = new byte[1];
            while (true)
            {
                int read = await receiver.ReadAsync(probe, timeout.Token);
                if (read == 0) throw new IOException("ended");
            }
        });
        foreach (var pair in pairs) { pair.A.Dispose(); pair.B.Dispose(); }
    }

    [Fact]
    public void Bundle_preamble_round_trips_and_rejects_invalid_fields()
    {
        byte[] id = RandomNumberGenerator.GetBytes(16);
        byte[] preamble = TlsTcpBundleProtocol.EncodePreamble(2, 4, id);
        Assert.Equal(TlsTcpBundleProtocol.PreambleLength, preamble.Length);
        Assert.True(TlsTcpBundleProtocol.TryDecodePreamble(preamble, out int index, out int count, out Guid bundleId));
        Assert.Equal(2, index);
        Assert.Equal(4, count);
        Assert.Equal(new Guid(id), bundleId);
        Assert.False(TlsTcpBundleProtocol.TryDecodePreamble(preamble.AsSpan(0, 4), out _, out _, out _));
        byte[] badIndex = TlsTcpBundleProtocol.EncodePreamble(0, 2, id);
        badIndex[5] = 2;
        Assert.False(TlsTcpBundleProtocol.TryDecodePreamble(badIndex, out _, out _, out _));
        byte[] badMagic = TlsTcpBundleProtocol.EncodePreamble(0, 1, id);
        badMagic[0] = (byte)'X';
        Assert.False(TlsTcpBundleProtocol.TryDecodePreamble(badMagic, out _, out _, out _));
    }

    [Fact]
    public void Raw_single_carrier_preamble_is_version_2_and_rejects_invalid_shapes()
    {
        byte[] id = RandomNumberGenerator.GetBytes(16);
        byte[] raw = TlsTcpBundleProtocol.EncodePreamble(0, 1, id, TlsTcpBundleProtocol.RawSingleCarrierVersion);
        Assert.True(TlsTcpBundleProtocol.TryDecodePreamble(raw, out int index, out int count, out Guid bundleId, out int version));
        Assert.Equal(0, index);
        Assert.Equal(1, count);
        Assert.Equal(TlsTcpBundleProtocol.RawSingleCarrierVersion, version);
        Assert.Equal(new Guid(id), bundleId);
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsTcpBundleProtocol.EncodePreamble(0, 2, id, TlsTcpBundleProtocol.RawSingleCarrierVersion));
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsTcpBundleProtocol.EncodePreamble(1, 1, id, TlsTcpBundleProtocol.RawSingleCarrierVersion));
        byte[] bad = TlsTcpBundleProtocol.EncodePreamble(0, 1, id, TlsTcpBundleProtocol.RawSingleCarrierVersion);
        bad[6] = 2;
        Assert.False(TlsTcpBundleProtocol.TryDecodePreamble(bad, out _, out _, out _, out _));
        byte[] legacy = TlsTcpBundleProtocol.EncodePreamble(0, 1, id);
        Assert.True(TlsTcpBundleProtocol.TryDecodePreamble(legacy, out _, out int legacyCount, out _, out int legacyVersion));
        Assert.Equal(1, legacyCount);
        Assert.Equal(TlsTcpBundleProtocol.LegacyStripedVersion, legacyVersion);
    }

    [Fact]
    public void Striped_stream_constructor_does_not_block_on_synchronous_carrier_reads()
    {
        using var gate = new ManualResetEventSlim(false);
        using var carrier = new SynchronouslyBlockingReadStream(gate);
        var striped = new TlsTcpStripedStream([(carrier, (Action?)null)]);
        gate.Set();
        striped.Dispose();
    }

    [Fact]
    public void Stripe_stats_tuning_is_off_unless_explicitly_enabled()
    {
        Assert.False(TlsTcpStripeStatsTuning.Enabled(static _ => null));
        Assert.False(TlsTcpStripeStatsTuning.Enabled(static _ => ""));
        Assert.False(TlsTcpStripeStatsTuning.Enabled(static _ => "0"));
        Assert.False(TlsTcpStripeStatsTuning.Enabled(static _ => "yes"));
        Assert.True(TlsTcpStripeStatsTuning.Enabled(static _ => "1"));
        Assert.True(TlsTcpStripeStatsTuning.Enabled(static _ => "true"));
        Assert.True(TlsTcpStripeStatsTuning.Enabled(static _ => " TRUE "));
    }

    [Fact]
    public async Task Striped_stream_opt_in_stats_report_per_carrier_wire_counts_and_reorder_fields()
    {
        var pairs = new List<(Stream Client, Stream Server, TcpClient A, TcpClient B)>();
        for (int i = 0; i < 2; i++) pairs.Add(await ConnectPairAsync());
        var sender = new TlsTcpStripedStream(pairs.Select(static p => ((Stream)p.Client, (Action?)null)).ToArray(), collectStats: true);
        var receiver = new TlsTcpStripedStream(pairs.Select(static p => ((Stream)p.Server, (Action?)null)).ToArray(), collectStats: true);
        byte[] payload = new byte[300_000 + 123];
        RandomNumberGenerator.Fill(payload);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try
        {
            Task write = sender.WriteAsync(payload, timeout.Token).AsTask();
            byte[] received = new byte[payload.Length];
            int offset = 0;
            while (offset < received.Length)
            {
                int read = await receiver.ReadAsync(received.AsMemory(offset), timeout.Token);
                Assert.True(read > 0);
                offset += read;
            }
            await write;
            Assert.Equal(payload, received);
        }
        finally
        {
            await sender.DisposeAsync();
            await receiver.DisposeAsync();
            foreach (var pair in pairs) { pair.A.Dispose(); pair.B.Dispose(); }
        }
        string sent = Assert.IsType<string>(sender.LastStripeStats);
        string received_ = Assert.IsType<string>(receiver.LastStripeStats);
        const int header = 12;
        const int maxPayload = 16354 - header;
        int chunks = (payload.Length + maxPayload - 1) / maxPayload;
        long wireBytes = payload.Length + (long)chunks * header;
        Assert.Contains("carriers=2", sent);
        Assert.Contains("carriers=2", received_);
        System.Text.RegularExpressions.Match sentChunks = System.Text.RegularExpressions.Regex.Match(sent, @"sentChunks=\[(\d+),(\d+)\]");
        System.Text.RegularExpressions.Match sentBytes = System.Text.RegularExpressions.Regex.Match(sent, @"sentBytes=\[(\d+),(\d+)\]");
        System.Text.RegularExpressions.Match recvChunks = System.Text.RegularExpressions.Regex.Match(received_, @"recvChunks=\[(\d+),(\d+)\]");
        System.Text.RegularExpressions.Match recvBytes = System.Text.RegularExpressions.Regex.Match(received_, @"recvBytes=\[(\d+),(\d+)\]");
        Assert.True(sentChunks.Success && sentBytes.Success && recvChunks.Success && recvBytes.Success);
        Assert.Equal(chunks, long.Parse(sentChunks.Groups[1].Value) + long.Parse(sentChunks.Groups[2].Value));
        Assert.Equal(wireBytes, long.Parse(sentBytes.Groups[1].Value) + long.Parse(sentBytes.Groups[2].Value));
        Assert.Equal(chunks, long.Parse(recvChunks.Groups[1].Value) + long.Parse(recvChunks.Groups[2].Value));
        Assert.Equal(wireBytes, long.Parse(recvBytes.Groups[1].Value) + long.Parse(recvBytes.Groups[2].Value));
        Assert.Contains("maxQueue=[", sent);
        Assert.Contains("skipFull=[", sent);
        Assert.Contains("recvMaxSeqLead=[", received_);
        Assert.Contains("reorderStalls=", received_);
        Assert.Contains("reorderWaitMs=", received_);
        Assert.Contains("maxReorderDepth=", received_);
        Assert.Contains("maxReorderBytes=", received_);
        Assert.Contains("maxSeqLead=", received_);
        System.Text.RegularExpressions.Match reorder = System.Text.RegularExpressions.Regex.Match(received_, @"reorderStalls=(\d+)");
        Assert.True(reorder.Success);
        Assert.Equal(long.Parse(reorder.Groups[1].Value), receiver.ReorderStallCount);
        Assert.Equal(0, sender.ReorderStallCount);
    }

    [Fact]
    public async Task Striped_stream_stats_stay_off_when_not_requested()
    {
        var pair = await ConnectPairAsync();
        var sender = new TlsTcpStripedStream([(pair.Client, (Action?)null)], collectStats: false);
        var receiver = new TlsTcpStripedStream([(pair.Server, (Action?)null)], collectStats: false);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            await sender.WriteAsync(new byte[1024], timeout.Token);
            byte[] buffer = new byte[1024];
            int offset = 0;
            while (offset < buffer.Length)
            {
                int read = await receiver.ReadAsync(buffer.AsMemory(offset), timeout.Token);
                Assert.True(read > 0);
                offset += read;
            }
        }
        finally
        {
            await sender.DisposeAsync();
            await receiver.DisposeAsync();
            pair.A.Dispose(); pair.B.Dispose();
        }
        Assert.Null(sender.LastStripeStats);
        Assert.Null(receiver.LastStripeStats);
        Assert.Equal(0, sender.ReorderStallCount);
        Assert.Equal(0, receiver.ReorderStallCount);
    }

    [Fact]
    public async Task Striped_stream_emits_periodic_stats_snapshot_while_alive()
    {
        var pair = await ConnectPairAsync();
        var sender = new TlsTcpStripedStream([(pair.Client, (Action?)null)], collectStats: true);
        var receiver = new TlsTcpStripedStream([(pair.Server, (Action?)null)], collectStats: true);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            byte[] payload = new byte[1024];
            await sender.WriteAsync(payload, timeout.Token);
            byte[] received = new byte[payload.Length];
            int offset = 0;
            while (offset < received.Length)
            {
                int read = await receiver.ReadAsync(received.AsMemory(offset), timeout.Token);
                Assert.True(read > 0);
                offset += read;
            }
            string? snapshot = null;
            while (!timeout.IsCancellationRequested)
            {
                snapshot = sender.LastStripeStatsSnapshot;
                if (snapshot is not null) break;
                await Task.Delay(50, timeout.Token);
            }
            snapshot = Assert.IsType<string>(snapshot);
            Assert.StartsWith("tls-tcp-stripe-stats-snapshot: elapsedMs=", snapshot);
            Assert.Contains("carriers=1", snapshot);
            Assert.Contains("sentChunks=[1]", snapshot);
            Assert.Contains("maxQueue=[1]", snapshot);
            Assert.Contains("reorderStalls=", snapshot);
        }
        finally
        {
            await sender.DisposeAsync();
            await receiver.DisposeAsync();
            pair.A.Dispose();
            pair.B.Dispose();
        }
    }

    private sealed class SynchronouslyBlockingReadStream(ManualResetEventSlim gate) : Stream
    {
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) { gate.Wait(); return 0; }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            // Mirrors the native OpenSSL stream: the blocking SSL_read runs inline before the ValueTask is returned.
            gate.Wait(cancellationToken);
            return ValueTask.FromResult(0);
        }
        public override void Write(byte[] buffer, int offset, int count) { }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
