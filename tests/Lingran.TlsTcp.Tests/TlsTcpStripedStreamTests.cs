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
