namespace TsubasaSharp.QuicFec.Tests;

public sealed class FecSenderConformanceTests
{
    [Fact]
    public void Timer_flushed_partial_only_block_uses_block_local_width_and_is_self_contained()
    {
        var options = new QuicFecOptions
        {
            Enabled = true,
            TcpFec = true,
            UdpFec = false,
            MaxBlockK = 8,
            MaxParityR = 4,
            MaxSymbolBytes = 64,
            BlockFlushMs = 5,
            TargetResidual = 0.002,
            MaxOverheadRatio = 1.25,
            ReportIntervalMs = 20,
            FlowWindowBytes = 1024 * 1024,
            ConnectionWindowBytes = 1024 * 1024,
            MaxBlocksAhead = 64,
        };
        var negotiated = new FecCapabilities(QuicFecProtocol.Version, FecCapabilityFlags.TcpFec, 8, 4, 64);
        var datagrams = new List<(FecDatagramHeader Header, byte[] Payload)>();
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(
            7, options, negotiated, symbolBytes: 64, srtMs: 60,
            datagram =>
            {
                Assert.True(FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out FecProtocolError error), error.ToString());
                datagrams.Add((header, datagram[QuicFecProtocol.DatagramHeaderLength..].ToArray()));
            },
            frame => controls.Add(frame),
            initialLossProbability: 0.05);
        byte[] source = [1, 2, 3, 4, 5];

        sender.Write(source, 0);
        Assert.Empty(datagrams);
        sender.Tick(5);

        Assert.Equal(2, datagrams.Count);
        (FecDatagramHeader dataHeader, byte[] dataPayload) = datagrams[0];
        Assert.Equal(FecDatagramType.Data, dataHeader.Type);
        Assert.Equal((ushort)5, dataHeader.SymbolBytes);
        Assert.Equal((ushort)5, dataHeader.DataLen);
        Assert.Equal((byte)0, dataHeader.BlockK);
        Assert.Equal(source, dataPayload);

        (FecDatagramHeader repairHeader, byte[] repairPayload) = datagrams[1];
        Assert.Equal(FecDatagramType.Repair, repairHeader.Type);
        Assert.Equal((ushort)5, repairHeader.SymbolBytes);
        Assert.Equal((ushort)0, repairHeader.DataLen);
        Assert.Equal((byte)1, repairHeader.BlockK);
        Assert.Equal((ushort)1, repairHeader.SymbolIndex);
        Assert.Equal(5, repairPayload.Length);

        FecBlockFrame block = Assert.IsType<FecBlockFrame>(Assert.Single(controls));
        Assert.Equal((uint)0, block.BlockId);
        Assert.Equal((byte)1, block.BlockK);
        Assert.Equal((byte)1, block.ParityPlanned);

        sender.CompleteWrite(6);
        FecFinFrame fin = Assert.IsType<FecFinFrame>(controls[^1]);
        Assert.Equal((uint)0, fin.LastBlockId);
        Assert.Equal((ushort)0, fin.LastSymbolIndex);
        Assert.Equal((ushort)5, fin.LastDataLen);
    }
}
