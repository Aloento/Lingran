using System.Diagnostics;
using Lingran.StreamCore;
using Xunit.Sdk;

namespace Lingran.StreamCore.Blackbox.Tests;

public sealed class SessionWireRejectionTests
{
    private static string Format(StreamCoreSessionStats s)
        => $"InvalidPackets={s.InvalidPackets}, InvalidReports={s.InvalidReports}, RejectedVersion={s.RejectedVersion}, RejectedForeign={s.RejectedForeignPackets}, RejectedWrongDirection={s.RejectedWrongDirection}, ReplayReports={s.ReplayReports}";

    private static long Rejections(StreamCoreSessionStats s)
        => s.InvalidPackets + s.InvalidReports + s.RejectedVersion + s.RejectedForeignPackets + s.RejectedWrongDirection + s.ReplayReports;

    private static async Task ExpectDeltaAsync(
        StreamCoreDuplexSession session,
        StreamCoreSessionStats before,
        Func<StreamCoreSessionStats, long> selector,
        string what)
    {
        var stopwatch = Stopwatch.StartNew();
        StreamCoreSessionStats current = session.GetStats();
        while (selector(current) - selector(before) < 1)
        {
            if (stopwatch.Elapsed > TimeSpan.FromSeconds(3))
            {
                throw new XunitException($"Expected {what} to increase; before=[{Format(before)}] current=[{Format(current)}].");
            }
            await Task.Delay(10);
            current = session.GetStats();
        }
    }

    [Fact]
    public async Task MalformedForeignAndTamperedDatagrams_AreRejectedAndCounted_WithoutKillingSession()
    {
        await using SessionPair pair = SessionPair.Create(TestConfigs.Small());
        ProtocolConfig config = pair.Config;
        StreamCoreDuplexSession a = pair.A;
        StreamCoreDuplexSession b = pair.B;
        SimulatedDatagramTransport inbound = pair.TransportA;
        StreamCoreSessionId id = pair.ContextA.SessionId;
        StreamCoreRole peer = StreamCoreRole.Responder;

        async Task InjectExpectAsync(Func<StreamCoreSessionStats, long> selector, string what, Func<byte[]> build)
        {
            StreamCoreSessionStats before = a.GetStats();
            byte[] datagram = build();
            long appBefore = before.AppBytesReceived;
            inbound.InjectInbound(datagram);
            await ExpectDeltaAsync(a, before, selector, what);
            StreamCoreSessionStats after = a.GetStats();
            Assert.Equal(appBefore, after.AppBytesReceived);
        }

        await InjectExpectAsync(Rejections, "short datagram rejection", () => new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 });
        await InjectExpectAsync(Rejections, "39-byte header prefix rejection", () => WireTestPackets.DataPacket(id, peer, 1, 0, 0, config.SymbolBytes, (byte)config.K, (byte)config.BaseParityRows).AsSpan(0, 39).ToArray());
        await InjectExpectAsync(
            Rejections,
            "bad magic rejection",
            () =>
            {
                byte[] packet = WireTestPackets.DataPacket(id, peer, 1, 0, 0, config.SymbolBytes, (byte)config.K, (byte)config.BaseParityRows);
                packet[0] = (byte)'X';
                return packet;
            });
        await InjectExpectAsync(
            s => s.RejectedVersion + s.InvalidPackets,
            "bad version rejection",
            () =>
            {
                byte[] packet = WireTestPackets.DataPacket(id, peer, 1, 0, 0, config.SymbolBytes, (byte)config.K, (byte)config.BaseParityRows);
                packet[2] = (byte)(StreamCoreWire.Version3 + 1);
                return packet;
            });
        await InjectExpectAsync(
            Rejections,
            "illegal kind rejection",
            () =>
            {
                byte[] packet = WireTestPackets.HeaderOnly(StreamCorePacketKind.KeepAlive, id, peer, payloadLength: config.SymbolBytes);
                packet[3] = 0x27;
                return packet;
            });
        await InjectExpectAsync(
            s => s.RejectedWrongDirection + s.InvalidPackets,
            "illegal direction byte rejection",
            () =>
            {
                byte[] packet = WireTestPackets.DataPacket(id, peer, 1, 0, 0, config.SymbolBytes, (byte)config.K, (byte)config.BaseParityRows);
                packet[20] = 2;
                return packet;
            });
        await InjectExpectAsync(
            Rejections,
            "payload length mismatch rejection",
            () =>
            {
                byte[] packet = WireTestPackets.DataPacket(id, peer, 1, 0, 0, config.SymbolBytes, (byte)config.K, (byte)config.BaseParityRows);
                packet[22] = (byte)(packet[22] + 1);
                return packet;
            });
        await InjectExpectAsync(
            Rejections,
            "oversized datagram rejection",
            () => WireTestPackets.DataPacket(id, peer, 1, 0, 0, 4096, (byte)config.K, (byte)config.BaseParityRows));

        StreamCoreSessionId foreignId = StreamCoreSessionId.CreateRandom();
        await InjectExpectAsync(
            s => s.RejectedForeignPackets,
            "foreign session id rejection",
            () => WireTestPackets.DataPacket(foreignId, peer, 1, 0, 0, config.SymbolBytes, (byte)config.K, (byte)config.BaseParityRows));

        await InjectExpectAsync(
            s => s.RejectedForeignPackets + s.InvalidPackets,
            "zero session id rejection",
            () => WireTestPackets.DataPacket(new StreamCoreSessionId(new byte[16]), peer, 1, 0, 0, config.SymbolBytes, (byte)config.K, (byte)config.BaseParityRows));

        await InjectExpectAsync(
            s => s.RejectedWrongDirection,
            "wrong direction rejection",
            () => WireTestPackets.DataPacket(id, StreamCoreRole.Initiator, 1, 0, 0, config.SymbolBytes, (byte)config.K, (byte)config.BaseParityRows));

        await InjectExpectAsync(
            Rejections,
            "tampered data index out of range rejection",
            () => WireTestPackets.DataPacket(id, peer, 1, 0, (ushort)config.K, config.SymbolBytes, (byte)config.K, (byte)config.BaseParityRows));

        await InjectExpectAsync(
            Rejections,
            "tampered data count zero rejection",
            () => WireTestPackets.DataPacket(id, peer, 1, 0, 0, config.SymbolBytes, 0, (byte)config.BaseParityRows));

        await InjectExpectAsync(
            s => s.InvalidReports + s.InvalidPackets,
            "report seq zero rejection",
            () => WireTestPackets.ReportPacket(id, peer, reportSeq: 0, largestPacketSeq: 1, Array.Empty<TestReportEntry>()));

        await InjectExpectAsync(
            s => s.InvalidReports + s.InvalidPackets,
            "report tampered index rejection",
            () =>
            {
                byte[] report = WireTestPackets.ReportPacket(id, peer, reportSeq: 1, largestPacketSeq: 1, Array.Empty<TestReportEntry>());
                report[36] = 5;
                return report;
            });

        await InjectExpectAsync(
            s => s.InvalidReports + s.InvalidPackets,
            "report oversized entry count rejection",
            () =>
            {
                var entries = new List<TestReportEntry>();
                for (int i = 0; i < StreamCoreWire.MaxReportEntries + 1; i++)
                {
                    entries.Add(TestReportEntry.Valid((uint)i, (byte)config.K, 1, 0, (uint)(config.K * config.SymbolBytes)));
                }
                return WireTestPackets.ReportPacket(id, peer, reportSeq: 1, largestPacketSeq: 1, entries);
            });

        await InjectExpectAsync(
            s => s.InvalidReports + s.InvalidPackets,
            "report inconsistent data mask rejection",
            () =>
            {
                var entry = new TestReportEntry(0, (byte)config.K, 1, 0, 0, (uint)(config.K * config.SymbolBytes), 0, 0);
                return WireTestPackets.ReportPacket(id, peer, reportSeq: 1, largestPacketSeq: 1, [entry]);
            });

        await InjectExpectAsync(
            s => s.InvalidReports + s.InvalidPackets,
            "report gap entry with non-zero mask rejection",
            () =>
            {
                var entry = new TestReportEntry(0, (byte)config.K, 0, 0, StreamCoreWire.EntryFlagGap, 0, 1, 0);
                return WireTestPackets.ReportPacket(id, peer, reportSeq: 1, largestPacketSeq: 1, [entry]);
            });

        await InjectExpectAsync(
            s => s.InvalidReports + s.InvalidPackets,
            "report non-zero reserved field rejection",
            () => WireTestPackets.ReportPacket(id, peer, reportSeq: 1, largestPacketSeq: 1, Array.Empty<TestReportEntry>(), reserved: 7));

        await InjectExpectAsync(
            s => s.InvalidReports + s.InvalidPackets,
            "report payload length mismatch rejection",
            () =>
            {
                byte[] report = WireTestPackets.ReportPacket(id, peer, reportSeq: 1, largestPacketSeq: 1, [TestReportEntry.Valid(0, (byte)config.K, 1, 0, (uint)(config.K * config.SymbolBytes))]);
                report[38] = 2;
                return report;
            });

        StreamCoreSessionStats finalStats = a.GetStats();
        Assert.True(finalStats.InvalidPackets > 0, $"InvalidPackets must be counted. [{Format(finalStats)}]");
        Assert.True(finalStats.InvalidReports > 0, $"InvalidReports must be counted. [{Format(finalStats)}]");
        Assert.True(finalStats.RejectedForeignPackets > 0, $"RejectedForeignPackets must be counted. [{Format(finalStats)}]");
        Assert.True(finalStats.RejectedWrongDirection > 0, $"RejectedWrongDirection must be counted. [{Format(finalStats)}]");
        Assert.Equal(0, finalStats.AppBytesReceived);

        byte[] payload = StreamIo.RandomBytes(513, 17);
        await StreamIo.WriteChunksAsync(a.Stream, payload, [1, 180, 332], TimeSpan.FromSeconds(10));
        await a.CompleteWritingAsync().WithDeadline(TimeSpan.FromSeconds(5), "sender half-close");
        byte[] received = await StreamIo.ReadExactlyAsync(b.Stream, payload.Length, TimeSpan.FromSeconds(10));
        StreamIo.AssertBytesEqual(payload, received, "post-malformed-transfer");
        Assert.Equal(0, await StreamIo.ReadEofAsync(b.Stream, TimeSpan.FromSeconds(5)));

        StreamCoreSessionStats aAfter = a.GetStats();
        StreamCoreSessionStats bAfter = b.GetStats();
        Assert.Equal(payload.Length, aAfter.AppBytesSent);
        Assert.Equal(payload.Length, bAfter.AppBytesReceived);
        Assert.True(aAfter.EndAnnounced, "A must announce END after CompleteWritingAsync.");
        Assert.True(bAfter.EndReceived, "B must record END after reading to EOF.");
    }
}
