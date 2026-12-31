using System.Buffers.Binary;
using System.Diagnostics;
using Lingran.StreamCore;
using Xunit.Sdk;

namespace Lingran.StreamCore.Blackbox.Tests;

public sealed class ForgedReportTests
{
    private static long Rejections(StreamCoreSessionStats s)
        => s.InvalidPackets + s.InvalidReports + s.RejectedVersion + s.RejectedForeignPackets + s.RejectedWrongDirection + s.ReplayReports;

    private static async Task InjectExpectRejectedAsync(SessionPair pair, byte[] datagram, string what)
    {
        long before = Rejections(pair.A.GetStats());
        pair.TransportA.InjectInbound(datagram);
        var stopwatch = Stopwatch.StartNew();
        while (Rejections(pair.A.GetStats()) <= before)
        {
            if (stopwatch.Elapsed > TimeSpan.FromSeconds(2))
            {
                StreamCoreSessionStats stats = pair.A.GetStats();
                throw new XunitException($"{what}: report was not counted as rejected (InvalidPackets={stats.InvalidPackets}, InvalidReports={stats.InvalidReports}, RejectedForeignPackets={stats.RejectedForeignPackets}, RejectedWrongDirection={stats.RejectedWrongDirection}, ReplayReports={stats.ReplayReports}).");
            }
            await Task.Delay(10);
        }
    }

    private static bool HasNonGapEntryForBlock(byte[] report, uint blockId)
    {
        int entryCount = report[38];
        for (int i = 0; i < entryCount; i++)
        {
            int offset = StreamCoreWire.HeaderBytes + StreamCoreWire.ReportFixedBytes + i * StreamCoreWire.ReportEntryBytes;
            uint entryBlock = BinaryPrimitives.ReadUInt32LittleEndian(report.AsSpan(offset, 4));
            if (entryBlock == blockId && (report[offset + 7] & StreamCoreWire.EntryFlagGap) == 0) return true;
        }
        return false;
    }

    private static int NonGapEntryCount(byte[] report)
    {
        int entryCount = report[38];
        int nonGap = 0;
        for (int i = 0; i < entryCount; i++)
        {
            int offset = StreamCoreWire.HeaderBytes + StreamCoreWire.ReportFixedBytes + i * StreamCoreWire.ReportEntryBytes;
            if ((report[offset + 7] & StreamCoreWire.EntryFlagGap) == 0) nonGap++;
        }
        return nonGap;
    }

    private static byte[] WithReportSeq(byte[] report, uint reportSeq, uint largestPacketSeq)
    {
        byte[] copy = (byte[])report.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(24, 4), reportSeq);
        BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(28, 4), largestPacketSeq);
        return copy;
    }

    private static uint GetReportSeq(byte[] report) => BinaryPrimitives.ReadUInt32LittleEndian(report.AsSpan(24, 4));
    private static uint GetLargestSeq(byte[] report) => BinaryPrimitives.ReadUInt32LittleEndian(report.AsSpan(28, 4));

    [Fact]
    public async Task MalformedReports_AreRejectedWithoutRepair_AndSessionStillTransfers()
    {
        await using SessionPair pair = SessionPair.Create(TestConfigs.Small(), seed: 44);
        ProtocolConfig config = pair.Config;
        StreamCoreSessionId id = pair.ContextA.SessionId;
        StreamCoreRole peer = StreamCoreRole.Responder;
        long repairDatagrams = 0;
        pair.TransportA.OutgoingTap = datagram =>
        {
            if (StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info) && info.Kind == StreamCorePacketKind.RepairData)
            {
                Interlocked.Increment(ref repairDatagrams);
            }
        };

        byte[] validEntryReport = WireTestPackets.ReportPacket(
            id, peer, 1, 1,
            [TestReportEntry.Valid(0, (byte)config.K, 1, 1, (uint)(config.K * config.SymbolBytes))]);

        await InjectExpectRejectedAsync(pair, WireTestPackets.ReportPacket(id, peer, reportSeq: 0, largestPacketSeq: 1, Array.Empty<TestReportEntry>()), "report seq=0");
        await InjectExpectRejectedAsync(pair, WithHeaderField(validEntryReport, 36, 1), "report index=1");
        await InjectExpectRejectedAsync(pair, WithHeaderField(validEntryReport, 32, 1), "report aux=1");
        await InjectExpectRejectedAsync(pair, WithHeaderField(validEntryReport, 39, 1), "report baseParityRows=1");
        await InjectExpectRejectedAsync(pair, WithHeaderField(validEntryReport, 21, 0x02), "report unknown flags");
        await InjectExpectRejectedAsync(pair, WithHeaderField(validEntryReport, 38, 2), "report entry count/payload mismatch");
        await InjectExpectRejectedAsync(pair, ReplaceBodyReserved(validEntryReport, 7), "report reserved field != 0");

        var tooMany = new List<TestReportEntry>();
        for (int i = 0; i < StreamCoreWire.MaxReportEntries + 1; i++)
        {
            tooMany.Add(TestReportEntry.Valid((uint)i, (byte)config.K, 1, 0, (uint)(config.K * config.SymbolBytes)));
        }
        await InjectExpectRejectedAsync(pair, WireTestPackets.ReportPacket(id, peer, 1, 1, tooMany), "report 33 entries");

        uint fullValid = (uint)(config.K * config.SymbolBytes);
        await InjectExpectRejectedAsync(pair, SingleEntry(new TestReportEntry(0, 0, 0, 0, 0, 0, 0, 0)), "entry dataCount=0");
        await InjectExpectRejectedAsync(pair, SingleEntry(new TestReportEntry(0, 65, 0, 0, 0, 65u * (uint)config.SymbolBytes, 0, 0)), "entry dataCount=65");
        await InjectExpectRejectedAsync(pair, SingleEntry(TestReportEntry.Valid(0, (byte)config.K, 1UL << config.K, 0, fullValid)), "entry data mask high bits");
        await InjectExpectRejectedAsync(pair, SingleEntry(new TestReportEntry(0, (byte)config.K, 2, 0, 0, fullValid, 1, 0)), "entry receivedData popcount mismatch");
        await InjectExpectRejectedAsync(pair, SingleEntry(new TestReportEntry(0, (byte)config.K, 1, 0, 0, fullValid, 1, 2)), "entry receivedParity mismatch");
        await InjectExpectRejectedAsync(pair, SingleEntry(new TestReportEntry(0, (byte)config.K, 0, 0, StreamCoreWire.EntryFlagGap, 0, 1, 0)), "entry gap with mask");
        await InjectExpectRejectedAsync(pair, SingleEntry(new TestReportEntry(0, (byte)config.K, 1, 0, 0x02, fullValid, 1, 0)), "entry unknown flags");
        await InjectExpectRejectedAsync(pair, SingleEntry(TestReportEntry.Valid(0, (byte)config.K, 1, 0, 1)), "entry ValidAppBytes too small");
        await InjectExpectRejectedAsync(pair, SingleEntry(TestReportEntry.Valid(0, (byte)config.K, 1, 0, uint.MaxValue)), "entry ValidAppBytes too large");
        await InjectExpectRejectedAsync(pair, SingleEntry(new TestReportEntry(0, (byte)config.K, 1, 33, 0, fullValid, 1, 0)), "entry ReceivedParity > 32");
        await InjectExpectRejectedAsync(pair, SingleEntry(new TestReportEntry(0, (byte)config.K, 1, 0, 0, fullValid, 1, 0), reportFlags: 0x02), "entry second unknown flags");

        byte[] notAscending = WireTestPackets.ReportPacket(
            id, peer, 1, 1,
            [
                TestReportEntry.Valid(1, (byte)config.K, 1, 0, (uint)(config.K * config.SymbolBytes)),
                TestReportEntry.Valid(1, (byte)config.K, 3, 0, (uint)(config.K * config.SymbolBytes)),
            ]);
        await InjectExpectRejectedAsync(pair, notAscending, "entry block ids not strictly ascending");

        byte[] badPayloadReport = WithHeaderField(validEntryReport, 22, (byte)(validEntryReport[22] + 1));
        await InjectExpectRejectedAsync(pair, badPayloadReport, "report declared payload length mismatch");
        await InjectExpectRejectedAsync(pair, [.. validEntryReport.AsSpan(0, 40), .. new byte[10]], "report truncated body");

        StreamCoreSessionStats stats = pair.A.GetStats();
        Assert.True(stats.InvalidReports > 0, $"InvalidReports must be counted for poisoned reports. InvalidReports={stats.InvalidReports}, InvalidPackets={stats.InvalidPackets}");
        Assert.Equal(0, stats.RepairBytesQueued);
        Assert.Equal(0, stats.RepairQueueHighWatermarkBytes);
        Assert.Equal(0, stats.RepairQueueBytes);
        Assert.Equal(0, stats.RepairQueueCount);
        await Task.Delay(150);
        Assert.Equal(0, Interlocked.Read(ref repairDatagrams));

        byte[] payload = StreamIo.RandomBytes(1031, 55);
        await StreamIo.WriteChunksAsync(pair.A.Stream, payload, StreamIo.Chunks(payload.Length, 56, 300), TestWait.Default);
        await pair.A.CompleteWritingAsync().WithDeadline(TestWait.Short, "post-poison A CompleteWritingAsync");
        byte[] received = await StreamIo.ReadExactlyAsync(pair.B.Stream, payload.Length, TestWait.Default);
        StreamIo.AssertBytesEqual(payload, received, "transfer after malformed reports");
        Assert.Equal(0, await StreamIo.ReadEofAsync(pair.B.Stream, TestWait.Short));
        Assert.Equal(0, Interlocked.Read(ref repairDatagrams));

        byte[] SingleEntry(TestReportEntry entry, byte reportFlags = 0)
            => WireTestPackets.ReportPacket(id, peer, 1, 1, [entry], reportFlags);
    }

    private static byte[] WithHeaderField(byte[] datagram, int offset, byte value)
    {
        byte[] copy = (byte[])datagram.Clone();
        copy[offset] = value;
        return copy;
    }

    private static byte[] ReplaceBodyReserved(byte[] report, uint reserved)
    {
        byte[] copy = (byte[])report.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(StreamCoreWire.HeaderBytes + 16, 4), reserved);
        return copy;
    }

    [Fact]
    public async Task FloodOfForgedStructurallyValidReports_IsRateAndQueueBounded_AndLegitDataStillFlows()
    {
        ProtocolConfig config = TestConfigs.ReportCap();
        SessionPair pair = SessionPair.Create(config, seed: 33);
        try
        {
            int blockBytes = checked(config.K * config.SymbolBytes);
            byte[] blockPayload = StreamIo.RandomBytes(blockBytes, 91);
            byte[] extraPayload = StreamIo.RandomBytes(512, 92);

            byte[]? capturedReport = null;
            long maxSequence = 0;
            long repairBytesSent = 0;
            long repairPacketsSent = 0;
            var gate = new object();

            pair.TransportA.OutgoingTap = datagram =>
            {
                if (!StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info) || info.Direction != StreamCoreRole.Initiator) return;
                // Only data-plane packets carry datagram sequence numbers; Report packets reuse the header
                // sequence field for their own report sequence and must not raise the forged largest-seq watermark.
                if (info.Kind is StreamCorePacketKind.Data or StreamCorePacketKind.Parity or StreamCorePacketKind.RepairData or StreamCorePacketKind.End)
                {
                    lock (gate)
                    {
                        if (info.Sequence > maxSequence) maxSequence = info.Sequence;
                    }
                }
                if (info.Kind == StreamCorePacketKind.RepairData)
                {
                    Interlocked.Add(ref repairBytesSent, datagram.Length);
                    Interlocked.Increment(ref repairPacketsSent);
                }
            };
            pair.TransportB.OutgoingTap = datagram =>
            {
                if (Volatile.Read(ref capturedReport) is not null) return;
                if (!StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info) || info.Kind != StreamCorePacketKind.Report) return;
                if (info.DataCount < 1 || !HasNonGapEntryForBlock(datagram, 0)) return;
                byte[] copy = datagram.ToArray();
                if (Interlocked.CompareExchange(ref capturedReport, copy, null) is not null) return;
                lock (gate)
                {
                    // Freeze the exchange: A never receives another real report and A->B data/repair is dropped.
                    pair.TransportB.DropOutgoing = _ => true;
                    pair.TransportA.DropOutgoing = bytes =>
                        StreamCoreWire.TryParsePacketInfo(bytes, out StreamCorePacketInfo aInfo)
                        && aInfo.Direction == StreamCoreRole.Initiator
                        && aInfo.Kind is StreamCorePacketKind.Data or StreamCorePacketKind.Parity or StreamCorePacketKind.RepairData;
                }
            };

            int droppedInitial = 0;
            pair.TransportA.DropOutgoing = datagram =>
            {
                if (!StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info)) return false;
                if (info.Kind == StreamCorePacketKind.Data
                    && info.Direction == StreamCoreRole.Initiator
                    && info.BlockId == 0
                    && info.Index < 2
                    && Interlocked.Increment(ref droppedInitial) <= 2)
                {
                    return true;
                }
                return false;
            };

            await pair.A.Stream.WriteAsync(blockPayload.AsMemory());
            await TestWait.UntilAsync(() => Volatile.Read(ref capturedReport) is not null, TimeSpan.FromSeconds(5), "receiver to emit a Report after two DATA symbols were lost");

            byte[] report = Volatile.Read(ref capturedReport)!;
            Assert.True(report.Length >= StreamCoreWire.HeaderBytes + StreamCoreWire.ReportFixedBytes + StreamCoreWire.ReportEntryBytes, $"Captured report too short: {report.Length} B.");
            Assert.True(StreamCoreWire.TryParsePacketInfo(report, out StreamCorePacketInfo reportInfo), "Captured report is not wire-v2.");
            Assert.Equal(StreamCorePacketKind.Report, reportInfo.Kind);
            Assert.Equal(StreamCoreRole.Responder, reportInfo.Direction);
            Assert.InRange((int)report[38], 1, StreamCoreWire.MaxReportEntries);
            Assert.Equal((int)reportInfo.DataCount, (int)report[38]);
            Assert.True(NonGapEntryCount(report) >= 1, "Captured report has no non-gap entry for the damaged block.");

            long repairBytesBeforeFlood = Interlocked.Read(ref repairBytesSent);
            long repairPacketsBeforeFlood = Interlocked.Read(ref repairPacketsSent);
            StreamCoreSessionStats statsBeforeFlood = pair.A.GetStats();
            uint originalSeq = GetReportSeq(report);
            uint originalLargest = GetLargestSeq(report);
            const int forgedCount = 1000;
            var floodWatch = Stopwatch.StartNew();
            for (int i = 0; i < forgedCount; i++)
            {
                long seen = Interlocked.Read(ref maxSequence);
                uint largest = (uint)Math.Max(originalLargest, seen);
                byte[] forged = WithReportSeq(report, originalSeq + 1u + (uint)i, largest);
                pair.TransportA.InjectInbound(forged);
            }

            // The sender's settle guard intentionally ignores missing-symbol claims until the block has aged
            // past one RTT-plus-margin (here the 25 ms repair floor). Keep presenting fresh forged reports
            // beyond that floor so the rate/queue limiters are exercised by reports the sender may act on.
            uint postFloodSeq = originalSeq + 1u + (uint)forgedCount;
            var postFloodWatch = Stopwatch.StartNew();
            while (postFloodWatch.Elapsed < TimeSpan.FromSeconds(3))
            {
                long seen = Interlocked.Read(ref maxSequence);
                uint largest = (uint)Math.Max(originalLargest, seen);
                pair.TransportA.InjectInbound(WithReportSeq(report, postFloodSeq++, largest));
                StreamCoreSessionStats s = pair.A.GetStats();
                if (s.RepairBytesQueued > 0
                    && s.RepairQueueHighWatermarkBytes > 0
                    && (s.RepairBytesRateLimited + s.RepairBytesReportLimited + s.RepairQueueDropped) > 0)
                    break;
                await Task.Delay(5);
            }

            await TestWait.UntilAsync(
                () =>
                {
                    StreamCoreSessionStats s = pair.A.GetStats();
                    return s.RepairBytesQueued > 0
                        && s.RepairQueueHighWatermarkBytes > 0
                        && (s.RepairBytesRateLimited + s.RepairBytesReportLimited + s.RepairQueueDropped) > 0;
                },
                TimeSpan.FromSeconds(5),
                "forged report flood to exercise repair rate/queue limits");
            await Task.Delay(300);
            floodWatch.Stop();

            StreamCoreSessionStats stats = pair.A.GetStats();
            long observedRepairBytes = Interlocked.Read(ref repairBytesSent) - repairBytesBeforeFlood;
            long observedRepairPackets = Interlocked.Read(ref repairPacketsSent) - repairPacketsBeforeFlood;
            double allowed = config.RepairBytesPerSecond * (floodWatch.Elapsed.TotalSeconds + 1.0)
                + config.RepairBytesPerReport * 8.0
                + config.MaxRepairQueueBytes
                + 4.0 * config.RepairBytesPerReport;
            Assert.True(observedRepairBytes > 0, "Some forged reports should have produced bounded repairs.");
            Assert.True(observedRepairBytes <= allowed, $"Forged reports produced {observedRepairBytes} B of RepairData ({observedRepairPackets} packets) in {floodWatch.ElapsedMilliseconds} ms; allowed bound {allowed:0} B.");
            Assert.True(observedRepairBytes < forgedCount * config.RepairBytesPerReport / 4, "Repair traffic scaled nearly linearly with forged report count.");
            Assert.True(stats.RepairBytesQueued > statsBeforeFlood.RepairBytesQueued, "RepairBytesQueued must account for accepted repairs.");
            Assert.True(stats.RepairQueueHighWatermarkBytes <= config.MaxRepairQueueBytes, $"RepairQueueHighWatermarkBytes={stats.RepairQueueHighWatermarkBytes} exceeds MaxRepairQueueBytes={config.MaxRepairQueueBytes}.");
            Assert.True(stats.RepairQueueBytes <= config.MaxRepairQueueBytes, $"RepairQueueBytes={stats.RepairQueueBytes} exceeds MaxRepairQueueBytes={config.MaxRepairQueueBytes}.");
            Assert.True(stats.RepairQueueCount <= config.MaxRepairQueueItems, $"RepairQueueCount={stats.RepairQueueCount} exceeds MaxRepairQueueItems={config.MaxRepairQueueItems}.");
            Assert.True(stats.RepairBytesRateLimited + stats.RepairBytesReportLimited + stats.RepairQueueDropped > 0, "No rate/report/queue limit was exercised by 1000 forged reports.");

            long quietStart = Interlocked.Read(ref repairBytesSent);
            await Task.Delay(400);
            long quietDelta = Interlocked.Read(ref repairBytesSent) - quietStart;
            Assert.True(quietDelta <= config.RepairBytesPerReport * 4, $"Repair traffic kept growing without new reports: {quietDelta} B in 400 ms.");

            // Legitimate data must still flow after the poison/flood, using the same session.
            pair.TransportA.DropOutgoing = null;
            pair.TransportB.DropOutgoing = null;
            await pair.A.Stream.WriteAsync(extraPayload.AsMemory());
            await pair.A.CompleteWritingAsync().WithDeadline(TestWait.Default, "post-flood CompleteWritingAsync");

            Task<byte[]> readTask = Task.Run(async () =>
            {
                byte[] head = await StreamIo.ReadExactlyAsync(pair.B.Stream, blockBytes, TestWait.Default);
                byte[] extra = await StreamIo.ReadExactlyAsync(pair.B.Stream, extraPayload.Length, TestWait.Default);
                Assert.Equal(0, await StreamIo.ReadEofAsync(pair.B.Stream, TestWait.Default));
                byte[] combined = new byte[head.Length + extra.Length];
                head.CopyTo(combined, 0);
                extra.CopyTo(combined, head.Length);
                return combined;
            });

            uint nextForgedSeq = postFloodSeq;
            var recoveryWatch = Stopwatch.StartNew();
            while (!readTask.IsCompleted && recoveryWatch.Elapsed < TimeSpan.FromSeconds(15))
            {
                long seen = Interlocked.Read(ref maxSequence);
                uint largest = (uint)Math.Max(originalLargest, seen);
                byte[] refresh = WithReportSeq(report, nextForgedSeq++, largest);
                pair.TransportA.InjectInbound(refresh);
                await Task.Delay(25);
            }
            byte[] all = await readTask.WithDeadline(TestWait.Default, "legit data delivery after forged report flood");
            byte[] expected = new byte[blockPayload.Length + extraPayload.Length];
            blockPayload.CopyTo(expected, 0);
            extraPayload.CopyTo(expected, blockPayload.Length);
            StreamIo.AssertBytesEqual(expected, all, "post-flood legitimate data");
            Assert.True(pair.B.GetStats().IsFullyDelivered, "Receiver must mark full delivery after recovery and EOF.");
        }
        finally
        {
            await pair.DisposeAsync();
        }
        await pair.TransportA.WaitForQuiescenceAsync(TestWait.Short);
        await pair.TransportB.WaitForQuiescenceAsync(TestWait.Short);
    }

    [Fact]
    public async Task ReplayedReport_IsDeduplicated_DoesNotAmplifyRepair_AndSessionContinues()
    {
        ProtocolConfig config = TestConfigs.Small(baseParityRows: 1, maxExtraRepairRows: 0, repairMinIntervalMs: 5, reportIntervalMs: 1);
        await using SessionPair pair = SessionPair.Create(config, seed: 57);
        int blockBytes = checked(config.K * config.SymbolBytes);
        byte[] blockPayload = StreamIo.RandomBytes(blockBytes, 101);
        byte[]? capturedReport = null;
        long repairBytes = 0;
        pair.TransportA.OutgoingTap = datagram =>
        {
            if (StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info) && info.Kind == StreamCorePacketKind.RepairData)
            {
                Interlocked.Add(ref repairBytes, datagram.Length);
            }
        };
        int dropped = 0;
        pair.TransportA.DropOutgoing = datagram =>
        {
            if (!StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info)) return false;
            if (info.Kind == StreamCorePacketKind.Data && info.BlockId == 0 && info.Index < 2 && Interlocked.Increment(ref dropped) <= 2)
            {
                return true;
            }
            return false;
        };
        pair.TransportB.OutgoingTap = datagram =>
        {
            if (Volatile.Read(ref capturedReport) is not null) return;
            if (StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info)
                && info.Kind == StreamCorePacketKind.Report
                && info.DataCount >= 1
                && HasNonGapEntryForBlock(datagram, 0))
            {
                Volatile.Write(ref capturedReport, datagram.ToArray());
            }
        };

        await pair.A.Stream.WriteAsync(blockPayload.AsMemory());
        byte[] received = await StreamIo.ReadExactlyAsync(pair.B.Stream, blockBytes, TestWait.Default);
        StreamIo.AssertBytesEqual(blockPayload, received, "block recovered before replay");
        await TestWait.UntilAsync(() => Volatile.Read(ref capturedReport) is not null, TestWait.Short, "capturing a legitimate Report");
        byte[] report = Volatile.Read(ref capturedReport)!;
        await Task.Delay(150);
        StreamCoreSessionStats before = pair.A.GetStats();
        long bytesBefore = Interlocked.Read(ref repairBytes);
        for (int i = 0; i < 10; i++)
        {
            pair.TransportA.InjectInbound(report);
        }
        await TestWait.UntilAsync(
            () =>
            {
                StreamCoreSessionStats s = pair.A.GetStats();
                return s.ReplayReports + s.InvalidReports > before.ReplayReports + before.InvalidReports;
            },
            TimeSpan.FromSeconds(2),
            "replayed report to be counted");
        await Task.Delay(200);
        long replayRepairBytes = Interlocked.Read(ref repairBytes) - bytesBefore;
        Assert.True(replayRepairBytes <= config.PacketWireBytes * 2, $"Replaying one report 10 times produced {replayRepairBytes} B of additional RepairData.");
        Assert.Equal(blockBytes, pair.B.GetStats().AppBytesReceived);

        byte[] followup = StreamIo.RandomBytes(700, 102);
        await pair.A.Stream.WriteAsync(followup.AsMemory());
        byte[] followupReceived = await StreamIo.ReadExactlyAsync(pair.B.Stream, followup.Length, TestWait.Default);
        StreamIo.AssertBytesEqual(followup, followupReceived, "transfer after replayed reports");
        await pair.A.CompleteWritingAsync().WithDeadline(TestWait.Short, "replay-test CompleteWritingAsync");
        Assert.Equal(0, await StreamIo.ReadEofAsync(pair.B.Stream, TestWait.Default));
    }
}
