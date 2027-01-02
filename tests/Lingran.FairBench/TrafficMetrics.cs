using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Lingran.FairBench;

/// <summary>Fixed-size framing for the fair-3traffic UDP benchmarks. The header is benchmark framing, not application payload or wire bytes.</summary>
public readonly record struct TrafficHeader(byte Kind, byte Direction, uint Sequence, ushort PayloadLength, long SendTicks, ulong FlowTag);

public enum TrafficValidation { Delivered, Duplicate, Corrupt, Unknown }

public static class TrafficPacketCodec
{
    public const int HeaderBytes = 32;
    public const byte Version = 1;
    public const byte KindEchoRequest = 1;
    public const byte KindEchoReply = 2;
    public const byte KindStream = 3;
    public const byte DirectionClient = 1;
    public const byte DirectionPeer = 2;
    public const uint Magic = 0x314E5254u;
    public const int MaxPayloadBytes = 65000;

    public static void WriteHeader(Span<byte> destination, TrafficHeader header)
    {
        if (destination.Length < HeaderBytes) throw new ArgumentException("header buffer too small");
        if (header.PayloadLength > MaxPayloadBytes) throw new ArgumentException("payload length exceeds UDP benchmark bound");
        BinaryPrimitives.WriteUInt32LittleEndian(destination[0..4], Magic);
        destination[4] = Version;
        destination[5] = header.Kind;
        destination[6] = header.Direction;
        destination[7] = 0;
        BinaryPrimitives.WriteUInt32LittleEndian(destination[8..12], header.Sequence);
        BinaryPrimitives.WriteUInt16LittleEndian(destination[12..14], header.PayloadLength);
        BinaryPrimitives.WriteUInt16LittleEndian(destination[14..16], 0);
        BinaryPrimitives.WriteInt64LittleEndian(destination[16..24], header.SendTicks);
        BinaryPrimitives.WriteUInt64LittleEndian(destination[24..32], header.FlowTag);
    }

    public static bool TryParseHeader(ReadOnlySpan<byte> datagram, out TrafficHeader header)
    {
        header = default;
        if (datagram.Length < HeaderBytes) return false;
        if (BinaryPrimitives.ReadUInt32LittleEndian(datagram[0..4]) != Magic) return false;
        if (datagram[4] != Version || datagram[7] != 0 || BinaryPrimitives.ReadUInt16LittleEndian(datagram[14..16]) != 0) return false;
        ushort payloadLength = BinaryPrimitives.ReadUInt16LittleEndian(datagram[12..14]);
        if (payloadLength > MaxPayloadBytes) return false;
        header = new TrafficHeader(
            datagram[5], datagram[6],
            BinaryPrimitives.ReadUInt32LittleEndian(datagram[8..12]),
            payloadLength,
            BinaryPrimitives.ReadInt64LittleEndian(datagram[16..24]),
            BinaryPrimitives.ReadUInt64LittleEndian(datagram[24..32]));
        return true;
    }

    public static byte[] BuildPacket(TrafficHeader header, ReadOnlySpan<byte> payload)
    {
        if (payload.Length != header.PayloadLength) throw new ArgumentException("payload length does not match header");
        byte[] packet = new byte[HeaderBytes + payload.Length];
        WriteHeader(packet, header);
        payload.CopyTo(packet.AsSpan(HeaderBytes));
        return packet;
    }

    /// <summary>Rewrites only the kind byte of an already validated packet into an echo reply, preserving sequence, timestamp, flow tag and payload.</summary>
    public static void RewriteAsEchoReply(Span<byte> datagram)
    {
        if (datagram.Length < HeaderBytes) throw new ArgumentException("datagram too short");
        if (!TryParseHeader(datagram, out TrafficHeader header) || header.Kind != KindEchoRequest || datagram.Length != HeaderBytes + header.PayloadLength)
            throw new ArgumentException("datagram is not a valid echo request");
        datagram[5] = KindEchoReply;
    }
}

/// <summary>Canonical application payload for one UDP direction. Header bytes are never part of this payload.</summary>
public sealed class TrafficPayloadPlan
{
    public ulong Seed { get; }
    public int Datagrams { get; }
    public int DatagramBytes { get; }
    public long TotalPayloadBytes { get; }
    public byte[] Payload { get; }
    public byte[] Sha256 { get; }

    public TrafficPayloadPlan(ulong seed, int datagrams, int datagramBytes, long? totalPayloadBytes = null)
    {
        if (datagrams < 0) throw new ArgumentOutOfRangeException(nameof(datagrams));
        if (datagramBytes < 0 || datagramBytes > TrafficPacketCodec.MaxPayloadBytes) throw new ArgumentOutOfRangeException(nameof(datagramBytes));
        long maximum = (long)datagrams * datagramBytes;
        long total = totalPayloadBytes ?? maximum;
        if (total < 0 || total > maximum) throw new ArgumentOutOfRangeException(nameof(totalPayloadBytes), "total payload must fit within datagrams * datagramBytes");
        if (datagrams > 0 && datagramBytes > 0 && total < (long)(datagrams - 1) * datagramBytes + 1)
            throw new ArgumentOutOfRangeException(nameof(totalPayloadBytes), "each datagram before the last must carry a full payload");
        Seed = seed;
        Datagrams = datagrams;
        DatagramBytes = datagramBytes;
        TotalPayloadBytes = total;
        Payload = new byte[checked((int)total)];
        var generator = new PayloadGenerator(seed);
        generator.Fill(Payload);
        Sha256 = SHA256.HashData(Payload);
    }

    public int PayloadLength(int sequence)
    {
        if (sequence < 0 || sequence >= Datagrams) throw new ArgumentOutOfRangeException(nameof(sequence));
        long offset = (long)sequence * DatagramBytes;
        return checked((int)Math.Min(DatagramBytes, Math.Max(0, TotalPayloadBytes - offset)));
    }

    public ReadOnlySpan<byte> PayloadFor(int sequence)
    {
        long offset = (long)sequence * DatagramBytes;
        return Payload.AsSpan(checked((int)offset), PayloadLength(sequence));
    }
}

public static class TrafficMath
{
    public static string Hex(byte[] bytes) => Convert.ToHexStringLower(bytes);

    public static TrafficLatencySummary Summarize(List<double> samples)
    {
        if (samples.Count == 0) return new TrafficLatencySummary();
        double[] sorted = samples.ToArray();
        Array.Sort(sorted);
        double mean = 0;
        foreach (double value in sorted) mean += value;
        mean /= sorted.Length;
        return new TrafficLatencySummary
        {
            Samples = sorted.Length,
            MinMs = sorted[0],
            MeanMs = mean,
            P50Ms = ArgUtil.Percentile(sorted, 0.50),
            P95Ms = ArgUtil.Percentile(sorted, 0.95),
            P99Ms = ArgUtil.Percentile(sorted, 0.99),
            MaxMs = sorted[^1],
        };
    }
}

public sealed class TrafficLatencySummary
{
    public int Samples { get; set; }
    public double? MinMs { get; set; }
    public double? MeanMs { get; set; }
    public double? P50Ms { get; set; }
    public double? P95Ms { get; set; }
    public double? P99Ms { get; set; }
    public double? MaxMs { get; set; }
}

public sealed class TrafficDirectionReport
{
    public string Direction { get; set; } = "forward";
    public string LatencyKind { get; set; } = "rtt";
    public string LatencyClockDomain { get; set; } = "same-host-stopwatch";
    public bool CrossHostLatencyValid { get; set; }
    public int ExpectedDatagrams { get; set; }
    public long ExpectedAppBytes { get; set; }
    public int SentDatagrams { get; set; }
    public int WarmupDatagrams { get; set; }
    public int MeasuredDatagrams { get; set; }
    public int UniqueValidDatagrams { get; set; }
    public int MissingDatagrams { get; set; }
    public int MissingMeasuredDatagrams { get; set; }
    public int DuplicateDatagrams { get; set; }
    public int CorruptDatagrams { get; set; }
    public int UnknownDatagrams { get; set; }
    public int OutOfOrderDatagrams { get; set; }
    public long SentAppBytes { get; set; }
    public long DeliveredAppBytes { get; set; }
    public long MeasuredSentAppBytes { get; set; }
    public long MeasuredDeliveredAppBytes { get; set; }
    public long BenchHeaderBytesSent { get; set; }
    public long BenchDatagramBytesSent { get; set; }
    public double? DeliveryRate { get; set; }
    public double? DeliveryRateOfSent { get; set; }
    public double? DeliveryRateMeasured { get; set; }
    public double? GoodputMbps { get; set; }
    public double? PpsSent { get; set; }
    public double? PpsDelivered { get; set; }
    public TrafficLatencySummary LatencyMs { get; set; } = new();
    public string ExpectedPayloadSha256 { get; set; } = "";
    public string? ReceivedPayloadSha256 { get; set; }
    public bool ExactPayloadSha256 { get; set; }
    public string PayloadAccounting { get; set; } = "DeliveredAppBytes counts only unique datagrams whose payload matched the deterministic canonical bytes; Duplicate/Corrupt/Unknown packets are excluded. ExactPayloadSha256 requires every expected datagram, all expected bytes, zero corrupt and zero unknown packets.";
}

/// <summary>Per-direction deterministic loss/reorder/duplicate/latency accounting. Thread-safe between one sender and one receiver.</summary>
public sealed class TrafficDirectionTracker
{
    private readonly object _gate = new();
    private readonly TrafficPayloadPlan _plan;
    private readonly int _warmupDatagrams;
    private readonly string _latencyClockDomain;
    private readonly bool _crossHostLatencyValid;
    private readonly byte[] _seen;
    private readonly byte[] _received;
    private readonly long[] _sendTicks;
    private readonly List<double> _latencies = new();
    private int _sentDatagrams;
    private int _uniqueValid;
    private int _measuredDelivered;
    private int _duplicate, _corrupt, _unknown, _outOfOrder, _highestSequence = -1;
    private long _sentAppBytes, _deliveredAppBytes, _measuredSentAppBytes, _measuredDeliveredAppBytes;
    private long _firstMeasuredSendTick, _lastMeasuredSendTick, _lastMeasuredReceiveTick;
    private bool _finalized;

    public string Direction { get; }
    public string LatencyKind { get; }
    public TrafficPayloadPlan Plan => _plan;

    public TrafficDirectionTracker(string direction, TrafficPayloadPlan plan, int warmupDatagrams, string latencyKind, string latencyClockDomain, bool crossHostLatencyValid)
    {
        if (warmupDatagrams < 0 || warmupDatagrams > plan.Datagrams) throw new ArgumentOutOfRangeException(nameof(warmupDatagrams));
        Direction = direction;
        _plan = plan;
        _warmupDatagrams = warmupDatagrams;
        LatencyKind = latencyKind;
        _latencyClockDomain = latencyClockDomain;
        _crossHostLatencyValid = crossHostLatencyValid;
        _seen = new byte[plan.Datagrams];
        _received = new byte[checked((int)plan.TotalPayloadBytes)];
        _sendTicks = new long[plan.Datagrams];
    }

    public int ExpectedDatagrams => _plan.Datagrams;
    public int WarmupDatagrams => _warmupDatagrams;
    public int SentDatagrams { get { lock (_gate) return _sentDatagrams; } }
    public int UniqueValidDatagrams { get { lock (_gate) return _uniqueValid; } }
    public long FirstMeasuredSendTick { get { lock (_gate) return _firstMeasuredSendTick; } }
    public long LastMeasuredReceiveTick { get { lock (_gate) return _lastMeasuredReceiveTick; } }

    public void RecordSent(int sequence, long tick)
    {
        if (sequence < 0 || sequence >= _plan.Datagrams) throw new ArgumentOutOfRangeException(nameof(sequence));
        int length = _plan.PayloadLength(sequence);
        lock (_gate)
        {
            if (_sendTicks[sequence] != 0) throw new InvalidOperationException("sequence recorded as sent twice: " + sequence.ToString(CultureInfo.InvariantCulture));
            _sendTicks[sequence] = tick;
            _sentDatagrams++;
            _sentAppBytes += length;
            if (sequence >= _warmupDatagrams)
            {
                _measuredSentAppBytes += length;
                if (_firstMeasuredSendTick == 0) _firstMeasuredSendTick = tick;
                _lastMeasuredSendTick = tick;
            }
        }
    }

    public TrafficValidation RecordReceived(int sequence, ReadOnlySpan<byte> payload, long packetSendTicks, long receiveTick, out TrafficHeader header)
    {
        header = default;
        lock (_gate)
        {
            if (sequence < 0 || sequence >= _plan.Datagrams)
            {
                _unknown++;
                return TrafficValidation.Unknown;
            }
            int length = _plan.PayloadLength(sequence);
            if (payload.Length != length || !payload.SequenceEqual(_plan.PayloadFor(sequence)))
            {
                _corrupt++;
                return TrafficValidation.Corrupt;
            }
            if (_seen[sequence] != 0)
            {
                _duplicate++;
                return TrafficValidation.Duplicate;
            }
            _seen[sequence] = 1;
            _uniqueValid++;
            _deliveredAppBytes += length;
            if (sequence < _highestSequence) _outOfOrder++;
            else _highestSequence = sequence;
            payload.CopyTo(_received.AsSpan(checked(sequence * _plan.DatagramBytes), length));
            if (sequence >= _warmupDatagrams)
            {
                _measuredDelivered++;
                _measuredDeliveredAppBytes += length;
                if (receiveTick > _lastMeasuredReceiveTick) _lastMeasuredReceiveTick = receiveTick;
                if (packetSendTicks > 0 && receiveTick >= packetSendTicks)
                    _latencies.Add((receiveTick - packetSendTicks) * 1000.0 / Stopwatch.Frequency);
            }
            return TrafficValidation.Delivered;
        }
    }

    public TrafficValidation RecordMalformed() { lock (_gate) { _corrupt++; return TrafficValidation.Corrupt; } }

    public TrafficDirectionReport Finalize(double runElapsedSeconds)
    {
        lock (_gate)
        {
            if (_finalized) throw new InvalidOperationException("tracker already finalized");
            _finalized = true;
            int measuredExpected = _plan.Datagrams - _warmupDatagrams;
            double windowSeconds = _firstMeasuredSendTick > 0 && _lastMeasuredReceiveTick > _firstMeasuredSendTick
                ? (_lastMeasuredReceiveTick - _firstMeasuredSendTick) / (double)Stopwatch.Frequency : 0;
            bool exact = _corrupt == 0 && _unknown == 0 && _uniqueValid == _plan.Datagrams
                && _deliveredAppBytes == _plan.TotalPayloadBytes && _sentDatagrams == _plan.Datagrams;
            string expectedHash = TrafficMath.Hex(_plan.Sha256);
            string? receivedHash = exact ? TrafficMath.Hex(SHA256.HashData(_received)) : null;
            long headerBytes = (long)_sentDatagrams * TrafficPacketCodec.HeaderBytes;
            return new TrafficDirectionReport
            {
                Direction = Direction,
                LatencyKind = LatencyKind,
                LatencyClockDomain = _latencyClockDomain,
                CrossHostLatencyValid = _crossHostLatencyValid,
                ExpectedDatagrams = _plan.Datagrams,
                ExpectedAppBytes = _plan.TotalPayloadBytes,
                SentDatagrams = _sentDatagrams,
                WarmupDatagrams = _warmupDatagrams,
                MeasuredDatagrams = measuredExpected,
                UniqueValidDatagrams = _uniqueValid,
                MissingDatagrams = _plan.Datagrams - _uniqueValid,
                MissingMeasuredDatagrams = measuredExpected - _measuredDelivered,
                DuplicateDatagrams = _duplicate,
                CorruptDatagrams = _corrupt,
                UnknownDatagrams = _unknown,
                OutOfOrderDatagrams = _outOfOrder,
                SentAppBytes = _sentAppBytes,
                DeliveredAppBytes = _deliveredAppBytes,
                MeasuredSentAppBytes = _measuredSentAppBytes,
                MeasuredDeliveredAppBytes = _measuredDeliveredAppBytes,
                BenchHeaderBytesSent = headerBytes,
                BenchDatagramBytesSent = _sentAppBytes + headerBytes,
                DeliveryRate = _plan.Datagrams > 0 ? _uniqueValid / (double)_plan.Datagrams : null,
                DeliveryRateOfSent = _sentDatagrams > 0 ? _uniqueValid / (double)_sentDatagrams : null,
                DeliveryRateMeasured = measuredExpected > 0 ? _measuredDelivered / (double)measuredExpected : null,
                GoodputMbps = windowSeconds > 0 ? _measuredDeliveredAppBytes * 8.0 / windowSeconds / 1e6 : null,
                PpsSent = runElapsedSeconds > 0 ? _sentDatagrams / runElapsedSeconds : null,
                PpsDelivered = runElapsedSeconds > 0 ? _uniqueValid / runElapsedSeconds : null,
                LatencyMs = TrafficMath.Summarize(_latencies),
                ExpectedPayloadSha256 = expectedHash,
                ReceivedPayloadSha256 = exact ? receivedHash : null,
                ExactPayloadSha256 = exact,
            };
        }
    }
}
public static class TrafficReportJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static string Serialize(object report) => JsonSerializer.Serialize(report, Options) + "\n";

    public static void Write(string path, object report)
    {
        string full = Path.GetFullPath(path);
        string? directory = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.WriteAllText(full, Serialize(report), new UTF8Encoding(false));
    }

    public static string SafeFileName(string value)
    {
        var builder = new StringBuilder();
        foreach (char ch in value) builder.Append(char.IsLetterOrDigit(ch) || ch is '-' or '_' or '.' ? ch : '-');
        return builder.ToString();
    }
}
