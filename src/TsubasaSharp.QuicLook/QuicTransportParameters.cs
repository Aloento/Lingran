using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook;

/// <summary>Parsed RFC 9000 peer transport parameters. Integer values use RFC 9000 variable-length integer encoding.</summary>
public sealed class QuicTransportParameters
{
    public byte[]? OriginalDestinationConnectionId { get; init; }
    public ulong MaxIdleTimeoutMs { get; init; }
    public ulong MaxUdpPayloadSize { get; init; } = 65527;
    public ulong InitialMaxData { get; init; }
    public ulong InitialMaxStreamDataBidiLocal { get; init; }
    public ulong InitialMaxStreamDataBidiRemote { get; init; }
    public ulong InitialMaxStreamDataUni { get; init; }
    public ulong InitialMaxStreamsBidi { get; init; }
    public ulong InitialMaxStreamsUni { get; init; }
    public ulong AckDelayExponent { get; init; } = 3;
    public ulong MaxAckDelayMs { get; init; } = 25;
    public bool DisableActiveMigration { get; init; }
    public ulong ActiveConnectionIdLimit { get; init; } = 2;
    public byte[]? InitialSourceConnectionId { get; init; }
    public byte[]? RetrySourceConnectionId { get; init; }
    public ulong MaxDatagramFrameSize { get; init; }

    public static QuicTransportParameters Parse(ReadOnlySpan<byte> data)
    {
        QuicTransportParameters result = new();
        var seen = new HashSet<ulong>();
        int offset = 0;
        while (offset < data.Length)
        {
            (ulong id, int afterId) = QuicVarInt.Read(data, offset);
            if (!seen.Add(id)) throw new QuicProtocolException("Duplicate QUIC transport parameter 0x" + id.ToString("x") + ".");
            (ulong length, int afterLength) = QuicVarInt.Read(data, afterId);
            if (length > (ulong)(data.Length - afterLength)) throw new QuicProtocolException("Truncated QUIC transport parameter 0x" + id.ToString("x") + ".");
            ReadOnlySpan<byte> value = data.Slice(afterLength, (int)length);
            offset = checked(afterLength + (int)length);
            switch (id)
            {
                case 0x00: result = With(result, originalDestinationConnectionId: value.ToArray()); break;
                case 0x01: result = With(result, maxIdleTimeoutMs: ReadInteger(value)); break;
                case 0x02: if (value.Length != 16) throw new QuicProtocolException("stateless_reset_token must be 16 bytes."); break;
                case 0x03: result = With(result, maxUdpPayloadSize: ReadInteger(value)); break;
                case 0x04: result = With(result, initialMaxData: ReadInteger(value)); break;
                case 0x05: result = With(result, initialMaxStreamDataBidiLocal: ReadInteger(value)); break;
                case 0x06: result = With(result, initialMaxStreamDataBidiRemote: ReadInteger(value)); break;
                case 0x07: result = With(result, initialMaxStreamDataUni: ReadInteger(value)); break;
                case 0x08: result = With(result, initialMaxStreamsBidi: ReadInteger(value)); break;
                case 0x09: result = With(result, initialMaxStreamsUni: ReadInteger(value)); break;
                case 0x0a: result = With(result, ackDelayExponent: ReadInteger(value)); break;
                case 0x0b: result = With(result, maxAckDelayMs: ReadInteger(value)); break;
                case 0x0c: if (value.Length != 0) throw new QuicProtocolException("disable_active_migration must be empty."); result = With(result, disableActiveMigration: true); break;
                case 0x0e: result = With(result, activeConnectionIdLimit: ReadInteger(value)); break;
                case 0x0f: result = With(result, initialSourceConnectionId: value.ToArray()); break;
                case 0x10: result = With(result, retrySourceConnectionId: value.ToArray()); break;
                case 0x20: result = With(result, maxDatagramFrameSize: ReadInteger(value)); break;
                default: break;
            }
        }
        return result;
    }

    private static ulong ReadInteger(ReadOnlySpan<byte> value)
    {
        if (value.Length is not (1 or 2 or 4 or 8))
            throw new QuicProtocolException("QUIC transport parameter integer length must be 1, 2, 4 or 8 bytes; got " + value.Length + ".");
        (ulong result, int next) = QuicVarInt.Read(value, 0);
        if (next != value.Length) throw new QuicProtocolException("QUIC transport parameter integer has trailing bytes.");
        return result;
    }

    private static QuicTransportParameters With(
        QuicTransportParameters source,
        byte[]? originalDestinationConnectionId = null,
        ulong? maxIdleTimeoutMs = null, ulong? maxUdpPayloadSize = null, ulong? initialMaxData = null,
        ulong? initialMaxStreamDataBidiLocal = null, ulong? initialMaxStreamDataBidiRemote = null,
        ulong? initialMaxStreamDataUni = null, ulong? initialMaxStreamsBidi = null, ulong? initialMaxStreamsUni = null,
        ulong? ackDelayExponent = null, ulong? maxAckDelayMs = null, bool? disableActiveMigration = null,
        ulong? activeConnectionIdLimit = null, byte[]? initialSourceConnectionId = null, byte[]? retrySourceConnectionId = null,
        ulong? maxDatagramFrameSize = null) => new()
    {
        OriginalDestinationConnectionId = originalDestinationConnectionId ?? source.OriginalDestinationConnectionId,
        MaxIdleTimeoutMs = maxIdleTimeoutMs ?? source.MaxIdleTimeoutMs,
        MaxUdpPayloadSize = maxUdpPayloadSize ?? source.MaxUdpPayloadSize,
        InitialMaxData = initialMaxData ?? source.InitialMaxData,
        InitialMaxStreamDataBidiLocal = initialMaxStreamDataBidiLocal ?? source.InitialMaxStreamDataBidiLocal,
        InitialMaxStreamDataBidiRemote = initialMaxStreamDataBidiRemote ?? source.InitialMaxStreamDataBidiRemote,
        InitialMaxStreamDataUni = initialMaxStreamDataUni ?? source.InitialMaxStreamDataUni,
        InitialMaxStreamsBidi = initialMaxStreamsBidi ?? source.InitialMaxStreamsBidi,
        InitialMaxStreamsUni = initialMaxStreamsUni ?? source.InitialMaxStreamsUni,
        AckDelayExponent = ackDelayExponent ?? source.AckDelayExponent,
        MaxAckDelayMs = maxAckDelayMs ?? source.MaxAckDelayMs,
        DisableActiveMigration = disableActiveMigration ?? source.DisableActiveMigration,
        ActiveConnectionIdLimit = activeConnectionIdLimit ?? source.ActiveConnectionIdLimit,
        InitialSourceConnectionId = initialSourceConnectionId ?? source.InitialSourceConnectionId,
        RetrySourceConnectionId = retrySourceConnectionId ?? source.RetrySourceConnectionId,
        MaxDatagramFrameSize = maxDatagramFrameSize ?? source.MaxDatagramFrameSize,
    };
}
