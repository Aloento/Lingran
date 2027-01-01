using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Lingran.StreamCore;

/// <summary>Thread-safe control-plane REPORT authentication state shared by one duplex session. When a 32-byte key
/// is enabled, outgoing REPORT frames carry FlagReportAuthenticated plus a 16-byte truncated HMAC-SHA256 tag over
/// the complete header+fixed+entries frame, and incoming reports must verify before any sender state is changed.
/// Works for wire v2 (flags at byte 21, 40-byte header) and v3 (flags in the low byte of aux at byte 20, 27-byte
/// header with implicit payload length). The HMAC key still derives from the full 16-byte session id.</summary>
internal sealed class ReportAuthentication
{
    private byte[]? _key;

    public bool IsEnabled => Volatile.Read(ref _key) is not null;
    public byte[]? KeySnapshot => Volatile.Read(ref _key);

    public void Enable(ReadOnlySpan<byte> key)
    {
        if (key.Length != StreamCoreWire.ReportAuthKeyBytes)
            throw new ArgumentException($"Report authentication key must be {StreamCoreWire.ReportAuthKeyBytes} bytes.", nameof(key));
        Volatile.Write(ref _key, key.ToArray());
    }

    public static void SignReport(Span<byte> reportWithTag, int untaggedLength, ReadOnlySpan<byte> key)
    {
        if (key.Length != StreamCoreWire.ReportAuthKeyBytes) throw new ArgumentException("Report authentication key must be 32 bytes.", nameof(key));
        if (untaggedLength < 4 || reportWithTag.Length < 4) throw new ArgumentException("Report is too short.", nameof(untaggedLength));
        if (reportWithTag.Length < untaggedLength + StreamCoreWire.ReportAuthTagBytes) throw new ArgumentException("Report buffer cannot hold the authentication tag.", nameof(reportWithTag));
        if (reportWithTag[0] != (byte)'T' || reportWithTag[1] != (byte)'S' || reportWithTag[3] != (byte)StreamCorePacketKind.Report)
            throw new ArgumentException("Buffer is not a StreamCore REPORT.", nameof(reportWithTag));
        byte version = reportWithTag[2];
        if (version == StreamCoreWire.Version)
        {
            if (untaggedLength < StreamCoreWire.HeaderBytes + StreamCoreWire.ReportFixedBytes) throw new ArgumentException("Report is too short.", nameof(untaggedLength));
            ushort payloadLength = BinaryPrimitives.ReadUInt16LittleEndian(reportWithTag.Slice(22, 2));
            if (payloadLength != untaggedLength - StreamCoreWire.HeaderBytes) throw new ArgumentException("Report header payload length does not match the untagged frame length.", nameof(reportWithTag));
            reportWithTag[21] |= StreamCoreWire.FlagReportAuthenticated;
            BinaryPrimitives.WriteUInt16LittleEndian(reportWithTag.Slice(22, 2), (ushort)(payloadLength + StreamCoreWire.ReportAuthTagBytes));
        }
        else if (version == StreamCoreWire.Version3)
        {
            if (untaggedLength < StreamCoreWire.CompactHeaderBytes + StreamCoreWire.ReportFixedBytes) throw new ArgumentException("Report is too short.", nameof(untaggedLength));
            if (untaggedLength - StreamCoreWire.CompactHeaderBytes > ushort.MaxValue) throw new ArgumentException("Report is too long.", nameof(untaggedLength));
            // v3 flags live in the low byte of aux; the payload length stays implicit in the datagram length.
            reportWithTag[20] |= StreamCoreWire.FlagReportAuthenticated;
        }
        else
        {
            throw new ArgumentException("Buffer is not a StreamCore REPORT.", nameof(reportWithTag));
        }
        Span<byte> fullTag = stackalloc byte[32];
        HMACSHA256.HashData(key, reportWithTag.Slice(0, untaggedLength), fullTag);
        fullTag.Slice(0, StreamCoreWire.ReportAuthTagBytes).CopyTo(reportWithTag.Slice(untaggedLength, StreamCoreWire.ReportAuthTagBytes));
        CryptographicOperations.ZeroMemory(fullTag);
    }

    public static bool TryVerifyReport(ReadOnlySpan<byte> packet, ReadOnlySpan<byte> key)
    {
        if (key.Length != StreamCoreWire.ReportAuthKeyBytes) return false;
        if (packet.Length < 4 || packet[0] != (byte)'T' || packet[1] != (byte)'S' || packet[3] != (byte)StreamCorePacketKind.Report) return false;
        byte version = packet[2];
        if (version == StreamCoreWire.Version)
        {
            if (packet.Length < StreamCoreWire.HeaderBytes + StreamCoreWire.ReportFixedBytes + StreamCoreWire.ReportAuthTagBytes) return false;
            if ((packet[21] & StreamCoreWire.FlagReportAuthenticated) == 0) return false;
            if (BinaryPrimitives.ReadUInt16LittleEndian(packet.Slice(22, 2)) != packet.Length - StreamCoreWire.HeaderBytes) return false;
        }
        else if (version == StreamCoreWire.Version3)
        {
            if (packet.Length < StreamCoreWire.CompactHeaderBytes + StreamCoreWire.ReportFixedBytes + StreamCoreWire.ReportAuthTagBytes) return false;
            if ((packet[20] & StreamCoreWire.FlagReportAuthenticated) == 0) return false;
        }
        else
        {
            return false;
        }
        int signedLength = packet.Length - StreamCoreWire.ReportAuthTagBytes;
        Span<byte> computed = stackalloc byte[32];
        HMACSHA256.HashData(key, packet.Slice(0, signedLength), computed);
        bool ok = CryptographicOperations.FixedTimeEquals(computed.Slice(0, StreamCoreWire.ReportAuthTagBytes), packet.Slice(signedLength, StreamCoreWire.ReportAuthTagBytes));
        CryptographicOperations.ZeroMemory(computed);
        return ok;
    }
}