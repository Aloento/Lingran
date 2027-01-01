using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Lingran.StreamCore;

/// <summary>Thread-safe control-plane REPORT authentication state shared by one duplex session. When a 32-byte key
/// is enabled, outgoing REPORT frames carry FlagReportAuthenticated plus a 16-byte truncated HMAC-SHA256 tag over
/// the complete header+fixed+entries frame, and incoming reports must verify before any sender state is changed.</summary>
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
        if (untaggedLength < StreamCoreWire.HeaderBytes + StreamCoreWire.ReportFixedBytes) throw new ArgumentException("Report is too short.", nameof(untaggedLength));
        if (reportWithTag.Length < untaggedLength + StreamCoreWire.ReportAuthTagBytes) throw new ArgumentException("Report buffer cannot hold the authentication tag.", nameof(reportWithTag));
        if (reportWithTag[0] != (byte)'T' || reportWithTag[1] != (byte)'S' || reportWithTag[2] != StreamCoreWire.Version || reportWithTag[3] != (byte)StreamCorePacketKind.Report)
            throw new ArgumentException("Buffer is not a StreamCore wire-v2 REPORT.", nameof(reportWithTag));
        ushort payloadLength = BinaryPrimitives.ReadUInt16LittleEndian(reportWithTag.Slice(22, 2));
        if (payloadLength != untaggedLength - StreamCoreWire.HeaderBytes) throw new ArgumentException("Report header payload length does not match the untagged frame length.", nameof(reportWithTag));
        reportWithTag[21] |= StreamCoreWire.FlagReportAuthenticated;
        BinaryPrimitives.WriteUInt16LittleEndian(reportWithTag.Slice(22, 2), (ushort)(payloadLength + StreamCoreWire.ReportAuthTagBytes));
        Span<byte> fullTag = stackalloc byte[32];
        HMACSHA256.HashData(key, reportWithTag.Slice(0, untaggedLength), fullTag);
        fullTag.Slice(0, StreamCoreWire.ReportAuthTagBytes).CopyTo(reportWithTag.Slice(untaggedLength, StreamCoreWire.ReportAuthTagBytes));
        CryptographicOperations.ZeroMemory(fullTag);
    }

    public static bool TryVerifyReport(ReadOnlySpan<byte> packet, ReadOnlySpan<byte> key)
    {
        if (key.Length != StreamCoreWire.ReportAuthKeyBytes) return false;
        if (packet.Length < StreamCoreWire.HeaderBytes + StreamCoreWire.ReportFixedBytes + StreamCoreWire.ReportAuthTagBytes) return false;
        if (packet[0] != (byte)'T' || packet[1] != (byte)'S' || packet[2] != StreamCoreWire.Version || packet[3] != (byte)StreamCorePacketKind.Report) return false;
        if ((packet[21] & StreamCoreWire.FlagReportAuthenticated) == 0) return false;
        if (BinaryPrimitives.ReadUInt16LittleEndian(packet.Slice(22, 2)) != packet.Length - StreamCoreWire.HeaderBytes) return false;
        int signedLength = packet.Length - StreamCoreWire.ReportAuthTagBytes;
        Span<byte> computed = stackalloc byte[32];
        HMACSHA256.HashData(key, packet.Slice(0, signedLength), computed);
        bool ok = CryptographicOperations.FixedTimeEquals(computed.Slice(0, StreamCoreWire.ReportAuthTagBytes), packet.Slice(signedLength, StreamCoreWire.ReportAuthTagBytes));
        CryptographicOperations.ZeroMemory(computed);
        return ok;
    }
}
