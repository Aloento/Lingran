using System.Net.Sockets;
using Lingran.StreamCore;

namespace Lingran.FastTcp.Appearance;

/// <summary>
/// Explicit geometry coupling between the FastTCP TLS-record look and StreamCore wire v3. The global UDP default
/// remains 1412 symbol bytes, but a record-look segment adds a 5-byte TLS record header and an IP/TCP header, so a
/// 1500-byte IPv6 path only permits 1408 symbol bytes (1396 when TCP timestamps consume 12 option bytes). Session
/// factories built through this type always select the fitting geometry and reject an explicitly invalid config.
/// </summary>
public static class FakeTcpStreamCoreGeometry
{
    public const int RecordLookSymbolBytes = 1408;
    public const int RecordLookSymbolBytesWithTimestamps = 1396;

    /// <summary>Largest StreamCore symbol payload that fits the record-look MTU for the given path and wire version.</summary>
    public static int GetAllowedSymbolBytes(bool isIpv6 = true, bool tcpTimestamps = false, int mtuBytes = FakeTcpTlsRecordLook.StandardMtuBytes, bool enableWireV3 = true)
    {
        int maxDatagram = FakeTcpTlsRecordLook.GetMaxDatagramBytes(mtuBytes, isIpv6, tcpTimestamps);
        int header = enableWireV3 ? StreamCoreWire.CompactHeaderBytes : StreamCoreWire.HeaderBytes;
        int geometryBound = maxDatagram - header;
        int policyCap = tcpTimestamps ? RecordLookSymbolBytesWithTimestamps : RecordLookSymbolBytes;
        return Math.Min(geometryBound, policyCap);
    }

    /// <summary>Throws when a supplied protocol config cannot be carried by the record-look appearance at this MTU.</summary>
    public static void ValidateForRecordLook(ProtocolConfig config, bool isIpv6 = true, bool tcpTimestamps = false, int mtuBytes = FakeTcpTlsRecordLook.StandardMtuBytes)
    {
        ArgumentNullException.ThrowIfNull(config);
        int allowed = GetAllowedSymbolBytes(isIpv6, tcpTimestamps, mtuBytes, config.EnableWireV3);
        if (config.SymbolBytes > allowed)
        {
            throw new ArgumentException("StreamCore SymbolBytes=" + config.SymbolBytes + " exceeds the record-look budget of " + allowed + " bytes for ipv6=" + isIpv6 + ", tcpTimestamps=" + tcpTimestamps + ", mtu=" + mtuBytes + ", wireV3=" + config.EnableWireV3 + "; build the config through FakeTcpStreamCoreGeometry or CreateSessionProtocolConfig so it uses 1408 (1396 with TCP timestamps).", nameof(config));
        }
    }

    /// <summary>
    /// Session-factory helper: invokes <paramref name="build"/> with the negotiated symbol length (1408, or 1396 with
    /// TCP timestamps) and validates the resulting config before a session starts. Callers pass the returned config to
    /// StreamCoreTlsClientOptions/StreamCoreTlsServerOptions or any StreamCoreDuplexSession factory.
    /// </summary>
    public static ProtocolConfig CreateSessionProtocolConfig(Func<int, ProtocolConfig> build, bool isIpv6, bool recordLook, bool tcpTimestamps, int mtuBytes)
    {
        ArgumentNullException.ThrowIfNull(build);
        int suggested = recordLook ? GetAllowedSymbolBytes(isIpv6, tcpTimestamps, mtuBytes, enableWireV3: true) : new ProtocolConfig().SymbolBytes;
        ProtocolConfig config = build(suggested);
        if (recordLook) ValidateForRecordLook(config, isIpv6, tcpTimestamps, mtuBytes);
        return config;
    }
}
