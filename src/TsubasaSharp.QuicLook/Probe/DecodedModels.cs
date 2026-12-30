namespace TsubasaSharp.QuicLook.Probe;

public sealed record DecodedExtension(ushort Id, byte[] Data);
public sealed record DecodedKeyShare(ushort Group, byte[] Key);
public sealed record DecodedTransportParameter(ulong Id, byte[] Value, int EncodedIdLength);
public sealed record DecodedPacket(int Length, int DcIdLength, int ScidLength, int TokenLength, int PacketNumberLength, string[] Frames);

public sealed record DecodedClientHello(
    int TotalLength,
    ushort LegacyVersion,
    byte[] Random,
    byte[] SessionId,
    ushort[] CipherSuites,
    byte[] CompressionMethods,
    DecodedExtension[] Extensions,
    string? ServerName,
    string[] AlpnProtocols,
    ushort[] SupportedVersions,
    ushort[] SupportedGroups,
    ushort[] SignatureAlgorithms,
    DecodedKeyShare[] KeyShares,
    byte[] PskModes,
    byte[]? CompressCertificate,
    byte[]? TransportParametersRaw,
    DecodedTransportParameter[] TransportParameters,
    byte[]? EchPayload,
    byte[]? AlpsPayload,
    byte[]? DecoyCa34Payload)
{
    public DecodedExtension? FindExtension(ushort id) => Extensions.FirstOrDefault(e => e.Id == id);
    public byte[]? FindExtensionData(ushort id) => FindExtension(id)?.Data;
    public DecodedTransportParameter? FindTransportParameter(ulong id) => TransportParameters.FirstOrDefault(t => t.Id == id);
}

public sealed record DecodedFirstFlight(
    int FirstDatagramLength,
    bool FirstDatagramIsInitial,
    DecodedPacket[] Packets,
    int CryptoBytes,
    int MissingCryptoBytes,
    DecodedClientHello ClientHello);