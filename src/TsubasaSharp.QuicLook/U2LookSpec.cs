namespace TsubasaSharp.QuicLook;

/// <summary>Wire invariants measured from valid upstream U2 captures (approved evaluation plan v1.1 / Amendment 01).</summary>
public static class U2LookSpec
{
    public const ushort CipherAes128GcmSha256 = 0x1301;
    public const ushort CipherAes256GcmSha384 = 0x1302;
    public const ushort CipherChaCha20Poly1305Sha256 = 0x1303;
    public const ushort GroupX25519MlKem768 = 0x11ec;
    public const ushort GroupX25519 = 0x001d;
    public const ushort GroupSecp256r1 = 0x0017;
    public const ushort GroupSecp384r1 = 0x0018;
    public static ReadOnlySpan<ushort> CipherSuites => [0x1301, 0x1302, 0x1303];
    public static ReadOnlySpan<ushort> SupportedGroups => [0x11ec, 0x001d, 0x0017, 0x0018];
    public static ReadOnlySpan<ushort> SignatureAlgorithms => [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201];
    public static ReadOnlySpan<ushort> SupportedVersions => [0x0304];
    public static ReadOnlySpan<byte> PskModes => [0x01];
    public static ReadOnlySpan<ushort> ExtensionIds => [0x0000, 0x000a, 0x000d, 0x0010, 0x001b, 0x002b, 0x002d, 0x0033, 0x0039, 0x44cd, 0xca34, 0xfe0d];
    public static ReadOnlySpan<ushort> KeyShareGroups => [0x11ec, 0x001d];
    public static ReadOnlySpan<int> KeyShareLengths => [1216, 32];
    public static ReadOnlySpan<int> EchLengths => [186, 218, 250, 282];
    public const string Alpn = "h3";
    public const string CompressCertificateHex = "020002";
    public const string AlpsHex = "0003026833";
    public const string DecoyCa34PrefixHex = "00b80582df1302010582df1302060582";
    public const int DecoyCa34Length = 186;
    public const string DecoyCa34Sha256Hex = "734236b257e52e7d202b222a0694fedf187c12b11a4fcc733dd00f3331b7f16c";
    // Constant captured verbatim from valid U2 reference evidence (approved evidence run u2-invariants-20261230).
    public const string DecoyCa34PayloadHex = "00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f";
    public const int InitialDatagramMinLength = 1200;
    public const int InitialDatagramMaxLength = 1250;
    public const int MaxIdleTimeoutMilliseconds = 30000;
    public const int MaxUdpPayloadSize = 1472;
    public const int InitialMaxData = 15728640;
    public const int InitialMaxStreamData = 6291456;
    public const int InitialMaxStreamsBidi = 100;
    public const int InitialMaxStreamsUni = 103;
    public const int MaxDatagramFrameSize = 65536;
    public const ulong OriginTransportParameterId = 0x3128;
    public const string OriginTransportParameterValueHex = "4f524947";
    public const ulong VersionInformationTransportParameterId = 0x11;
    public const int UnknownTransportParameterValueMinLength = 1;
    public const int UnknownTransportParameterValueMaxLength = 14;
    public const int MinimumSamples = 5;

    public static (ulong Id, string ValueHex)[] FixedTransportParameterValues() =>
    [
        (0x1, "80007530"),
        (0x3, "45c0"),
        (0x4, "80f00000"),
        (0x5, "80600000"),
        (0x6, "80600000"),
        (0x7, "80600000"),
        (0x8, "4064"),
        (0x9, "4067"),
        (0xf, ""),
        (0x20, "80010000"),
        (0x3128, "4f524947"),
    ];

    public static ReadOnlySpan<ulong> FixedTransportParameterIds =>
        [0x1, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xf, 0x11, 0x20, 0x3128];

    // Known/standard or library-identifying TP IDs that may never be used as the per-connection unknown random TP.
    public static ReadOnlySpan<ulong> DisallowedUnknownTransportParameterIds =>
        [0x0, 0x2, 0xa, 0xb, 0xc, 0xd, 0xe, 0x10, 0xff04de1b];

    public static bool IsFixedTransportParameterId(ulong id) => FixedTransportParameterIds.IndexOf(id) >= 0;

    public static bool IsAllowedEchLength(int length) =>
        length == 186 || length == 218 || length == 250 || length == 282;

    public static bool IsGreaseVersion(ReadOnlySpan<byte> version)
    {
        if (version.Length != 4) return false;
        foreach (byte b in version)
        {
            if ((b & 0x0f) != 0x0a) return false;
        }
        return true;
    }
}