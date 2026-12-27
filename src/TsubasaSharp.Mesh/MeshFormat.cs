namespace TsubasaSharp.Mesh;

/// <summary>
/// Format versions and limits for the v313.05 mesh core. The certificate, record and
/// list layouts come from upstream PROTOCOL.md section 10 (tag v313.05, commit 14fe23b).
/// Details the public document leaves open are isolated behind the format-version
/// constants below and listed in the project README.
/// </summary>
public static class MeshFormat
{
    /// <summary>Message kind byte of a certificate (PROTOCOL.md section 10).</summary>
    public const byte CertificateKind = 1;
    /// <summary>Message kind byte of a record.</summary>
    public const byte RecordKind = 2;
    /// <summary>Message kind byte of a list.</summary>
    public const byte ListKind = 3;

    /// <summary>Version byte of the TsubasaSharp invitation text-line envelope (not specified upstream).</summary>
    public const byte InvitationLineVersion = 1;
    /// <summary>Version byte of the TsubasaSharp share-grant format (not specified upstream).</summary>
    public const byte ShareGrantVersion = 1;
    /// <summary>Version byte of the TsubasaSharp share-line envelope (not specified upstream).</summary>
    public const byte ShareLineVersion = 1;
    /// <summary>Version byte of the TsubasaSharp owner-key text token (not specified upstream).</summary>
    public const byte OwnerTokenVersion = 1;

    /// <summary>An invitation is over 86,400 seconds after its certificate serial (seconds since the Unix epoch).</summary>
    public const int InvitationLifetimeSeconds = 86_400;
    /// <summary>A share grant is good for at most 86,400 seconds from its issued-at serial.</summary>
    public const int ShareGrantLifetimeSeconds = 86_400;

    public const int NodeIdSize = 8;
    public const int KeySize = 32;
    public const int SignatureSize = 64;
    public const int SecretSize = 16;
    public const int AddressV4Size = 4;
    public const int AddressV6Size = 16;
    public const int InvitationSecretHashInputMaxBytes = 64;

    /// <summary>Upper bound for a single mesh message accepted by any decoder here.</summary>
    public const int MaxMessageBytes = 262_144;
    /// <summary>Largest value of an n u8 count field.</summary>
    public const int MaxCollectionCount = 255;

    public const string OwnerTokenPrefix = "tsubasa-owner:";
    public const string JoinTokenPrefix = "tsubasa-join:";
    public const string ShareTokenPrefix = "tsubasa-share:";

    /// <summary>Hash domain for the seed of a node identity derived from an invitation secret.</summary>
    public static ReadOnlySpan<byte> InvitationSeedLabel => "tsubasa invitation 1|"u8;
    /// <summary>Hash domain for the seed of a share-grant guest identity (TsubasaSharp-defined).</summary>
    public static ReadOnlySpan<byte> ShareSeedLabel => "tsubasa share 1|"u8;
    /// <summary>HKDF info prefix for the pre-shared key of a session between two nodes.</summary>
    public static ReadOnlySpan<byte> NodePairLabel => "tsubasa node pair 1|"u8;
}
