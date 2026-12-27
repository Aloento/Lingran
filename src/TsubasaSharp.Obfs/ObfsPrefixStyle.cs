namespace TsubasaSharp.Obfs;

/// <summary>How the five decorative prefix bytes of a wrapped datagram are filled.</summary>
public enum ObfsPrefixStyle
{
    /// <summary>Five random bytes (upstream <c>ModePlain</c>): the whole prefix and nonce are random.</summary>
    Random = 0,

    /// <summary>
    /// A TLS application-data record header: <c>17 03 03</c> followed by the big-endian
    /// u16 length of the nonce plus body (upstream <c>ModeTLS</c>).
    /// </summary>
    TlsRecord = 1,

    /// <summary>
    /// Follow the transport: a TLS record header under TCP headers and no TLS-looking
    /// prefix over UDP. Until the obfuscated carriers share a TCP wire path this resolves
    /// to <see cref="Random"/> for UDP; it never writes 17 03 03 over UDP.
    /// </summary>
    Auto = 2,
}
