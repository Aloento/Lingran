using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.Dns;

/// <summary>Client-side TLS and response limits for encrypted DNS upstreams.</summary>
public sealed class DnsUpstreamOptions
{
    /// <summary>End-to-end timeout for one query, including bootstrap, TLS, HTTP and the DNS response.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Maximum accepted DNS wire response size (12..65535).</summary>
    public int MaxResponseBytes { get; init; } = 65535;

    /// <summary>Maximum accepted HTTP response header block for DoH (1024..65535).</summary>
    public int MaxHttpHeaderBytes { get; init; } = 16384;

    /// <summary>
    /// Optional private trust anchors. When set, these roots replace the system trust store for this upstream.
    /// Certificate chain, validity period and hostname checks are still performed by SslStream.
    /// When null, the operating system trust store is used. This option exists for private PKI and hermetic tests;
    /// do not populate it from anything other than a trust anchor the caller explicitly trusts.
    /// </summary>
    public X509Certificate2Collection? TrustRoots { get; init; }

    internal void Validate()
    {
        if (Timeout <= TimeSpan.Zero || Timeout.TotalMilliseconds > int.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(Timeout), "Timeout must be positive and within the timer range.");
        }

        if (MaxResponseBytes is < 12 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxResponseBytes), "MaxResponseBytes must be between 12 and 65535.");
        }

        if (MaxHttpHeaderBytes is < 1024 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxHttpHeaderBytes), "MaxHttpHeaderBytes must be between 1024 and 65535.");
        }

        if (TrustRoots is { Count: 0 })
        {
            throw new ArgumentException("TrustRoots must be null or contain at least one root certificate.", nameof(TrustRoots));
        }
    }
}
