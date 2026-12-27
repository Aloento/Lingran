using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Acme.Hosting;

/// <summary>SNI selection for a live certificate bundle. Only an identifier actually present in the bundle is served.</summary>
public static class AcmeCertificateSelector
{
    /// <summary>
    /// Returns the leaf certificate when the current bundle covers the SNI name (single-label wildcard
    /// matching), or when no SNI name was sent (caller's default certificate). Returns null when the
    /// live bundle does not cover the requested name so the handshake fails instead of presenting an
    /// unrelated certificate.
    /// </summary>
    public static X509Certificate2? Select(TlsCertificateBundle? bundle, string? serverName)
    {
        if (bundle is null)
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(serverName))
        {
            return bundle.LeafCertificate;
        }

        try
        {
            string normalized = AcmeDnsNames.Normalize(serverName);
            return AcmeDnsNames.CertificateCovers(bundle.Domains, normalized) ? bundle.LeafCertificate : null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>Creates a selector delegate that reads the holder's current bundle on every handshake.</summary>
    public static Func<string?, X509Certificate2?> ForHolder(TlsCertificateHolder holder)
    {
        ArgumentNullException.ThrowIfNull(holder);
        return serverName => Select(holder.Current, serverName);
    }
}