using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.Cover.Tests;

internal static class TestPem
{
    /// <summary>Certificate blocks in the given order followed by the matching private key block.</summary>
    public static string Bundle(IssuedTestCertificate leaf, params X509Certificate2[] chain)
    {
        var builder = new System.Text.StringBuilder();
        builder.Append(leaf.CertificatePem.TrimEnd()).Append('\n');
        foreach (var certificate in chain) builder.Append(certificate.ExportCertificatePem().TrimEnd()).Append('\n');
        builder.Append(leaf.PrivateKeyPem.TrimEnd()).Append('\n');
        return builder.ToString();
    }

    public static string CertificatesOnly(params X509Certificate2[] certificates)
    {
        var builder = new System.Text.StringBuilder();
        foreach (var certificate in certificates) builder.Append(certificate.ExportCertificatePem().TrimEnd()).Append('\n');
        return builder.ToString();
    }
}
