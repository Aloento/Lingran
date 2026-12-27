using System.Security.Cryptography.X509Certificates;
using Xunit.Sdk;

namespace TsubasaSharp.Acme.Tests;

internal static class CertificateTestHelpers
{
    public static IReadOnlyList<string> GetSanDnsNames(X509Certificate2 certificate)
    {
        X509Extension? extension = certificate.Extensions["2.5.29.17"];
        if (extension is null)
        {
            throw new XunitException("The certificate has no Subject Alternative Name extension.");
        }

        X509SubjectAlternativeNameExtension san = extension as X509SubjectAlternativeNameExtension ?? new X509SubjectAlternativeNameExtension(extension.RawData, extension.Critical);
        return san.EnumerateDnsNames().ToArray();
    }
}
