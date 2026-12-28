using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace TsubasaSharp.V1.H3Client.Tests;

/// <summary>Ephemeral synthetic PKI and PEM files; private key material exists only during the test.</summary>
internal sealed class H3TestCertificate : IDisposable
{
    private int _disposed;

    private H3TestCertificate(string directoryPath, string certificatePath, string privateKeyPath, X509Certificate2 trustRoot)
    {
        DirectoryPath = directoryPath;
        CertificatePath = certificatePath;
        PrivateKeyPath = privateKeyPath;
        TrustRoot = trustRoot;
    }

    public X509Certificate2 TrustRoot { get; }

    public string DirectoryPath { get; }

    public string CertificatePath { get; }

    public string PrivateKeyPath { get; }

    public static H3TestCertificate Create()
    {
        string directoryPath = Path.Combine(
            Path.GetTempPath(), "tsubasa-h3-client-\u03c6-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directoryPath);
        try
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            names.AddIpAddress(IPAddress.Loopback);
            request.CertificateExtensions.Add(names.Build());
            using X509Certificate2 certificate = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddMinutes(-10), DateTimeOffset.UtcNow.AddDays(1));

            string certificatePath = Path.Combine(directoryPath, "server-cert.pem");
            string privateKeyPath = Path.Combine(directoryPath, "server-key.pem");
            File.WriteAllText(certificatePath, certificate.ExportCertificatePem(), new UTF8Encoding(false));
            File.WriteAllText(privateKeyPath, key.ExportPkcs8PrivateKeyPem(), new UTF8Encoding(false));
            X509Certificate2 trustRoot = X509CertificateLoader.LoadCertificate(certificate.RawData);
            return new H3TestCertificate(directoryPath, certificatePath, privateKeyPath, trustRoot);
        }
        catch
        {
            TryDeleteDirectory(directoryPath);
            throw;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        TrustRoot.Dispose();
        TryDeleteDirectory(DirectoryPath);
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            Directory.Delete(path, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
