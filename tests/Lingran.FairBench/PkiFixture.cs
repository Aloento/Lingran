using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;

namespace Lingran.FairBench;

/// <summary>Synthetic CA and serverAuth leaf generated for benchmark fixtures only; never a production trust anchor.</summary>
public static class PkiFixture
{
    public static void Generate(RunnerPki spec)
    {
        if (string.IsNullOrWhiteSpace(spec.Root) || string.IsNullOrWhiteSpace(spec.Certificate) || string.IsNullOrWhiteSpace(spec.PrivateKey))
            throw new ArgumentException("fixtures.pki requires root, certificate and privateKey paths");
        if (string.IsNullOrWhiteSpace(spec.CommonName)) throw new ArgumentException("fixtures.pki.commonName is required");
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using RSA rootKey = RSA.Create(2048);
        using RSA leafKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest("CN=fairbench-synthetic-root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(90));
        var leafRequest = new CertificateRequest("CN=" + spec.CommonName, leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        var alternativeNames = new SubjectAlternativeNameBuilder();
        foreach (string name in spec.SubjectAlternativeNames)
        {
            if (IPAddress.TryParse(name, out IPAddress? address)) alternativeNames.AddIpAddress(address);
            else alternativeNames.AddDnsName(name);
        }
        if (spec.SubjectAlternativeNames.Count > 0) leafRequest.CertificateExtensions.Add(alternativeNames.Build());
        byte[] serial = new byte[12];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        if (serial.All(static value => value == 0)) serial[^1] = 1;
        using X509Certificate2 publicLeaf = leafRequest.Create(root, now.AddHours(-1).UtcDateTime, now.AddDays(30).UtcDateTime, serial);
        // The product's manual-PEM loader checks the main PEM file as well as the separate key; restrict all three fixtures.
        Write(spec.Root, root.ExportCertificatePem() + "\n");
        RestrictToOwner(spec.Root);
        Write(spec.Certificate, publicLeaf.ExportCertificatePem().TrimEnd() + "\n" + root.ExportCertificatePem() + "\n");
        RestrictToOwner(spec.Certificate);
        Write(spec.PrivateKey, leafKey.ExportPkcs8PrivateKeyPem() + "\n");
        RestrictToOwner(spec.PrivateKey);
    }

    private static void RestrictToOwner(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            SecurityIdentifier currentUser = WindowsIdentity.GetCurrent().User
                ?? throw new InvalidOperationException("The current Windows user has no security identifier.");
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(currentUser, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            new FileInfo(path).SetAccessControl(security);
        }
        else
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private static void Write(string path, string content)
    {
        string? directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.WriteAllText(path, content, new UTF8Encoding(false));
    }
}
