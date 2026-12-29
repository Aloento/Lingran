using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Cli.Tests;

/// <summary>Test-only trust-root fixture and native-runtime gate for thin QUIC-STREAM/1 CLI tests.</summary>
internal static class CliThinTestSupport
{
    internal const string EnableEnvironmentVariable = "TSUBASHARP_MSQUIC_INTEGRATION";

    internal static bool NativeRuntimeEnabled =>
        string.Equals(Environment.GetEnvironmentVariable(EnableEnvironmentVariable), "1", StringComparison.Ordinal);

    internal static string WriteTrustRoot(CliTempDirectory directory, string name = "trust.pem")
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=cli-thin-trust-root", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using X509Certificate2 certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(7));
        return directory.WriteText(name, certificate.ExportCertificatePem());
    }

    internal static string WriteTrustRoot(CliTempDirectory directory, X509Certificate2 root, string name = "trust.pem")
        => directory.WriteText(name, root.ExportCertificatePem());
}

/// <summary>Synthetic CA and serverAuth leaf generated in memory for CLI end-to-end tests; never a production trust anchor.</summary>
internal sealed class CliSyntheticPki : IDisposable
{
    private readonly RSA _rootKey;
    private readonly RSA _leafKey;

    private CliSyntheticPki(RSA rootKey, X509Certificate2 root, RSA leafKey, X509Certificate2 leaf)
    {
        _rootKey = rootKey;
        _leafKey = leafKey;
        Root = root;
        Leaf = leaf;
        CertificatePem = leaf.ExportCertificatePem().TrimEnd() + "\n" + root.ExportCertificatePem();
        PrivateKeyPem = leafKey.ExportPkcs8PrivateKeyPem();
    }

    internal X509Certificate2 Root { get; }
    internal X509Certificate2 Leaf { get; }
    internal string CertificatePem { get; }
    internal string PrivateKeyPem { get; }

    internal static CliSyntheticPki Create(string commonName, params string[] subjectAlternativeNames)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        RSA rootKey = RSA.Create(2048);
        RSA leafKey = RSA.Create(2048);
        try
        {
            var rootRequest = new CertificateRequest(
                "CN=cli-thin-e2e-synthetic-root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(90));
            try
            {
                var leafRequest = new CertificateRequest(
                    "CN=" + commonName, leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
                    X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
                leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                    new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
                var alternativeNames = new SubjectAlternativeNameBuilder();
                foreach (string name in subjectAlternativeNames)
                {
                    if (IPAddress.TryParse(name, out IPAddress? address)) alternativeNames.AddIpAddress(address);
                    else alternativeNames.AddDnsName(name);
                }
                leafRequest.CertificateExtensions.Add(alternativeNames.Build());
                byte[] serial = new byte[12];
                RandomNumberGenerator.Fill(serial);
                serial[0] &= 0x7F;
                if (serial.All(static value => value == 0)) serial[^1] = 1;
                using X509Certificate2 publicLeaf = leafRequest.Create(
                    root, now.AddHours(-1).UtcDateTime, now.AddDays(30).UtcDateTime, serial);
                X509Certificate2 leaf = publicLeaf.CopyWithPrivateKey(leafKey);
                return new CliSyntheticPki(rootKey, root, leafKey, leaf);
            }
            catch
            {
                root.Dispose();
                throw;
            }
        }
        catch
        {
            rootKey.Dispose();
            leafKey.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        Leaf.Dispose();
        Root.Dispose();
        _leafKey.Dispose();
        _rootKey.Dispose();
    }
}

/// <summary>Thread-safe writer for in-process CLI tests that poll startup output.</summary>
internal sealed class PollingTextWriter : TextWriter
{
    private readonly object _gate = new();
    private readonly System.Text.StringBuilder _builder = new();

    public override System.Text.Encoding Encoding => System.Text.Encoding.UTF8;

    internal string Text
    {
        get { lock (_gate) { return _builder.ToString(); } }
    }

    public override void Write(char value)
    {
        lock (_gate) { _builder.Append(value); }
    }

    public override void Write(string? value)
    {
        if (value is null) return;
        lock (_gate) { _builder.Append(value); }
    }

    public override void WriteLine(string? value)
    {
        lock (_gate) { _builder.Append(value).Append(Environment.NewLine); }
    }
}

/// <summary>Native QUIC-STREAM/1 composition test; runs only with TSUBASHARP_MSQUIC_INTEGRATION=1 and an app-local MsQuic 2.6.5 OpenSSL library.</summary>
[AttributeUsage(AttributeTargets.Method)]
internal sealed class ThinQuicFactAttribute : FactAttribute
{
    public ThinQuicFactAttribute()
    {
        if (!CliThinTestSupport.NativeRuntimeEnabled)
        {
            Skip = "Native QUIC-STREAM/1 CLI composition test. Set " + CliThinTestSupport.EnableEnvironmentVariable +
                   "=1 and build with -p:MsQuicNativeDll=<path-to-MsQuic-2.6.5-library> to run.";
        }
    }
}

[CollectionDefinition("Thin QUIC CLI native", DisableParallelization = true)]
public sealed class ThinQuicCliNativeCollection
{
    public const string Name = "Thin QUIC CLI native";
}
