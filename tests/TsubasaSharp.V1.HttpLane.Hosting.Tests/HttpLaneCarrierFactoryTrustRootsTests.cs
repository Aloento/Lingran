using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.V1.HttpLane;

namespace TsubasaSharp.V1.HttpLane.Hosting.Tests;

/// <summary>Configuration-only checks for explicit owned-transport trust roots; no HTTP request is sent.</summary>
public sealed class HttpLaneCarrierFactoryTrustRootsTests
{
    private const string SyntheticToken = "synthetic-not-a-real-token";

    [Fact]
    public void Factory_rejects_trust_roots_for_plaintext_even_when_loopback_is_explicitly_allowed()
    {
        using X509Certificate2 root = CreateEphemeralCertificate();
        var options = new HttpLaneClientOptions
        {
            Endpoint = new Uri("http://127.0.0.1:1/api/stream"),
            BearerToken = SyntheticToken,
            AllowInsecureLoopback = true,
            TrustRoots = [root],
        };

        ArgumentException exception = Assert.Throws<ArgumentException>(() => new HttpLaneCarrierFactory(options));

        Assert.Equal("options", exception.ParamName);
    }

    [Fact]
    public void Factory_rejects_trust_roots_when_a_caller_owned_http_client_is_supplied()
    {
        using X509Certificate2 root = CreateEphemeralCertificate();
        using var httpClient = new HttpClient();
        var options = new HttpLaneClientOptions
        {
            Endpoint = new Uri("https://127.0.0.1:1/api/stream"),
            BearerToken = SyntheticToken,
            TrustRoots = [root],
        };

        ArgumentException exception = Assert.Throws<ArgumentException>(
            () => new HttpLaneCarrierFactory(options, httpClient));

        Assert.Equal("options", exception.ParamName);
    }

    [Fact]
    public void Factory_rejects_empty_oversized_and_null_trust_root_lists()
    {
        using X509Certificate2 root = CreateEphemeralCertificate();
        IReadOnlyList<X509Certificate2>[] invalid =
        [
            [],
            Enumerable.Repeat(root, HttpLaneClientOptions.MaxTrustRoots + 1).ToArray(),
            [null!],
        ];

        foreach (IReadOnlyList<X509Certificate2> roots in invalid)
        {
            var options = new HttpLaneClientOptions
            {
                Endpoint = new Uri("https://127.0.0.1:1/api/stream"),
                BearerToken = SyntheticToken,
                TrustRoots = roots,
            };
            ArgumentException exception = Assert.Throws<ArgumentException>(
                () => new HttpLaneCarrierFactory(options));
            Assert.Equal("options", exception.ParamName);
        }
    }

    [Fact]
    public void Factory_snapshots_trust_roots_so_later_caller_mutation_does_not_change_it()
    {
        using X509Certificate2 root = CreateEphemeralCertificate();
        var supplied = new List<X509Certificate2> { root };
        var options = new HttpLaneClientOptions
        {
            Endpoint = new Uri("https://127.0.0.1:1/api/stream"),
            BearerToken = SyntheticToken,
            TrustRoots = supplied,
        };
        var factory = new HttpLaneCarrierFactory(options);

        supplied.Clear();

        HttpLaneClientOptions snapshot = Snapshot(factory);
        Assert.NotSame(options.TrustRoots, snapshot.TrustRoots);
        Assert.Same(root, Assert.Single(snapshot.TrustRoots!));
    }

    private static HttpLaneClientOptions Snapshot(HttpLaneCarrierFactory factory)
    {
        FieldInfo field = typeof(HttpLaneCarrierFactory).GetField(
            "_options", BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("The factory snapshot field was not found.");
        return Assert.IsType<HttpLaneClientOptions>(field.GetValue(factory));
    }

    private static X509Certificate2 CreateEphemeralCertificate()
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
    }
}
