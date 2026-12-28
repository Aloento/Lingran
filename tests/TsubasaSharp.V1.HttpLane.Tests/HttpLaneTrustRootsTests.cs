using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.HttpLane.Tests;

/// <summary>Validation-only tests for the explicit owned-transport trust roots. No socket is opened.</summary>
public sealed class HttpLaneTrustRootsTests
{
    private const string SyntheticToken = "synthetic-not-a-real-token";

    [Fact]
    public void Defaults_keep_platform_validation_and_bound_the_root_count()
    {
        var options = new HttpLaneClientOptions();
        Assert.Null(options.TrustRoots);
        Assert.Equal(64, HttpLaneClientOptions.MaxTrustRoots);
    }

    [Fact]
    public async Task Client_rejects_trust_roots_for_plaintext_endpoints()
    {
        using X509Certificate2 root = await CreateEphemeralCertificateAsync();
        var options = new HttpLaneClientOptions
        {
            Endpoint = new Uri("http://127.0.0.1:1/api/stream"),
            BearerToken = SyntheticToken,
            AllowInsecureLoopback = true,
            TrustRoots = [root],
        };

        ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
            async () => await HttpLaneClient.ConnectAsync(options).AsTask());

        Assert.Equal("TrustRoots", exception.ParamName);
    }

    [Fact]
    public async Task Client_rejects_empty_oversized_and_null_trust_root_lists()
    {
        using X509Certificate2 root = await CreateEphemeralCertificateAsync();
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
            ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
                async () => await HttpLaneClient.ConnectAsync(options).AsTask());
            Assert.Equal("TrustRoots", exception.ParamName);
        }
    }

    [Fact]
    public async Task Client_rejects_trust_roots_when_the_caller_supplies_the_http_client()
    {
        using X509Certificate2 root = await CreateEphemeralCertificateAsync();
        using var handler = new FailIfInvokedHandler();
        using var httpClient = new HttpClient(handler);
        var options = new HttpLaneClientOptions
        {
            Endpoint = new Uri("https://127.0.0.1:1/api/stream"),
            BearerToken = SyntheticToken,
            TrustRoots = [root],
        };

        ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(
            async () => await HttpLaneClient.ConnectAsync(options, httpClient).AsTask());

        Assert.Equal("options", exception.ParamName);
        Assert.Equal(0, handler.Calls);
    }

    [Fact]
    public void Owned_tls13_requirement_and_owned_transport_classification_are_unchanged()
    {
        var options = new HttpLaneClientOptions
        {
            Endpoint = new Uri("https://127.0.0.1:1/api/stream"),
            BearerToken = SyntheticToken,
        };
        Assert.Equal(HttpLaneTransportSecurity.OwnedTls13Enforced,
            HttpLaneClient.ResolveTransportSecurity(options, ownsHttpClient: true));
    }

    private static async Task<X509Certificate2> CreateEphemeralCertificateAsync()
    {
        await using SelfSignedCertificateSource source = SelfSignedCertificateSource.Create(["localhost"]);
        CertificateLoadResult loaded = await source.LoadAsync(CancellationToken.None);
        Assert.True(loaded.Succeeded);
        Assert.NotNull(loaded.Certificate);
        return loaded.Certificate!;
    }

    private sealed class FailIfInvokedHandler : HttpMessageHandler
    {
        public int Calls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            throw new InvalidOperationException("The rejected lane must not send an HTTP request.");
        }
    }
}
