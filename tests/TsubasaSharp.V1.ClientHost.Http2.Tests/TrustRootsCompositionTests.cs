using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.V1.HttpLane;

namespace TsubasaSharp.V1.ClientHost.Http2.Tests;

public sealed class TrustRootsCompositionTests
{
    [Fact]
    public async Task Bound_factories_receive_the_explicit_owned_transport_trust_roots()
    {
        using X509Certificate2 root = CreateEphemeralCertificate();
        ClientHostNode node = Http2TestData.Node(
            Http2TestData.NodeA, Http2TestData.DefaultEndpoint, Http2TestData.DefaultServerName);
        ClientHostPlan plan = Http2TestData.Plan(node);
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, Http2TestData.SyntheticToken());
        var options = new HttpLaneClientHostOptions { TrustRoots = [root] };

        HttpLaneNodeBinding binding = Assert.Single(HttpLaneClientHostComposer.Bind(plan, secrets, options));

        HttpLaneClientOptions lane = Http2TestData.LaneOptions(binding.CarrierFactory);
        Assert.Same(root, Assert.Single(lane.TrustRoots!));
        Assert.False(Http2TestData.HasCallerHttpClient(binding.CarrierFactory));
    }

    [Fact]
    public async Task Default_composition_leaves_platform_trust_selection_untouched()
    {
        ClientHostPlan plan = Http2TestData.Plan(Http2TestData.Node(Http2TestData.NodeA));
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, Http2TestData.SyntheticToken());

        HttpLaneNodeBinding binding = Assert.Single(
            HttpLaneClientHostComposer.Bind(plan, secrets, new HttpLaneClientHostOptions()));

        Assert.Null(Http2TestData.LaneOptions(binding.CarrierFactory).TrustRoots);
    }

    [Fact]
    public async Task Binding_copies_the_caller_trust_root_list()
    {
        using X509Certificate2 root = CreateEphemeralCertificate();
        ClientHostPlan plan = Http2TestData.Plan(Http2TestData.Node(Http2TestData.NodeA));
        using ClientHostSecrets secrets = await Http2TestData.ResolveSecretsAsync(plan, Http2TestData.SyntheticToken());
        var supplied = new List<X509Certificate2> { root };
        var options = new HttpLaneClientHostOptions { TrustRoots = supplied };

        HttpLaneNodeBinding binding = Assert.Single(HttpLaneClientHostComposer.Bind(plan, secrets, options));
        supplied.Clear();

        HttpLaneClientOptions lane = Http2TestData.LaneOptions(binding.CarrierFactory);
        Assert.Same(root, Assert.Single(lane.TrustRoots!));
        Assert.NotSame(options.TrustRoots, lane.TrustRoots);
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
