using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lingran.L3;
using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Proxy;
using Lingran.Mobile.iOS.Core;
using Xunit;

namespace Lingran.Mobile.iOS.Tests;

public sealed class IosL3ConfigurationTests : IDisposable
{
    private static readonly string Token = Convert.ToBase64String(Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray())
        .Replace('+', '-').Replace('/', '_').TrimEnd('=');
    private readonly string _root = Directory.CreateTempSubdirectory("ts-ios-vpn-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (Exception) { }
    }

    private IosL3ConfigPaths Prepare(string? config = null, string? token = null, string? trustRootPem = null)
    {
        string secrets = Path.Combine(_root, "secrets");
        Directory.CreateDirectory(secrets);
        if (token is not null)
        {
            string secretPath = Path.Combine(secrets, "edge-a.token");
            File.WriteAllText(secretPath, token);
            // The resolver requires owner-only permissions on Unix (the iOS device path).
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(secretPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        string configPath = Path.Combine(_root, "client.json");
        File.WriteAllText(configPath, config ?? DefaultConfig());
        string trustPath = Path.Combine(_root, "trust-roots.pem");
        File.WriteAllText(trustPath, trustRootPem ?? CreateTrustRootPem());
        return new IosL3ConfigPaths(configPath, secrets, trustPath);
    }

    private static string DefaultConfig(string? extra = null) => $$"""
        {
          "version": 1,
          "nodes": [
            {
              "id": "edge-a",
              "name": "Edge A",
              "endpoint": "https://203.0.113.10:8443/lingran",
              "serverName": "edge-a.example.com",
              "credential": { "kind": "file", "name": "edge-a.token" }
            }
          ],
          "pools": [ { "id": "primary", "members": ["edge-a"], "selector": "auto" } ],
          "policy": { "defaultPool": "primary" },
          "tun": { "mode": "full" }
          {{extra}}
        }
        """;

    private static string CreateTrustRootPem()
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Lingran iOS Test Root", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return certificate.ExportCertificatePem();
    }

    private static L3LeaseSnapshot Lease(byte families = L3AddressFamilies.All) =>
        new(9, L3LeaseState.Reserved, families, 1360, 60, IPAddress.Parse("192.0.2.20"), IPAddress.Parse("2001:db8::20"), TimeSpan.Zero, TimeSpan.FromSeconds(10));

    [Fact]
    public async Task LoadFullConfiguration_ResolvesCredentialTrustRootEndpointAndClient()
    {
        IosL3ConfigPaths paths = Prepare(token: Token + "\n");
        using IosL3Configuration configuration = await IosL3ConfigStore.LoadAsync(paths);

        Assert.Equal("edge-a", configuration.Profile.NodeId);
        Assert.Equal("edge-a.example.com", configuration.Profile.ServerName);
        Assert.Equal("203.0.113.10", configuration.Profile.EndpointHost);
        Assert.Equal(8443, configuration.Profile.Port);
        Assert.Equal(1500, configuration.Profile.RequestedMtu);
        Assert.Equal(IosTunnelCaptureMode.Full, configuration.Profile.Capture.Mode);
        Assert.Equal(1, configuration.Profile.TrustRootCount);
        Assert.Equal(new Uri("https://203.0.113.10:8443/lingran"), configuration.Endpoint);
        Assert.Equal("client.json", Path.GetFileName(paths.ConfigPath));
        Assert.DoesNotContain(Token, configuration.Profile.ToString(), StringComparison.Ordinal);

        await using (IL3TunClient client = configuration.CreateClient())
        {
            Assert.IsType<ProxyTunClient>(client);
            Assert.Equal(L3TunClientState.Ready, client.Status.State);
        }

        IosTunnelPlan plan = configuration.CreateTunnelPlan(Lease());
        Assert.Equal(1360, plan.Mtu);
        Assert.Equal(IosTunnelCaptureMode.Full, plan.CaptureMode);
        Assert.NotNull(plan.DnsServer);
        Assert.Equal(2, plan.IPv4IncludedRoutes.Count + plan.IPv6IncludedRoutes.Count);
    }

    [Fact]
    public async Task Load_RejectsLegacyL3SectionWithExplicitMessage()
    {
        IosL3ConfigPaths paths = Prepare(token: Token, config: DefaultConfig(", \"l3\": { \"nodeId\": \"edge-a\" }"));
        IosL3ConfigurationException error = await Assert.ThrowsAsync<IosL3ConfigurationException>(() => IosL3ConfigStore.LoadAsync(paths));
        Assert.Contains("mobile.config.legacy_field", error.Message, StringComparison.Ordinal);
        Assert.Contains("$.l3", error.Message, StringComparison.Ordinal);
        Assert.Contains("removed", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Load_RejectsSplitTunCaptureBecauseMobileIsAlwaysFullTunnel()
    {
        string config = DefaultConfig().Replace("\"tun\": { \"mode\": \"full\" }", "\"tun\": { \"mode\": \"split\", \"routes\": [\"10.0.0.0/8\"] }", StringComparison.Ordinal);
        IosL3ConfigPaths paths = Prepare(token: Token, config: config);
        IosL3ConfigurationException error = await Assert.ThrowsAsync<IosL3ConfigurationException>(() => IosL3ConfigStore.LoadAsync(paths));
        Assert.Contains("mobile.config.tun_split_unsupported", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Load_RejectsMissingSecretWithoutLeakingReferenceNameOrValue()
    {
        IosL3ConfigPaths paths = Prepare(token: null);
        IosL3ConfigurationException error = await Assert.ThrowsAsync<IosL3ConfigurationException>(() => IosL3ConfigStore.LoadAsync(paths));
        Assert.NotEmpty(error.Diagnostics);
        Assert.DoesNotContain("edge-a.token", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Load_RejectsNonCanonicalBearerToken()
    {
        string malformed = string.Join('-', ["short", "secret"]);
        IosL3ConfigPaths paths = Prepare(token: malformed);
        IosL3ConfigurationException error = await Assert.ThrowsAsync<IosL3ConfigurationException>(() => IosL3ConfigStore.LoadAsync(paths));
        Assert.NotEmpty(error.Diagnostics);
        Assert.DoesNotContain(malformed, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Load_RejectsGroupOrOtherReadableSecretOnUnix()
    {
        IosL3ConfigPaths paths = Prepare(token: Token);
        if (OperatingSystem.IsWindows()) return;
        string secretPath = Path.Combine(paths.SecretFileRoot, "edge-a.token");
        File.SetUnixFileMode(secretPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        IosL3ConfigurationException error = await Assert.ThrowsAsync<IosL3ConfigurationException>(() => IosL3ConfigStore.LoadAsync(paths));
        Assert.NotEmpty(error.Diagnostics);
        Assert.DoesNotContain(Token, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Load_RejectsMalformedTrustRootPem()
    {
        IosL3ConfigPaths paths = Prepare(token: Token, trustRootPem: "not a certificate\n");
        IosL3ConfigurationException error = await Assert.ThrowsAsync<IosL3ConfigurationException>(() => IosL3ConfigStore.LoadAsync(paths));
        Assert.Contains("trust-root", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Dispose_Rejects_creating_another_client_but_keeps_tunnel_plan_available()
    {
        IosL3ConfigPaths paths = Prepare(token: Token);
        IosL3Configuration configuration = await IosL3ConfigStore.LoadAsync(paths);
        Assert.IsType<ProxyTunClient>(configuration.CreateClient());
        configuration.Dispose();
        configuration.Dispose();
        Assert.Throws<ObjectDisposedException>(() => configuration.CreateClient());
        IosTunnelPlan plan = configuration.CreateTunnelPlan(Lease());
        Assert.Equal(IosTunnelCaptureMode.Full, plan.CaptureMode);
    }

    [Fact]
    public void AppGroupPaths_UseSharedContainerLayout()
    {
        IosL3ConfigPaths paths = IosL3AppGroup.CreatePaths(_root);
        Assert.Equal(Path.Combine(_root, "client.json"), paths.ConfigPath);
        Assert.Equal(Path.Combine(_root, "secrets"), paths.SecretFileRoot);
        Assert.Equal(Path.Combine(_root, "trust-roots.pem"), paths.TrustRootPemPath);
        Assert.Equal("group.to.aloen.lingran", IosL3AppGroup.Identifier);
    }
}