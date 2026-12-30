using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.Mobile.iOS.Core;
using Xunit;

namespace TsubasaSharp.Mobile.iOS.Tests;

public sealed class IosL3ConfigurationTests : IDisposable
{
    private static readonly string Token = Convert.ToBase64String(Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray())
        .Replace('+', '-').Replace('/', '_').TrimEnd('=');
    private readonly string _root = Directory.CreateTempSubdirectory("ts-ios-l3-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (Exception) { }
    }

    private IosL3ConfigPaths Prepare(string? config = null, string? token = null, string? trustRootPem = null, string capture = "\"capture\": { \"mode\": \"full\" }")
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
        string configPath = Path.Combine(_root, "l3-client.json");
        File.WriteAllText(configPath, config ?? DefaultConfig(capture));
        string trustPath = Path.Combine(_root, "trust-roots.pem");
        File.WriteAllText(trustPath, trustRootPem ?? CreateTrustRootPem());
        return new IosL3ConfigPaths(configPath, secrets, trustPath);
    }

    private static string DefaultConfig(string capture) => $$"""
        {
          "version": 1,
          "nodes": [
            {
              "id": "edge-a",
              "name": "Edge A",
              "endpoint": "https://203.0.113.10:8443/ts1",
              "serverName": "edge-a.example.com",
              "credential": { "kind": "file", "name": "edge-a.token" }
            }
          ],
          "pools": [ { "id": "primary", "members": ["edge-a"], "selector": "auto" } ],
          "policy": { "defaultPool": "primary", "ruleSetIds": ["baseline"] },
          "l3": { "nodeId": "edge-a", "port": 4433, {{capture}}, "requestedMtu": 1400 }
        }
        """;

    private static string CreateTrustRootPem()
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Tsubasa iOS Test Root", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return certificate.ExportCertificatePem();
    }

    private static L3LeaseSnapshot Lease(byte families = L3AddressFamilies.All) =>
        new(9, L3LeaseState.Reserved, families, 1360, 60, IPAddress.Parse("192.0.2.20"), IPAddress.Parse("2001:db8::20"), TimeSpan.Zero, TimeSpan.FromSeconds(10));

    [Fact]
    public async Task LoadFullConfiguration_ResolvesCredentialTrustRootRelayAndRealClientOptions()
    {
        IosL3ConfigPaths paths = Prepare(token: Token + "\n");
        using IosL3Configuration configuration = await IosL3ConfigStore.LoadAsync(paths);

        Assert.Equal("edge-a", configuration.Profile.NodeId);
        Assert.Equal("edge-a.example.com", configuration.Profile.ServerName);
        Assert.Equal(4433, configuration.Profile.Port);
        Assert.Equal(1400, configuration.Profile.RequestedMtu);
        Assert.Equal(IosTunnelCaptureMode.Full, configuration.Profile.Capture.Mode);
        Assert.Equal(1, configuration.Profile.TrustRootCount);
        Assert.Equal(IPAddress.Parse("203.0.113.10"), configuration.RemoteEndPoint.Address);
        Assert.Equal(4433, configuration.RemoteEndPoint.Port);

        L3QuicClientOptions options = configuration.CreateClientOptions();
        Assert.Equal(configuration.RemoteEndPoint, options.RemoteEndPoint);
        Assert.Equal("edge-a.example.com", options.ServerName);
        Assert.Equal(Token, options.BearerToken);
        Assert.Equal(43, options.BearerToken.Length);
        Assert.Equal(L3AddressFamilies.All, options.OfferedFamilies);
        Assert.Equal((ushort)1400, options.RequestedMtu);
        Assert.Single(options.TrustRoots);
        Assert.DoesNotContain(Token, configuration.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Token, configuration.Profile.ToString(), StringComparison.Ordinal);
        Assert.IsType<TsubasaSharp.Mobile.Core.L3.L3QuicTunClient>(configuration.CreateClient());

        IosTunnelPlan plan = configuration.CreateTunnelPlan(Lease());
        Assert.Equal(1360, plan.Mtu);
        Assert.Equal(IosTunnelCaptureMode.Full, plan.CaptureMode);
        Assert.NotNull(plan.DnsServer);
        Assert.Equal(2, plan.IPv4IncludedRoutes.Count + plan.IPv6IncludedRoutes.Count);
    }

    [Fact]
    public async Task LoadSplitConfiguration_UsesConfiguredRoutesAndOmitsFailClosedDnsOverride()
    {
        const string capture = "\"capture\": { \"mode\": \"split\", \"routes\": [\"203.0.113.0/24\", \"2001:db8:1::/48\"] }";
        IosL3ConfigPaths paths = Prepare(token: Token, capture: capture);
        using IosL3Configuration configuration = await IosL3ConfigStore.LoadAsync(paths);

        Assert.Equal(IosTunnelCaptureMode.Split, configuration.Profile.Capture.Mode);
        IosTunnelPlan plan = configuration.CreateTunnelPlan(Lease());
        Assert.Equal(IosTunnelCaptureMode.Split, plan.CaptureMode);
        Assert.Null(plan.DnsServer);
        IosTunnelRoute v4 = Assert.Single(plan.IPv4IncludedRoutes);
        Assert.Equal("203.0.113.0", v4.DestinationAddress);
        Assert.Equal(24, v4.PrefixLength);
        IosTunnelRoute v6 = Assert.Single(plan.IPv6IncludedRoutes);
        Assert.Equal("2001:db8:1::", v6.DestinationAddress);
        Assert.Equal(48, v6.PrefixLength);

        // A split IPv6 route cannot be installed when the OFFER did not include IPv6: fail before CONFIRM.
        Assert.Throws<ArgumentException>(() => configuration.CreateTunnelPlan(Lease(L3AddressFamilies.IPv4)));
    }

    [Fact]
    public async Task Load_RejectsMissingL3Section()
    {
        IosL3ConfigPaths paths = Prepare(token: Token, config: """
            {
              "version": 1,
              "nodes": [ { "id": "edge-a", "endpoint": "https://edge-a.example.com:8443/ts1", "credential": { "kind": "file", "name": "edge-a.token" } } ],
              "pools": [ { "id": "primary", "members": ["edge-a"], "selector": "auto" } ],
              "policy": { "defaultPool": "primary", "ruleSetIds": ["baseline"] }
            }
            """);
        IosL3ConfigurationException error = await Assert.ThrowsAsync<IosL3ConfigurationException>(() => IosL3ConfigStore.LoadAsync(paths));
        Assert.Contains("$.l3", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, error.Message, StringComparison.Ordinal);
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
        Assert.Contains("credential", error.Message, StringComparison.OrdinalIgnoreCase);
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
        Assert.Contains("owner-only", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Load_RejectsMalformedTrustRootPem()
    {
        IosL3ConfigPaths paths = Prepare(token: Token, trustRootPem: "not a certificate\n");
        IosL3ConfigurationException error = await Assert.ThrowsAsync<IosL3ConfigurationException>(() => IosL3ConfigStore.LoadAsync(paths));
        Assert.Contains("trust root PEM", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Load_RejectsInvalidSplitRouteBeforeCreatingClient()
    {
        const string capture = "\"capture\": { \"mode\": \"split\", \"routes\": [\"203.0.113.7/24\"] }";
        IosL3ConfigPaths paths = Prepare(token: Token, capture: capture);
        await Assert.ThrowsAsync<IosL3ConfigurationException>(() => IosL3ConfigStore.LoadAsync(paths));
    }

    [Fact]
    public async Task Load_ResolvesHostnamePreferringIPv4AndMapsIPv4MappedRelay()
    {
        string config = DefaultConfig("\"capture\": { \"mode\": \"full\" }")
            .Replace("https://203.0.113.10:8443/ts1", "https://edge-a.example.com:8443/ts1", StringComparison.Ordinal);
        IosL3ConfigPaths paths = Prepare(token: Token, config: config);
        IPAddress[] resolved = [IPAddress.Parse("2001:db8::7"), IPAddress.Parse("203.0.113.10")];
        using (IosL3Configuration configuration = await IosL3ConfigStore.LoadAsync(paths, (_, _) => Task.FromResult(resolved)))
            Assert.Equal(IPAddress.Parse("203.0.113.10"), configuration.RemoteEndPoint.Address);

        IPAddress[] mapped = [IPAddress.Parse("::ffff:203.0.113.10")];
        using (IosL3Configuration configuration = await IosL3ConfigStore.LoadAsync(paths, (_, _) => Task.FromResult(mapped)))
        {
            Assert.Equal(IPAddress.Parse("203.0.113.10"), configuration.RemoteEndPoint.Address);
            Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, configuration.RemoteEndPoint.AddressFamily);
        }
    }

    [Fact]
    public void AppGroupPaths_UseSharedContainerLayout()
    {
        IosL3ConfigPaths paths = IosL3AppGroup.CreatePaths(_root);
        Assert.Equal(Path.Combine(_root, "l3-client.json"), paths.ConfigPath);
        Assert.Equal(Path.Combine(_root, "secrets"), paths.SecretFileRoot);
        Assert.Equal(Path.Combine(_root, "trust-roots.pem"), paths.TrustRootPemPath);
        Assert.Equal("group.to.aloen.tsubasasharp", IosL3AppGroup.Identifier);
    }
}
