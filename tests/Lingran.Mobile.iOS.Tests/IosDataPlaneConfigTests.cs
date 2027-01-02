using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lingran.Mobile.Core.Tun;
using Lingran.Mobile.iOS.Core;
using Xunit;

namespace Lingran.Mobile.iOS.Tests;

public sealed class IosDataPlaneConfigTests : IDisposable
{
    private static readonly string Token = Convert.ToBase64String(Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray())
        .Replace('+', '-').Replace('/', '_').TrimEnd('=');
    private readonly string _root = Directory.CreateTempSubdirectory("ts-ios-dp-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (Exception) { }
    }

    private IosL3ConfigPaths Prepare(string? dataPlaneJson = null, string capture = "\"capture\": { \"mode\": \"full\" }")
    {
        string secrets = Path.Combine(_root, "secrets");
        Directory.CreateDirectory(secrets);
        string secretPath = Path.Combine(secrets, "edge-a.token");
        File.WriteAllText(secretPath, Token);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(secretPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        string configPath = Path.Combine(_root, "l3-client.json");
        File.WriteAllText(configPath, $$"""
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
              "policy": { "defaultPool": "primary", "ruleSetIds": ["baseline"] },
              "l3": { "nodeId": "edge-a", "port": 4433, {{capture}}, "requestedMtu": 1400 }
            }
            """);
        string trustPath = Path.Combine(_root, "trust-roots.pem");
        File.WriteAllText(trustPath, CreateTrustRootPem());
        if (dataPlaneJson is not null)
            File.WriteAllText(Path.Combine(_root, "data-plane.json"), dataPlaneJson);
        return new IosL3ConfigPaths(configPath, secrets, trustPath);
    }

    private static string CreateTrustRootPem()
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Lingran iOS Data Plane Test Root", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return certificate.ExportCertificatePem();
    }

    [Fact]
    public async Task Missing_switch_defaults_to_l3_quic_and_global_plan_uses_profile_mtu()
    {
        IosL3ConfigPaths paths = Prepare();
        using IosL3Configuration configuration = await IosL3ConfigStore.LoadAsync(paths);
        Assert.Equal(MobileDataPlaneKind.L3Quic, configuration.DataPlane.Kind);
        Assert.Equal("l3-quic", configuration.DataPlane.WireName);
        MobileGlobalTunPlan plan = configuration.CreateGlobalTunPlan();
        Assert.Equal(1400, plan.Mtu);
        Assert.Equal(2, plan.Routes.Count);
        Assert.Equal(MobileGlobalTunPlan.FailClosedDnsPlaceholder, plan.DnsServer);
    }

    [Fact]
    public async Task Explicit_clienthost_tun_switch_is_loaded_and_creates_global_client()
    {
        IosL3ConfigPaths paths = Prepare("{\"schema\":1,\"dataPlane\":\"clienthost-tun\"}");
        using IosL3Configuration configuration = await IosL3ConfigStore.LoadAsync(paths);
        Assert.Equal(MobileDataPlaneKind.ClientHostTun, configuration.DataPlane.Kind);
        Assert.Equal("clienthost-tun", configuration.DataPlane.WireName);
        var dispatcher = new StubDispatcher();
        await using ClientHostTunClient client = configuration.CreateClientHostTunClient(dispatcher);
        Assert.Equal(MobileDataPlaneKind.ClientHostTun, configuration.DataPlane.Kind);
        Assert.Equal(1400, client.GlobalPlan.Mtu);
        Assert.Equal(MobileGlobalTunPlan.DefaultTunnelIPv6Address, client.GlobalPlan.TunnelIPv6Address);
    }

    [Fact]
    public async Task Invalid_switch_and_split_capture_with_clienthost_tun_fail_closed()
    {
        IosL3ConfigPaths invalidPaths = Prepare("{\"schema\":1,\"dataPlane\":\"direct\"}");
        IosL3ConfigurationException invalid = await Assert.ThrowsAsync<IosL3ConfigurationException>(() => IosL3ConfigStore.LoadAsync(invalidPaths));
        Assert.Contains("mobile.data_plane.config_invalid", invalid.Message, StringComparison.Ordinal);

        string split = "\"capture\": { \"mode\": \"split\", \"routes\": [\"203.0.113.0/24\"] }";
        IosL3ConfigPaths splitPaths = Prepare("{\"schema\":1,\"dataPlane\":\"clienthost-tun\"}", split);
        IosL3ConfigurationException capture = await Assert.ThrowsAsync<IosL3ConfigurationException>(() => IosL3ConfigStore.LoadAsync(splitPaths));
        Assert.Contains("mobile.data_plane.capture_invalid", capture.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void App_group_paths_include_the_mobile_private_switch_file()
    {
        IosL3ConfigPaths paths = IosL3AppGroup.CreatePaths(_root);
        Assert.NotNull(paths.DataPlaneConfigPath);
        Assert.Equal(Path.Combine(_root, "data-plane.json"), paths.DataPlaneConfigPath);
    }

    private sealed class StubDispatcher : IClientHostTunDispatcher
    {
        public ValueTask<Lingran.Entry.IEntryTcpFlow> DispatchTunTcpAsync(System.Net.IPEndPoint source, System.Net.IPEndPoint destination, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<Lingran.Entry.IEntryTcpFlow>(new Lingran.Entry.EntryFlowDispatchException(Lingran.Entry.EntryFlowFailure.Unavailable, "stub"));
        public ValueTask<Lingran.Entry.IEntryUdpFlow> DispatchTunUdpAsync(System.Net.IPEndPoint source, System.Net.IPEndPoint destination, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<Lingran.Entry.IEntryUdpFlow>(new Lingran.Entry.EntryFlowDispatchException(Lingran.Entry.EntryFlowFailure.Unavailable, "stub"));
        public ValueTask<Lingran.Entry.IEntryIcmpFlow> DispatchTunIcmpAsync(System.Net.IPEndPoint source, System.Net.IPAddress destination, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<Lingran.Entry.IEntryIcmpFlow>(new Lingran.Entry.EntryFlowDispatchException(Lingran.Entry.EntryFlowFailure.Unavailable, "stub"));
    }
}
