using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Config;
using TsubasaSharp.L3;
using TsubasaSharp.Mobile.Core.L3;
using TsubasaSharp.Mobile.Core.Tun;
using Xunit;

namespace TsubasaSharp.Mobile.Core.Tests;

public sealed class MobileL3ConfigurationLoaderTests
{
    private sealed class ConfigDirectory : IDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), "tsubasa-mobile-l3-" + Guid.NewGuid().ToString("N"));

        public ConfigDirectory() => Directory.CreateDirectory(Root);

        public string PathOf(string name) => Path.Combine(Root, name.Replace('/', Path.DirectorySeparatorChar));

        public void WriteText(string name, string content)
        {
            string path = PathOf(name);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }

        public void WriteBytes(string name, byte[] content)
        {
            string path = PathOf(name);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllBytes(path, content);
        }

        public void Dispose()
        {
            try { Directory.Delete(Root, recursive: true); } catch (Exception) { }
        }
    }

    private static readonly string ValidToken = new('A', 43);

    private static string ClientJson(
        string endpoint = "https://127.0.0.1:4433/ts1",
        string? serverName = "l3.test",
        string kind = "environment",
        string name = "MOBILE_L3_TOKEN",
        bool includeCredential = true,
        string captureJson = "{ \"mode\": \"full\" }",
        string nodeId = "edge-a",
        int port = 4433,
        int requestedMtu = 1400)
    {
        string serverNameField = serverName is null ? string.Empty : "\"serverName\": " + JsonSerializer.Serialize(serverName) + ", ";
        string credentialField = includeCredential
            ? "\"credential\": { \"kind\": \"" + kind + "\", \"name\": " + JsonSerializer.Serialize(name) + " }, "
            : string.Empty;
        return "{\n" +
               "  \"version\": 1,\n" +
               "  \"nodes\": [{\n" +
               "    \"id\": \"edge-a\",\n" +
               "    \"endpoint\": " + JsonSerializer.Serialize(endpoint) + ",\n" +
               "    " + serverNameField + credentialField + "\n" +
               "    \"name\": \"Edge A\"\n" +
               "  }],\n" +
               "  \"pools\": [{ \"id\": \"primary\", \"members\": [\"edge-a\"], \"selector\": \"auto\" }],\n" +
               "  \"policy\": { \"defaultPool\": \"primary\" },\n" +
               "  \"l3\": { \"nodeId\": " + JsonSerializer.Serialize(nodeId) + ", \"port\": " + port + ", \"capture\": " + captureJson + ", \"requestedMtu\": " + requestedMtu + " }\n" +
               "}";
    }

    private static string CertificatePem(X509Certificate2 certificate) =>
        PemEncoding.WriteString("CERTIFICATE", certificate.RawData) + "\n";

    private static string Describe(MobileL3LoadResult result) =>
        string.Join(" | ", result.Diagnostics.Select(d => d.Code + "@" + d.Path + ": " + d.Message));

    private static Dictionary<string, string?> Environment(params (string Name, string? Value)[] values)
    {
        var environment = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach ((string name, string? value) in values) environment[name] = value;
        return environment;
    }

    [Fact]
    public async Task Missing_configuration_fails_closed_with_stable_diagnostic()
    {
        using var dir = new ConfigDirectory();

        MobileL3LoadResult result = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root);

        Assert.False(result.IsValid);
        Assert.Null(result.Configuration);
        MobileL3Diagnostic diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal("mobile.l3.config_missing", diagnostic.Code);
        Assert.Equal("$", diagnostic.Path);
        Assert.Contains("fail-closed", diagnostic.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Full_config_with_environment_token_and_literal_ipv4_relay_loads_typed_options()
    {
        using var dir = new ConfigDirectory();
        using var certificates = MobileSyntheticCertificate.Create("l3.test");
        dir.WriteText("client.json", ClientJson());
        dir.WriteText("trust-roots.pem", CertificatePem(certificates.Root));

        MobileL3LoadResult result = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(
            dir.Root, Environment(("MOBILE_L3_TOKEN", ValidToken)));

        Assert.True(result.IsValid, Describe(result));
        Assert.Empty(result.Diagnostics);
        using MobileL3ClientConfiguration config = result.Configuration!;
        Assert.Equal("edge-a", config.NodeId);
        Assert.Equal(new IPEndPoint(IPAddress.Parse("127.0.0.1"), 4433), config.RemoteEndPoint);
        Assert.Equal("l3.test", config.ClientOptions.ServerName);
        Assert.Equal(ValidToken, config.ClientOptions.BearerToken);
        Assert.Equal(L3AddressFamilies.All, config.ClientOptions.OfferedFamilies);
        Assert.Equal((ushort)1400, config.ClientOptions.RequestedMtu);
        X509Certificate2 root = Assert.Single(config.ClientOptions.TrustRoots);
        Assert.Equal(certificates.Root.Thumbprint, root.Thumbprint);
        Assert.Equal(VpnCaptureMode.Full, config.CapturePlan.Mode);
        Assert.Equal(L3AddressFamilies.All, config.CapturePlan.RequiredFamilies);
        Assert.Equal(config.CapturePlan.RequiredFamilies, config.ClientOptions.OfferedFamilies);

        config.Dispose();
        config.Dispose(); // idempotent ownership of imported trust anchors
    }

    [Fact]
    public async Task Hostname_resolution_prefers_ipv4_selects_ipv6_falls_back_to_endpoint_dns_name_and_unwraps_mapped()
    {
        using var dir = new ConfigDirectory();
        using var certificates = MobileSyntheticCertificate.Create("l3.test");
        dir.WriteText("client.json", ClientJson(endpoint: "https://relay.example.test:8443/ts1", serverName: null, port: 8443));
        dir.WriteText("trust-roots.pem", CertificatePem(certificates.Root));
        var environment = Environment(("MOBILE_L3_TOKEN", ValidToken));
        string? requestedHost = null;
        IPAddress[] current = [];
        Task<IPAddress[]> Resolve(string host, CancellationToken cancellationToken)
        {
            requestedHost = host;
            return Task.FromResult(current);
        }

        current = [IPAddress.Parse("2001:db8::44"), IPAddress.Parse("192.0.2.44")];
        MobileL3LoadResult ipv4 = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment, Resolve);
        Assert.True(ipv4.IsValid, Describe(ipv4));
        using (MobileL3ClientConfiguration config = ipv4.Configuration!)
        {
            Assert.Equal("relay.example.test", requestedHost);
            Assert.Equal("relay.example.test", config.ClientOptions.ServerName);
            Assert.Equal(AddressFamily.InterNetwork, config.RemoteEndPoint.AddressFamily);
            Assert.Equal(IPAddress.Parse("192.0.2.44"), config.RemoteEndPoint.Address);
            Assert.Equal(8443, config.RemoteEndPoint.Port);
        }

        current = [IPAddress.Parse("2001:db8::45")];
        MobileL3LoadResult ipv6 = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment, Resolve);
        Assert.True(ipv6.IsValid, Describe(ipv6));
        using (MobileL3ClientConfiguration config = ipv6.Configuration!)
        {
            Assert.Equal(AddressFamily.InterNetworkV6, config.RemoteEndPoint.AddressFamily);
            Assert.Equal(IPAddress.Parse("2001:db8::45"), config.RemoteEndPoint.Address);
        }

        current = [IPAddress.Parse("::ffff:192.0.2.46")];
        MobileL3LoadResult mapped = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment, Resolve);
        Assert.True(mapped.IsValid, Describe(mapped));
        using (MobileL3ClientConfiguration config = mapped.Configuration!)
        {
            Assert.Equal(AddressFamily.InterNetwork, config.RemoteEndPoint.AddressFamily);
            Assert.Equal(IPAddress.Parse("192.0.2.46"), config.RemoteEndPoint.Address);
        }

        foreach (IPAddress invalid in new[] { IPAddress.Any, IPAddress.IPv6Any, IPAddress.Broadcast, IPAddress.Parse("224.0.0.1"), IPAddress.Parse("::ffff:224.0.0.1"), IPAddress.Parse("ff02::1") })
        {
            current = [invalid];
            MobileL3LoadResult rejected = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment, Resolve);
            Assert.False(rejected.IsValid);
            Assert.Equal("mobile.l3.relay_invalid", Assert.Single(rejected.Diagnostics).Code);
        }

        current = [];
        MobileL3LoadResult empty = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment, Resolve);
        Assert.Equal("mobile.l3.relay_invalid", Assert.Single(empty.Diagnostics).Code);

        Task<IPAddress[]> Failing(string host, CancellationToken cancellationToken) =>
            Task.FromException<IPAddress[]>(new SocketException((int)SocketError.HostNotFound));
        MobileL3LoadResult unresolved = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment, Failing);
        Assert.Equal("mobile.l3.relay_resolution_failed", Assert.Single(unresolved.Diagnostics).Code);
    }

    [Fact]
    public async Task Invalid_documents_missing_l3_section_and_invalid_node_references_are_rejected_safely()
    {
        using var dir = new ConfigDirectory();
        using var certificates = MobileSyntheticCertificate.Create("l3.test");
        dir.WriteText("trust-roots.pem", CertificatePem(certificates.Root));
        var environment = Environment(("MOBILE_L3_TOKEN", ValidToken));

        dir.WriteText("client.json", "{ not valid json");
        MobileL3LoadResult malformed = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.False(malformed.IsValid);
        Assert.NotEmpty(malformed.Diagnostics);

        dir.WriteText("client.json", ClientJson().Replace("\"requestedMtu\": 1400", "\"requestedMtu\": 1400, \"fallback\": true", StringComparison.Ordinal));
        MobileL3LoadResult unknown = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.False(unknown.IsValid);
        Assert.Contains(unknown.Diagnostics, d => d.Path == "$.l3.fallback");

        dir.WriteText("client.json",
            "{\"version\":1,\"nodes\":[{\"id\":\"edge-a\",\"endpoint\":\"https://127.0.0.1:4433/ts1\"}]," +
            "\"pools\":[{\"id\":\"primary\",\"members\":[\"edge-a\"],\"selector\":\"auto\"}]," +
            "\"policy\":{\"defaultPool\":\"primary\"}}");
        MobileL3LoadResult noL3 = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.Equal("mobile.l3.not_configured", Assert.Single(noL3.Diagnostics).Code);

        dir.WriteText("client.json", ClientJson(nodeId: "missing"));
        MobileL3LoadResult missingNode = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.False(missingNode.IsValid);
        Assert.Contains(missingNode.Diagnostics, d => d.Path == "$.l3.nodeId");

        dir.WriteText("client.json", ClientJson(endpoint: "http://127.0.0.1:4433/ts1"));
        MobileL3LoadResult insecure = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.False(insecure.IsValid);
        Assert.Contains(insecure.Diagnostics, d => d.Path == "$.nodes[0].endpoint");

        dir.WriteText("client.json", ClientJson(captureJson: "{ \"mode\": \"full\", \"routes\": [\"10.0.0.0/8\"] }"));
        MobileL3LoadResult fullRoutes = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.False(fullRoutes.IsValid);
        Assert.Contains(fullRoutes.Diagnostics, d => d.Path == "$.l3.capture.routes");

        dir.WriteText("client.json", ClientJson(requestedMtu: 1279));
        MobileL3LoadResult badMtu = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.False(badMtu.IsValid);
        Assert.Contains(badMtu.Diagnostics, d => d.Path == "$.l3.requestedMtu");

        dir.WriteBytes("client.json", [0xFF, 0xFE, 0xFD]);
        MobileL3LoadResult badUtf8 = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.Equal("mobile.l3.config_invalid", Assert.Single(badUtf8.Diagnostics).Code);

        var huge = new byte[ConfigLimits.MaxDocumentBytes + 1];
        Array.Fill(huge, (byte)(byte)' ');
        dir.WriteBytes("client.json", huge);
        MobileL3LoadResult tooLarge = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.Equal("mobile.l3.config_too_large", Assert.Single(tooLarge.Diagnostics).Code);
    }

    [Fact]
    public async Task Environment_and_file_credentials_are_resolved_without_leaking_names_or_values()
    {
        using var dir = new ConfigDirectory();
        using var certificates = MobileSyntheticCertificate.Create("l3.test");
        string pem = CertificatePem(certificates.Root);
        dir.WriteText("trust-roots.pem", pem);

        dir.WriteText("client.json", ClientJson());
        MobileL3LoadResult missingEnv = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, Environment());
        MobileL3Diagnostic missingDiagnostic = Assert.Single(missingEnv.Diagnostics);
        Assert.Equal("mobile.l3.credential_environment_missing", missingDiagnostic.Code);
        Assert.Equal("$.nodes[0].credential", missingDiagnostic.Path);
        Assert.DoesNotContain("MOBILE_L3_TOKEN", missingDiagnostic.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(ValidToken, missingDiagnostic.ToString(), StringComparison.Ordinal);

        MobileL3LoadResult shortToken = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, Environment(("MOBILE_L3_TOKEN", "too-short")));
        Assert.Equal("mobile.l3.credential_invalid", Assert.Single(shortToken.Diagnostics).Code);

        dir.WriteText("client.json", ClientJson(kind: "file", name: "token.txt"));
        dir.WriteText("secrets/token.txt", ValidToken + "\r\n");
        MobileL3LoadResult file = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, Environment());
        Assert.True(file.IsValid, Describe(file));
        using (MobileL3ClientConfiguration config = file.Configuration!) Assert.Equal(ValidToken, config.ClientOptions.BearerToken);

        dir.WriteText("client.json", ClientJson(kind: "file", name: "missing.txt"));
        MobileL3LoadResult missingFile = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, Environment());
        MobileL3Diagnostic missingFileDiagnostic = Assert.Single(missingFile.Diagnostics);
        Assert.Equal("mobile.l3.credential_file_invalid", missingFileDiagnostic.Code);
        Assert.DoesNotContain("missing.txt", missingFileDiagnostic.ToString(), StringComparison.Ordinal);

        dir.WriteText("client.json", ClientJson(kind: "file", name: "../token.txt"));
        MobileL3LoadResult traversal = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, Environment());
        Assert.Equal("mobile.l3.credential_unsupported", Assert.Single(traversal.Diagnostics).Code);

        dir.WriteText("client.json", ClientJson(kind: "file", name: "sub/token.txt"));
        MobileL3LoadResult subdirectory = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, Environment());
        Assert.Equal("mobile.l3.credential_unsupported", Assert.Single(subdirectory.Diagnostics).Code);

        dir.WriteText("client.json", ClientJson(kind: "file", name: "token.txt"));
        dir.WriteBytes("secrets/token.txt", [0xFF, 0xFE]);
        MobileL3LoadResult badUtf8 = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, Environment());
        Assert.Equal("mobile.l3.credential_invalid", Assert.Single(badUtf8.Diagnostics).Code);

        dir.WriteText("secrets/token.txt", new string('A', MobileL3ConfigurationLoader.MaxSecretBytes + 1));
        MobileL3LoadResult tooLarge = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, Environment());
        Assert.Equal("mobile.l3.credential_file_invalid", Assert.Single(tooLarge.Diagnostics).Code);

        dir.WriteText("client.json", ClientJson(kind: "store", name: "vault-entry"));
        MobileL3LoadResult store = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, Environment());
        Assert.Equal("mobile.l3.credential_unsupported", Assert.Single(store.Diagnostics).Code);

        dir.WriteText("client.json", ClientJson(includeCredential: false));
        MobileL3LoadResult absent = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, Environment());
        Assert.Equal("mobile.l3.credential_missing", Assert.Single(absent.Diagnostics).Code);

        Directory.Delete(dir.PathOf("secrets"), recursive: true);
        dir.WriteText("client.json", ClientJson(kind: "file", name: "token.txt"));
        MobileL3LoadResult noSecretsRoot = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, Environment());
        Assert.Equal("mobile.l3.credential_file_root_invalid", Assert.Single(noSecretsRoot.Diagnostics).Code);
    }

    [Fact]
    public async Task Trust_roots_require_a_bounded_utf8_pem_of_public_certificate_blocks()
    {
        using var dir = new ConfigDirectory();
        using var certificates = MobileSyntheticCertificate.Create("l3.test");
        var environment = Environment(("MOBILE_L3_TOKEN", ValidToken));
        dir.WriteText("client.json", ClientJson());

        MobileL3LoadResult missing = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.Equal("mobile.l3.trust_root_missing", Assert.Single(missing.Diagnostics).Code);

        dir.WriteText("trust-roots.pem", "not a certificate");
        MobileL3LoadResult invalid = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.Equal("mobile.l3.trust_root_invalid", Assert.Single(invalid.Diagnostics).Code);

        // privacy-scan: allow-next-line secret.private-key reason="Synthetic invalid PEM label fixture; contains no key material"
        dir.WriteText("trust-roots.pem", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
        MobileL3LoadResult privateKey = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.Equal("mobile.l3.trust_root_invalid", Assert.Single(privateKey.Diagnostics).Code);

        dir.WriteBytes("trust-roots.pem", [0xFF, 0xFE]);
        MobileL3LoadResult badUtf8 = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.Equal("mobile.l3.trust_root_invalid", Assert.Single(badUtf8.Diagnostics).Code);

        dir.WriteText("trust-roots.pem", string.Concat(Enumerable.Repeat(CertificatePem(certificates.Root), MobileL3ConfigurationLoader.MaxTrustRoots + 1)));
        MobileL3LoadResult tooMany = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.Equal("mobile.l3.trust_root_invalid", Assert.Single(tooMany.Diagnostics).Code);

        dir.WriteBytes("trust-roots.pem", Enumerable.Repeat((byte)(byte)'A', MobileL3ConfigurationLoader.MaxTrustRootBytes + 1).ToArray());
        MobileL3LoadResult tooLarge = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.Equal("mobile.l3.trust_root_too_large", Assert.Single(tooLarge.Diagnostics).Code);

        // UTF-8 BOM and multiple public CERTIFICATE blocks are accepted.
        dir.WriteText("trust-roots.pem", "\uFEFF" + CertificatePem(certificates.Root) + CertificatePem(certificates.Leaf));
        MobileL3LoadResult valid = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.True(valid.IsValid, Describe(valid));
        using (MobileL3ClientConfiguration config = valid.Configuration!)
        {
            Assert.Equal(2, config.ClientOptions.TrustRoots.Count);
            Assert.Contains(config.ClientOptions.TrustRoots, c => c.Thumbprint == certificates.Root.Thumbprint);
            Assert.Contains(config.ClientOptions.TrustRoots, c => c.Thumbprint == certificates.Leaf.Thumbprint);
        }
    }

    [Fact]
    public async Task Split_capture_maps_routes_to_offered_families_and_rejects_default_or_ipv6_only_plans()
    {
        using var dir = new ConfigDirectory();
        using var certificates = MobileSyntheticCertificate.Create("l3.test");
        var environment = Environment(("MOBILE_L3_TOKEN", ValidToken));
        dir.WriteText("trust-roots.pem", CertificatePem(certificates.Root));

        dir.WriteText("client.json", ClientJson(captureJson: "{ \"mode\": \"split\", \"routes\": [\"10.0.0.0/8\"] }"));
        MobileL3LoadResult ipv4Only = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.True(ipv4Only.IsValid, Describe(ipv4Only));
        using (MobileL3ClientConfiguration config = ipv4Only.Configuration!)
        {
            Assert.Equal(VpnCaptureMode.Split, config.CapturePlan.Mode);
            Assert.Equal(["10.0.0.0/8"], config.CapturePlan.Routes.Select(r => r.Cidr).ToArray());
            Assert.Equal(L3AddressFamilies.IPv4, config.CapturePlan.RequiredFamilies);
            Assert.Equal(L3AddressFamilies.IPv4, config.ClientOptions.OfferedFamilies);
        }

        dir.WriteText("client.json", ClientJson(captureJson: "{ \"mode\": \"split\", \"routes\": [\"10.0.0.0/8\", \"fd00::/8\"] }"));
        MobileL3LoadResult dualStack = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.True(dualStack.IsValid, Describe(dualStack));
        using (MobileL3ClientConfiguration config = dualStack.Configuration!)
        {
            Assert.Equal(VpnCaptureMode.Split, config.CapturePlan.Mode);
            Assert.Equal(["10.0.0.0/8", "fd00::/8"], config.CapturePlan.Routes.Select(r => r.Cidr).ToArray());
            Assert.Equal(L3AddressFamilies.All, config.ClientOptions.OfferedFamilies);
        }

        dir.WriteText("client.json", ClientJson(captureJson: "{ \"mode\": \"split\", \"routes\": [\"0.0.0.0/0\"] }"));
        MobileL3LoadResult defaultRoute = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        MobileL3Diagnostic defaultDiagnostic = Assert.Single(defaultRoute.Diagnostics);
        Assert.Equal("mobile.l3.capture_unsupported", defaultDiagnostic.Code);
        Assert.Contains("capture.mode=full", defaultDiagnostic.Message, StringComparison.Ordinal);

        dir.WriteText("client.json", ClientJson(captureJson: "{ \"mode\": \"split\", \"routes\": [\"fd00::/8\"] }"));
        MobileL3LoadResult ipv6Only = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        MobileL3Diagnostic ipv6Diagnostic = Assert.Single(ipv6Only.Diagnostics);
        Assert.Equal("mobile.l3.capture_unsupported", ipv6Diagnostic.Code);
        Assert.Contains("IPv4", ipv6Diagnostic.Message, StringComparison.Ordinal);

        dir.WriteText("client.json", ClientJson(captureJson: "{ \"mode\": \"split\", \"routes\": [\"10.1.2.3/8\"] }"));
        MobileL3LoadResult noncanonical = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, environment);
        Assert.False(noncanonical.IsValid);
        Assert.NotEmpty(noncanonical.Diagnostics);
    }
}
