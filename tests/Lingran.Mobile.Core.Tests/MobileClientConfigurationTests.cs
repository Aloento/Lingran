// privacy-scan: allow-file secret.assignment reason="Synthetic malformed token fixture used to exercise validation; not a credential"
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Mobile.Core.Configuration;
using Lingran.StreamCore.Client;
using Xunit;

namespace Lingran.Mobile.Core.Tests;

public sealed class MobileClientConfigurationTests : IDisposable
{
    private static readonly string Token = Convert.ToBase64String(Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray())
        .Replace('+', '-').Replace('/', '_').TrimEnd('=');
    private readonly string _root = Directory.CreateTempSubdirectory("lingran-mobile-config-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (Exception) { }
    }

    private MobileClientConfigPaths Prepare(
        string? quicStreamJson = null,
        string? extraTopLevel = null,
        string credentialKind = "file",
        string credentialName = "edge-a.token",
        bool includeCredential = true,
        string? policyJson = null,
        bool writeTrustRoots = true,
        bool writeSecret = true,
        string? token = null,
        string? trustRootPem = null)
    {
        Directory.CreateDirectory(_root);
        MobileClientConfigPaths paths = MobileClientConfigPaths.FromDirectory(_root);
        Directory.CreateDirectory(paths.SecretRoot);
        if (writeSecret && credentialKind == "file")
        {
            string secretPath = Path.Combine(paths.SecretRoot, credentialName);
            File.WriteAllText(secretPath, token ?? Token + "\n");
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(secretPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        if (writeTrustRoots)
        {
            if (trustRootPem is null)
            {
                using MobileSyntheticCertificate certificate = MobileSyntheticCertificate.Create("edge.test");
                trustRootPem = certificate.Root.ExportCertificatePem();
            }
            File.WriteAllText(paths.TrustRootPath, trustRootPem);
        }
        var nodeFields = new List<string>
        {
            "\"id\": \"edge-a\"",
            "\"name\": \"Edge A\"",
            "\"endpoint\": \"https://203.0.113.10:8443/lingran\"",
            "\"serverName\": \"edge.test\"",
        };
        if (includeCredential)
            nodeFields.Add("\"credential\": { \"kind\": \"" + credentialKind + "\", \"name\": " + JsonSerializer.Serialize(credentialName) + " }");
        string carrier = quicStreamJson is null ? string.Empty : ", \"quicStream\": " + quicStreamJson;
        string extra = extraTopLevel is null ? string.Empty : ", " + extraTopLevel;
        string policy = policyJson ?? "{ \"defaultPool\": \"primary\" }";
        string config = "{\n" +
            "  \"version\": 1,\n" +
            "  \"nodes\": [{\n    " + string.Join(",\n    ", nodeFields) + "\n  }],\n" +
            "  \"pools\": [{ \"id\": \"primary\", \"members\": [\"edge-a\"], \"selector\": \"auto\" }],\n" +
            "  \"policy\": " + policy + ",\n" +
            "  \"tun\": { \"mode\": \"full\" }" + carrier + extra + "\n" +
            "}";
        File.WriteAllText(paths.ConfigPath, config);
        return paths;
    }

    private static MobileClientLoadOptions Offline(IReadOnlyDictionary<string, string?>? environment = null, Func<ClientHostPlan, ClientFastTcpRawConfig, bool, Func<string, string?>, CancellationToken, ValueTask<FastTcpRawClientResolution>>? rawResolver = null) =>
        new()
        {
            Environment = environment ?? new Dictionary<string, string?>(),
            RawResolver = rawResolver ?? RawUnavailable,
        };

    private static ValueTask<FastTcpRawClientResolution> RawUnavailable(
        ClientHostPlan plan, ClientFastTcpRawConfig raw, bool rawOnly, Func<string, string?> environment, CancellationToken cancellationToken) =>
        ValueTask.FromResult(new FastTcpRawClientResolution(null, null, "Raw FastTCP is unavailable in this test environment; continuing with StreamCore/TLS-TCP without the raw tier.", "fasttcp.raw.client.device_invalid"));

    [Fact]
    public async Task Load_default_config_composes_two_tier_host_plan_policy_secrets_and_trust_roots()
    {
        MobileClientConfigPaths paths = Prepare();
        MobileClientLoadResult result = await MobileClientConfigurationLoader.LoadAsync(paths, Offline());

        Assert.True(result.IsValid, Describe(result));
        Assert.Empty(result.Diagnostics);
        using MobileClientConfiguration configuration = result.Configuration!;
        Assert.Equal(MobileCarrierMode.StreamCoreTlsTcp, configuration.CarrierMode);
        MobileClientDiagnostic warning = Assert.Single(result.Warnings, w => w.Code == "mobile.config.fasttcp_raw_skipped");
        Assert.Contains("without the raw tier", warning.Message, StringComparison.Ordinal);
        Assert.Equal("edge-a", configuration.PrimaryNodeId);
        Assert.Equal(new Uri("https://203.0.113.10:8443/lingran"), configuration.PrimaryEndpoint);
        Assert.Equal("edge.test", configuration.ServerName);
        Assert.Single(configuration.TrustRoots);
        Assert.Single(configuration.Plan.Nodes);
        Assert.Single(configuration.Plan.Pools);
        Assert.Equal("primary", configuration.Plan.DefaultPoolId);
        Assert.NotNull(configuration.PolicySnapshot);

        using MobileBoundExits binding = await configuration.BindExitsAsync();
        Assert.NotEmpty(binding.Exits);
        Assert.Equal(MobileCarrierMode.StreamCoreTlsTcp, binding.CarrierMode);

        await using Lingran.ClientHost.ClientHost host = await configuration.CreateHostAsync();
        Assert.Equal(ClientHostState.Created, host.Status.State);

        // Host owns the resolved secrets; binding again resolves a fresh copy independently.
        using MobileBoundExits second = await configuration.BindExitsAsync();
        Assert.NotEmpty(second.Exits);
        configuration.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await configuration.BindExitsAsync());
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await configuration.CreateHostAsync());
    }

    [Fact]
    public async Task Load_reads_environment_credentials_and_rejects_missing_or_malformed_values_without_leaking()
    {
        MobileClientConfigPaths envPaths = Prepare(credentialKind: "environment", credentialName: "MOBILE_TOKEN", writeSecret: false);
        MobileClientLoadResult missing = await MobileClientConfigurationLoader.LoadAsync(envPaths, Offline(new Dictionary<string, string?>()));
        Assert.False(missing.IsValid);
        Assert.Null(missing.Configuration);
        Assert.NotEmpty(missing.Diagnostics);
        Assert.DoesNotContain("MOBILE_TOKEN", missing.Diagnostics[0].Message, StringComparison.Ordinal);

        MobileClientLoadResult present = await MobileClientConfigurationLoader.LoadAsync(
            envPaths, Offline(new Dictionary<string, string?> { ["MOBILE_TOKEN"] = Token }));
        Assert.True(present.IsValid, Describe(present));
        using (MobileBoundExits binding = await present.Configuration!.BindExitsAsync())
            Assert.NotEmpty(binding.Exits);

        Directory.Delete(_root, recursive: true);
        MobileClientConfigPaths badPaths = Prepare(token: "not-a-canonical-token");
        MobileClientLoadResult malformed = await MobileClientConfigurationLoader.LoadAsync(badPaths, Offline());
        Assert.False(malformed.IsValid);
        Assert.NotEmpty(malformed.Diagnostics);
        Assert.DoesNotContain("not-a-canonical-token", malformed.Diagnostics[0].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Load_trust_roots_are_required_and_invalid_pem_is_rejected()
    {
        MobileClientConfigPaths missingRoots = Prepare(writeTrustRoots: false);
        MobileClientLoadResult missing = await MobileClientConfigurationLoader.LoadAsync(missingRoots, Offline());
        Assert.False(missing.IsValid);
        Assert.Equal("mobile.trust_root_invalid", Assert.Single(missing.Diagnostics).Code);

        Directory.Delete(_root, recursive: true);
        MobileClientConfigPaths badRoots = Prepare(trustRootPem: "not a certificate\n");
        MobileClientLoadResult invalid = await MobileClientConfigurationLoader.LoadAsync(badRoots, Offline());
        Assert.False(invalid.IsValid);
        Assert.Equal("mobile.trust_root_invalid", Assert.Single(invalid.Diagnostics).Code);
    }

    [Fact]
    public async Task Explicit_carrier_profiles_select_their_bindings()
    {
        MobileClientConfigPaths tlsPaths = Prepare(quicStreamJson: "{ \"profile\": \"tlsTcp\" }");
        MobileClientLoadResult tls = await MobileClientConfigurationLoader.LoadAsync(tlsPaths, Offline());
        Assert.True(tls.IsValid, Describe(tls));
        using (MobileClientConfiguration configuration = tls.Configuration!)
        {
            Assert.Equal(MobileCarrierMode.TlsTcpOnly, configuration.CarrierMode);
            Assert.DoesNotContain(tls.Warnings, w => w.Code.StartsWith("mobile.config.", StringComparison.Ordinal));
            using MobileBoundExits binding = await configuration.BindExitsAsync();
            Assert.NotEmpty(binding.Exits);
        }

        Directory.Delete(_root, recursive: true);
        MobileClientConfigPaths streamOnlyPaths = Prepare(quicStreamJson: "{ \"profile\": \"streamCore\", \"tcpFallback\": false, \"fastTcpFallback\": false }");
        MobileClientLoadResult streamOnly = await MobileClientConfigurationLoader.LoadAsync(streamOnlyPaths, Offline());
        Assert.True(streamOnly.IsValid, Describe(streamOnly));
        using (MobileClientConfiguration configuration = streamOnly.Configuration!)
        {
            Assert.Equal(MobileCarrierMode.StreamCoreOnly, configuration.CarrierMode);
            Assert.DoesNotContain(streamOnly.Warnings, w => w.Code.StartsWith("mobile.config.", StringComparison.Ordinal));
            using MobileBoundExits binding = await configuration.BindExitsAsync();
            Assert.NotEmpty(binding.Exits);
        }
    }

    [Fact]
    public async Task Default_streamcore_requests_raw_fasttcp_and_degrades_when_unavailable()
    {
        MobileClientConfigPaths paths = Prepare();
        int calls = 0;
        bool sawRawOnly = true;
        MobileClientLoadResult result = await MobileClientConfigurationLoader.LoadAsync(paths, Offline(rawResolver: (plan, raw, rawOnly, environment, cancellationToken) =>
        {
            calls++;
            sawRawOnly = rawOnly;
            return RawUnavailable(plan, raw, rawOnly, environment, cancellationToken);
        }));
        Assert.True(result.IsValid, Describe(result));
        using MobileClientConfiguration configuration = result.Configuration!;
        Assert.Equal(1, calls);
        Assert.False(sawRawOnly);
        Assert.Equal(MobileCarrierMode.StreamCoreTlsTcp, configuration.CarrierMode);
        Assert.Contains(result.Warnings, w => w.Code == "mobile.config.fasttcp_raw_skipped");
    }

    [Fact]
    public async Task Raw_only_fails_closed_when_raw_fasttcp_is_unavailable()
    {
        MobileClientConfigPaths paths = Prepare(quicStreamJson: "{ \"profile\": \"streamCore\", \"tcpFallback\": false, \"fastTcpRaw\": { \"serverPort\": 9443 } }");
        bool sawRawOnly = false;
        MobileClientLoadResult result = await MobileClientConfigurationLoader.LoadAsync(paths, Offline(rawResolver: (plan, raw, rawOnly, environment, cancellationToken) =>
        {
            sawRawOnly = rawOnly;
            return RawUnavailable(plan, raw, rawOnly, environment, cancellationToken);
        }));
        Assert.False(result.IsValid);
        Assert.Null(result.Configuration);
        Assert.True(sawRawOnly);
        MobileClientDiagnostic diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal("mobile.config.fasttcp_raw_unavailable", diagnostic.Code);
        Assert.Equal("$.quicStream.fastTcpRaw", diagnostic.Path);
        Assert.Contains("unavailable", diagnostic.Message, StringComparison.Ordinal);

        Directory.Delete(_root, recursive: true);
        MobileClientConfigPaths keyPaths = Prepare(quicStreamJson: "{ \"profile\": \"streamCore\", \"tcpFallback\": false, \"fastTcpRaw\": { \"serverPort\": 9443 } }");
        MobileClientLoadResult keyResult = await MobileClientConfigurationLoader.LoadAsync(keyPaths, Offline(rawResolver: (plan, raw, rawOnly, environment, cancellationToken) =>
            ValueTask.FromResult(new FastTcpRawClientResolution(null, null, "The FastTCP admission key is missing.", "fasttcp.raw.client.admission_key_invalid"))));
        Assert.False(keyResult.IsValid);
        Assert.Equal("mobile.config.fasttcp_admission_key_invalid", Assert.Single(keyResult.Diagnostics).Code);
    }

    [Fact]
    public async Task Load_available_raw_selection_enters_three_tier_mode()
    {
        MobileClientConfigPaths paths = Prepare();
        var resolved = new ClientFastTcpRawConfig
        {
            CoverBaseUri = new Uri("https://203.0.113.10:8443/"),
            LocalAddress = "192.0.2.10",
            ServerAddress = "203.0.113.10",
            ServerPort = 8444,
            WinDivertDllPath = "C:\\fake-windivert",
            WinDivertFilter = "true",
        };
        byte[] key = Enumerable.Range(0, 32).Select(static i => (byte)i).ToArray();
        MobileClientLoadResult result = await MobileClientConfigurationLoader.LoadAsync(paths, Offline(rawResolver: (plan, raw, rawOnly, environment, cancellationToken) =>
            ValueTask.FromResult(new FastTcpRawClientResolution(resolved, key, null))));
        Assert.True(result.IsValid, Describe(result));
        using MobileClientConfiguration configuration = result.Configuration!;
        Assert.Equal(MobileCarrierMode.StreamCoreFastTcpTlsTcp, configuration.CarrierMode);
        Assert.DoesNotContain(result.Warnings, w => w.Code.StartsWith("mobile.config.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Load_compiles_policy_rules_and_fails_closed_for_unknown_rule_sets()
    {
        string policy = "{ \"defaultPool\": \"primary\", \"rulesVersion\": 1, \"rules\": [ { \"id\": \"block-example\", \"match\": { \"domainSuffix\": [\"blocked.example\"] }, \"action\": \"block\" }, { \"id\": \"route-private\", \"match\": { \"destinationCidr\": [\"10.0.0.0/8\"], \"transport\": \"tcp\" }, \"action\": \"route\", \"pool\": \"primary\" } ] }";
        MobileClientConfigPaths paths = Prepare(policyJson: policy);
        MobileClientLoadResult result = await MobileClientConfigurationLoader.LoadAsync(paths, Offline());
        Assert.True(result.IsValid, Describe(result));
        using (MobileClientConfiguration configuration = result.Configuration!)
        {
            Assert.NotNull(configuration.PolicySnapshot);
            using MobileBoundExits binding = await configuration.BindExitsAsync();
            Assert.NotEmpty(binding.Exits);
        }

        Directory.Delete(_root, recursive: true);
        MobileClientConfigPaths unknownSetPaths = Prepare(policyJson: "{ \"defaultPool\": \"primary\", \"ruleSetIds\": [\"missing-ruleset\"] }");
        MobileClientLoadResult unknownSet = await MobileClientConfigurationLoader.LoadAsync(unknownSetPaths, Offline());
        Assert.False(unknownSet.IsValid);
        Assert.Null(unknownSet.Configuration);
        Assert.NotEmpty(unknownSet.Diagnostics);
        Assert.StartsWith("mobile.config.policy_", unknownSet.Diagnostics[0].Code, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Missing_configuration_fails_closed_with_config_missing_code()
    {
        MobileClientConfigPaths paths = MobileClientConfigPaths.FromDirectory(Path.Combine(_root, "empty"));
        MobileClientLoadResult result = await MobileClientConfigurationLoader.LoadAsync(paths, Offline());
        Assert.False(result.IsValid);
        Assert.Null(result.Configuration);
        Assert.Equal("mobile.config.config_missing", Assert.Single(result.Diagnostics).Code);
    }

    private static string Describe(MobileClientLoadResult result) =>
        string.Join(" | ", result.Diagnostics.Select(d => d.Code + "@" + d.Path + ": " + d.Message));
}
