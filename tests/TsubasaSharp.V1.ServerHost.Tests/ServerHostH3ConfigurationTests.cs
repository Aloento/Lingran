using System.Text.Json.Nodes;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.ServerHost.Tests;

public sealed class ServerHostH3ConfigurationTests
{
    private static string CreateStoreDirectory(TestDirectory workspace)
    {
        var directory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(directory);
        return directory;
    }

    private static string CreateEdgePlaceholder(TestDirectory workspace)
    {
        var path = workspace.PathOf("h3-edge.exe");
        File.WriteAllText(path, "synthetic placeholder, never executed by planning tests");
        return path;
    }

    private static JsonObject WithH3(JsonObject document, string edgePath, string storeDirectory)
    {
        document["h3"] = new JsonObject
        {
            ["edgeExecutablePath"] = edgePath,
            ["listenerId"] = "primary",
            ["tokenStoreDirectory"] = storeDirectory,
            ["allow"] = new JsonArray(new JsonObject { ["cidr"] = "127.0.0.1/32", ["ports"] = new JsonArray { 18443 } }),
        };
        return document;
    }

    private static StubCertificateMaterialProvider UnexpectedProvider()
        => new(_ => throw new InvalidOperationException("Certificate material must not be requested for invalid H3 setup."));

    [Fact]
    public async Task Configured_h3_wires_real_handler_and_store_and_exposes_composed_options_without_binding()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        var edge = CreateEdgePlaceholder(workspace);
        var config = HostConfigJson.Parse(WithH3(HostConfigJson.SelfSigned(), edge, store));
        var initial = await ScriptedCertificates.CreateSelfSignedAsync();
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        });

        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        Assert.Equal(1, provider.Calls);
        var host = result.Host!;
        Assert.True(host.H3Enabled);
        Assert.Null(host.BoundH3Port);
        var options = Assert.IsType<ServerHostH3Options>(host.Options.H3);
        Assert.Equal(Path.GetFullPath(edge), Path.GetFullPath(options.EdgeExecutablePath));
        Assert.Equal("primary", options.ListenerId);
        Assert.Equal(0, options.Port);
        Assert.NotNull(options.Handler);
        Assert.IsType<JsonFileBearerTokenStore>(options.BearerTokenStore);
        Assert.Equal(64, options.MaxConnections);
        Assert.Equal(32, options.MaxConcurrentLanes);
        Assert.Equal(1200, options.MaxDatagramPayload);
        Assert.Equal(TimeSpan.FromSeconds(1), options.RevalidateInterval);
        Assert.False(host.HttpLaneEnabled);
        await host.DisposeAsync();
        Assert.True(source.Disposed);
    }

    [Fact]
    public async Task Missing_or_corrupt_configured_h3_store_fails_before_provider_and_does_not_create_or_disclose()
    {
        using var workspace = new TestDirectory();
        var edge = CreateEdgePlaceholder(workspace);
        var missing = workspace.PathOf("missing-store");
        var missingProvider = UnexpectedProvider();
        var missingConfig = HostConfigJson.Parse(WithH3(HostConfigJson.SelfSigned(), edge, missing));
        var missingResult = await ServerHost.CreateAsync(missingConfig, new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = missingProvider,
        });
        Assert.False(missingResult.Succeeded);
        var missingDiagnostic = Assert.Single(missingResult.Diagnostics);
        Assert.Equal(HostErrorCodes.H3CredentialStoreUnavailable, missingDiagnostic.Code);
        Assert.Equal("$.h3.tokenStoreDirectory", missingDiagnostic.Path);
        Assert.Equal(0, missingProvider.Calls);
        Assert.False(Directory.Exists(missing));

        var corrupt = CreateStoreDirectory(workspace);
        File.WriteAllText(Path.Combine(corrupt, JsonFileBearerTokenStore.SnapshotFileName), "{not-json");
        var corruptProvider = UnexpectedProvider();
        var corruptConfig = HostConfigJson.Parse(WithH3(HostConfigJson.SelfSigned(), edge, corrupt));
        var corruptResult = await ServerHost.CreateAsync(corruptConfig, new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = corruptProvider,
        });
        Assert.False(corruptResult.Succeeded);
        var corruptDiagnostic = Assert.Single(corruptResult.Diagnostics);
        Assert.Equal(HostErrorCodes.H3CredentialStoreUnavailable, corruptDiagnostic.Code);
        Assert.Equal("$.h3.tokenStoreDirectory", corruptDiagnostic.Path);
        Assert.DoesNotContain(corrupt, corruptDiagnostic.Message, StringComparison.Ordinal);
        Assert.Equal(0, corruptProvider.Calls);
    }

    [Fact]
    public async Task Configured_h3_rejects_second_options_h3_and_tls12_compatibility_before_provider()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        var edge = CreateEdgePlaceholder(workspace);
        var config = HostConfigJson.Parse(WithH3(HostConfigJson.SelfSigned(), edge, store));

        var bothProvider = UnexpectedProvider();
        var both = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = bothProvider,
            H3 = new ServerHostH3Options
            {
                EdgeExecutablePath = edge,
                ListenerId = "primary",
                Handler = (_, _, _) => ValueTask.CompletedTask,
                BearerTokenStore = new InMemoryBearerTokenStore(),
            },
        });
        Assert.False(both.Succeeded);
        var conflict = Assert.Single(both.Diagnostics);
        Assert.Equal(HostErrorCodes.H3OptionsInvalid, conflict.Code);
        Assert.Equal("$.h3", conflict.Path);
        Assert.Equal(0, bothProvider.Calls);

        var tls12Provider = UnexpectedProvider();
        var tls12 = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            AllowTls12Compatibility = true,
            CertificateMaterialProvider = tls12Provider,
        });
        Assert.False(tls12.Succeeded);
        var diagnostic = Assert.Single(tls12.Diagnostics);
        Assert.Equal(HostErrorCodes.H3Tls12Conflict, diagnostic.Code);
        Assert.Equal("$.h3", diagnostic.Path);
        Assert.Equal(0, tls12Provider.Calls);
    }
}
