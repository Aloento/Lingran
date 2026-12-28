using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.ServerHost.Tests;

public sealed class H3OptionsTests
{
    private static readonly ServerHostH3SessionHandler Noop = static (_, _, _) => ValueTask.CompletedTask;

    private static ServerConfig Config() => HostConfigJson.Parse(HostConfigJson.SelfSigned());

    private static ServerHostH3Options Valid(string edge) => new()
    {
        EdgeExecutablePath = edge,
        ListenerId = "primary",
        Handler = Noop,
        BearerTokenStore = new InMemoryBearerTokenStore(),
    };

    private static async Task<HostDiagnostic> RejectedAsync(ServerConfig config, ServerHostOptions options, string code, string path)
    {
        var result = await ServerHost.CreateAsync(config, options);
        Assert.False(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        Assert.Null(result.Host);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(code, diagnostic.Code);
        Assert.Equal(path, diagnostic.Path);
        return diagnostic;
    }

    [Fact]
    public async Task CreateAsync_H3RequiresHandlerStoreTls13AndNonAcmeBeforeCertificateWork()
    {
        using var directory = new TestDirectory();
        string edge = Path.Combine(directory.Root, "h3-edge.test-fixture");
        File.WriteAllText(edge, "not executed during planning");
        var provider = new StubCertificateMaterialProvider(_ => throw new InvalidOperationException("Certificate provider must not run."));

        var valid = Valid(edge);
        var missingHandler = new ServerHostH3Options
        {
            EdgeExecutablePath = edge, ListenerId = valid.ListenerId,
            BearerTokenStore = valid.BearerTokenStore, Handler = null,
        };
        await RejectedAsync(Config(), new ServerHostOptions { CertificateMaterialProvider = provider, H3 = missingHandler },
            HostErrorCodes.H3HandlerRequired, "$.h3.handler");

        var missingStore = new ServerHostH3Options
        {
            EdgeExecutablePath = edge, ListenerId = valid.ListenerId,
            Handler = valid.Handler, BearerTokenStore = null,
        };
        await RejectedAsync(Config(), new ServerHostOptions { CertificateMaterialProvider = provider, H3 = missingStore },
            HostErrorCodes.H3BearerTokenStoreRequired, "$.h3.bearerTokenStore");

        await RejectedAsync(Config(), new ServerHostOptions
        {
            CertificateMaterialProvider = provider, AllowTls12Compatibility = true, H3 = valid,
        }, HostErrorCodes.H3Tls12Conflict, "$.h3");

        var acmeDocument = HostConfigJson.SelfSigned();
        acmeDocument["certificate"] = HostConfigJson.Acme(HostConfigJson.Secret("environment", "H3_TEST_ACME_ACCOUNT_NEVER_READ"));
        await RejectedAsync(HostConfigJson.Parse(acmeDocument), new ServerHostOptions { CertificateMaterialProvider = provider, H3 = valid },
            HostErrorCodes.H3AcmeConflict, "$.h3");
    }

    [Fact]
    public async Task CreateAsync_H3RejectsUnusableSettingsBeforeCertificateWork()
    {
        using var directory = new TestDirectory();
        string edge = Path.Combine(directory.Root, "h3-edge.test-fixture");
        File.WriteAllText(edge, "not executed during planning");
        var store = new InMemoryBearerTokenStore();
        ServerHostH3Options Build(string? edgePath = null, string? listenerId = null, int? port = null,
            int? maxConnections = null, int? maxConcurrentLanes = null, int? maxDatagramPayload = null, TimeSpan? revalidate = null) => new()
        {
            EdgeExecutablePath = edgePath ?? edge,
            ListenerId = listenerId ?? "primary",
            Port = port ?? 0,
            Handler = Noop,
            BearerTokenStore = store,
            MaxConnections = maxConnections ?? 64,
            MaxConcurrentLanes = maxConcurrentLanes ?? 32,
            MaxDatagramPayload = maxDatagramPayload ?? 1200,
            RevalidateInterval = revalidate ?? TimeSpan.FromSeconds(1),
        };
        var cases = new (string Name, ServerHostH3Options Value, string Field)[]
        {
            ("relative executable", Build(edgePath: "h3-edge.exe"), "edgeExecutablePath"),
            ("missing executable", Build(edgePath: Path.Combine(directory.Root, "missing-h3-edge")), "edgeExecutablePath"),
            ("unknown listener", Build(listenerId: "missing"), "listenerId"),
            ("negative port", Build(port: -1), "port"),
            ("port too large", Build(port: 65536), "port"),
            ("no connections", Build(maxConnections: 0), "maxConnections"),
            ("too many connections", Build(maxConnections: 1025), "maxConnections"),
            ("no lanes", Build(maxConcurrentLanes: 0), "maxConcurrentLanes"),
            ("too many lanes", Build(maxConcurrentLanes: 513), "maxConcurrentLanes"),
            ("payload below IPv6 minimum", Build(maxDatagramPayload: 1199), "maxDatagramPayload"),
            ("payload above cap", Build(maxDatagramPayload: 2049), "maxDatagramPayload"),
            ("revalidation below 50 ms", Build(revalidate: TimeSpan.FromMilliseconds(49)), "revalidateInterval"),
            ("revalidation above five minutes", Build(revalidate: TimeSpan.FromTicks(TimeSpan.TicksPerMinute * 5 + 1)), "revalidateInterval"),
        };
        foreach (var (name, value, field) in cases)
        {
            var provider = new StubCertificateMaterialProvider(_ => throw new InvalidOperationException("Certificate provider must not run."));
            var diagnostic = await RejectedAsync(Config(), new ServerHostOptions { CertificateMaterialProvider = provider, H3 = value },
                HostErrorCodes.H3OptionsInvalid, "$.h3." + field);
            Assert.True(diagnostic.Message.Length > 0, name);
        }
        var defaults = Valid(edge);
        Assert.Equal(TimeSpan.FromSeconds(1), defaults.RevalidateInterval);
        Assert.Equal(64, defaults.MaxConnections);
        Assert.Equal(32, defaults.MaxConcurrentLanes);
        Assert.Equal(1200, defaults.MaxDatagramPayload);
    }

    [Fact]
    public async Task CreateAsync_H3IsOptInAndDoesNotBindBeforeStart()
    {
        using var directory = new TestDirectory();
        string edge = Path.Combine(directory.Root, "h3-edge.test-fixture");
        File.WriteAllText(edge, "not executed during planning");
        var coverOnly = await ServerHost.CreateAsync(Config(), new ServerHostOptions { UseEphemeralPortsForTesting = true });
        Assert.True(coverOnly.Succeeded, HostConfigJson.Describe(coverOnly.Diagnostics));
        await using (var host = coverOnly.Host!)
        {
            Assert.False(host.H3Enabled);
            Assert.Null(host.BoundH3Port);
            Assert.Null(host.H3Sidecar);
        }

        var created = await ServerHost.CreateAsync(Config(), new ServerHostOptions { UseEphemeralPortsForTesting = true, H3 = Valid(edge) });
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var h3 = created.Host!;
        Assert.True(h3.H3Enabled);
        Assert.Null(h3.BoundH3Port);
        Assert.False(h3.GetStatus().Running);
    }
}
