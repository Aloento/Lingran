using System.Text;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.Config.Tests;

public sealed class RoundTripDeterminismTests
{
    [Fact]
    public void Server_serialization_is_canonical_valid_rereadable_and_idempotent()
    {
        var server = Fixtures.Server();
        var first = ConfigCodec.Serialize(server);
        Assert.StartsWith("{\n  \"version\": 1,\n  \"domains\":", first, StringComparison.Ordinal);
        Assert.EndsWith("\n", first, StringComparison.Ordinal);
        Assert.DoesNotContain("\r", first, StringComparison.Ordinal);
        Assert.Equal((byte)'{', Encoding.UTF8.GetBytes(first)[0]);
        Assert.Equal(first, ConfigCodec.Serialize(ConfigCodec.ParseServer(first).GetDocumentOrThrow()));

        var parsed = ConfigCodec.ParseServer(first);
        Assert.True(parsed.IsValid);
        Assert.Empty(parsed.Diagnostics);
        Assert.Equal(server, parsed.Document);

        var version = first.IndexOf("\"version\"", StringComparison.Ordinal);
        var domains = first.IndexOf("\"domains\"", StringComparison.Ordinal);
        var listeners = first.IndexOf("\"listeners\"", StringComparison.Ordinal);
        var certificate = first.IndexOf("\"certificate\"", StringComparison.Ordinal);
        var cover = first.IndexOf("\"cover\"", StringComparison.Ordinal);
        Assert.True(version < domains && domains < listeners && listeners < certificate && certificate < cover);
        Assert.DoesNotContain("\"redacted\"", first, StringComparison.Ordinal);
    }

    [Fact]
    public void Client_serialization_is_canonical_valid_rereadable_and_idempotent()
    {
        var client = Fixtures.Client();
        var first = ConfigCodec.Serialize(client);
        Assert.StartsWith("{\n  \"version\": 1,\n  \"localProxy\":", first, StringComparison.Ordinal);
        Assert.EndsWith("\n", first, StringComparison.Ordinal);
        Assert.DoesNotContain("\r", first, StringComparison.Ordinal);
        Assert.Contains("\"localProxy\"", first, StringComparison.Ordinal);
        Assert.Contains("\"dns\"", first, StringComparison.Ordinal);
        Assert.Contains("\"tun\"", first, StringComparison.Ordinal);
        Assert.Contains("\"systemProxy\"", first, StringComparison.Ordinal);
        Assert.Contains("\"lanShare\"", first, StringComparison.Ordinal);
        Assert.Equal(first, ConfigCodec.Serialize(ConfigCodec.ParseClient(first).GetDocumentOrThrow()));

        var parsed = ConfigCodec.ParseClient(first);
        Assert.True(parsed.IsValid);
        Assert.Empty(parsed.Diagnostics);
        Assert.Equal(client, parsed.Document);

        Assert.DoesNotContain("\"serverName\": null", first, StringComparison.Ordinal);
        Assert.DoesNotContain("\"credential\": null", first, StringComparison.Ordinal);
        Assert.DoesNotContain("\"manualNodeId\": null", first, StringComparison.Ordinal);
        Assert.DoesNotContain("\"defaultPool\": null", first, StringComparison.Ordinal);
        Assert.DoesNotContain("\"maxBytesPerSecond\": null", first, StringComparison.Ordinal);
    }

    [Fact]
    public void Full_client_roundtrips_every_feature_group()
    {
        var client = Fixtures.FullClient();
        var json = ConfigCodec.Serialize(client);
        var parsed = ConfigCodec.ParseClient(json).GetDocumentOrThrow();
        Assert.Equal(client, parsed);
        Assert.Equal(json, ConfigCodec.Serialize(parsed));
        Assert.Equal(DnsUpstreamKind.Doh, parsed.Dns.Pools[0].Upstreams[0].Type);
        Assert.Equal(DnsUpstreamKind.Dot, parsed.Dns.Pools[0].Upstreams[1].Type);
        Assert.Equal(DnsUpstreamKind.Udp, parsed.Dns.Pools[0].Upstreams[2].Type);
        Assert.Equal(DnsUpstreamKind.Tcp, parsed.Dns.Pools[0].Upstreams[3].Type);
        Assert.Equal(8853, parsed.Dns.Pools[0].Upstreams[1].Port);
        Assert.Equal(5353, parsed.Dns.Pools[0].Upstreams[3].Port);
        Assert.True(parsed.Dns.FakeIp.Enabled);
        Assert.Equal("fd00:198:18::/48", parsed.Dns.FakeIp.Prefixes[1]);
    }

    [Fact]
    public void Canonical_output_ignores_input_field_order_and_whitespace()
    {
        const string reordered = """
            {"policy":{"ruleSetIds":["baseline","ads"],"defaultPool":"primary"},"pools":[{"selector":"auto","members":["edge-a","edge-b"],"id":"primary"}],"nodes":[{"endpoint":"https://edge-a.example.com:8443/ts1","credential":{"name":"canary_node_credential_72bd6","kind":"environment"},"serverName":"edge-a.example.com","name":"Edge A","id":"edge-a"},{"endpoint":"https://edge-b.example.net/ts1","id":"edge-b"}],"version":1}
            """;
        var parsed = Fixtures.Parse(ConfigCodec.ParseClient(reordered));
        Assert.Equal(Fixtures.Client(), parsed);
        Assert.Equal(ConfigCodec.Serialize(Fixtures.Client()), ConfigCodec.Serialize(parsed));
    }

    [Fact]
    public void All_certificate_variants_roundtrip_through_the_wire_form()
    {
        var server = Fixtures.Server();
        CertificateConfig[] certificates =
        [
            server.Certificate,
            new SelfSignedCertificateConfig { AcknowledgeRisk = true },
            new AcmeCertificateConfig { Account = Fixtures.Env("ACME_ACCOUNT") },
            new ManualPfxCertificateConfig
            {
                File = new ExternalReference { Secret = Fixtures.Env("P12_FILE") },
                Password = new SecretReference(SecretReferenceKind.Store, new SecretValue("P12_PASSWORD")),
            },
        ];

        foreach (var certificate in certificates)
        {
            var candidate = server with { Certificate = certificate };
            Fixtures.AssertValid(candidate);
            var json = ConfigCodec.Serialize(candidate);
            Assert.Contains($"\"kind\": \"{certificate.Kind switch { CertificateKind.ManualPem => "manualPem", CertificateKind.ManualPfx => "manualPfx", CertificateKind.SelfSigned => "selfSigned", CertificateKind.Acme => "acme", _ => throw new InvalidOperationException() }}\"", json, StringComparison.Ordinal);
            Assert.Equal(candidate, Fixtures.Parse(ConfigCodec.ParseServer(json)));
        }
    }

    [Fact]
    public void All_cover_modes_roundtrip()
    {
        var server = Fixtures.Server();
        CoverConfig[] covers =
        [
            server.Cover,
            new CoverConfig { Mode = CoverMode.Static, Static = new StaticCoverConfig { RootDirectory = "/srv/tsubasa/www" } },
            new CoverConfig { Mode = CoverMode.Mirror, Mirror = new MirrorCoverConfig { UpstreamUrl = "https://mirror.example.com/assets" } },
        ];

        foreach (var cover in covers)
        {
            var candidate = server with { Cover = cover };
            Fixtures.AssertValid(candidate);
            var parsed = Fixtures.Parse(ConfigCodec.ParseServer(ConfigCodec.Serialize(candidate)));
            Assert.Equal(candidate, parsed);
        }
    }

    [Fact]
    public void Non_ascii_optional_text_roundtrips_unchanged()
    {
        var client = Fixtures.Client();
        var nodes = client.Nodes.SetItem(0, client.Nodes[0] with { Name = "Edge — 東京" });
        var candidate = client with { Nodes = nodes };
        Fixtures.AssertValid(candidate);
        var parsed = Fixtures.Parse(ConfigCodec.ParseClient(ConfigCodec.Serialize(candidate)));
        Assert.Equal(candidate, parsed);
        Assert.Equal("Edge — 東京", parsed.Nodes[0].Name);
    }

    [Fact]
    public void Serialize_rejects_invalid_server_configurations_before_writing()
    {
        var invalid = Fixtures.Server() with { Certificate = new SelfSignedCertificateConfig { AcknowledgeRisk = false } };
        var diagnostics = ConfigValidator.Validate(invalid);
        var exception = Assert.Throws<ConfigValidationException>(() => ConfigCodec.Serialize(invalid));
        Assert.Equal(diagnostics, exception.Diagnostics);
        Assert.Contains(ConfigErrorCodes.SelfSignedRiskNotAcknowledged, exception.Message, StringComparison.Ordinal);
        Assert.Throws<ConfigValidationException>(() => ConfigCodec.SerializeRedacted(invalid));
    }

    [Fact]
    public void Serialize_rejects_invalid_client_configurations_before_writing()
    {
        var invalid = Fixtures.Client() with { LocalProxy = new LocalProxyConfig { Bind = "0.0.0.0" } };
        var exception = Assert.Throws<ConfigValidationException>(() => ConfigCodec.Serialize(invalid));
        Assert.Contains(exception.Diagnostics, d => d.Code == ConfigErrorCodes.LocalProxyBindNotLoopback && d.Path == "$.localProxy.bind");
        Assert.Contains(ConfigErrorCodes.LocalProxyBindNotLoopback, exception.Message, StringComparison.Ordinal);
        Assert.Throws<ConfigValidationException>(() => ConfigCodec.SerializeRedacted(invalid));
    }

    [Fact]
    public void Serialize_rejects_unsupported_version_models()
    {
        var server = Fixtures.Server() with { Version = 0 };
        var client = Fixtures.Client() with { Version = 2 };
        Assert.Equal(ConfigErrorCodes.LegacyVersion, Assert.Throws<ConfigValidationException>(() => ConfigCodec.Serialize(server)).Diagnostics.Single().Code);
        Assert.Equal(ConfigErrorCodes.UnsupportedVersion, Assert.Throws<ConfigValidationException>(() => ConfigCodec.SerializeRedacted(client)).Diagnostics.Single().Code);
    }

    [Fact]
    public void Serialize_null_arguments_throw_argument_null()
    {
        Assert.Throws<ArgumentNullException>(() => ConfigCodec.Serialize((ServerConfig)null!));
        Assert.Throws<ArgumentNullException>(() => ConfigCodec.Serialize((ClientConfig)null!));
        Assert.Throws<ArgumentNullException>(() => ConfigCodec.SerializeRedacted((ServerConfig)null!));
        Assert.Throws<ArgumentNullException>(() => ConfigCodec.SerializeRedacted((ClientConfig)null!));
    }

    [Fact]
    public void GetDocumentOrThrow_exposes_the_same_machine_diagnostics()
    {
        var result = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, "\"extra\": true"));
        var exception = Assert.Throws<ConfigValidationException>(() => result.GetDocumentOrThrow());
        Assert.Equal(result.Diagnostics, exception.Diagnostics);
        Assert.Contains(ConfigErrorCodes.UnknownField, exception.Message, StringComparison.Ordinal);
        Assert.Contains("$.extra", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Default_values_are_product_defaults_not_hard_validation_caps()
    {
        var custom = Fixtures.Client() with
        {
            LocalProxy = new LocalProxyConfig { Bind = "::1", Port = 65535 },
            LanShare = new LanShareConfig { Enabled = true, Bind = "::1", Port = 1, MaxConnections = 4096, MaxBytesPerSecond = 1000000000 },
        };
        Fixtures.AssertValid(custom);
        var parsed = Fixtures.Parse(ConfigCodec.ParseClient(ConfigCodec.Serialize(custom)));
        Assert.Equal(65535, parsed.LocalProxy.Port);
        Assert.Equal(1, parsed.LanShare.Port);
        Assert.Equal(4096, parsed.LanShare.MaxConnections);
        Assert.Equal(1000000000L, parsed.LanShare.MaxBytesPerSecond);
    }
}
