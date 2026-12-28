using System.Collections.Immutable;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.Config.Tests;

public sealed class ServerConfigValidationTests
{
    [Fact]
    public void Baseline_server_is_valid_and_preserves_high_level_values()
    {
        var server = Fixtures.Server();
        Fixtures.AssertValid(server);
        Assert.Equal(1, server.Version);
        Assert.Equal(["example.com", "www.example.com"], server.Domains.ToArray());
        Assert.Equal(2, server.Listeners.Length);
        Assert.Equal(443, server.Listeners[0].Port);
        var pem = Assert.IsType<ManualPemCertificateConfig>(server.Certificate);
        Assert.Equal("/etc/tsubasa/tls/fullchain.pem", pem.Certificate.Path);
        Assert.Equal(ConfigDefaults.SchemaVersion, server.Version);
        Assert.Equal(CoverMode.Welcome, server.Cover.Mode);
    }

    [Theory]
    [InlineData(0, ConfigErrorCodes.LegacyVersion)]
    [InlineData(-1, ConfigErrorCodes.UnsupportedVersion)]
    [InlineData(2, ConfigErrorCodes.UnsupportedVersion)]
    [InlineData(int.MaxValue, ConfigErrorCodes.UnsupportedVersion)]
    public void Non_v1_semantic_versions_are_rejected_with_a_stable_code(int version, string expected)
    {
        Fixtures.AssertSingle(Fixtures.Server() with { Version = version }, expected, "$.version");
    }

    [Fact]
    public void Domains_are_required()
    {
        Fixtures.AssertSingle(Fixtures.Server() with { Domains = [] }, ConfigErrorCodes.ListTooShort, "$.domains");
    }

    [Fact]
    public void Domains_have_an_upper_bound()
    {
        var domains = Enumerable.Range(0, ConfigLimits.MaxDomains + 1).Select(i => $"d{i}.example.com").ToImmutableArray();
        Fixtures.AssertSingle(Fixtures.Server() with { Domains = domains }, ConfigErrorCodes.ListTooLong, "$.domains");
    }

    [Theory]
    [InlineData("")]
    [InlineData("EXAMPLE.com")]
    [InlineData("example.com.")]
    [InlineData("-bad.example.com")]
    [InlineData("bad_label.example.com")]
    [InlineData("https://example.com")]
    [InlineData("127.0.0.1")]
    [InlineData("exa mple.com")]
    public void Domains_must_be_ascii_lowercase_hostnames(string domain)
    {
        Fixtures.AssertSingle(Fixtures.Server() with { Domains = [domain] }, ConfigErrorCodes.InvalidHostname, "$.domains[0]");
    }

    [Fact]
    public void Duplicate_domains_are_rejected()
    {
        var server = Fixtures.Server() with { Domains = ["example.com", "example.com"] };
        Fixtures.AssertSingle(server, ConfigErrorCodes.DuplicateValue, "$.domains[1]");
    }

    [Fact]
    public void Listeners_are_required()
    {
        Fixtures.AssertSingle(Fixtures.Server() with { Listeners = [] }, ConfigErrorCodes.ListTooShort, "$.listeners");
    }

    [Fact]
    public void Listeners_have_an_upper_bound()
    {
        var listeners = Enumerable.Range(0, ConfigLimits.MaxListeners + 1)
            .Select(i => new ListenerConfig { Id = $"l{i}", Bind = "127.0.0.1", Port = 10000 + i })
            .ToImmutableArray();
        Fixtures.AssertSingle(Fixtures.Server() with { Listeners = listeners }, ConfigErrorCodes.ListTooLong, "$.listeners");
    }

    [Theory]
    [InlineData("localhost")]
    [InlineData("")]
    [InlineData("127.0.0.1/24")]
    [InlineData("256.1.1.1")]
    [InlineData("2001:db8::zz")]
    public void Listener_binds_must_be_ip_literals(string bind)
    {
        var listener = new ListenerConfig { Id = "l", Bind = bind, Port = 443 };
        Fixtures.AssertSingle(Fixtures.Server() with { Listeners = [listener] }, ConfigErrorCodes.InvalidIpAddress, "$.listeners[0].bind");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public void Listener_ports_must_be_in_range(int port)
    {
        var listener = new ListenerConfig { Id = "l", Bind = "127.0.0.1", Port = port };
        Fixtures.AssertSingle(Fixtures.Server() with { Listeners = [listener] }, ConfigErrorCodes.InvalidPort, "$.listeners[0].port");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(80)]
    [InlineData(7890)]
    [InlineData(65535)]
    public void Any_valid_tcp_port_is_accepted(int port)
    {
        var listener = new ListenerConfig { Id = "l", Bind = "127.0.0.1", Port = port };
        Fixtures.AssertValid(Fixtures.Server() with { Listeners = [listener] });
    }

    [Theory]
    [InlineData("bad id")]
    [InlineData("-leading")]
    [InlineData("")]
    public void Listener_ids_must_be_identifiers(string id)
    {
        var listener = new ListenerConfig { Id = id, Bind = "127.0.0.1", Port = 443 };
        Fixtures.AssertSingle(Fixtures.Server() with { Listeners = [listener] }, ConfigErrorCodes.InvalidIdentifier, "$.listeners[0].id");
    }

    [Fact]
    public void Listener_ids_are_unique()
    {
        var first = new ListenerConfig { Id = "same", Bind = "192.0.2.1", Port = 443 };
        var second = new ListenerConfig { Id = "same", Bind = "192.0.2.2", Port = 443 };
        Fixtures.AssertSingle(Fixtures.Server() with { Listeners = [first, second] }, ConfigErrorCodes.DuplicateId, "$.listeners[1].id");
    }

    [Theory]
    [InlineData("0.0.0.0", "0.0.0.0")]
    [InlineData("0.0.0.0", "192.0.2.1")]
    [InlineData("192.0.2.1", "0.0.0.0")]
    [InlineData("::", "::")]
    [InlineData("::", "2001:db8::1")]
    [InlineData("0.0.0.0", "::")]
    public void Overlapping_listener_addresses_on_one_port_conflict(string firstBind, string secondBind)
    {
        var first = new ListenerConfig { Id = "first", Bind = firstBind, Port = 443 };
        var second = new ListenerConfig { Id = "second", Bind = secondBind, Port = 443 };
        Fixtures.AssertSingle(Fixtures.Server() with { Listeners = [first, second] }, ConfigErrorCodes.ListenPortConflict, "$.listeners[1].port");
    }

    [Fact]
    public void Distinct_specific_addresses_may_share_a_port()
    {
        var first = new ListenerConfig { Id = "first", Bind = "192.0.2.1", Port = 443 };
        var second = new ListenerConfig { Id = "second", Bind = "192.0.2.2", Port = 443 };
        Fixtures.AssertValid(Fixtures.Server() with { Listeners = [first, second] });
    }

    [Fact]
    public void Self_signed_certificate_requires_explicit_risk_acknowledgement()
    {
        var server = Fixtures.Server() with { Certificate = new SelfSignedCertificateConfig() };
        Fixtures.AssertSingle(server, ConfigErrorCodes.SelfSignedRiskNotAcknowledged, "$.certificate.acknowledgeRisk");
        Fixtures.AssertValid(server with { Certificate = new SelfSignedCertificateConfig { AcknowledgeRisk = true } });
    }

    [Fact]
    public void Acme_certificate_requires_an_account_handle()
    {
        var server = Fixtures.Server() with { Certificate = new AcmeCertificateConfig { Account = null! } };
        Fixtures.AssertSingle(server, ConfigErrorCodes.RequiredField, "$.certificate.account");
        Fixtures.AssertValid(server with { Certificate = new AcmeCertificateConfig { Account = Fixtures.Env("ACME_ACCOUNT") } });
    }

    [Fact]
    public void Certificate_reference_rejects_an_absent_target()
    {
        var server = Fixtures.Server() with
        {
            Certificate = new ManualPemCertificateConfig
            {
                Certificate = new ExternalReference(),
                PrivateKey = Fixtures.PathRef("/etc/tsubasa/key.pem"),
            },
        };
        Fixtures.AssertSingle(server, ConfigErrorCodes.ExternalReferenceRequired, "$.certificate.certificate");
    }

    [Fact]
    public void Certificate_reference_rejects_a_path_and_secret_together()
    {
        var server = Fixtures.Server() with
        {
            Certificate = new ManualPemCertificateConfig
            {
                Certificate = new ExternalReference
                {
                    Path = "/etc/tsubasa/cert.pem",
                    Secret = Fixtures.Env("CERT_DATA"),
                },
                PrivateKey = Fixtures.PathRef("/etc/tsubasa/key.pem"),
            },
        };
        Fixtures.AssertSingle(server, ConfigErrorCodes.ExternalReferenceConflict, "$.certificate.certificate");
    }

    [Theory]
    [InlineData("relative/cert.pem")]
    [InlineData("cert.pem")]
    public void Certificate_paths_must_be_absolute(string path)
    {
        var server = Fixtures.Server() with
        {
            Certificate = new ManualPemCertificateConfig
            {
                Certificate = Fixtures.PathRef(path),
                PrivateKey = Fixtures.PathRef("/etc/tsubasa/key.pem"),
            },
        };
        Fixtures.AssertSingle(server, ConfigErrorCodes.PathNotAbsolute, "$.certificate.certificate.path");
    }

    [Theory]
    [InlineData("")]
    [InlineData("/etc/tsubasa/bad\nname.pem")]
    public void Certificate_paths_reject_empty_or_control_text(string path)
    {
        var server = Fixtures.Server() with
        {
            Certificate = new ManualPemCertificateConfig
            {
                Certificate = Fixtures.PathRef(path),
                PrivateKey = Fixtures.PathRef("/etc/tsubasa/key.pem"),
            },
        };
        Fixtures.AssertSingle(server, ConfigErrorCodes.InvalidPath, "$.certificate.certificate.path");
    }

    [Fact]
    public void Pfx_certificate_supports_a_password_handle()
    {
        var pfx = new ManualPfxCertificateConfig
        {
            File = new ExternalReference { Secret = Fixtures.Env("P12_FILE_HANDLE") },
            Password = new SecretReference(SecretReferenceKind.Store, new SecretValue("P12_PASSWORD")),
        };
        var server = Fixtures.Server() with { Certificate = pfx };
        Fixtures.AssertValid(server);
        var parsed = Fixtures.Parse(ConfigCodec.ParseServer(ConfigCodec.Serialize(server)));
        Assert.Equal(server, parsed);
    }

    [Fact]
    public void Secret_reference_requires_a_non_blank_unpadded_name()
    {
        var server = Fixtures.Server();
        var pem = Assert.IsType<ManualPemCertificateConfig>(server.Certificate);
        var bad = pem with { PrivateKeyPassword = new SecretReference(SecretReferenceKind.Environment, new SecretValue(" ")) };
        Fixtures.AssertSingle(server with { Certificate = bad }, ConfigErrorCodes.InvalidSecretName, "$.certificate.privateKeyPassword.name");

        var missing = pem with { PrivateKeyPassword = new SecretReference(SecretReferenceKind.Environment, default) };
        Fixtures.AssertSingle(server with { Certificate = missing }, ConfigErrorCodes.InvalidSecretName, "$.certificate.privateKeyPassword.name");
    }

    [Fact]
    public void Secret_reference_rejects_undefined_kind()
    {
        var server = Fixtures.Server();
        var pem = Assert.IsType<ManualPemCertificateConfig>(server.Certificate);
        var bad = pem with
        {
            PrivateKeyPassword = new SecretReference((SecretReferenceKind)42, new SecretValue("PASSWORD")),
        };
        Fixtures.AssertSingle(server with { Certificate = bad }, ConfigErrorCodes.InvalidEnum, "$.certificate.privateKeyPassword.kind");
    }

    [Fact]
    public void Cover_mode_must_be_defined()
    {
        var server = Fixtures.Server() with { Cover = new CoverConfig { Mode = (CoverMode)42 } };
        Fixtures.AssertSingle(server, ConfigErrorCodes.InvalidEnum, "$.cover.mode");
    }

    [Fact]
    public void Selected_cover_section_is_required()
    {
        var server = Fixtures.Server() with { Cover = new CoverConfig { Mode = CoverMode.Welcome } };
        Fixtures.AssertSingle(server, ConfigErrorCodes.CoverSectionRequired, "$.cover.welcome");
    }

    [Fact]
    public void Unselected_cover_sections_are_rejected()
    {
        var cover = Fixtures.Server().Cover;
        var server = Fixtures.Server() with { Cover = cover with { Mirror = new MirrorCoverConfig { UpstreamUrl = "https://mirror.example.com/" } } };
        Fixtures.AssertSingle(server, ConfigErrorCodes.CoverSectionNotAllowed, "$.cover.mirror");
    }

    [Fact]
    public void Static_cover_requires_an_absolute_directory()
    {
        var server = Fixtures.Server() with
        {
            Cover = new CoverConfig { Mode = CoverMode.Static, Static = new StaticCoverConfig { RootDirectory = "/srv/www" } },
        };
        Fixtures.AssertValid(server);
        var bad = server with { Cover = server.Cover with { Static = new StaticCoverConfig { RootDirectory = "www" } } };
        Fixtures.AssertSingle(bad, ConfigErrorCodes.PathNotAbsolute, "$.cover.static.rootDirectory");
    }

    [Theory]
    [InlineData("https://127.0.0.1/")]
    [InlineData("https://10.1.2.3/")]
    // privacy-scan: allow-next-line ip.linklocal reason="synthetic metadata target proving fail-closed mirror validation, not an endpoint"
    [InlineData("https://169.254.169.254/latest/meta-data")]
    [InlineData("https://localhost/")]
    // privacy-scan: allow-next-line domain.internal reason="synthetic cloud-metadata hostname proving mirror policy rejects internal suffixes"
    [InlineData("https://metadata.google.internal/")]
    public void Mirror_cover_rejects_private_or_metadata_targets(string url)
    {
        var server = Fixtures.Server() with
        {
            Cover = new CoverConfig { Mode = CoverMode.Mirror, Mirror = new MirrorCoverConfig { UpstreamUrl = url } },
        };
        Fixtures.AssertSingle(server, ConfigErrorCodes.RestrictedNetworkTarget, "$.cover.mirror.upstreamUrl");
    }

    [Theory]
    [InlineData("http://mirror.example.com/", ConfigErrorCodes.InsecureUrl)]
    [InlineData("https://user:pass@mirror.example.com/", ConfigErrorCodes.UrlUserInfoForbidden)]
    [InlineData("https://mirror.example.com/?x=1", ConfigErrorCodes.UrlComponentNotAllowed)]
    [InlineData("not a url", ConfigErrorCodes.InvalidUrl)]
    public void Mirror_cover_rejects_unsafe_url_shapes(string url, string code)
    {
        var server = Fixtures.Server() with
        {
            Cover = new CoverConfig { Mode = CoverMode.Mirror, Mirror = new MirrorCoverConfig { UpstreamUrl = url } },
        };
        Fixtures.AssertSingle(server, code, "$.cover.mirror.upstreamUrl");
    }

    [Fact]
    public void Mirror_cover_accepts_a_public_https_url()
    {
        var server = Fixtures.Server() with
        {
            Cover = new CoverConfig { Mode = CoverMode.Mirror, Mirror = new MirrorCoverConfig { UpstreamUrl = "https://mirror.example.com/assets" } },
        };
        Fixtures.AssertValid(server);
    }

    [Fact]
    public void Welcome_cover_checks_email_language_and_non_empty_text()
    {
        var welcome = Fixtures.Server().Cover.Welcome!;
        Fixtures.AssertSingle(
            Fixtures.Server() with { Cover = new CoverConfig { Mode = CoverMode.Welcome, Welcome = welcome with { ContactEmail = "not-an-email" } } },
            ConfigErrorCodes.InvalidEmail,
            "$.cover.welcome.contactEmail");
        Fixtures.AssertSingle(
            Fixtures.Server() with { Cover = new CoverConfig { Mode = CoverMode.Welcome, Welcome = welcome with { Language = "x" } } },
            ConfigErrorCodes.InvalidLanguage,
            "$.cover.welcome.language");
        Fixtures.AssertSingle(
            Fixtures.Server() with { Cover = new CoverConfig { Mode = CoverMode.Welcome, Welcome = welcome with { BrandName = "" } } },
            ConfigErrorCodes.EmptyString,
            "$.cover.welcome.brandName");
    }

    [Fact]
    public void Welcome_text_has_a_bounded_length_and_rejects_control_characters()
    {
        var welcome = Fixtures.Server().Cover.Welcome!;
        var tooLong = new string('a', ConfigLimits.MaxStringLength + 1);
        Fixtures.AssertSingle(
            Fixtures.Server() with { Cover = new CoverConfig { Mode = CoverMode.Welcome, Welcome = welcome with { Description = tooLong } } },
            ConfigErrorCodes.StringTooLong,
            "$.cover.welcome.description");
        Fixtures.AssertSingle(
            Fixtures.Server() with { Cover = new CoverConfig { Mode = CoverMode.Welcome, Welcome = welcome with { Tagline = "bad\ntext" } } },
            ConfigErrorCodes.InvalidText,
            "$.cover.welcome.tagline");
    }

    [Fact]
    public void Null_models_and_undefined_certificate_subclasses_are_rejected()
    {
        Assert.Throws<ArgumentNullException>(() => ConfigValidator.Validate((ServerConfig)null!));
        Fixtures.AssertSingle(Fixtures.Server() with { Certificate = null! }, ConfigErrorCodes.RequiredField, "$.certificate");
        Fixtures.AssertSingle(Fixtures.Server() with { Cover = null! }, ConfigErrorCodes.RequiredField, "$.cover");
    }

    [Fact]
    public void Missing_external_reference_objects_and_null_sections_report_required_fields()
    {
        var server = Fixtures.Server();
        var pem = Assert.IsType<ManualPemCertificateConfig>(server.Certificate);
        Fixtures.AssertSingle(server with { Certificate = pem with { Certificate = null! } }, ConfigErrorCodes.RequiredField, "$.certificate.certificate");
        Fixtures.AssertSingle(server with { Cover = server.Cover with { Welcome = null! } }, ConfigErrorCodes.CoverSectionRequired, "$.cover.welcome");
    }
}
