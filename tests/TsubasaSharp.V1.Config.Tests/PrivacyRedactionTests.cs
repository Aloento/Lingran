using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.Config.Tests;

public sealed class PrivacyRedactionTests
{
    private static void AssertNoCanary(string text, string canary)
    {
        Assert.DoesNotContain(canary, text, StringComparison.Ordinal);
    }

    private static string Render(IEnumerable<ConfigDiagnostic> diagnostics) =>
        string.Join("\n", diagnostics.Select(static d => d.ToString()));

    [Fact]
    public void Secret_values_require_explicit_reveal_and_always_mask_string_conversion()
    {
        var secret = new SecretValue(Fixtures.NodeCanary);
        Assert.True(secret.HasValue);
        Assert.Equal("***", secret.ToString());
        AssertNoCanary(secret.ToString(), Fixtures.NodeCanary);
        Assert.Equal(Fixtures.NodeCanary, secret.Reveal());

        var equal = new SecretValue(Fixtures.NodeCanary);
        Assert.Equal(secret, equal);
        Assert.True(secret == equal);
        Assert.Equal(secret.GetHashCode(), equal.GetHashCode());
        Assert.NotEqual(secret, new SecretValue("another-canary"));
        Assert.True(secret != new SecretValue("another-canary"));

        var empty = default(SecretValue);
        Assert.False(empty.HasValue);
        Assert.Equal("***", empty.ToString());
        Assert.Throws<InvalidOperationException>(() => empty.Reveal());
        Assert.Throws<ArgumentNullException>(() => { _ = new SecretValue(null!); });
    }

    [Fact]
    public void Secret_reference_and_records_containing_it_never_print_the_name_or_a_secret()
    {
        var reference = new SecretReference(SecretReferenceKind.Environment, new SecretValue(Fixtures.PasswordCanary));
        Assert.Equal("SecretReference { Kind = Environment, Name = *** }", reference.ToString());
        AssertNoCanary(reference.ToString(), Fixtures.PasswordCanary);

        var pem = Assert.IsType<ManualPemCertificateConfig>(Fixtures.Server().Certificate);
        AssertNoCanary(pem.ToString(), Fixtures.PasswordCanary);
        AssertNoCanary(new ExternalReference { Secret = reference }.ToString(), Fixtures.PasswordCanary);
        AssertNoCanary(new AcmeCertificateConfig { Account = Fixtures.Env(Fixtures.AcmeCanary) }.ToString(), Fixtures.AcmeCanary);
        AssertNoCanary(
            new ManualPfxCertificateConfig
            {
                File = Fixtures.PathRef("/etc/tsubasa/tls/site.pfx"),
                Password = new SecretReference(SecretReferenceKind.Store, new SecretValue(Fixtures.P12Canary)),
            }.ToString(),
            Fixtures.P12Canary);
        AssertNoCanary(Fixtures.FullClient().Nodes[0].ToString(), Fixtures.NodeCanary);
    }

    [Fact]
    public void Redacted_server_output_masks_password_references_and_is_not_importable()
    {
        var server = Fixtures.Server();
        var redacted = ConfigCodec.SerializeRedacted(server);

        AssertNoCanary(redacted, Fixtures.PasswordCanary);
        Assert.Contains("\"redacted\": true", redacted, StringComparison.Ordinal);
        Assert.Contains("\"privateKeyPassword\": {", redacted, StringComparison.Ordinal);
        Assert.Contains("\"name\": \"***\"", redacted, StringComparison.Ordinal);
        Assert.Contains("/etc/tsubasa/tls/fullchain.pem", redacted, StringComparison.Ordinal);
        Assert.Equal(redacted, server.ToString());
        Assert.Equal(redacted, ConfigCodec.SerializeRedacted(server));
        Assert.Contains(Fixtures.PasswordCanary, ConfigCodec.Serialize(server), StringComparison.Ordinal);

        var parsed = ConfigCodec.ParseServer(redacted);
        Assert.False(parsed.IsValid);
        Assert.Null(parsed.Document);
        Assert.Contains(parsed.Diagnostics, d => d.Code == ConfigErrorCodes.RedactedDocument && d.Path == "$.redacted");
        AssertNoCanary(Render(parsed.Diagnostics), Fixtures.PasswordCanary);
    }

    [Fact]
    public void Redacted_server_output_masks_acme_account_and_pfx_password_handles()
    {
        CertificateConfig[] certificates =
        [
            new AcmeCertificateConfig { Account = Fixtures.Env(Fixtures.AcmeCanary) },
            new ManualPfxCertificateConfig
            {
                File = Fixtures.PathRef("/etc/tsubasa/tls/site.pfx"),
                Password = new SecretReference(SecretReferenceKind.Store, new SecretValue(Fixtures.P12Canary)),
            },
        ];
        string[] canaries = [Fixtures.AcmeCanary, Fixtures.P12Canary];

        for (var i = 0; i < certificates.Length; i++)
        {
            var config = Fixtures.Server() with { Certificate = certificates[i] };
            Fixtures.AssertValid(config);
            var redacted = ConfigCodec.SerializeRedacted(config);
            AssertNoCanary(redacted, canaries[i]);
            Assert.Contains("\"name\": \"***\"", redacted, StringComparison.Ordinal);
            Assert.Equal(redacted, config.ToString());
            var parsed = ConfigCodec.ParseServer(redacted);
            Assert.False(parsed.IsValid);
            Assert.Contains(parsed.Diagnostics, d => d.Code == ConfigErrorCodes.RedactedDocument && d.Path == "$.redacted");
        }
    }

    [Fact]
    public void Redacted_client_output_masks_node_credentials_and_is_not_importable()
    {
        var client = Fixtures.FullClient();
        var redacted = ConfigCodec.SerializeRedacted(client);

        AssertNoCanary(redacted, Fixtures.NodeCanary);
        Assert.Contains("\"redacted\": true", redacted, StringComparison.Ordinal);
        Assert.Contains("\"name\": \"***\"", redacted, StringComparison.Ordinal);
        Assert.Contains("\"credential\": {", redacted, StringComparison.Ordinal);
        Assert.Contains("https://edge-a.example.com:8443/ts1", redacted, StringComparison.Ordinal);
        Assert.Contains("\"redacted\": true", client.ToString(), StringComparison.Ordinal);
        Assert.Equal(redacted, client.ToString());
        Assert.Contains(Fixtures.NodeCanary, ConfigCodec.Serialize(client), StringComparison.Ordinal);

        var parsed = ConfigCodec.ParseClient(redacted);
        Assert.False(parsed.IsValid);
        Assert.Null(parsed.Document);
        Assert.Contains(parsed.Diagnostics, d => d.Code == ConfigErrorCodes.RedactedDocument && d.Path == "$.redacted");
        AssertNoCanary(Render(parsed.Diagnostics), Fixtures.NodeCanary);
    }

    [Fact]
    public void Validation_diagnostics_and_exceptions_never_echo_secret_bearing_inputs()
    {
        var baseline = Fixtures.Client();
        var badNode = baseline.Nodes[0] with
        {
            Endpoint = $"https://edge-a.example.com/{Fixtures.NodeCanary}?credential={Fixtures.NodeCanary}",
            ServerName = $"{Fixtures.NodeCanary}.bad_name",
            Credential = new SecretReference(SecretReferenceKind.Environment, new SecretValue(" " + Fixtures.NodeCanary)),
        };
        var invalid = baseline with { Nodes = baseline.Nodes.SetItem(0, badNode) };
        var diagnostics = ConfigValidator.Validate(invalid);
        Assert.NotEmpty(diagnostics);
        AssertNoCanary(Render(diagnostics), Fixtures.NodeCanary);

        var exception = Assert.Throws<ConfigValidationException>(() => ConfigCodec.Serialize(invalid));
        Assert.Equal(diagnostics, exception.Diagnostics);
        AssertNoCanary(exception.ToString(), Fixtures.NodeCanary);
        AssertNoCanary(exception.Message, Fixtures.NodeCanary);
    }

    [Fact]
    public void Validation_errors_for_server_secrets_never_echo_their_values()
    {
        var invalid = Fixtures.Server() with
        {
            Certificate = new AcmeCertificateConfig { Account = Fixtures.Env(Fixtures.AcmeCanary) },
            Cover = new CoverConfig
            {
                Mode = CoverMode.Welcome,
                Welcome = new WelcomeCoverConfig { Description = "\u0001" + Fixtures.AcmeCanary },
            },
        };
        var diagnostics = ConfigValidator.Validate(invalid);
        Assert.NotEmpty(diagnostics);
        AssertNoCanary(Render(diagnostics), Fixtures.AcmeCanary);

        var exception = Assert.Throws<ConfigValidationException>(() => ConfigCodec.Serialize(invalid));
        Assert.Equal(diagnostics, exception.Diagnostics);
        AssertNoCanary(exception.Message, Fixtures.AcmeCanary);
    }

    [Fact]
    public void Parse_diagnostics_for_unknown_and_malformed_documents_never_echo_canary_values()
    {
        var unknown = Fixtures.WithClientField(Fixtures.ClientJson, "\"opaque\": \"" + Fixtures.AcmeCanary + "\"");
        var unknownResult = ConfigCodec.ParseClient(unknown);
        Assert.False(unknownResult.IsValid);
        Assert.Contains(unknownResult.Diagnostics, d => d.Code == ConfigErrorCodes.UnknownField && d.Path == "$.opaque");
        AssertNoCanary(Render(unknownResult.Diagnostics), Fixtures.AcmeCanary);

        var malformed = "{ \"version\": 1, \"nodes\": [], \"pools\": [], \"policy\": {}, \"opaque\": \"" + Fixtures.AcmeCanary;
        var malformedResult = ConfigCodec.ParseClient(malformed);
        Assert.False(malformedResult.IsValid);
        Assert.Contains(malformedResult.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidJson && d.Path == "$");
        AssertNoCanary(Render(malformedResult.Diagnostics), Fixtures.AcmeCanary);
        Assert.Throws<ConfigValidationException>(() => malformedResult.GetDocumentOrThrow());
    }

    [Fact]
    public void Invalid_model_ToString_is_still_a_safe_non_throwing_fallback()
    {
        var invalid = Fixtures.Server() with { Cover = null! };
        var text = invalid.ToString();
        Assert.False(string.IsNullOrWhiteSpace(text));
        AssertNoCanary(text, Fixtures.PasswordCanary);

        var alsoInvalid = Fixtures.Client() with { Pools = default, Policy = null!, Nodes = [] };
        var clientText = alsoInvalid.ToString();
        Assert.False(string.IsNullOrWhiteSpace(clientText));
        AssertNoCanary(clientText, Fixtures.NodeCanary);
    }
}
