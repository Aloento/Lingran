using System.Text;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.Config.Tests;

public sealed class CodecStrictnessTests
{
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("{")]
    [InlineData("{\"version\":1,}")]
    [InlineData("{ // comment\n \"version\": 1 }")]
    [InlineData("not json")]
    public void Invalid_json_is_a_diagnostic_not_an_exception(string json)
    {
        var result = ConfigCodec.ParseServer(json);
        Fixtures.AssertParseError(result, ConfigErrorCodes.InvalidJson, "$");
        Assert.Empty(Array.FindAll(result.Diagnostics.ToArray(), d => d.Code == ConfigErrorCodes.InvalidJson).Skip(1));
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("\"text\"")]
    [InlineData("42")]
    public void Root_must_be_an_object(string json)
    {
        Fixtures.AssertParseError(ConfigCodec.ParseServer(json), ConfigErrorCodes.ExpectedObject, "$");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(json), ConfigErrorCodes.ExpectedObject, "$");
    }

    [Fact]
    public void Missing_version_is_reported_before_other_document_checks()
    {
        new VersionJsonCases().AssertVersionFailure("{}", ConfigErrorCodes.MissingVersion);
    }

    [Theory]
    [InlineData("{\"version\":0}", ConfigErrorCodes.LegacyVersion)]
    [InlineData("{\"version\":2}", ConfigErrorCodes.UnsupportedVersion)]
    [InlineData("{\"version\":-1}", ConfigErrorCodes.UnsupportedVersion)]
    [InlineData("{\"version\":\"1\"}", ConfigErrorCodes.InvalidVersion)]
    [InlineData("{\"version\":1.0}", ConfigErrorCodes.InvalidVersion)]
    [InlineData("{\"version\":1e0}", ConfigErrorCodes.InvalidVersion)]
    [InlineData("{\"version\":true}", ConfigErrorCodes.InvalidVersion)]
    [InlineData("{\"version\":null}", ConfigErrorCodes.InvalidVersion)]
    [InlineData("{\"version\":[1]}", ConfigErrorCodes.InvalidVersion)]
    [InlineData("{\"version\":2147483648}", ConfigErrorCodes.InvalidVersion)]
    public void Version_values_are_strictly_checked(string json, string expectedCode)
    {
        new VersionJsonCases().AssertVersionFailure(json, expectedCode);
    }

    [Fact]
    public void Legacy_and_future_versions_are_never_silently_migrated()
    {
        var legacy = ConfigCodec.ParseServer("{\"version\":0}");
        Fixtures.AssertParseError(legacy, ConfigErrorCodes.LegacyVersion, "$.version");
        Assert.DoesNotContain(legacy.Diagnostics, d => d.Code == ConfigErrorCodes.UnsupportedVersion);

        var future = ConfigCodec.ParseClient("{\"version\":2}");
        Fixtures.AssertParseError(future, ConfigErrorCodes.UnsupportedVersion, "$.version");
        Assert.DoesNotContain(future.Diagnostics, d => d.Code == ConfigErrorCodes.LegacyVersion);
    }

    [Fact]
    public void Duplicate_version_is_rejected()
    {
        var json = Fixtures.ServerJson.Replace("\"version\": 1,", "\"version\": 1,\n  \"version\": 1,", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(json), ConfigErrorCodes.DuplicateField, "$.version");
    }

    [Fact]
    public void Unknown_top_level_fields_are_rejected_on_both_documents()
    {
        Fixtures.AssertParseError(ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, "\"extra\": true")), ConfigErrorCodes.UnknownField, "$.extra");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"extra\": true")), ConfigErrorCodes.UnknownField, "$.extra");
    }

    [Fact]
    public void Unknown_nested_fields_are_rejected()
    {
        var server = Fixtures.ServerJson.Replace("\"id\": \"tls\",", "\"id\": \"tls\",\n        \"extra\": 1,", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(server), ConfigErrorCodes.UnknownField, "$.listeners[0].extra");
        var client = Fixtures.ClientJson.Replace("\"id\": \"edge-a\",", "\"id\": \"edge-a\",\n        \"extra\": true,", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseClient(client), ConfigErrorCodes.UnknownField, "$.nodes[0].extra");
    }

    [Fact]
    public void Field_names_are_case_sensitive()
    {
        var json = Fixtures.WithServerField(Fixtures.ServerJson, "\"Domains\": []");
        Fixtures.AssertParseError(ConfigCodec.ParseServer(json), ConfigErrorCodes.UnknownField, "$.Domains");
    }

    [Fact]
    public void Unsafe_unknown_field_names_do_not_echo_into_diagnostic_paths()
    {
        var json = Fixtures.WithServerField(Fixtures.ServerJson, "\"bad name\": 1");
        Fixtures.AssertParseError(ConfigCodec.ParseServer(json), ConfigErrorCodes.UnknownField, "$.<field>");
    }

    [Fact]
    public void Duplicate_top_level_fields_are_rejected_and_skipped()
    {
        var server = Fixtures.WithServerField(Fixtures.ServerJson, "\"domains\": [\"other.example.com\"]");
        Fixtures.AssertParseError(ConfigCodec.ParseServer(server), ConfigErrorCodes.DuplicateField, "$.domains");
        var client = Fixtures.WithClientField(Fixtures.ClientJson, "\"nodes\": []");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(client), ConfigErrorCodes.DuplicateField, "$.nodes");
    }

    [Fact]
    public void Duplicate_nested_fields_are_rejected()
    {
        var server = Fixtures.ServerJson.Replace("\"id\": \"tls\",", "\"id\": \"tls\",\n        \"id\": \"tls2\",", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(server), ConfigErrorCodes.DuplicateField, "$.listeners[0].id");
    }

    [Fact]
    public void Missing_server_required_fields_are_reported_with_json_paths()
    {
        var result = ConfigCodec.ParseServer("{\"version\":1}");
        Fixtures.AssertParseError(result, ConfigErrorCodes.MissingField);
        Assert.Contains(result.Diagnostics, d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.domains");
        Assert.Contains(result.Diagnostics, d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.listeners");
        Assert.Contains(result.Diagnostics, d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.certificate");
        Assert.Contains(result.Diagnostics, d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.cover");
    }

    [Fact]
    public void Missing_client_required_fields_are_reported_with_json_paths()
    {
        var result = ConfigCodec.ParseClient("{\"version\":1}");
        Fixtures.AssertParseError(result, ConfigErrorCodes.MissingField);
        Assert.Contains(result.Diagnostics, d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.nodes");
        Assert.Contains(result.Diagnostics, d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.pools");
        Assert.Contains(result.Diagnostics, d => d.Code == ConfigErrorCodes.MissingField && d.Path == "$.policy");
    }

    [Fact]
    public void Missing_nested_required_fields_are_reported()
    {
        var server = Fixtures.ServerJson.Replace("{ \"id\": \"tls\", \"bind\": \"0.0.0.0\", \"port\": 443 }", "{ \"id\": \"tls\", \"bind\": \"0.0.0.0\" }", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(server), ConfigErrorCodes.MissingField, "$.listeners[0].port");
        var client = Fixtures.ClientJson.Replace("{ \"id\": \"edge-b\", \"endpoint\": \"https://edge-b.example.net/ts1\" }", "{ \"id\": \"edge-b\" }", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseClient(client), ConfigErrorCodes.MissingField, "$.nodes[1].endpoint");
        var cert = Fixtures.ServerJson.Replace("\"kind\": \"manualPem\"", "\"kindX\": \"manualPem\"", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(cert), ConfigErrorCodes.MissingField, "$.certificate.kind");
    }

    [Fact]
    public void Wrong_json_types_are_rejected_without_throwing()
    {
        var domains = Fixtures.ServerJson.Replace("\"domains\": [\"example.com\", \"www.example.com\"]", "\"domains\": \"example.com\"", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(domains), ConfigErrorCodes.InvalidType, "$.domains");
        var port = Fixtures.ServerJson.Replace("{ \"id\": \"tls\", \"bind\": \"0.0.0.0\", \"port\": 443 }", "{ \"id\": \"tls\", \"bind\": \"0.0.0.0\", \"port\": \"443\" }", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(port), ConfigErrorCodes.InvalidType, "$.listeners[0].port");
        var listenerElement = Fixtures.ServerJson.Replace("{ \"id\": \"plain\", \"bind\": \"0.0.0.0\", \"port\": 8080 }", "\"bad\"", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(listenerElement), ConfigErrorCodes.InvalidType, "$.listeners[1]");
        Fixtures.AssertParseError(ConfigCodec.ParseClient("{\"version\":1,\"nodes\":{},\"pools\":[],\"policy\":{\"defaultPool\":\"x\"}}"), ConfigErrorCodes.InvalidType, "$.nodes");
        var credential = Fixtures.ClientJson.Replace("\"credential\": { \"kind\": \"environment\", \"name\": \"canary_node_credential_72bd6\" }", "\"credential\": \"not-an-object\"", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseClient(credential), ConfigErrorCodes.InvalidType, "$.nodes[0].credential");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"tun\": { \"includeIpv6\": \"yes\" }")), ConfigErrorCodes.InvalidType, "$.tun.includeIpv6");
    }

    [Fact]
    public void Numeric_overflow_is_a_diagnostic_not_an_exception()
    {
        var intOverflow = Fixtures.WithClientField(Fixtures.ClientJson, "\"localProxy\": { \"port\": 9999999999 }");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(intOverflow), ConfigErrorCodes.OutOfRange, "$.localProxy.port");
        var longOverflow = Fixtures.WithClientField(Fixtures.ClientJson, "\"lanShare\": { \"maxBytesPerSecond\": 9223372036854775808 }");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(longOverflow), ConfigErrorCodes.OutOfRange, "$.lanShare.maxBytesPerSecond");
    }

    [Fact]
    public void Optional_null_strings_are_accepted()
    {
        var json = Fixtures.ClientJson.Replace("\"name\": \"Edge A\",", "\"name\": null,", StringComparison.Ordinal);
        var parsed = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Assert.Null(parsed.Nodes[0].Name);
        Fixtures.AssertValid(parsed);
    }

    [Fact]
    public void Unknown_enum_strings_are_machine_diagnostics_and_do_not_echo_values()
    {
        var selector = Fixtures.ClientJson.Replace("\"selector\": \"auto\"", "\"selector\": \"bogus\"", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseClient(selector), ConfigErrorCodes.InvalidEnum, "$.pools[0].selector");
        var dnsType = Fixtures.FullClientJson.Replace("\"type\": \"doh\"", "\"type\": \"bogus\"", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseClient(dnsType), ConfigErrorCodes.InvalidEnum, "$.dns.pools[0].upstreams[0].type");
        var kind = Fixtures.ServerJson.Replace("\"kind\": \"manualPem\"", "\"kind\": \"bogus\"", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(kind), ConfigErrorCodes.InvalidEnum, "$.certificate.kind");
        Fixtures.AssertParseError(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"tun\": { \"mode\": \"bogus\" }")), ConfigErrorCodes.InvalidEnum, "$.tun.mode");
    }

    [Fact]
    public void Redacted_documents_are_rejected_and_cannot_be_imported()
    {
        var server = ConfigCodec.SerializeRedacted(Fixtures.Server());
        var serverResult = ConfigCodec.ParseServer(server);
        Fixtures.AssertParseError(serverResult, ConfigErrorCodes.RedactedDocument, "$.redacted");
        Assert.Contains("\"redacted\": true", server, StringComparison.Ordinal);
        Assert.DoesNotContain(Fixtures.PasswordCanary, server, StringComparison.Ordinal);

        var client = ConfigCodec.SerializeRedacted(Fixtures.Client());
        var clientResult = ConfigCodec.ParseClient(client);
        Fixtures.AssertParseError(clientResult, ConfigErrorCodes.RedactedDocument, "$.redacted");
        Assert.Contains("\"redacted\": true", client, StringComparison.Ordinal);
        Assert.DoesNotContain(Fixtures.NodeCanary, client, StringComparison.Ordinal);
    }

    [Fact]
    public void Any_redacted_marker_is_rejected_even_when_false()
    {
        Fixtures.AssertParseError(
            ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, "\"redacted\": false")),
            ConfigErrorCodes.RedactedDocument,
            "$.redacted");
    }

    [Fact]
    public void Accepted_server_json_accepts_bom_on_bytes_and_text()
    {
        var text = "\uFEFF" + Fixtures.ServerJson;
        var fromText = ConfigCodec.ParseServer(text);
        Assert.True(fromText.IsValid);
        var bytes = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(Fixtures.ServerJson)).ToArray();
        var fromBytes = ConfigCodec.ParseServer(bytes);
        Assert.True(fromBytes.IsValid);
        Assert.Equal(fromText.GetDocumentOrThrow(), fromBytes.GetDocumentOrThrow());
    }

    [Fact]
    public void Invalid_utf8_is_rejected_as_invalid_json()
    {
        var result = ConfigCodec.ParseServer(new byte[] { 0xFF, 0xFE, 0xC3, 0x28 });
        Fixtures.AssertParseError(result, ConfigErrorCodes.InvalidJson, "$");
    }

    [Fact]
    public void Document_size_limit_is_enforced_before_parsing()
    {
        var max = ConfigLimits.MaxDocumentBytes;
        var oversized = ConfigCodec.ParseServer(new string(' ', max + 1));
        Fixtures.AssertParseError(oversized, ConfigErrorCodes.DocumentTooLarge, "$");
        var atLimit = ConfigCodec.ParseServer(new string(' ', max));
        Assert.False(atLimit.IsValid);
        Assert.DoesNotContain(atLimit.Diagnostics, d => d.Code == ConfigErrorCodes.DocumentTooLarge);
    }

    [Fact]
    public void Excessive_json_nesting_is_rejected()
    {
        var json = new string('[', 40) + new string(']', 40);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(json), ConfigErrorCodes.JsonDepthExceeded, "$");
    }

    [Fact]
    public void Parse_null_arguments_throw_argument_null()
    {
        Assert.Throws<ArgumentNullException>(() => ConfigCodec.ParseServer((string)null!));
        Assert.Throws<ArgumentNullException>(() => ConfigCodec.ParseClient((string)null!));
    }

    [Fact]
    public void String_fields_have_a_declared_upper_bound()
    {
        var tooLong = new string('a', ConfigLimits.MaxStringLength + 1);
        var server = Fixtures.ServerJson.Replace("\"brandName\": \"Tsubasa\"", $"\"brandName\": \"{tooLong}\"", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseServer(server), ConfigErrorCodes.StringTooLong, "$.cover.welcome.brandName");
        var client = Fixtures.ClientJson.Replace("\"name\": \"Edge A\"", $"\"name\": \"{tooLong}\"", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseClient(client), ConfigErrorCodes.StringTooLong, "$.nodes[0].name");
    }

    private sealed class VersionJsonCases
    {
        public void AssertVersionFailure(string json, string code)
        {
            var server = ConfigCodec.ParseServer(json);
            Fixtures.AssertParseError(server, code, "$.version");
            Assert.Single(server.Diagnostics);
            var client = ConfigCodec.ParseClient(json);
            Fixtures.AssertParseError(client, code, "$.version");
            Assert.Single(client.Diagnostics);
        }
    }
}
