namespace TsubasaSharp.V1.Nodes.Tests;

public sealed class SchemaTests
{
    private static string ManifestJson(string nodesJson)
        => "{\"format\":\"ts1-manifest\",\"version\":1,\"nodes\":[" + nodesJson + "]}";

    private static string NodeJson(
        string id = "node-a",
        string displayName = "Edge A",
        string credentialId = "cred-main",
        string host = "node-a.nodes.example.test",
        int port = 443,
        string? region = null,
        string[]? carriers = null,
        string? extraFields = null)
    {
        var fields = new List<string>
        {
            "\"id\":" + JsonSerializer.Serialize(id),
            "\"displayName\":" + JsonSerializer.Serialize(displayName),
            "\"credentialId\":" + JsonSerializer.Serialize(credentialId),
            "\"endpoint\":{\"host\":" + JsonSerializer.Serialize(host) + ",\"port\":" + port.ToString(CultureInfo.InvariantCulture) + "}"
        };
        if (region is not null) fields.Add("\"region\":" + JsonSerializer.Serialize(region));
        if (carriers is not null) fields.Add("\"carriers\":" + JsonSerializer.Serialize(carriers));
        if (extraFields is not null) fields.Add(extraFields);
        return "{" + string.Join(",", fields) + "}";
    }

    [Fact]
    public void Manifest_RoundTrips_AndNormalizesEndpointAndCarriers()
    {
        var node = new Ts1Node(
            "node-a",
            "Edge A",
            new Ts1Endpoint("EDGE-A.EXAMPLE.TEST.", 443, "SNI.EXAMPLE.TEST"),
            "cred-main",
            "EU West",
            ["QUIC", "T1"]);
        Ts1NodeManifest manifest = Ts1NodeManifest.Create([node, node]);

        Assert.Single(manifest.Nodes);
        Assert.Equal("edge-a.example.test", manifest.Nodes[0].Endpoint.Host);
        Assert.Equal("sni.example.test", manifest.Nodes[0].Endpoint.ServerName);
        Assert.Equal(new[] { "quic", "t1" }, manifest.Nodes[0].Carriers.ToArray());

        string json = Ts1ManifestCodec.Serialize(manifest);
        Ts1NodeManifest parsed = Ts1ManifestCodec.Parse(json);
        Assert.Equal(manifest.Nodes.ToArray(), parsed.Nodes.ToArray());
        Assert.Equal(json, Ts1ManifestCodec.Serialize(parsed));
        Assert.Contains("\"format\":\"ts1-manifest\"", json);
        Assert.Contains("\"version\":1", json);
        Assert.DoesNotContain("token", json, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("\"carriers\":[\"quic\",\"t1\"]", json);
    }

    [Fact]
    public void Endpoint_NormalizesIpLiterals_AndRejectsHostInjection()
    {
        Assert.Equal("2001:db8::1", new Ts1Endpoint("2001:0DB8:0000:0000:0000:0000:0000:0001", 8443).Host);
        Assert.Equal("127.0.0.1", new Ts1Endpoint("127.0.0.1", 443).Host);
        Assert.Throws<Ts1FormatException>(() => new Ts1Endpoint("user@node.example.test", 443));
        Assert.Throws<Ts1FormatException>(() => new Ts1Endpoint("node.example.test/path", 443));
        Assert.Throws<Ts1FormatException>(() => new Ts1Endpoint("[::1]", 443));
        Assert.Throws<Ts1FormatException>(() => new Ts1Endpoint("127.0.0.1%eth0", 443));
    }

    [Theory]
    [InlineData("{\"format\":\"ts1-manifest\",\"version\":2,\"nodes\":[]}", "unsupported_version")]
    [InlineData("{\"format\":\"ts1-manifest\",\"version\":0,\"nodes\":[]}", "unsupported_version")]
    [InlineData("{\"format\":\"ts1-manifest\",\"version\":\"1\",\"nodes\":[]}", "invalid_type")]
    [InlineData("{\"format\":\"ts1-manifest\",\"version\":1}", "missing_field")]
    [InlineData("{\"format\":\"ts1-config\",\"version\":1,\"nodes\":[]}", "unsupported_format")]
    [InlineData("{\"format\":\"ts1-manifest\",\"version\":1,\"nodes\":{}}", "invalid_type")]
    [InlineData("{\"format\":\"ts1-manifest\",\"version\":1,\"nodes\":[],}", "invalid_json")]
    [InlineData("{\"format\":\"ts1-manifest\",\"version\":1,\"nodes\":[]} {}", "invalid_json")]
    [InlineData("null", "invalid_type")]
    public void Manifest_RejectsWrongVersionShapeAndMalformedJson(string json, string code)
    {
        Ts1FormatException error = Assert.Throws<Ts1FormatException>(() => Ts1ManifestCodec.Parse(json));
        Assert.Equal(code, error.Code);
    }

    [Fact]
    public void Manifest_RejectsForeignProtocolDocuments_WithoutEchoingAttackerFields()
    {
        string[] documents =
        [
            "{\"format\":\"ts1-manifest\",\"version\":1,\"nodes\":[],\"proxies\":[{\"name\":\"synthetic\"}]}",
            "{\"proxies\":[{\"name\":\"synthetic\",\"type\":\"ss\",\"server\":\"node.example.test\",\"port\":443}]}",
            "{\"format\":\"ts1-manifest\",\"version\":1,\"nodes\":[],\"outbounds\":[]}"
        ];
        foreach (string document in documents)
        {
            Ts1FormatException error = Assert.Throws<Ts1FormatException>(() => Ts1ManifestCodec.Parse(document));
            Assert.Equal("unknown_field", error.Code);
            Assert.DoesNotContain("proxies", error.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("outbounds", error.Message, StringComparison.OrdinalIgnoreCase);
        }

        Ts1FormatException yaml = Assert.Throws<Ts1FormatException>(() => Ts1ManifestCodec.Parse("proxies:\n  - name: synthetic\n    server: node.example.test"));
        Assert.Equal("invalid_json", yaml.Code);
        Ts1FormatException uri = Assert.Throws<Ts1FormatException>(() => Ts1ManifestCodec.Parse("vless://synthetic@node.example.test:443#name"));
        Assert.Equal("invalid_json", uri.Code);
        Assert.DoesNotContain("synthetic", uri.ToString());
    }

    [Fact]
    public void Manifest_RejectsInvalidNodeFields_WithStablePaths()
    {
        var cases = new (string Json, string Code, string Path)[]
        {
            (ManifestJson(NodeJson(id: "Node-A")), "invalid_id", "$.node.id"),
            (ManifestJson(NodeJson(id: new string('a', Ts1Limits.MaxIdLength + 1))), "field_too_long", "$.node.id"),
            (ManifestJson(NodeJson(displayName: new string('a', Ts1Limits.MaxDisplayNameLength + 1))), "field_too_long", "$.node.displayName"),
            (ManifestJson(NodeJson(displayName: "Edge\nInjected")), "invalid_text", "$.node.displayName"),
            (ManifestJson(NodeJson(displayName: " Edge")), "invalid_text", "$.node.displayName"),
            (ManifestJson(NodeJson(displayName: "\u2028")), "invalid_text", "$.node.displayName"),
            (ManifestJson(NodeJson(host: "node-a.example.test/path")), "invalid_host", "$.endpoint.host"),
            (ManifestJson(NodeJson(host: "n\u00f6de.example.test")), "invalid_host", "$.endpoint.host"),
            (ManifestJson(NodeJson(host: "-node.example.test")), "invalid_host", "$.endpoint.host"),
            (ManifestJson(NodeJson(port: 0)), "invalid_port", "$.endpoint.port"),
            (ManifestJson(NodeJson(port: 65536)), "invalid_port", "$.endpoint.port"),
            (ManifestJson(NodeJson(region: "")), "empty_field", "$.node.region"),
            (ManifestJson(NodeJson(region: new string('r', Ts1Limits.MaxRegionLength + 1))), "field_too_long", "$.node.region"),
            (ManifestJson(NodeJson(carriers: ["QUIC", "quic"])), "duplicate_carrier", "$.node.carriers[1]"),
            (ManifestJson(NodeJson(carriers: Enumerable.Range(0, Ts1Limits.MaxCarriers + 1).Select(i => "carrier-" + i.ToString(CultureInfo.InvariantCulture)).ToArray())), "too_many_items", "$.nodes[0].carriers"),
            (ManifestJson(NodeJson(carriers: ["quic"]).Replace("\"quic\"", "\"\"", StringComparison.Ordinal)), "invalid_carrier", "$.node.carriers[0]"),
            (ManifestJson(NodeJson(extraFields: "\"region\":null")), "invalid_type", "$.nodes[0].region"),
            (ManifestJson(NodeJson(extraFields: "\"id\":\"node-b\"")), "duplicate_field", "$.nodes[0].id")
        };

        foreach ((string json, string code, string expectedPath) in cases)
        {
            Ts1FormatException error = Assert.Throws<Ts1FormatException>(() => Ts1ManifestCodec.Parse(json));
            Assert.Equal(code, error.Code);
            Assert.Equal(expectedPath, error.Path);
        }
    }

    [Fact]
    public void Manifest_DoesNotEchoUnknownFieldNamesOrValues()
    {
        const string attackerField = "synthetic-hidden-field-name";
        string json = ManifestJson(NodeJson(extraFields: "\"" + attackerField + "\":\"synthetic-hidden-value\""));
        Ts1FormatException error = Assert.Throws<Ts1FormatException>(() => Ts1ManifestCodec.Parse(json));
        Assert.Equal("unknown_field", error.Code);
        Assert.Equal("$.nodes[0]", error.Path);
        Assert.DoesNotContain(attackerField, error.ToString());
        Assert.DoesNotContain("synthetic-hidden-value", error.ToString());
    }

    [Fact]
    public void Manifest_RejectsMissingNodesAndConflictingDuplicateIds()
    {
        string missingCredential = "{\"id\":\"node-a\",\"displayName\":\"Edge A\",\"endpoint\":{\"host\":\"node-a.example.test\",\"port\":443}}";
        Ts1FormatException missing = Assert.Throws<Ts1FormatException>(() => Ts1ManifestCodec.Parse(ManifestJson(missingCredential)));
        Assert.Equal("missing_field", missing.Code);
        Assert.Equal("$.nodes[0].credentialId", missing.Path);

        string duplicateId = ManifestJson(NodeJson() + "," + NodeJson(displayName: "Conflicting Edge"));
        Ts1FormatException duplicate = Assert.Throws<Ts1FormatException>(() => Ts1ManifestCodec.Parse(duplicateId));
        Assert.Equal("duplicate_node_id", duplicate.Code);

        Ts1Node node = TestData.Node("node-a");
        Assert.Single(Ts1NodeManifest.Create([node, TestData.Node("node-a")]).Nodes);
        Assert.Equal("duplicate_node_id", Assert.Throws<Ts1FormatException>(() => Ts1NodeManifest.Create([node, TestData.Node("node-a", displayName: "Other")])).Code);
    }

    [Fact]
    public void Manifest_EnforcesDocumentSizeArrayLimitAndUtf8()
    {
        string tooMany = string.Join(",", Enumerable.Range(0, Ts1Limits.MaxNodes + 1)
            .Select(i => NodeJson(id: "node-" + i.ToString(CultureInfo.InvariantCulture), displayName: "Edge")));
        Ts1FormatException count = Assert.Throws<Ts1FormatException>(() => Ts1ManifestCodec.Parse(ManifestJson(tooMany)));
        Assert.Equal("too_many_nodes", count.Code);

        string oversized = new(' ', Ts1Limits.MaxDocumentBytes + 1);
        Assert.Equal("document_too_large", Assert.Throws<Ts1FormatException>(() => Ts1ManifestCodec.Parse(oversized)).Code);

        byte[] invalidUtf8 = [0xFF, 0xFE, 0x7B, 0x7D];
        Assert.Equal("invalid_json", Assert.Throws<Ts1FormatException>(() => Ts1ManifestCodec.ParseUtf8(invalidUtf8)).Code);

        string deep = new string('[', 32) + new string(']', 32);
        Assert.Equal("invalid_json", Assert.Throws<Ts1FormatException>(() => Ts1ManifestCodec.Parse(deep)).Code);

        byte[] bom = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(ManifestJson(string.Empty))).ToArray();
        Assert.Empty(Ts1ManifestCodec.ParseUtf8(bom).Nodes);
    }

    [Fact]
    public void CredentialDocument_RoundTrips_AndNeverPrintsTokens()
    {
        DateTimeOffset expiry = DateTimeOffset.Parse("2030-01-02T03:04:05Z", CultureInfo.InvariantCulture);
        using var first = TestData.Credential("cred-main", 1, "Primary", expiry);
        using var second = TestData.Credential("cred-standby", 2, "Standby");
        using var document = new Ts1CredentialDocument([first, second]);

        string json;
        using (Secret serialized = Ts1CredentialCodec.Serialize(document))
        {
            json = serialized.RevealString();
            Assert.Equal("[redacted]", serialized.ToString());
        }

        Assert.Contains(TestData.Token(1), json);
        Assert.DoesNotContain(TestData.Token(1), document.ToString());
        using Ts1CredentialDocument parsed = Ts1CredentialCodec.Parse(json);
        Assert.Equal(2, parsed.Count);
        Assert.Equal("cred-main", parsed.Credentials[0].Id);
        Assert.Equal("Primary", parsed.Credentials[0].Label);
        Assert.Equal(expiry, parsed.Credentials[0].ExpiresAt);
        Assert.Equal(TestData.Token(1), parsed.Credentials[0].RevealToken());
        Assert.Equal(TestData.Token(2), parsed.Credentials[1].RevealToken());
        Assert.DoesNotContain(TestData.Token(1), parsed.ToString());
    }

    private static string CredentialJson(string id = "cred-main", string? token = null, string? label = null, string? expiresAt = null, string? extraFields = null)
    {
        var fields = new List<string>
        {
            "\"id\":" + JsonSerializer.Serialize(id),
            "\"token\":" + JsonSerializer.Serialize(token ?? TestData.Token(1))
        };
        if (label is not null) fields.Add("\"label\":" + JsonSerializer.Serialize(label));
        if (expiresAt is not null) fields.Add("\"expiresAt\":" + JsonSerializer.Serialize(expiresAt));
        if (extraFields is not null) fields.Add(extraFields);
        return "{" + string.Join(",", fields) + "}";
    }

    private static string CredentialDocumentJson(params string[] credentials)
        => "{\"format\":\"ts1-credentials\",\"version\":1,\"credentials\":[" + string.Join(",", credentials) + "]}";

    [Fact]
    public void Credentials_RejectMalformedTokens_WithoutLeakingThem()
    {
        string valid = TestData.Token(3);
        string[] invalidTokens =
        [
            "short",
            new string('A', 42),
            new string('A', 43) + "=",
            "!" + valid[1..],
            new string('A', Ts1TokenFormat.MaximumCharacters + 1),
            valid[..^1]
        ];

        foreach (string token in invalidTokens)
        {
            Assert.False(Ts1TokenFormat.IsValid(token));
            Ts1FormatException error = Assert.Throws<Ts1FormatException>(() => Ts1CredentialCodec.Parse(CredentialDocumentJson(CredentialJson(token: token))));
            Assert.Equal("invalid_token", error.Code);
            Assert.Equal("$.credential.token", error.Path);
            Assert.DoesNotContain(token, error.ToString());
        }

        Assert.True(Ts1TokenFormat.IsValid(valid));
        using Secret decoded = Ts1TokenFormat.Decode(valid);
        string padded = valid.Replace('-', '+').Replace('_', '/');
        padded += new string('=', (4 - padded.Length % 4) % 4);
        Assert.Equal(Convert.FromBase64String(padded), decoded.RevealUtf8().ToArray());
        Assert.Equal(Ts1TokenFormat.MinimumBytes, decoded.ByteLength);
    }

    [Fact]
    public void Credentials_RejectInvalidFieldsAndDuplicateIds()
    {
        var cases = new (string Json, string Code, string Path)[]
        {
            (CredentialDocumentJson(CredentialJson(id: "Cred-Main")), "invalid_id", "$.credential.id"),
            (CredentialDocumentJson(CredentialJson(label: "bad\nlabel")), "invalid_text", "$.credential.label"),
            (CredentialDocumentJson(CredentialJson(label: new string('l', Ts1Limits.MaxCredentialLabelLength + 1))), "field_too_long", "$.credential.label"),
            (CredentialDocumentJson(CredentialJson(expiresAt: "2030-01-01T00:00:00")), "invalid_timestamp", "$.credentials[0].expiresAt"),
            (CredentialDocumentJson(CredentialJson(extraFields: "\"label\":null")), "invalid_type", "$.credentials[0].label"),
            (CredentialDocumentJson(CredentialJson(), CredentialJson(token: TestData.Token(2))), "duplicate_credential_id", "")
        };
        foreach ((string json, string code, string expectedPath) in cases)
        {
            Ts1FormatException error = Assert.Throws<Ts1FormatException>(() => Ts1CredentialCodec.Parse(json));
            Assert.Equal(code, error.Code);
            if (expectedPath.Length != 0) Assert.Equal(expectedPath, error.Path);
        }

        using var first = TestData.Credential("cred-main", 1);
        using var second = TestData.Credential("cred-main", 2);
        Assert.Equal("duplicate_credential_id", Assert.Throws<Ts1FormatException>(() => new Ts1CredentialDocument([first, second])).Code);
        string wrongVersion = CredentialDocumentJson(CredentialJson()).Replace("\"version\":1", "\"version\":2", StringComparison.Ordinal);
        Assert.Equal("unsupported_version", Assert.Throws<Ts1FormatException>(() => Ts1CredentialCodec.Parse(wrongVersion)).Code);
    }

    [Fact]
    public void Config_RoundTripsAndDoesNotShareImplicitlyOrMutateState()
    {
        using var credential = TestData.Credential("cred-main", 1);
        Ts1NodeManifest manifest = TestData.Manifest(TestData.Node());
        using var document = new Ts1ConfigDocument(manifest, [credential]);
        Assert.True(document.HasCredentials);
        Assert.DoesNotContain(TestData.Token(1), document.ToString());

        string json;
        using (Secret serialized = Ts1ConfigCodec.Serialize(document))
        {
            json = serialized.RevealString();
            Assert.Equal("[redacted]", serialized.ToString());
        }

        using Ts1ConfigDocument parsed = Ts1ConfigCodec.Parse(json);
        Assert.Equal(manifest.Nodes.ToArray(), parsed.Manifest.Nodes.ToArray());
        Assert.Single(parsed.Credentials);
        Assert.Equal(TestData.Token(1), parsed.Credentials[0].RevealToken());
        Assert.DoesNotContain(TestData.Token(1), parsed.ToString());

        using var without = new Ts1ConfigDocument(Ts1NodeManifest.Empty, null);
        Assert.False(without.HasCredentials);
        using Secret serializedEmpty = Ts1ConfigCodec.Serialize(without);
        Assert.DoesNotContain("credentials", serializedEmpty.RevealString());
    }

    [Fact]
    public void Config_RejectsOtherFormatsAndUnknownVersion()
    {
        const string foreign = "{\"format\":\"clash\",\"proxies\":[{\"name\":\"synthetic\"}]}";
        Ts1FormatException foreignError = Assert.Throws<Ts1FormatException>(() => Ts1ConfigCodec.Parse(foreign));
        Assert.Equal("unknown_field", foreignError.Code);
        Assert.DoesNotContain("proxies", foreignError.Message);

        string v2 = "{\"format\":\"ts1-config\",\"version\":2,\"manifest\":{\"format\":\"ts1-manifest\",\"version\":1,\"nodes\":[]}}";
        Assert.Equal("unsupported_version", Assert.Throws<Ts1FormatException>(() => Ts1ConfigCodec.Parse(v2)).Code);
    }

    [Fact]
    public void PolicyBinding_ComputesSha256AndRemainsOpaque()
    {
        byte[] policy = Encoding.UTF8.GetBytes("synthetic-policy-content-that-must-not-be-copied");
        Ts1PolicyBinding binding = Ts1PolicyBinding.FromPolicyBytes("policy-2026-12-28", policy);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(policy)).ToLowerInvariant(), binding.Sha256);
        Assert.Equal("policy-2026-12-28", binding.Revision);
        Assert.DoesNotContain("synthetic-policy-content", binding.ToString());
        Assert.Equal(binding, Ts1PolicyBinding.FromPolicyBytes("policy-2026-12-28", policy));

        var normalized = new Ts1PolicyBinding("rev", binding.Sha256.ToUpperInvariant());
        Assert.Equal(binding.Sha256, normalized.Sha256);
        Assert.Equal("invalid_sha256", Assert.Throws<Ts1FormatException>(() => new Ts1PolicyBinding("rev", "abc")).Code);
        Assert.Equal("invalid_text", Assert.Throws<Ts1FormatException>(() => new Ts1PolicyBinding("rev\nnext", binding.Sha256)).Code);
        Assert.Equal("field_too_long", Assert.Throws<Ts1FormatException>(() => new Ts1PolicyBinding(new string('r', Ts1Limits.MaxPolicyRevisionLength + 1), binding.Sha256)).Code);
    }
}
