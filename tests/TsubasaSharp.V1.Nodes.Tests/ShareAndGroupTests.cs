using TsubasaSharp.Qr;

namespace TsubasaSharp.V1.Nodes.Tests;

public sealed class ShareAndGroupTests
{
    private static Ts1FormatException AssertFormat(string code, string path, Action action)
    {
        Ts1FormatException error = Assert.Throws<Ts1FormatException>(action);
        Assert.Equal(code, error.Code);
        Assert.Equal(path, error.Path);
        return error;
    }

    private static string Base64Url(string text) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    [Fact]
    public void Share_round_trips_only_explicitly_included_referenced_credentials()
    {
        var manifest = TestData.Manifest(
            TestData.Node("node-a", region: "eu-west", credentialId: "cred-main"),
            TestData.Node("node-b", region: "ap-northeast", credentialId: "cred-other"));
        DateTimeOffset expiry = new(2030, 1, 2, 3, 4, 5, TimeSpan.Zero);
        using var main = TestData.Credential("cred-main", seed: 1, label: "Main synthetic credential", expiresAt: expiry);
        using var other = TestData.Credential("cred-other", seed: 2, label: null);
        using var unused = TestData.Credential("cred-unused", seed: 3);

        using var share = Ts1ShareCodec.Encode(manifest, [unused, other, main]);
        Assert.True(share.ContainsCredentials);
        Assert.Equal("Ts1ShareUri([redacted])", share.ToString());
        string uri = share.RevealUri();
        Assert.StartsWith(Ts1Formats.ShareUriPrefix, uri);
        Assert.True(Encoding.UTF8.GetByteCount(uri) <= Ts1Limits.MaxShareUriBytes);
        Assert.DoesNotContain(main.RevealToken(), uri, StringComparison.Ordinal);
        Assert.DoesNotContain(other.RevealToken(), uri, StringComparison.Ordinal);
        Assert.DoesNotContain(unused.RevealToken(), uri, StringComparison.Ordinal);

        using var decoded = Ts1ShareCodec.Decode(share);
        Assert.True(decoded.HasCredentials);
        Assert.Equal(new[] { "cred-other", "cred-main" }, decoded.Credentials.Select(credential => credential.Id));
        var decodedMain = decoded.Credentials.Single(credential => credential.Id == "cred-main");
        Assert.Equal(main.RevealToken(), decodedMain.RevealToken());
        Assert.Equal("Main synthetic credential", decodedMain.Label);
        Assert.Equal(expiry, decodedMain.ExpiresAt);
        var decodedOther = decoded.Credentials.Single(credential => credential.Id == "cred-other");
        Assert.Equal(other.RevealToken(), decodedOther.RevealToken());
        Assert.Null(decodedOther.Label);
        Assert.DoesNotContain(decoded.Credentials, credential => credential.Id == "cred-unused");
        Assert.Equal(manifest.Nodes, decoded.Manifest.Nodes);
        Assert.DoesNotContain(decoded.ToString(), main.RevealToken(), StringComparison.Ordinal);
    }

    [Fact]
    public void Share_without_explicit_credentials_is_credential_free_but_keeps_node_references()
    {
        var manifest = TestData.Manifest(
            TestData.Node("node-a", credentialId: "cred-main"),
            TestData.Node("node-b", credentialId: "cred-other"));
        using var unused = TestData.Credential("cred-unused", seed: 40);
        using var uri = Ts1ShareCodec.Encode(manifest, [unused]);

        Assert.False(uri.ContainsCredentials);
        Assert.DoesNotContain(unused.RevealToken(), uri.RevealUri(), StringComparison.Ordinal);
        using (Secret clone = uri.CloneUri())
        {
            Assert.Equal(uri.RevealUri(), clone.RevealString());
        }

        using var decoded = Ts1ShareCodec.Decode(uri.RevealUri());
        Assert.False(decoded.HasCredentials);
        Assert.Empty(decoded.Credentials);
        Assert.Equal(manifest.Nodes, decoded.Manifest.Nodes);
        Assert.All(decoded.Manifest.Nodes, node => Assert.Contains("cred-", node.CredentialId, StringComparison.Ordinal));
    }

    [Fact]
    public void Decode_rejects_foreign_malformed_noncanonical_and_oversized_shares_without_echoing_input()
    {
        const string prefix = Ts1Formats.ShareUriPrefix;
        var cases = new (string Input, string Code)[]
        {
            ("https://share.example.test/1/e30", "invalid_share_uri"),
            (prefix, "invalid_share_uri"),
            (prefix + "***", "invalid_share_encoding"),
            (prefix + "e31", "invalid_share_encoding"),
            (prefix + new string('A', Ts1Limits.MaxShareUriBytes), "invalid_share_uri")
        };
        foreach ((string input, string code) in cases)
        {
            Ts1FormatException error = AssertFormat(code, "$", () => Ts1ShareCodec.Decode(input));
            Assert.DoesNotContain("share.example.test", error.ToString(), StringComparison.OrdinalIgnoreCase);
            if (input.Length > 200)
            {
                Assert.DoesNotContain(input[..100], error.ToString(), StringComparison.Ordinal);
            }
        }

        Ts1FormatException notJson = AssertFormat("invalid_json", "$",
            () => Ts1ShareCodec.Decode(prefix + Base64Url("not json")));
        Assert.DoesNotContain("not json", notJson.ToString(), StringComparison.Ordinal);

        var manifest = TestData.Manifest(TestData.Node());
        Ts1FormatException foreignShape = AssertFormat("unknown_field", "$",
            () => Ts1ShareCodec.Decode(prefix + Base64Url(TestData.Serialize(manifest))));
        Assert.DoesNotContain("nodes", foreignShape.Message, StringComparison.OrdinalIgnoreCase);

        string secret = TestData.Token(77);
        Ts1FormatException foreign = AssertFormat("invalid_share_uri", "$",
            () => Ts1ShareCodec.Decode("https://foreign.example.test/?token=" + secret + "#synthetic-fragment"));
        Assert.DoesNotContain(secret, foreign.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("foreign.example.test", foreign.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Encode_rejects_bad_credential_lists_and_oversize_without_leaking_tokens()
    {
        var manifest = TestData.Manifest(TestData.Node());
        using var credential = TestData.Credential(seed: 4);
        string token = credential.RevealToken();

        Ts1FormatException duplicate = AssertFormat("duplicate_credential_id", "$.credentials",
            () => Ts1ShareCodec.Encode(manifest, [credential, credential]));
        Assert.DoesNotContain(token, duplicate.ToString(), StringComparison.Ordinal);

        Ts1FormatException nullItem = AssertFormat("null_item", "$.credentials",
            () => Ts1ShareCodec.Encode(manifest, new Ts1Credential[] { null! }));
        Assert.DoesNotContain(token, nullItem.ToString(), StringComparison.Ordinal);

        Ts1Node[] manyNodes = Enumerable.Range(0, 30).Select(index => TestData.Node(
            id: $"node-{index:D2}",
            displayName: $"Synthetic node {index:D2}",
            region: "eu-west",
            credentialId: "cred-main")).ToArray();
        var oversized = TestData.Manifest(manyNodes);
        Ts1FormatException tooLong = AssertFormat("share_uri_too_long", "$",
            () => Ts1ShareCodec.Encode(oversized, [credential]));
        Assert.DoesNotContain(token, tooLong.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("node-00", tooLong.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Share_uri_contains_secret_and_fails_closed_after_dispose_while_clone_survives()
    {
        var manifest = TestData.Manifest(TestData.Node());
        Ts1ShareUri uri = Ts1ShareCodec.Encode(manifest);
        string original = uri.RevealUri();
        using (Secret clone = uri.CloneUri())
        {
            Assert.Equal(original, clone.RevealString());
        }

        uri.Dispose();
        uri.Dispose();
        Assert.True(uri.IsDisposed);
        Assert.Equal("Ts1ShareUri([redacted])", uri.ToString());
        Assert.Throws<ObjectDisposedException>(() => uri.RevealUri());
        Assert.Throws<ObjectDisposedException>(() => uri.CloneUri());
        Assert.Throws<ObjectDisposedException>(() => Ts1ShareCodec.Decode(uri));
    }

    [Fact]
    public void Decoded_share_owns_independent_credentials_and_leaves_source_credentials_usable()
    {
        var manifest = TestData.Manifest(TestData.Node());
        using var source = TestData.Credential(seed: 5);
        string token = source.RevealToken();
        using var uri = Ts1ShareCodec.Encode(manifest, [source]);
        Ts1ConfigDocument decoded = Ts1ShareCodec.Decode(uri);
        Ts1Credential copy = decoded.Credentials.Single();
        Assert.Equal(token, copy.RevealToken());

        decoded.Dispose();
        decoded.Dispose();
        Assert.Throws<ObjectDisposedException>(() => copy.RevealToken());
        Assert.Equal(token, source.RevealToken());
    }

    [Fact]
    public void Share_after_secret_rotation_carries_only_the_explicitly_included_current_token()
    {
        var manifest = TestData.Manifest(TestData.Node(credentialId: "cred-main"));
        using var previous = TestData.Credential("cred-main", seed: 20);
        using var current = TestData.Credential("cred-main", seed: 21);
        Assert.NotEqual(previous.RevealToken(), current.RevealToken());

        using var oldUri = Ts1ShareCodec.Encode(manifest, [previous]);
        using var currentUri = Ts1ShareCodec.Encode(manifest, [current]);
        Assert.NotEqual(oldUri.RevealUri(), currentUri.RevealUri());
        Assert.DoesNotContain(previous.RevealToken(), currentUri.RevealUri(), StringComparison.Ordinal);
        Assert.DoesNotContain(current.RevealToken(), oldUri.RevealUri(), StringComparison.Ordinal);

        using var oldDecoded = Ts1ShareCodec.Decode(oldUri);
        using var currentDecoded = Ts1ShareCodec.Decode(currentUri);
        Assert.Equal(previous.RevealToken(), oldDecoded.Credentials.Single().RevealToken());
        Assert.Equal(current.RevealToken(), currentDecoded.Credentials.Single().RevealToken());
        Assert.NotEqual(previous.RevealToken(), currentDecoded.Credentials.Single().RevealToken());

        using var credentialFree = Ts1ShareCodec.Encode(manifest);
        using var credentialFreeDecoded = Ts1ShareCodec.Decode(credentialFree);
        Assert.False(credentialFree.ContainsCredentials);
        Assert.Empty(credentialFreeDecoded.Credentials);
    }

    [Fact]
    public void Qr_wraps_share_uri_and_png_is_deterministic_round_trippable_and_does_not_print_the_payload()
    {
        var manifest = TestData.Manifest(TestData.Node(credentialId: "cred-main"));
        using var credential = TestData.Credential(seed: 6);
        using var uri = Ts1ShareCodec.Encode(manifest, [credential]);
        string revealed = uri.RevealUri();

        byte[] png = Ts1ShareQr.RenderPng(uri, pixelsPerModule: 3);
        Assert.Equal(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, png[..8]);
        Assert.Equal(png, Ts1ShareQr.RenderPng(uri, pixelsPerModule: 3));

        string terminal = Ts1ShareQr.RenderTerminal(uri);
        Assert.False(string.IsNullOrWhiteSpace(terminal));
        Assert.DoesNotContain(revealed, terminal, StringComparison.Ordinal);
        Assert.DoesNotContain(credential.RevealToken(), terminal, StringComparison.Ordinal);

        using var temp = new TempDirectory();
        string pngPath = Path.Combine(temp.Path, "share.png");
        Ts1ShareQr.SavePng(uri, pngPath, pixelsPerModule: 3);
        Assert.Equal(png, File.ReadAllBytes(pngPath));

        using var decoded = Ts1ShareCodec.Decode(uri);
        Assert.Equal(manifest.Nodes, decoded.Manifest.Nodes);
        Assert.Equal(credential.RevealToken(), decoded.Credentials.Single().RevealToken());
    }

    [Fact]
    public void Qr_rejects_oversized_payload_and_invalid_sizes_without_echoing_the_uri()
    {
        string oversizedPayload = Ts1Formats.ShareUriPrefix + new string('s', Ts1Limits.MaxShareUriBytes);
        using var oversized = new Ts1ShareUri(oversizedPayload, containsCredentials: true);
        Assert.True(Encoding.UTF8.GetByteCount(oversized.RevealUri()) > QrCodeRenderer.MaxPayloadBytes);
        ArgumentException error = Assert.Throws<ArgumentException>(() => Ts1ShareQr.RenderPng(oversized));
        Assert.DoesNotContain(oversized.RevealUri(), error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("ssssssssss", error.Message, StringComparison.Ordinal);

        var manifest = TestData.Manifest(TestData.Node());
        using var uri = Ts1ShareCodec.Encode(manifest);
        Assert.Throws<ArgumentOutOfRangeException>(() => Ts1ShareQr.RenderPng(uri, pixelsPerModule: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => Ts1ShareQr.RenderPng(uri, pixelsPerModule: QrCodeRenderer.MaxPixelsPerModule + 1));
        Assert.Throws<ArgumentNullException>(() => Ts1ShareQr.RenderPng(null!));
        Assert.Throws<ArgumentNullException>(() => Ts1ShareQr.RenderTerminal(null!));
    }

    [Fact]
    public void Grouper_is_stable_sorted_and_keeps_distinct_spellings_and_ungrouped_last()
    {
        Ts1Node[] nodes =
        [
            TestData.Node("node-z", displayName: "zeta", region: "eu-west"),
            TestData.Node("node-b", displayName: "Alpha", region: "APAC"),
            TestData.Node("node-a", displayName: "alpha", region: "apac"),
            TestData.Node("node-x", displayName: "Beta", region: "americas"),
            TestData.Node("node-u2", displayName: "beta", region: null),
            TestData.Node("node-c", displayName: "alpha", region: "eu-west"),
            TestData.Node("node-d", displayName: "Alpha", region: "eu-west")
        ];
        string[] originalOrder = nodes.Select(node => node.Id).ToArray();
        IReadOnlyList<Ts1NodeGroup> groups = Ts1NodeGrouper.Group(nodes);

        Assert.Equal(new string?[] { "americas", "APAC", "eu-west", null }, groups.Select(group => group.Region));
        Assert.Equal(new[] { "node-x" }, groups[0].Nodes.Select(node => node.Id));
        Assert.Equal(new[] { "node-b", "node-a" }, groups[1].Nodes.Select(node => node.Id));
        Assert.Equal(new[] { "node-d", "node-c", "node-z" }, groups[2].Nodes.Select(node => node.Id));
        Assert.Equal(new[] { "node-u2" }, groups[3].Nodes.Select(node => node.Id));
        Assert.Equal(originalOrder, nodes.Select(node => node.Id));

        IReadOnlyList<Ts1NodeGroup> reversed = Ts1NodeGrouper.Group(nodes.Reverse().ToArray());
        Assert.Equal(groups.Select(group => group.Region), reversed.Select(group => group.Region));
        Assert.Equal(
            groups.SelectMany(group => group.Nodes).Select(node => node.Id),
            reversed.SelectMany(group => group.Nodes).Select(node => node.Id));
    }

    [Fact]
    public void Grouper_retains_duplicates_empty_input_and_rejects_null_entries()
    {
        Ts1Node node = TestData.Node("node-dup");
        IReadOnlyList<Ts1NodeGroup> groups = Ts1NodeGrouper.Group([node, node]);
        Ts1NodeGroup group = Assert.Single(groups);
        Assert.Equal(2, group.Nodes.Count);
        Assert.Same(node, group.Nodes[0]);
        Assert.Same(node, group.Nodes[1]);

        Assert.Empty(Ts1NodeGrouper.Group(Array.Empty<Ts1Node>()));
        ArgumentException error = Assert.Throws<ArgumentException>(() => Ts1NodeGrouper.Group([node, null!]));
        Assert.Equal("nodes", error.ParamName);
        Assert.Throws<ArgumentNullException>(() => Ts1NodeGrouper.Group(null!));
    }
}
