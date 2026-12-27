using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.Mesh.Tests;

public class KeyAndSigningTests
{
    private static byte[] Hex(string hex) => Convert.FromHexString(hex);

    [Fact]
    public void Ed25519SeedToPublicKeyAndEmptyMessageSignature_MatchRfc8032Vector1()
    {
        using var owner = MeshOwnerKeyPair.FromSeed(Hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
        Assert.Equal(Hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), owner.PublicKey);
        Assert.Equal(
            Hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            owner.Sign(ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void X25519SharedSecret_MatchesRfc7748Vector()
    {
        using var node = MeshNodeIdentity.FromSeed(Hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"));
        byte[] shared = node.DeriveX25519SharedSecret(Hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"));
        Assert.Equal(Hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"), shared);
    }

    [Fact]
    public void NodeId_IsFirstEightBytesOfSha256OfEd25519PublicKey()
    {
        using var node = Fixtures.Node(0x42);
        byte[] expected = SHA256.HashData(node.Ed25519PublicKey)[..8];
        Assert.Equal(expected, node.NodeId.ToArray());
        Assert.Equal(NodeId.FromEd25519PublicKey(node.Ed25519PublicKey), node.NodeId);
        Assert.Equal(16, node.NodeId.ToString().Length);
        Assert.Equal("4242424242424242", NodeId.FromBytes(Hex("4242424242424242")).ToString());
    }

    [Fact]
    public void PairPsk_MatchesDocumentFormula_IsSymmetric_AndUsesLowerIdFirst()
    {
        using var owner = Fixtures.Owner(1);
        using var a = Fixtures.Node(2);
        using var b = Fixtures.Node(3);
        byte[] ownerPublic = owner.PublicKey;

        byte[] shared = a.DeriveX25519SharedSecret(b.X25519PublicKey);
        Assert.Equal(shared, b.DeriveX25519SharedSecret(a.X25519PublicKey));
        byte[] prk = HKDF.Extract(HashAlgorithmName.SHA256, shared, ownerPublic);
        NodeId lower = a.NodeId <= b.NodeId ? a.NodeId : b.NodeId;
        NodeId higher = a.NodeId <= b.NodeId ? b.NodeId : a.NodeId;
        byte[] info = new byte["tsubasa node pair 1|"u8.Length + 16];
        "tsubasa node pair 1|"u8.CopyTo(info);
        lower.WriteTo(info.AsSpan("tsubasa node pair 1|"u8.Length));
        higher.WriteTo(info.AsSpan("tsubasa node pair 1|"u8.Length + 8));
        byte[] expected = HKDF.Expand(HashAlgorithmName.SHA256, prk, 32, info);

        byte[] pskAB = a.DerivePairPsk(ownerPublic, b.NodeId, b.X25519PublicKey);
        byte[] pskBA = b.DerivePairPsk(ownerPublic, a.NodeId, a.X25519PublicKey);
        Assert.Equal(expected, pskAB);
        Assert.Equal(expected, pskBA);
        Assert.Equal(expected, MeshNodePairKeys.DeriveFromPrk(prk, lower, higher));
        Assert.Equal(expected, MeshNodePairKeys.DeriveFromPrk(prk, higher, lower));

        using var otherOwner = Fixtures.Owner(9);
        Assert.NotEqual(pskAB, a.DerivePairPsk(otherOwner.PublicKey, b.NodeId, b.X25519PublicKey));
    }

    [Fact]
    public void OwnerToken_RoundTrips_VerifiesKeyBinding_AndRedactsFromLogs()
    {
        using var owner = Fixtures.Owner(0x21);
        string seedHex = Convert.ToHexString(Fixtures.Seed(0x21)).ToLowerInvariant();
        string token = MeshOwnerToken.Encode(owner);
        Assert.StartsWith("tsubasa-owner:", token);
        using var parsed = MeshOwnerToken.Parse(token);
        Assert.Equal(owner.PublicKey, parsed.PublicKey);
        Assert.Equal(owner.Sign("hello"u8), parsed.Sign("hello"u8));
        Assert.DoesNotContain(seedHex, owner.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.True(MeshOwnerToken.TryParse(token, out var tryParsed));
        using var _ = tryParsed;

        string redacted = MeshLogRedaction.Token(token);
        Assert.Equal("tsubasa-owner:<redacted>", redacted);
        Assert.DoesNotContain(token["tsubasa-owner:".Length..], redacted, StringComparison.Ordinal);
        Assert.Equal("<redacted>", MeshLogRedaction.Token("opaque-secret-value"));
        Assert.Equal("tsubasa-join:<redacted>", MeshLogRedaction.Token("  tsubasa-join:abc  "));
        Assert.Equal("tsubasa-share:<redacted>", MeshLogRedaction.Token("tsubasa-share:def"));
        Assert.Equal("<empty>", MeshLogRedaction.Token(null));

        Assert.Throws<FormatException>(() => MeshOwnerToken.Parse("tsubasa-owner:not base64!"));
        Assert.Throws<FormatException>(() => MeshOwnerToken.Parse("tsubasa-owner:"));
        Assert.Throws<FormatException>(() => MeshOwnerToken.Parse("tsubasa-join:AAAA"));
        Assert.False(MeshOwnerToken.TryParse("nonsense", out var invalidOwner));
        Assert.Null(invalidOwner);
    }

    [Fact]
    public void NodeIdentity_SeedIsSharedByEd25519AndX25519_AndToStringHidesSeed()
    {
        using var node = Fixtures.Node(7);
        string seedHex = Convert.ToHexString(Fixtures.Seed(7)).ToLowerInvariant();
        Assert.DoesNotContain(seedHex, node.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Contains(node.NodeId.ToString(), node.ToString(), StringComparison.Ordinal);
        byte[] seed = Fixtures.Seed(7);
        using var again = MeshNodeIdentity.FromSeed(seed);
        Assert.Equal(node.Ed25519PublicKey, again.Ed25519PublicKey);
        Assert.Equal(node.X25519PublicKey, again.X25519PublicKey);
        Assert.Equal(node.Sign("message"u8), again.Sign("message"u8));
    }

    [Fact]
    public void CertificateSignatures_VerifyAndRejectTampering_WrongKeysAndWrongOwner()
    {
        using var owner = Fixtures.Owner(1);
        using var otherOwner = Fixtures.Owner(9);
        using var node = Fixtures.Node(3);
        using var signer = Fixtures.Node(4);
        byte[] ownerPublic = owner.PublicKey;

        var owned = Fixtures.OwnerCert(owner, node, rank: 2, serial: 7, rights: MeshRights.Relay | MeshRights.Open, name: "alpha");
        Assert.True(MeshCertificateCodec.VerifyOwnerSignature(owned, ownerPublic));
        Assert.False(MeshCertificateCodec.VerifyOwnerSignature(owned, otherOwner.PublicKey));
        Assert.False(MeshCertificateCodec.VerifyNodeSignature(owned, node.Ed25519PublicKey, ownerPublic));
        Assert.False(MeshCertificateCodec.VerifyOwnerSignature(owned with { Serial = 8 }, ownerPublic));
        Assert.False(MeshCertificateCodec.VerifyOwnerSignature(owned with { Rank = 3 }, ownerPublic));
        Assert.False(MeshCertificateCodec.VerifyOwnerSignature(owned with { Name = "alphb" }, ownerPublic));
        Assert.False(MeshCertificateCodec.VerifyOwnerSignature(owned with { Rights = MeshRights.All }, ownerPublic));
        var withExtensions = owned with { Extensions = [0xAA, 0xBB] };
        Assert.False(MeshCertificateCodec.VerifyOwnerSignature(withExtensions, ownerPublic));
        Assert.True(MeshCertificateCodec.VerifyOwnerSignature(MeshCertificateCodec.SignWithOwner(withExtensions, owner), ownerPublic));
        Assert.False(MeshCertificateCodec.VerifyOwnerSignature(owned with { Extensions = [0xAA] }, ownerPublic));

        var signed = Fixtures.NodeCert(signer, owner, node, rank: 3, serial: 8, rights: MeshRights.Open, name: "beta");
        Assert.True(MeshCertificateCodec.VerifyNodeSignature(signed, signer.Ed25519PublicKey, ownerPublic));
        Assert.False(MeshCertificateCodec.VerifyNodeSignature(signed, node.Ed25519PublicKey, ownerPublic));
        Assert.False(MeshCertificateCodec.VerifyNodeSignature(signed, signer.Ed25519PublicKey, otherOwner.PublicKey));
        Assert.False(MeshCertificateCodec.VerifyNodeSignature(signed with { Serial = 9 }, signer.Ed25519PublicKey, ownerPublic));
        Assert.False(MeshCertificateCodec.VerifyNodeSignature(signed with { By = node.NodeId }, signer.Ed25519PublicKey, ownerPublic));
        Assert.Throws<ArgumentException>(() => MeshCertificateCodec.SignWithNode(Fixtures.BlankCert(node, 1, 1, MeshRights.None), signer, ownerPublic));
        Assert.Throws<ArgumentException>(() => MeshCertificateCodec.SignWithOwner(Fixtures.BlankCert(node, 1, 1, MeshRights.None, by: node.NodeId), owner));
    }

    [Fact]
    public void RecordSignatures_VerifyAndRejectTampering_WrongSignerAndWrongOwner()
    {
        using var owner = Fixtures.Owner(1);
        using var otherOwner = Fixtures.Owner(9);
        using var node = Fixtures.Node(3);
        using var other = Fixtures.Node(4);
        var record = Fixtures.Record(node, owner, version: 5, endpoints: [new MeshRecordEndpoint(Fixtures.Addr(192, 0, 2, 1), 443, 0x01)], runs: [1, 2, 3, 4]);
        Assert.True(MeshRecordCodec.VerifySignature(record, node.Ed25519PublicKey, owner.PublicKey));
        Assert.False(MeshRecordCodec.VerifySignature(record, other.Ed25519PublicKey, owner.PublicKey));
        Assert.False(MeshRecordCodec.VerifySignature(record, node.Ed25519PublicKey, otherOwner.PublicKey));
        Assert.False(MeshRecordCodec.VerifySignature(record with { Version = 6 }, node.Ed25519PublicKey, owner.PublicKey));
        Assert.False(MeshRecordCodec.VerifySignature(record with { Runs = [1, 2, 3, 5] }, node.Ed25519PublicKey, owner.PublicKey));
        Assert.False(MeshRecordCodec.VerifySignature(record with { Endpoints = [] }, node.Ed25519PublicKey, owner.PublicKey));
        Assert.False(MeshRecordCodec.VerifySignature(record with { Signature = new byte[64] }, node.Ed25519PublicKey, owner.PublicKey));
        Assert.Throws<ArgumentException>(() => MeshRecordCodec.Sign(Fixtures.Record(node, owner) with { Node = other.NodeId }, node, owner.PublicKey));
    }
}
