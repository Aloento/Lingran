namespace TsubasaSharp.V1.Identity.Tests;

public sealed class CryptoAndIdentifierTests
{
    [Fact]
    public void P256_signatures_verify_and_reject_tampering()
    {
        using IdentityKeyPair key = IdentityKeyPair.Create();
        using IdentityKeyPair other = IdentityKeyPair.Create();
        byte[] data = "signed identity bytes"u8.ToArray();
        byte[] signature = key.Sign(data);

        Assert.Equal(IdentityKeyPair.SignatureLength, signature.Length);
        Assert.True(key.PublicKey.Verify(data, signature));
        Assert.True(key.PublicKey.Id == key.Id);
        Assert.False(other.PublicKey.Verify(data, signature));
        Assert.False(key.PublicKey.Verify(data, signature[..^1]));
        Assert.False(key.PublicKey.Verify("other bytes"u8, signature));

        byte[] tampered = (byte[])signature.Clone();
        tampered[0] ^= 0x01;
        Assert.False(key.PublicKey.Verify(data, tampered));
    }

    [Fact]
    public void Pkcs8_round_trip_keeps_identity_and_rejects_non_p256_keys()
    {
        using IdentityKeyPair original = IdentityKeyPair.Create();
        byte[] pkcs8 = original.ExportPkcs8();
        using IdentityKeyPair imported = IdentityKeyPair.ImportPkcs8(pkcs8);

        Assert.Equal(original.Id, imported.Id);
        Assert.Equal(original.PublicKey, imported.PublicKey);
        byte[] data = [1, 2, 3, 4];
        Assert.True(original.PublicKey.Verify(data, imported.Sign(data)));

        Assert.Throws<IdentityFormatException>(() => IdentityKeyPair.ImportPkcs8([]));
        Assert.Throws<IdentityFormatException>(() => IdentityKeyPair.ImportPkcs8(pkcs8.Concat(new byte[] { 0 }).ToArray()));

        using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        byte[] p384Pkcs8 = p384.ExportPkcs8PrivateKey();
        Assert.Throws<IdentityFormatException>(() => IdentityKeyPair.ImportPkcs8(p384Pkcs8));
    }

    [Fact]
    public void Disposed_key_refuses_signing_and_export_but_keeps_public_identity()
    {
        IdentityKeyPair key = IdentityKeyPair.Create();
        IdentityId id = key.Id;
        IdentityPublicKey publicKey = key.PublicKey;
        key.Dispose();

        Assert.Throws<ObjectDisposedException>(() => key.Sign([1]));
        Assert.Throws<ObjectDisposedException>(() => key.ExportPkcs8());
        Assert.Equal(id, key.Id);
        Assert.Equal(publicKey, key.PublicKey);
        key.Dispose();
    }

    [Fact]
    public void Public_keys_reject_default_and_malformed_points()
    {
        Assert.True(default(IdentityPublicKey).IsEmpty);
        Assert.Throws<ArgumentException>(() => IdentityPublicKey.FromPoint([]));
        Assert.Throws<ArgumentException>(() => IdentityPublicKey.FromPoint(new byte[IdentityPublicKey.EncodedLength]));
        byte[] badPrefix = new byte[IdentityPublicKey.EncodedLength];
        badPrefix[0] = 0x05;
        Assert.Throws<ArgumentException>(() => IdentityPublicKey.FromPoint(badPrefix));
    }

    [Fact]
    public void Identifiers_use_canonical_lowercase_hex_and_round_trip()
    {
        MembershipId membershipId = MembershipId.New();
        ShareResourceId resourceId = ShareResourceId.New();
        ShareRequestId requestId = ShareRequestId.New();
        IdentityId identityId;
        using (IdentityKeyPair key = IdentityKeyPair.Create())
        {
            identityId = key.Id;
        }

        Assert.True(MembershipId.TryParse(membershipId.Value, out MembershipId parsedMembership));
        Assert.Equal(membershipId, parsedMembership);
        Assert.True(ShareResourceId.TryParse(resourceId.Value, out ShareResourceId parsedResource));
        Assert.Equal(resourceId, parsedResource);
        Assert.True(ShareRequestId.TryParse(requestId.Value, out ShareRequestId parsedRequest));
        Assert.Equal(requestId, parsedRequest);
        Assert.True(IdentityId.TryParse(identityId.Value, out IdentityId parsedIdentity));
        Assert.Equal(identityId, parsedIdentity);
        Assert.Equal(64, identityId.Value.Length);

        Assert.False(MembershipId.TryParse(membershipId.Value.ToUpperInvariant(), out _));
        Assert.False(IdentityId.TryParse(identityId.Value[..^1], out _));
        Assert.False(ShareRequestId.TryParse(null, out _));
        Assert.True(default(MembershipId).IsEmpty);
        Assert.Throws<FormatException>(() => ShareResourceId.Parse("not-an-id"));
        Assert.Equal(identityId.Value, identityId.ToString());
    }
}
