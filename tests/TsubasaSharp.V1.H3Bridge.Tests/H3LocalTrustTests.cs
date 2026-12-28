using System.Security.Cryptography;

namespace TsubasaSharp.V1.H3Bridge.Tests;

public sealed class H3LocalTrustTests
{
    private static readonly byte[] VectorKey = LocalTrustTestCrypto.Sequence(0, H3LocalTrust.KeySize);
    private static readonly byte[] VectorC1 = LocalTrustTestCrypto.Sequence(0x20, H3LocalTrust.ValueSize);
    private static readonly byte[] VectorS1 = LocalTrustTestCrypto.Sequence(0x40, H3LocalTrust.ValueSize);
    private static readonly byte[] VectorC2 = LocalTrustTestCrypto.Sequence(0x60, H3LocalTrust.ValueSize);
    private const string VectorPath = "/introspect";
    private const string VectorAuthorization = "Bearer synthetic-vector";

    private static byte[] VectorBody => Encoding.UTF8.GetBytes("{\"active\":true}");

    private static byte[] Proof(byte[] key, H3LocalTrust trust, string connection, string path, byte[] clientNonce, byte[] serverNonce, byte[] authNonce, string authorization)
        => LocalTrustTestCrypto.IntrospectAuthenticateRequest(key, path, clientNonce, serverNonce, authNonce, authorization);

    private static string NonCanonicalTail(string text)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        int index = alphabet.IndexOf(text[^1]);
        return text[..^1] + alphabet[index + 1];
    }

    [Fact]
    public void WireProofs_MatchIndependentGoVectors()
    {
        var trust = new H3LocalTrust(VectorKey);
        byte[] challengeRequest = Convert.FromHexString("d478d6f723928fa7dac37a31415c5ae098654445c32e82bbd86baceb4b973838");
        byte[] reply = Convert.FromHexString("fffe4755d91e87402e3d5441657e93c0f3dd9cd5f22ce4db2fe12f978009419f");
        byte[] authenticate = Convert.FromHexString("68dbeef4ff545bfa893c22fa217912017a6f87c583b4b9693d7bec62edaade70");
        byte[] response = Convert.FromHexString("a9539e25495219f98cbd0cc31d715677f247bce49b6549b4010a4acb41a4669d");
        byte[] fabricHello = Convert.FromHexString("da0bcf12bf1a7ee9c311041a127b6eaeea93619ae76de4a27622ab6cc6c5e80f");
        byte[] fabricChallenge = Convert.FromHexString("77004380043a0dfafdd72d7b958f317219ccb47678a19134561db9930ea031d2");

        Assert.Equal(challengeRequest, LocalTrustTestCrypto.IntrospectChallengeRequest(VectorKey, VectorPath, VectorC1));
        Assert.Equal(reply, LocalTrustTestCrypto.IntrospectChallengeReply(VectorKey, VectorPath, VectorC1, VectorS1));
        Assert.Equal(authenticate, LocalTrustTestCrypto.IntrospectAuthenticateRequest(VectorKey, VectorPath, VectorC1, VectorS1, VectorC2, VectorAuthorization));
        Assert.Equal(response, LocalTrustTestCrypto.IntrospectResponse(VectorKey, VectorPath, VectorC1, VectorS1, VectorC2, VectorBody));
        Assert.Equal(fabricHello, LocalTrustTestCrypto.FabricHello(VectorKey, VectorC1));
        Assert.Equal(fabricChallenge, LocalTrustTestCrypto.FabricChallenge(VectorKey, VectorC1, VectorS1));

        Assert.True(trust.VerifyIntrospectChallengeRequest(VectorPath, VectorC1, challengeRequest));
        Assert.False(trust.VerifyIntrospectChallengeRequest(VectorPath, VectorC1, Tamper(challengeRequest)));
        Assert.False(trust.VerifyIntrospectChallengeRequest("/other", VectorC1, challengeRequest));
        Assert.Equal(response, trust.IntrospectResponseProof(VectorPath, VectorC1, VectorS1, VectorC2, VectorBody));
        Assert.True(trust.VerifyFabricHello(LocalTrustTestCrypto.Payload(VectorC1, fabricHello), out byte[] clientNonce));
        Assert.Equal(VectorC1, clientNonce);
        Assert.False(trust.VerifyFabricHello(LocalTrustTestCrypto.Payload(VectorC1, Tamper(fabricHello)), out byte[] rejectedNonce));
        Assert.Empty(rejectedNonce);
        Assert.False(trust.VerifyFabricHello(LocalTrustTestCrypto.Payload(VectorC2, fabricHello), out _));
        Assert.False(trust.VerifyFabricHello(VectorC1, out _));

        (byte[] serverNonce, byte[] challengeProof) = trust.BeginIntrospectChallenge("synthetic-connection", VectorPath, VectorC1);
        Assert.Equal(H3LocalTrust.ValueSize, serverNonce.Length);
        Assert.Equal(LocalTrustTestCrypto.IntrospectChallengeReply(VectorKey, VectorPath, VectorC1, serverNonce), challengeProof);
        byte[] expectedAuth = LocalTrustTestCrypto.IntrospectAuthenticateRequest(VectorKey, VectorPath, VectorC1, serverNonce, VectorC2, VectorAuthorization);
        Assert.True(trust.VerifyIntrospectAuthenticate("synthetic-connection", VectorPath, serverNonce, VectorC2, VectorAuthorization, expectedAuth, out byte[] verifiedClientNonce));
        Assert.Equal(VectorC1, verifiedClientNonce);
        Assert.False(trust.VerifyIntrospectAuthenticate("synthetic-connection", VectorPath, serverNonce, VectorC2, VectorAuthorization, expectedAuth, out _));

        byte[] challengePayload = trust.CreateFabricChallenge(VectorC1, out byte[] generatedNonce);
        Assert.Equal(H3LocalTrust.ValueSize, generatedNonce.Length);
        Assert.Equal(generatedNonce, challengePayload[..H3LocalTrust.ValueSize]);
        Assert.Equal(LocalTrustTestCrypto.FabricChallenge(VectorKey, VectorC1, generatedNonce), challengePayload[H3LocalTrust.ValueSize..]);
    }

    private static byte[] Tamper(byte[] value)
    {
        byte[] copy = value.ToArray();
        copy[0] ^= 0x01;
        return copy;
    }

    [Fact]
    public void KeyHandling_IsStrictNonZeroAndCanonical()
    {
        for (int i = 0; i < 4; i++)
        {
            byte[] key = H3LocalTrust.GenerateKey();
            Assert.Equal(H3LocalTrust.KeySize, key.Length);
            Assert.Contains(key, value => value != 0);
            string text = H3LocalTrust.EncodeBase64Url(key);
            Assert.Equal(43, text.Length);
            Assert.DoesNotContain('=', text);
            Assert.True(H3LocalTrust.TryDecodeBase64Url32(text, out byte[] decoded));
            Assert.Equal(key, decoded);
            var trust = H3LocalTrust.FromBase64Url(text);
            Assert.True(trust.VerifyIntrospectChallengeRequest(VectorPath, VectorC1, LocalTrustTestCrypto.IntrospectChallengeRequest(key, VectorPath, VectorC1)));
        }

        byte[] valid = H3LocalTrust.GenerateKey();
        string canonical = H3LocalTrust.EncodeBase64Url(valid);
        string?[] invalid = [
            null,
            string.Empty,
            canonical[..42],
            canonical + "A",
            canonical + "=",
            canonical + "==",
            "+" + canonical[1..],
            canonical[..42] + "/",
            NonCanonicalTail(canonical),
            " " + canonical[1..],
        ];
        foreach (string? text in invalid)
        {
            Assert.False(H3LocalTrust.TryDecodeBase64Url32(text, out byte[] value));
            Assert.Empty(value);
        }

        string zeroKey = H3LocalTrust.EncodeBase64Url(new byte[H3LocalTrust.KeySize]);
        Assert.True(H3LocalTrust.TryDecodeBase64Url32(zeroKey, out byte[] zeroBytes));
        Assert.Equal(new byte[H3LocalTrust.KeySize], zeroBytes);
        Assert.Throws<ArgumentException>(() => H3LocalTrust.FromBase64Url(zeroKey));

        Assert.Throws<FormatException>(() => H3LocalTrust.FromBase64Url(canonical + "="));
        Assert.Throws<FormatException>(() => H3LocalTrust.FromBase64Url(canonical[..42]));
        Assert.Throws<ArgumentException>(() => new H3LocalTrust(new byte[H3LocalTrust.KeySize]));
        Assert.Throws<ArgumentException>(() => new H3LocalTrust(valid.AsSpan(0, H3LocalTrust.KeySize - 1)));
        Assert.Throws<ArgumentException>(() => new H3LocalTrust([.. valid, 1]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new H3LocalTrust(valid, capabilityLifetime: TimeSpan.FromSeconds(1).Add(TimeSpan.FromTicks(-1))));
        Assert.Throws<ArgumentOutOfRangeException>(() => new H3LocalTrust(valid, capabilityLifetime: TimeSpan.FromMinutes(5).Add(TimeSpan.FromTicks(1))));
    }

    [Fact]
    public void Challenges_AreConnectionBoundSingleUseAndExpire()
    {
        var time = new ManualTimeProvider(new DateTimeOffset(2026, 3, 4, 5, 6, 7, TimeSpan.Zero));
        byte[] key = H3LocalTrust.GenerateKey();
        var trust = new H3LocalTrust(key, time);
        // privacy-scan: allow-next-line secret.auth reason="synthetic Authorization fixture used to verify signed local proof binding; not a credential"
        const string authorization = "Bearer synthetic-challenge";
        byte[] c2 = LocalTrustHttpPeer.NewNonce();

        var (s1, _) = trust.BeginIntrospectChallenge("connection-a", VectorPath, VectorC1);
        byte[] proof = LocalTrustTestCrypto.IntrospectAuthenticateRequest(key, VectorPath, VectorC1, s1, c2, authorization);
        Assert.False(trust.VerifyIntrospectAuthenticate("connection-b", VectorPath, s1, c2, authorization, proof, out _));
        Assert.True(trust.VerifyIntrospectAuthenticate("connection-a", VectorPath, s1, c2, authorization, proof, out byte[] verifiedClientNonce));
        Assert.Equal(VectorC1, verifiedClientNonce);
        Assert.False(trust.VerifyIntrospectAuthenticate("connection-a", VectorPath, s1, c2, authorization, proof, out _));

        var (s2, _) = trust.BeginIntrospectChallenge("connection-c", VectorPath, VectorC1);
        byte[] wrong = LocalTrustTestCrypto.IntrospectAuthenticateRequest(key, VectorPath, VectorC1, s2, c2, authorization);
        wrong[^1] ^= 0x01;
        Assert.False(trust.VerifyIntrospectAuthenticate("connection-c", VectorPath, s2, c2, authorization, wrong, out _));
        byte[] correct = LocalTrustTestCrypto.IntrospectAuthenticateRequest(key, VectorPath, VectorC1, s2, c2, authorization);
        Assert.False(trust.VerifyIntrospectAuthenticate("connection-c", VectorPath, s2, c2, authorization, correct, out _));

        var (s3, _) = trust.BeginIntrospectChallenge("connection-d", VectorPath, VectorC1);
        byte[] expiring = LocalTrustTestCrypto.IntrospectAuthenticateRequest(key, VectorPath, VectorC1, s3, c2, authorization);
        time.Advance(TimeSpan.FromSeconds(5));
        Assert.False(trust.VerifyIntrospectAuthenticate("connection-d", VectorPath, s3, c2, authorization, expiring, out _));

        (byte[] firstReplacedNonce, _) = trust.BeginIntrospectChallenge("connection-e", VectorPath, VectorC1);
        (byte[] replacementNonce, _) = trust.BeginIntrospectChallenge("connection-e", VectorPath, VectorC1);
        byte[] replacementProof = LocalTrustTestCrypto.IntrospectAuthenticateRequest(key, VectorPath, VectorC1, replacementNonce, c2, authorization);
        Assert.True(trust.VerifyIntrospectAuthenticate("connection-e", VectorPath, replacementNonce, c2, authorization, replacementProof, out _));
        byte[] replacedProof = LocalTrustTestCrypto.IntrospectAuthenticateRequest(key, VectorPath, VectorC1, firstReplacedNonce, c2, authorization);
        Assert.False(trust.VerifyIntrospectAuthenticate("connection-e", VectorPath, firstReplacedNonce, c2, authorization, replacedProof, out _));

        var (s4, _) = trust.BeginIntrospectChallenge("connection-f", VectorPath, VectorC1);
        byte[] proof4 = LocalTrustTestCrypto.IntrospectAuthenticateRequest(key, VectorPath, VectorC1, s4, c2, authorization);
        byte[] wrongServerNonce = (byte[])s4.Clone();
        wrongServerNonce[0] ^= 0x01;
        Assert.False(trust.VerifyIntrospectAuthenticate("connection-f", VectorPath, wrongServerNonce, c2, authorization, proof4, out _));
    }

    [Fact]
    public void Capabilities_AreSingleUseBoundAndExpire()
    {
        var time = new ManualTimeProvider(new DateTimeOffset(2026, 3, 4, 5, 6, 7, TimeSpan.Zero));
        byte[] key = H3LocalTrust.GenerateKey();
        var trust = new H3LocalTrust(key, time, TimeSpan.FromSeconds(5));
        const string subject = "example-subject";
        const string tokenId = "example-token-record";

        Assert.True(trust.TryIssueCapability(subject, tokenId, out string first));
        Assert.True(H3LocalTrust.TryDecodeBase64Url32(first, out byte[] firstRaw));
        Assert.True(trust.TryRedeemCapability(firstRaw, subject, tokenId));
        Assert.False(trust.TryRedeemCapability(firstRaw, subject, tokenId));

        Assert.True(trust.TryIssueCapability(subject, tokenId, out string second));
        Assert.True(H3LocalTrust.TryDecodeBase64Url32(second, out byte[] secondRaw));
        Assert.False(trust.TryRedeemCapability(secondRaw, "other-subject", tokenId));
        Assert.False(trust.TryRedeemCapability(secondRaw, subject, tokenId));

        Assert.True(trust.TryIssueCapability(subject, tokenId, out string third));
        Assert.True(H3LocalTrust.TryDecodeBase64Url32(third, out byte[] thirdRaw));
        byte[] tampered = Tamper(thirdRaw);
        Assert.False(trust.TryRedeemCapability(tampered, subject, tokenId));
        Assert.True(trust.TryRedeemCapability(thirdRaw, subject, tokenId));
        Assert.False(trust.TryRedeemCapability(thirdRaw[..^1], subject, tokenId));
        Assert.False(trust.TryRedeemCapability([], subject, tokenId));

        Assert.True(trust.TryIssueCapability(subject, tokenId, out string expiring));
        Assert.True(H3LocalTrust.TryDecodeBase64Url32(expiring, out byte[] expiringRaw));
        time.Advance(TimeSpan.FromSeconds(5));
        Assert.False(trust.TryRedeemCapability(expiringRaw, subject, tokenId));

        Assert.True(trust.TryIssueCapability(subject, tokenId, out string firstUnique));
        Assert.True(trust.TryIssueCapability(subject, tokenId, out string secondUnique));
        Assert.NotEqual(firstUnique, secondUnique);
    }

    [Fact]
    public void IssuedCapabilityCapacity_IsBoundedAndExpiryReclaimsSlots()
    {
        var time = new ManualTimeProvider(new DateTimeOffset(2026, 3, 4, 5, 6, 7, TimeSpan.Zero));
        var trust = new H3LocalTrust(H3LocalTrust.GenerateKey(), time, TimeSpan.FromSeconds(1));
        for (int i = 0; i < 1024; i++)
        {
            Assert.True(trust.TryIssueCapability("example-subject", "example-token-record", out string capability));
            Assert.Equal(43, capability.Length);
        }

        Assert.False(trust.TryIssueCapability("example-subject", "example-token-record", out string refused));
        Assert.Empty(refused);
        time.Advance(TimeSpan.FromSeconds(1));
        Assert.True(trust.TryIssueCapability("example-subject", "example-token-record", out string reclaimed));
        Assert.Equal(43, reclaimed.Length);
    }
}
