using System.Security.Cryptography;

namespace TsubasaSharp.V1.Auth.Tests;

public sealed class TokenGenerationTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    [Fact]
    public async Task IssuedToken_HasCanonical256BitFormat_AndOnlyDigestReachesTheStore()
    {
        RecordingStore store = new(new InMemoryBearerTokenStore());
        ManualTimeProvider clock = new(Start);
        BearerTokenService service = new(store, clock);

        using IssuedBearerToken issued = await service.IssueAsync("laptop");
        string token = issued.RevealSecret();

        Assert.Equal(43, token.Length);
        Assert.Matches("^[A-Za-z0-9_-]{43}$", token);
        Assert.True(BearerTokenFormat.IsWellFormed(token));
        Assert.DoesNotContain("=", token, StringComparison.Ordinal);
        Assert.Equal(32, DecodeBase64Url(token).Length);

        Assert.NotEqual(Guid.Empty, issued.TokenId);
        Assert.NotEqual(Guid.Empty, issued.DeviceId);
        Assert.Equal("laptop", issued.Label);
        Assert.Equal(Start, issued.IssuedAt);
        Assert.Equal(Start.AddDays(30), issued.ExpiresAt);

        BearerTokenRecord persisted = Assert.Single(store.ObservedRecords);
        Assert.Equal(issued.TokenId, persisted.TokenId);
        Assert.Equal(issued.DeviceId, persisted.DeviceId);
        Assert.Equal("laptop", persisted.Label);
        Assert.Equal(issued.IssuedAt, persisted.IssuedAt);
        Assert.Equal(issued.ExpiresAt, persisted.ExpiresAt);
        Assert.Null(persisted.RevokedAt);
        Assert.Null(persisted.ReplacedByTokenId);
        Assert.Equal(SHA256.HashData(Encoding.UTF8.GetBytes(token)), persisted.Digest.ToArray());
        Assert.DoesNotContain(token, persisted.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(token, issued.ToString(), StringComparison.Ordinal);

        BearerTokenAuthenticationResult authenticated = await service.AuthenticateAsync(token);
        Assert.True(authenticated.Succeeded);
        Assert.Equal(BearerTokenFailureReason.None, authenticated.FailureReason);
        Assert.NotNull(authenticated.Identity);
        Assert.Equal(issued.TokenId, authenticated.Identity.TokenId);
        Assert.Equal(issued.DeviceId, authenticated.Identity.DeviceId);
        Assert.Equal("laptop", authenticated.Identity.Label);
    }

    [Fact]
    public async Task IssuedToken_RevealIsStable_AndDisposeInvalidatesIt()
    {
        BearerTokenService service = new(new InMemoryBearerTokenStore(), new ManualTimeProvider(Start));
        IssuedBearerToken issued = await service.IssueAsync("phone");
        string first = issued.RevealSecret();
        string second = issued.RevealSecret();
        Assert.Equal(first, second);
        Assert.Equal(43, first.Length);

        issued.Dispose();
        Assert.Throws<ObjectDisposedException>(() => issued.RevealSecret());
        issued.Dispose();
    }

    [Fact]
    public async Task GeneratedTokens_AreUnique_AndShowBasicBitVariation()
    {
        BearerTokenService service = new(new InMemoryBearerTokenStore(), new ManualTimeProvider(Start));
        const int count = 256;
        HashSet<string> tokens = new(StringComparer.Ordinal);
        List<byte[]> secrets = new(count);

        for (int index = 0; index < count; index++)
        {
            using IssuedBearerToken issued = await service.IssueAsync("device-" + index.ToString(System.Globalization.CultureInfo.InvariantCulture));
            string token = issued.RevealSecret();
            Assert.True(BearerTokenFormat.IsWellFormed(token));
            Assert.True(tokens.Add(token), "Token generation repeated a value.");
            secrets.Add(DecodeBase64Url(token));
        }

        Assert.Equal(count, tokens.Count);

        // Smoke test only: every bit position varies across independent samples. CSPRNG quality itself is
        // delegated to RandomNumberGenerator (the OS cryptographic provider), not asserted by statistics here.
        bool[] zeroSeen = new bool[256];
        bool[] oneSeen = new bool[256];
        bool[] byteSeen = new bool[256];
        foreach (byte[] secret in secrets)
        {
            for (int bit = 0; bit < 256; bit++)
            {
                if ((secret[bit / 8] & (1 << (bit % 8))) == 0)
                {
                    zeroSeen[bit] = true;
                }
                else
                {
                    oneSeen[bit] = true;
                }
            }

            foreach (byte value in secret)
            {
                byteSeen[value] = true;
            }
        }

        for (int bit = 0; bit < 256; bit++)
        {
            Assert.True(zeroSeen[bit] && oneSeen[bit], $"Bit position {bit} did not vary across generated tokens.");
        }

        Assert.All(byteSeen, static seen => Assert.True(seen, "A byte value was missing across generated secrets."));
    }

    [Fact]
    public async Task Format_AcceptsOnlyCanonical43CharacterEncodings()
    {
        const string canonicalLastCharacters = "AEIMQUYcgkosw048";
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        string prefix = new('A', 42);

        foreach (char suffix in alphabet)
        {
            bool expected = canonicalLastCharacters.Contains(suffix, StringComparison.Ordinal);
            Assert.Equal(expected, BearerTokenFormat.IsWellFormed(prefix + suffix));
        }

        BearerTokenService service = new(new InMemoryBearerTokenStore(), new ManualTimeProvider(Start));
        using IssuedBearerToken issued = await service.IssueAsync("format");
        string token = issued.RevealSecret();
        Assert.True(BearerTokenFormat.IsWellFormed(token));

        string[] invalid =
        [
            string.Empty,
            new string('A', 42),
            new string('A', 44),
            token + "A",
            token[..42],
            token[..42] + "=",
            token[..42] + "+",
            token[..42] + "/",
            token[..42] + ".",
            token[..20] + " " + token[21..],
            " " + token[..42],
            token[..42] + "é",
            token[..42] + "\t",
        ];

        Assert.All(invalid, static candidate => Assert.False(BearerTokenFormat.IsWellFormed(candidate)));
    }

    [Fact]
    public void Digest_EqualityChecksEveryBytePosition()
    {
        byte[] baseline = new byte[BearerTokenDigest.ByteLength];
        for (int index = 0; index < baseline.Length; index++)
        {
            baseline[index] = (byte)((index * 7) + 1);
        }

        BearerTokenDigest original = BearerTokenDigest.FromBytes(baseline);
        BearerTokenDigest same = BearerTokenDigest.FromBytes(baseline);
        Assert.True(original.FixedTimeEquals(same));
        Assert.True(original == same);
        Assert.True(original.Equals((object)same));
        Assert.Equal(original.GetHashCode(), same.GetHashCode());

        baseline[0] ^= 0xFF;
        Assert.True(original.FixedTimeEquals(same), "FromBytes must copy its input.");

        for (int index = 0; index < BearerTokenDigest.ByteLength; index++)
        {
            byte[] mutated = same.ToArray();
            mutated[index] ^= 0x80;
            BearerTokenDigest other = BearerTokenDigest.FromBytes(mutated);
            Assert.False(original.Equals(other), $"A mutation at byte {index} compared equal.");
            Assert.False(original.FixedTimeEquals(other), $"A mutation at byte {index} compared equal in constant time.");
            Assert.True(original != other);
        }
    }

    [Fact]
    public void Digest_RejectsWrongLengths_AndSerializesAsHex()
    {
        Assert.Throws<ArgumentException>(() => BearerTokenDigest.FromBytes(ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => BearerTokenDigest.FromBytes(new byte[31]));
        Assert.Throws<ArgumentException>(() => BearerTokenDigest.FromBytes(new byte[33]));
        Assert.True(default(BearerTokenDigest).IsEmpty);
        Assert.Equal(string.Empty, default(BearerTokenDigest).ToString());

        byte[] bytes = new byte[32];
        for (int index = 0; index < bytes.Length; index++)
        {
            bytes[index] = (byte)index;
        }

        BearerTokenDigest digest = BearerTokenDigest.FromBytes(bytes);
        string json = JsonSerializer.Serialize(digest);
        Assert.Equal($"\"{Convert.ToHexString(bytes)}\"", json);
        Assert.Equal(digest, JsonSerializer.Deserialize<BearerTokenDigest>(json));
        Assert.Equal(json, JsonSerializer.Serialize(JsonSerializer.Deserialize<BearerTokenDigest>(json.ToLowerInvariant())));

        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<BearerTokenDigest>("null"));
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<BearerTokenDigest>("123"));
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<BearerTokenDigest>("\"00\""));
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<BearerTokenDigest>($"\"{new string('z', 64)}\""));
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<BearerTokenDigest>($"\"{Convert.ToHexString(bytes)}00\""));
    }

    internal static byte[] DecodeBase64Url(string token)
    {
        string standard = token.Replace('-', '+').Replace('_', '/') + "=";
        return Convert.FromBase64String(standard);
    }
}
