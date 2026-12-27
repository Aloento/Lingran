using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Xunit;

namespace TsubasaSharp.Acme.Tests;

public sealed class AcmeChallengeTests
{
    [Fact]
    public void AccountKey_ThumbprintMatchesIndependentRfc7638Computation()
    {
        using AcmeAccountKey key = AcmeAccountKey.Generate();
        using JsonDocument jwk = JsonDocument.Parse(key.CanonicalJwkJson);
        string x = jwk.RootElement.GetProperty("x").GetString()!;
        string y = jwk.RootElement.GetProperty("y").GetString()!;
        Assert.Equal(4, jwk.RootElement.EnumerateObject().Count());
        Assert.False(jwk.RootElement.TryGetProperty("d", out _));

        string canonical = "{" + "\"crv\":\"P-256\"," + "\"kty\":\"EC\"," + "\"x\":\"" + x + "\"," + "\"y\":\"" + y + "\"}";
        string expected = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Assert.Equal(expected, key.Thumbprint);
        Assert.Equal(43, key.Thumbprint.Length);
    }

    [Fact]
    public void AccountKey_Pkcs8RoundTrip_PreservesIdentityAndSignature()
    {
        using AcmeAccountKey original = AcmeAccountKey.Generate();
        byte[] pkcs8 = original.ExportPkcs8();
        using AcmeAccountKey restored = AcmeAccountKey.ImportPkcs8(pkcs8);

        Assert.Equal(original.Thumbprint, restored.Thumbprint);
        Assert.Equal(original.CanonicalJwkJson, restored.CanonicalJwkJson);
        byte[] data = Encoding.ASCII.GetBytes("synthetic JWS signing input");
        byte[] signature = original.SignEs256(data);
        Assert.Equal(64, signature.Length);
        Assert.True(restored.VerifyEs256(data, signature));
        Assert.False(restored.VerifyEs256(Encoding.ASCII.GetBytes("different input"), signature));

        string pkcs8Chunk = Convert.ToBase64String(pkcs8)[..24];
        Assert.DoesNotContain(pkcs8Chunk, original.ToString(), StringComparison.Ordinal);
        Assert.Contains("privateKey=redacted", original.ToString(), StringComparison.Ordinal);

        // An invalid payload must not silently produce a key.
        Assert.ThrowsAny<CryptographicException>(() => AcmeAccountKey.ImportPkcs8([1, 2, 3, 4]));
    }

    [Fact]
    public void KeyAuthorization_DnsTxtAndHttp01_FollowRfc8555()
    {
        using AcmeAccountKey key = AcmeAccountKey.Generate();
        string token = "synthetic-token_ABC123";
        string keyAuthorization = AcmeKeyAuthorization.Create(key, token);
        Assert.Equal(token + "." + key.Thumbprint, keyAuthorization);

        string expectedTxt = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(keyAuthorization))).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Dns01ChallengeRecord dns = Dns01ChallengeRecord.Create("*.Example.com.", keyAuthorization);
        Assert.Equal("_acme-challenge.example.com", dns.RecordName);
        Assert.Equal(expectedTxt, dns.RecordValue);

        Http01ChallengeResponse http = Http01ChallengeResponse.Create(token, keyAuthorization);
        Assert.Equal("/.well-known/acme-challenge/" + token, http.Path);
        Assert.Equal(keyAuthorization, http.Body);
        Assert.StartsWith("text/plain", http.ContentType, StringComparison.Ordinal);

        Assert.Throws<ArgumentException>(() => AcmeKeyAuthorization.Create(key, "not/a/token"));
        Assert.Throws<ArgumentException>(() => Http01ChallengeResponse.Create("bad token", keyAuthorization));
    }

    [Fact]
    public void TlsAlpn01_ValidationCertificate_HasCriticalExtensionAndDigest()
    {
        using AcmeAccountKey key = AcmeAccountKey.Generate();
        string keyAuthorization = AcmeKeyAuthorization.Create(key, "synthetic-token-tls");
        using X509Certificate2 certificate = AcmeTlsAlpn01.CreateValidationCertificate("example.com", keyAuthorization);

        Assert.Equal(["example.com"], CertificateTestHelpers.GetSanDnsNames(certificate));
        X509Extension? extension = certificate.Extensions[AcmeTlsAlpn01.ValidationExtensionOid];
        Assert.NotNull(extension);
        Assert.True(extension!.Critical);
        byte[] digest = SHA256.HashData(Encoding.ASCII.GetBytes(keyAuthorization));
        byte[] expected = new byte[2 + digest.Length];
        expected[0] = 0x04;
        expected[1] = 0x20;
        digest.CopyTo(expected, 2);
        Assert.Equal(expected, extension.RawData);
        Assert.Equal("acme-tls/1", AcmeTlsAlpn01.AlpnProtocol);
        Assert.Equal("1.3.6.1.5.5.7.1.31", AcmeTlsAlpn01.ValidationExtensionOid);

        Assert.Throws<ArgumentException>(() => AcmeTlsAlpn01.CreateValidationCertificate("*.example.com", keyAuthorization));
    }

    [Fact]
    public void DnsNames_NormalizePunycodeWildcardAndRejectInvalidInput()
    {
        Assert.Equal("example.com", AcmeDnsNames.Normalize(" EXAMPLE.COM. "));
        Assert.Equal("*.example.com", AcmeDnsNames.Normalize(" *.Example.Com. "));
        Assert.Equal("xn--bcher-kva.example", AcmeDnsNames.Normalize("BÜCHER.example"));
        Assert.Equal("example.com", AcmeDnsNames.BaseDomain("*.example.com"));
        Assert.True(AcmeDnsNames.IsWildcard("*.example.com"));
        Assert.False(AcmeDnsNames.IsWildcard("example.com"));

        Assert.Equal(["example.com", "www.example.com"], AcmeDnsNames.NormalizeDistinct(["Example.com", "example.com.", "www.example.com"]));

        Assert.Throws<ArgumentException>(() => AcmeDnsNames.Normalize(""));
        Assert.Throws<ArgumentException>(() => AcmeDnsNames.Normalize("localhost"));
        Assert.Throws<ArgumentException>(() => AcmeDnsNames.Normalize("-bad.example.com"));
        Assert.Throws<ArgumentException>(() => AcmeDnsNames.Normalize("a.*.example.com"));
        Assert.Throws<ArgumentException>(() => AcmeDnsNames.Normalize("https://example.com"));
        Assert.Throws<ArgumentException>(() => AcmeDnsNames.Normalize("a..example.com"));
    }

    [Fact]
    public async Task WildcardIdentifier_WithoutDns01_IsRejectedBeforeContactingCa()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);

        AcmeObtainResult result = await harness.ObtainAsync("*.example.com");

        Assert.False(result.Succeeded);
        Assert.NotNull(result.Failure);
        Assert.Equal(AcmeOperationStage.Planning, result.Failure!.Stage);
        Assert.Equal("wildcard_requires_dns01", result.Failure.Code);
        Assert.False(result.Failure.Retryable);
        Assert.Equal(0, harness.Server.RequestsTotal);
        Assert.Null(harness.Holder.Current);
    }
}
