using Xunit;

namespace TsubasaSharp.Acme.Tests;

public sealed class LogHygieneTests
{
    [Fact]
    public async Task SuccessfulFlow_LogsProgressButNoPrivateKeyMaterial()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);
        AcmeObtainResult result = await harness.ObtainAsync("example.com");
        Assert.True(result.Succeeded, result.Failure?.Message);
        TlsCertificateBundle bundle = Assert.IsType<TlsCertificateBundle>(result.Certificate);

        string logs = harness.Logger.AllText;
        byte[] accountPkcs8 = harness.AccountKey.ExportPkcs8();
        byte[] certificatePkcs8 = bundle.PrivateKey.ExportPkcs8PrivateKey();
        string accountBase64 = Convert.ToBase64String(accountPkcs8);
        string certificateBase64 = Convert.ToBase64String(certificatePkcs8);

        string[] forbidden =
        [
            "-----BEGIN " + "PRIVATE KEY-----",
            "-----BEGIN EC " + "PRIVATE KEY-----",
            accountBase64[..32],
            accountBase64[(accountBase64.Length / 2)..(accountBase64.Length / 2 + 32)],
            certificateBase64[..32],
            certificateBase64[(certificateBase64.Length / 2)..(certificateBase64.Length / 2 + 32)],
        ];
        foreach (string secret in forbidden)
        {
            Assert.False(logs.Contains(secret, StringComparison.Ordinal), "Private key material was found in ACME logs.");
        }

        Assert.NotEmpty(harness.Logger.Entries);
        Assert.True(harness.Logger.HasEvent("acme.certificate.validated"));
        Assert.True(harness.Logger.HasEvent("acme.certificate.installed"));

        string accountText = harness.AccountKey.ToString();
        string bundleText = bundle.ToString();
        Assert.False(accountText.Contains(accountBase64[..32], StringComparison.Ordinal), "Account key ToString leaked key material.");
        Assert.False(bundleText.Contains(certificateBase64[..32], StringComparison.Ordinal), "Certificate bundle ToString leaked key material.");
        Assert.Contains("privateKey=redacted", accountText, StringComparison.Ordinal);
        Assert.Contains("privateKey=redacted", bundleText, StringComparison.Ordinal);
        Assert.Contains(bundle.Sha256Fingerprint, bundleText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FailureMessages_DoNotContainPrivateKeyMaterial()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);
        harness.Server.FinalizeFailuresRemaining = 1;

        AcmeObtainResult result = await harness.ObtainAsync("example.com");

        Assert.False(result.Succeeded);
        string message = result.Failure!.Message;
        byte[] accountPkcs8 = harness.AccountKey.ExportPkcs8();
        string accountChunk = Convert.ToBase64String(accountPkcs8)[..32];
        Assert.False(message.Contains(accountChunk, StringComparison.Ordinal), "Failure message leaked account key material.");
        Assert.False(harness.Logger.AllText.Contains(accountChunk, StringComparison.Ordinal), "Logs leaked account key material on failure.");
        Assert.False(message.Contains("PRIVATE " + "KEY", StringComparison.Ordinal), "Failure message contained a private key marker.");
    }
}
