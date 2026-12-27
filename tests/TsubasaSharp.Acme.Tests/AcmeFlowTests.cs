using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace TsubasaSharp.Acme.Tests;

public sealed class AcmeFlowTests
{
    [Fact]
    public async Task Http01Order_AuthorizesFinalizesDownloadsAndInstalls()
    {
        using AcmeHarness harness = new(options =>
        {
            options.AllowedTypes = [AcmeChallengeType.Http01];
        });
        harness.Server.PendingValidationPolls = 2;
        harness.Server.OrderProcessingPolls = 2;

        AcmeObtainResult result = await harness.ObtainAsync("Example.COM.", "www.example.com");

        Assert.True(result.Succeeded, result.Failure is null ? "obtain failed" : $"{result.Failure.Stage}/{result.Failure.Code}: {result.Failure.Message}");
        TlsCertificateBundle bundle = Assert.IsType<TlsCertificateBundle>(result.Certificate);
        Assert.Same(bundle, harness.Holder.Current);
        Assert.Equal(["example.com", "www.example.com"], bundle.Domains);
        Assert.Equal(["example.com", "www.example.com"], CertificateTestHelpers.GetSanDnsNames(bundle.LeafCertificate).OrderBy(static name => name, StringComparer.Ordinal));
        Assert.True(bundle.NotAfter > harness.Clock.Now);
        Assert.Equal(1, harness.Server.AccountCreations);
        Assert.Equal(1, harness.Server.NewOrderRequests);
        Assert.Equal(2, harness.Server.ChallengeTriggerRequests);
        Assert.Equal(2, harness.Http01Solver.ProvisionCalls);
        Assert.Equal(2, harness.Http01Solver.CleanupCalls);
        Assert.Equal(1, harness.Server.FinalizeRequests);
        Assert.Equal(1, harness.Server.CertificateDownloads);
        Assert.Equal(1, harness.Holder.Generation);
        Assert.True(harness.Logger.HasEvent("acme.certificate.installed"));
        Assert.True(harness.Logger.HasEvent("acme.challenge.validated"));

        TimeSpan[] expectedDelays =
        [
            TimeSpan.FromSeconds(1),
            TimeSpan.FromSeconds(1),
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(2),
        ];
        Assert.Equal(expectedDelays, harness.Waiter.Delays);

        // A second order reuses the cached account URL; installing a new leaf replaces the old bundle.
        AcmeObtainResult second = await harness.ObtainAsync("example.com", "www.example.com");
        Assert.True(second.Succeeded, second.Failure?.Message);
        Assert.Equal(2, harness.Holder.Generation);
        Assert.NotSame(bundle, second.Certificate);
        Assert.Same(second.Certificate, harness.Holder.Current);
        Assert.Equal(1, harness.Server.AccountCreations);
    }

    [Fact]
    public async Task AccountCreation_WithSameKey_ReturnsExistingAccount()
    {
        using AcmeHarness harness = new();
        AcmeAccount first = await harness.Client.CreateAccountAsync(new AcmeAccountRegistration { ContactEmail = "admin@example.com", TermsOfServiceAgreed = true });
        AcmeAccount second = await harness.Client.CreateAccountAsync(new AcmeAccountRegistration { ContactEmail = "admin@example.com", TermsOfServiceAgreed = true });

        Assert.Equal(first.AccountUrl, second.AccountUrl);
        Assert.Equal("valid", first.Status);
        Assert.Contains("mailto:admin@example.com", first.Contact);
        Assert.Equal(1, harness.Server.AccountCreations);
        Assert.Equal(1, harness.Server.ExistingAccountReturns);
        Assert.Equal(first.AccountUrl, harness.Client.AccountUrl);
    }

    [Fact]
    public async Task AccountCreation_RequiresExplicitTermsAgreement()
    {
        using AcmeHarness harness = new(options => options.TermsAgreed = false);
        await Assert.ThrowsAsync<ArgumentException>(() => harness.Manager.EnsureAccountAsync());
        Assert.Equal(0, harness.Server.AccountCreations);
    }

    [Fact]
    public async Task TlsAlpn01Flow_ValidatesCriticalAcmeIdentifierExtension()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.TlsAlpn01]);

        AcmeObtainResult result = await harness.ObtainAsync("example.com");

        Assert.True(result.Succeeded, result.Failure?.Message);
        Assert.Equal(1, harness.TlsAlpn01Solver.ProvisionCalls);
        Assert.Equal(1, harness.TlsAlpn01Solver.CleanupCalls);
        Assert.Equal(1, harness.Server.ChallengeTriggerRequests);
        Assert.NotNull(harness.Holder.Current);
        Assert.Null(harness.Stores.GetTlsAlpn("example.com"));
    }
}
