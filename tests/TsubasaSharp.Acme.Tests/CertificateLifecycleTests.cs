using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace TsubasaSharp.Acme.Tests;

internal sealed class DelegateInstaller : ITlsCertificateInstaller
{
    private readonly Func<TlsCertificateBundle, ValueTask<CertificateInstallResult>> _install;

    public DelegateInstaller(Func<TlsCertificateBundle, ValueTask<CertificateInstallResult>> install)
    {
        _install = install;
    }

    public int Calls { get; private set; }

    public ValueTask<CertificateInstallResult> InstallAsync(TlsCertificateBundle certificate, CancellationToken cancellationToken = default)
    {
        Calls++;
        return _install(certificate);
    }
}

public sealed class CertificateLifecycleTests
{
    private static readonly AcmeAccountRegistration Registration = new()
    {
        ContactEmail = "admin@example.com",
        TermsOfServiceAgreed = true,
    };

    [Fact]
    public async Task UntrustedSyntheticTestRoot_IsRejectedUnlessExplicitlyPinned()
    {
        using AcmeHarness harness = new(options =>
        {
            options.AllowedTypes = [AcmeChallengeType.Http01];
            options.PinTestRoot = false; // rely on the OS trust store, which must not trust the synthetic test root
        });

        AcmeObtainResult result = await harness.ObtainAsync("example.com");

        Assert.False(result.Succeeded);
        AcmeFailure failure = Assert.IsType<AcmeFailure>(result.Failure);
        Assert.Equal(AcmeOperationStage.Validation, failure.Stage);
        Assert.Equal("certificate_invalid", failure.Code);
        Assert.Contains("Certificate chain verification failed", failure.Message, StringComparison.Ordinal);
        Assert.Null(harness.Holder.Current);
        Assert.Equal(0, harness.Holder.Generation);
        Assert.Equal(1, harness.Server.CertificateDownloads);
    }

    [Fact]
    public async Task InstallerRejectionOrException_KeepsPreviousCertificateActive()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);
        TlsCertificateBundle original = await harness.IssueInitialAsync("example.com");
        X509Certificate2Collection roots = harness.Server.CreateTrustRoots();

        DelegateInstaller rejecting = new(_ => ValueTask.FromResult(CertificateInstallResult.Rejected("synthetic installer rejection")));
        AcmeCertificateManager rejectingManager = new(harness.Client, Registration, harness.Solvers, rejecting, roots, harness.Logger, harness.Clock);
        AcmeObtainResult rejected = await rejectingManager.ObtainAsync(["example.com"], [AcmeChallengeType.Http01]);

        Assert.False(rejected.Succeeded);
        Assert.Equal(AcmeOperationStage.Install, rejected.Failure!.Stage);
        Assert.Equal("install_rejected", rejected.Failure.Code);
        Assert.Contains("synthetic installer rejection", rejected.Failure.Message, StringComparison.Ordinal);
        Assert.Equal(1, rejecting.Calls);
        Assert.Same(original, harness.Holder.Current);
        Assert.Equal(1, harness.Holder.Generation);
        Assert.Equal(2, harness.Server.CertificateDownloads);

        DelegateInstaller throwing = new(_ => throw new InvalidOperationException("synthetic installer exception"));
        AcmeCertificateManager throwingManager = new(harness.Client, Registration, harness.Solvers, throwing, roots, harness.Logger, harness.Clock);
        AcmeObtainResult thrown = await throwingManager.ObtainAsync(["example.com"], [AcmeChallengeType.Http01]);

        Assert.False(thrown.Succeeded);
        Assert.Equal(AcmeOperationStage.Install, thrown.Failure!.Stage);
        Assert.Equal("install_error", thrown.Failure.Code);
        Assert.Contains("synthetic installer exception", thrown.Failure.Message, StringComparison.Ordinal);
        Assert.Equal(1, throwing.Calls);
        Assert.Same(original, harness.Holder.Current);
        Assert.Equal(1, harness.Holder.Generation);
    }

    [Fact]
    public async Task Holder_SwapsOneReferenceAtomically_IgnoresObserverFailures_AndRejectsDuplicateInstance()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);
        TlsCertificateBundle original = await harness.IssueInitialAsync("example.com");
        int observerCalls = 0;
        TlsCertificateBundle? observed = null;
        harness.Holder.CertificateInstalled += bundle =>
        {
            observerCalls++;
            observed = bundle;
        };

        AcmeObtainResult second = await harness.ObtainAsync("example.com");

        Assert.True(second.Succeeded, second.Failure?.Message);
        Assert.Equal(2, harness.Holder.Generation);
        Assert.Same(second.Certificate, harness.Holder.Current);
        Assert.Equal(1, observerCalls);
        Assert.Same(second.Certificate, observed);

        CertificateInstallResult duplicate = await harness.Holder.InstallAsync(harness.Holder.Current!);
        Assert.False(duplicate.Installed);
        Assert.Equal(2, harness.Holder.Generation);
        Assert.Same(second.Certificate, harness.Holder.Current);

        int throwingObserverCalls = 0;
        harness.Holder.CertificateInstalled += _ =>
        {
            throwingObserverCalls++;
            throw new InvalidOperationException("synthetic observer failure");
        };
        AcmeObtainResult third = await harness.ObtainAsync("example.com");

        Assert.True(third.Succeeded, third.Failure?.Message);
        Assert.Equal(3, harness.Holder.Generation);
        Assert.Same(third.Certificate, harness.Holder.Current);
        Assert.Equal(1, throwingObserverCalls);
        Assert.NotSame(original, harness.Holder.Current);
    }

    [Fact]
    public async Task Validator_RejectsWrongKeyMissingDomainExpiredNotYetValidAndMalformedPem()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);
        TlsCertificateBundle bundle = await harness.IssueInitialAsync("example.com");
        X509Certificate2Collection roots = harness.Server.CreateTrustRoots();
        DateTimeOffset now = harness.Clock.Now;

        using (ECDsa wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            CertificateValidationException keyError = Assert.Throws<CertificateValidationException>(() =>
                CertificateBundleValidator.CreateAndValidate(bundle.CertificateChainPem, ["example.com"], wrongKey, now, roots));
            Assert.Contains("does not match", keyError.Message, StringComparison.Ordinal);
        }

        CertificateValidationException domainError = Assert.Throws<CertificateValidationException>(() =>
            CertificateBundleValidator.CreateAndValidate(bundle.CertificateChainPem, ["other.example.com"], bundle.PrivateKey, now, roots));
        Assert.Contains("does not cover", domainError.Message, StringComparison.Ordinal);

        CertificateValidationException expiredError = Assert.Throws<CertificateValidationException>(() =>
            CertificateBundleValidator.CreateAndValidate(bundle.CertificateChainPem, ["example.com"], bundle.PrivateKey, bundle.NotAfter.AddSeconds(1), roots));
        Assert.Contains("expired", expiredError.Message, StringComparison.Ordinal);

        CertificateValidationException earlyError = Assert.Throws<CertificateValidationException>(() =>
            CertificateBundleValidator.CreateAndValidate(bundle.CertificateChainPem, ["example.com"], bundle.PrivateKey, bundle.NotBefore.AddHours(-1), roots));
        Assert.Contains("not valid before", earlyError.Message, StringComparison.Ordinal);

        using (ECDsa otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            CertificateValidationException pemError = Assert.Throws<CertificateValidationException>(() =>
                CertificateBundleValidator.CreateAndValidate("not a pem chain", ["example.com"], otherKey, now, roots));
            Assert.Contains("not valid PEM", pemError.Message, StringComparison.Ordinal);
        }

        // Failed candidates never touched the active slot, and the bundle still owns a usable key.
        Assert.Same(bundle, harness.Holder.Current);
        Assert.Equal(1, harness.Holder.Generation);
        byte[] signature = bundle.PrivateKey.SignData([1, 2, 3], HashAlgorithmName.SHA256);
        Assert.NotEmpty(signature);
    }
}
