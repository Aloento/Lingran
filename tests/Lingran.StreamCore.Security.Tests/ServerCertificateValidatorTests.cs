using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Lingran.StreamCore.Security.Tests;

public sealed class ServerCertificateValidatorTests
{
    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";

    private static ServerCertificateValidator Create(TestCertificateAuthority authority, string host = "localhost", TimeProvider? clock = null)
        => new([authority.Root], host, clock ?? TimeProvider.System);

    [Fact]
    public void Trusted_leaf_with_serverAuth_EKU_and_matching_host_passes()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        using X509Certificate2 leaf = authority.Issue("localhost");
        ServerCertificateValidator validator = Create(authority);
        Assert.Null(validator.ValidateDetailed(leaf, null));
        Assert.True(validator.Validate(new object(), leaf, null, SslPolicyErrors.None));
        Assert.Null(validator.Failure);
    }

    [Fact]
    public void Leaf_with_both_serverAuth_and_clientAuth_passes()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        using X509Certificate2 leaf = authority.IssueWithUsages("localhost", StreamCoreTlsProtocol.ServerAuthOid, ClientAuthOid);
        Assert.Null(Create(authority).ValidateDetailed(leaf, null));
    }

    [Fact]
    public void Leaf_without_EKU_extension_is_governed_by_the_serverAuth_application_policy()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        using X509Certificate2 leaf = authority.Issue("localhost", enhancedKeyUsageOid: null);
        Assert.Null(Create(authority).ValidateDetailed(leaf, null));
    }

    [Fact]
    public void Wrong_hostname_fails_as_HostnameMismatch_before_chain_trust()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        using X509Certificate2 leaf = authority.Issue("other.example");
        ServerCertificateValidator validator = Create(authority, "localhost");
        Assert.Equal(StreamCoreTlsFailureKind.HostnameMismatch, validator.ValidateDetailed(leaf, null));
        Assert.False(validator.Validate(new object(), leaf, null, SslPolicyErrors.None));
        Assert.Equal(StreamCoreTlsFailureKind.HostnameMismatch, validator.Failure);
    }

    [Fact]
    public void Platform_name_mismatch_error_also_maps_to_HostnameMismatch()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        using X509Certificate2 leaf = authority.Issue("localhost");
        Assert.Equal(
            StreamCoreTlsFailureKind.HostnameMismatch,
            Create(authority).ValidateDetailed(leaf, null, SslPolicyErrors.RemoteCertificateNameMismatch));
    }

    [Fact]
    public void Leaf_signed_by_an_unlisted_root_fails_as_CertificateUntrusted()
    {
        using TestCertificateAuthority trusted = TestCertificateAuthority.Create("Trusted Root");
        using TestCertificateAuthority untrusted = TestCertificateAuthority.Create("Other Root");
        using X509Certificate2 leaf = untrusted.Issue("localhost");
        ServerCertificateValidator validator = Create(trusted);
        Assert.Equal(StreamCoreTlsFailureKind.CertificateUntrusted, validator.ValidateDetailed(leaf, null, SslPolicyErrors.RemoteCertificateChainErrors));
        Assert.False(validator.Validate(new object(), leaf, null, SslPolicyErrors.RemoteCertificateChainErrors));
        Assert.Equal(StreamCoreTlsFailureKind.CertificateUntrusted, validator.Failure);
    }

    [Fact]
    public void Expired_leaf_fails_as_CertificateInvalid()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 leaf = authority.Issue("localhost", notBefore: now.AddDays(-2), notAfter: now.AddDays(-1));
        Assert.Equal(StreamCoreTlsFailureKind.CertificateInvalid, Create(authority).ValidateDetailed(leaf, null));
    }

    [Fact]
    public void Not_yet_valid_leaf_fails_as_CertificateInvalid()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 leaf = authority.Issue("localhost", notBefore: now.AddDays(1), notAfter: now.AddDays(2));
        Assert.Equal(StreamCoreTlsFailureKind.CertificateInvalid, Create(authority).ValidateDetailed(leaf, null));
    }

    [Fact]
    public void Validity_uses_the_injected_TimeProvider_not_the_system_clock()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 leaf = authority.Issue("localhost", notBefore: now.AddDays(-2), notAfter: now.AddDays(-1));
        var clock = new ManualTimeProvider(now.AddDays(-1.5));
        Assert.Null(Create(authority, clock: clock).ValidateDetailed(leaf, null));
        clock.Advance(TimeSpan.FromDays(2));
        Assert.Equal(StreamCoreTlsFailureKind.CertificateInvalid, Create(authority, clock: clock).ValidateDetailed(leaf, null));
    }

    [Fact]
    public void Explicit_clientAuth_only_EKU_is_rejected_as_CertificateInvalid()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        using X509Certificate2 leaf = authority.Issue("localhost", enhancedKeyUsageOid: ClientAuthOid);
        Assert.Equal(StreamCoreTlsFailureKind.CertificateInvalid, Create(authority).ValidateDetailed(leaf, null));
    }

    [Fact]
    public void Missing_certificate_is_a_certificate_failure_even_without_platform_errors()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        Assert.Equal(StreamCoreTlsFailureKind.CertificateInvalid, Create(authority).ValidateDetailed(null, null));
        ServerCertificateValidator validator = Create(authority);
        Assert.False(validator.Validate(new object(), null, null, SslPolicyErrors.RemoteCertificateNotAvailable));
        Assert.Equal(StreamCoreTlsFailureKind.CertificateInvalid, validator.Failure);
    }

    [Fact]
    public void Chain_policy_uses_only_custom_roots_serverAuth_and_no_revocation_or_downloads()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 3, 4, 5, 6, 7, TimeSpan.Zero));
        ServerCertificateValidator validator = Create(authority, clock: clock);
        X509ChainPolicy policy = validator.CreateChainPolicy();
        Assert.Equal(X509ChainTrustMode.CustomRootTrust, policy.TrustMode);
        Assert.Equal(clock.GetUtcNow().UtcDateTime, policy.VerificationTime);
        Assert.Equal(X509RevocationMode.NoCheck, policy.RevocationMode);
        Assert.Equal(X509VerificationFlags.NoFlag, policy.VerificationFlags);
        Assert.True(policy.DisableCertificateDownloads);
        X509Certificate2 onlyTrustedRoot = Assert.Single(policy.CustomTrustStore.Cast<X509Certificate2>());
        Assert.Equal(authority.Root.Thumbprint, onlyTrustedRoot.Thumbprint);
        Assert.Contains(policy.ApplicationPolicy.Cast<Oid>(), oid => oid.Value == StreamCoreTlsProtocol.ServerAuthOid);
        Assert.Contains(policy.ExtraStore.Cast<X509Certificate2>(), certificate => certificate.Thumbprint == authority.Root.Thumbprint);
    }

    [Fact]
    public void ServerAuth_usage_helper_rejects_explicit_wrong_EKU_and_accepts_serverAuth()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        using X509Certificate2 good = authority.Issue("localhost");
        using X509Certificate2 bad = authority.Issue("localhost", enhancedKeyUsageOid: ClientAuthOid);
        using X509Certificate2 absent = authority.Issue("localhost", enhancedKeyUsageOid: null);
        Assert.True(ServerCertificateValidator.HasServerAuthUsage(good));
        Assert.False(ServerCertificateValidator.HasServerAuthUsage(bad));
        Assert.True(ServerCertificateValidator.HasServerAuthUsage(absent));
    }
}