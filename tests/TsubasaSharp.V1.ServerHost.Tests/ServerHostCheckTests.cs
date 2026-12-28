using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.ServerHost.Tests;

public sealed class ServerHostCheckTests
{
    [Fact]
    public async Task CheckAsync_SelfSignedWelcome_DefaultTls13OnlyAndHighRiskWarning()
    {
        using var directory = new TestDirectory();
        var port = HostProcess.FindFreeLoopbackPort();
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned(port: port, brandName: "Host Check Brand"));

        var result = await ServerHostCheck.CheckAsync(config);

        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        Assert.Empty(result.Diagnostics);
        Assert.Equal(CoverSiteMode.Welcome, result.Mode);
        Assert.Equal(["TLS 1.3"], result.TlsProtocols);
        Assert.True(result.HighRiskSelfSignedInUse);
        Assert.False(result.AntiDetectionEligible);
        Assert.Contains(result.Warnings, warning => warning.Contains("HIGH RISK", StringComparison.Ordinal));
        Assert.NotNull(result.Certificate);
        Assert.True(result.Certificate!.HasActiveCertificate);
        Assert.Equal(CertificateTrustLevel.SelfSigned, result.Certificate.TrustLevel);
        var listener = Assert.Single(result.Listeners);
        Assert.Equal("primary", listener.Id);
        Assert.Equal("127.0.0.1", listener.ListenAddress);
        Assert.Equal(port, listener.ListenPort);
        // Preflight must not retain a socket on the planned port.
        using var probe = new TcpListener(IPAddress.Loopback, port);
        probe.Start();
        probe.Stop();
    }

    [Fact]
    public async Task CheckAsync_Tls12Compatibility_AddsWarningAndDisqualifiesAntiDetection()
    {
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned());
        var options = new ServerHostOptions { AllowTls12Compatibility = true, UseEphemeralPortsForTesting = true };

        var result = await ServerHostCheck.CheckAsync(config, options);

        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        Assert.Equal(["TLS 1.3", "TLS 1.2"], result.TlsProtocols);
        Assert.Contains(HostWarnings.Tls12Compatibility, result.Warnings);
        Assert.False(result.AntiDetectionEligible);
        Assert.True(result.HighRiskSelfSignedInUse);
        Assert.Equal(0, Assert.Single(result.Listeners).ListenPort);
    }

    [Fact]
    public async Task CheckAsync_EphemeralPortsForTesting_PlannedListenerShowsZero()
    {
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned(port: 18443));
        var options = new ServerHostOptions { UseEphemeralPortsForTesting = true, AllowTls12Compatibility = true };

        var result = await ServerHostCheck.CheckAsync(config, options);

        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        Assert.Equal(0, Assert.Single(result.Listeners).ListenPort);
        Assert.Equal("127.0.0.1", Assert.Single(result.Listeners).ListenAddress);
    }

    [Fact]
    public async Task CheckAsync_Acme_FailsClosedWithoutCertificateStatus()
    {
        var document = HostConfigJson.SelfSigned();
        document["certificate"] = HostConfigJson.Acme(HostConfigJson.Secret("environment", "ACME_ACCOUNT_SECRET_NEVER_READ"));
        var config = HostConfigJson.Parse(document);

        var result = await ServerHostCheck.CheckAsync(config);

        Assert.False(result.Succeeded);
        Assert.Null(result.Certificate);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.AcmeAccountSecretUnavailable, diagnostic.Code);
        Assert.Equal("$.certificate.account", diagnostic.Path);
        Assert.DoesNotContain("ACME_ACCOUNT_SECRET_NEVER_READ", diagnostic.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task CheckAsync_ManualPemWithoutOptIn_FailsWithPathSpecificPolicyDiagnostics()
    {
        using var directory = new TestDirectory();
        var document = HostConfigJson.WithCertificate(
            HostConfigJson.SelfSigned(),
            HostConfigJson.ManualPem(
                HostConfigJson.PathReference(Path.Combine(directory.Root, "sentinel-cert.pem")),
                HostConfigJson.PathReference(Path.Combine(directory.Root, "sentinel-key.pem"))));
        var config = HostConfigJson.Parse(document);

        var result = await ServerHostCheck.CheckAsync(config);

        Assert.False(result.Succeeded);
        Assert.Null(result.Certificate);
        Assert.All(result.Diagnostics, diagnostic =>
            Assert.Equal(HostErrorCodes.ExternalCertificatePathNotAllowed, diagnostic.Code));
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Path == "$.certificate.certificate");
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Path == "$.certificate.privateKey");
        Assert.DoesNotContain("sentinel-", HostConfigJson.Describe(result.Diagnostics), StringComparison.Ordinal);
    }

    [Fact]
    public async Task CheckAsync_ManualPemWithMissingPasswordSecret_ReportsMappedSecretFailure()
    {
        using var directory = new TestDirectory();
        var certPath = Path.Combine(directory.Root, "synthetic-cert.pem");
        var keyPath = Path.Combine(directory.Root, "synthetic-key.pem");
        var document = HostConfigJson.WithCertificate(
            HostConfigJson.SelfSigned(),
            HostConfigJson.ManualPem(
                HostConfigJson.PathReference(certPath),
                HostConfigJson.PathReference(keyPath),
                HostConfigJson.Secret("environment", "HOST_CHECK_PASSWORD_SECRET")));
        var config = HostConfigJson.Parse(document);
        var options = new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            EnvironmentSecretResolver = new InMemorySecretResolver(),
        };

        var result = await ServerHostCheck.CheckAsync(config, options);

        Assert.False(result.Succeeded);
        Assert.Null(result.Certificate);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.ResolverNotFound, diagnostic.Code);
        Assert.Equal("$.certificate.privateKeyPassword", diagnostic.Path);
        Assert.DoesNotContain("HOST_CHECK_PASSWORD_SECRET", diagnostic.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task CheckAsync_ManualPemWithUnreadableFiles_ReportsPreflightFailureAndNoPath()
    {
        using var directory = new TestDirectory();
        var certPath = directory.WriteText("synthetic-cert-sentinel.pem", "not a certificate");
        var keyPath = directory.WriteText("synthetic-key-sentinel.pem", "not a key");
        var document = HostConfigJson.WithCertificate(
            HostConfigJson.SelfSigned(),
            HostConfigJson.ManualPem(HostConfigJson.PathReference(certPath), HostConfigJson.PathReference(keyPath)));
        var config = HostConfigJson.Parse(document);
        var options = new ServerHostOptions { AllowExternalCertificateFiles = true };

        var result = await ServerHostCheck.CheckAsync(config, options);

        Assert.False(result.Succeeded);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.CertificatePreflightFailed, diagnostic.Code);
        Assert.Equal("$.certificate", diagnostic.Path);
        Assert.DoesNotContain("synthetic-cert-sentinel", diagnostic.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic-key-sentinel", diagnostic.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(directory.Root, diagnostic.ToString(), StringComparison.Ordinal);
        Assert.NotNull(result.Certificate);
        Assert.False(result.Certificate!.HasActiveCertificate);
    }

    [Fact]
    public async Task CheckAsync_UnacknowledgedSelfSigned_RejectedBeforeCertificatePreflight()
    {
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with
        {
            Certificate = new SelfSignedCertificateConfig { AcknowledgeRisk = false },
        };

        var result = await ServerHostCheck.CheckAsync(config);

        Assert.False(result.Succeeded);
        Assert.Null(result.Certificate);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.SelfSignedNotAcknowledged, diagnostic.Code);
        Assert.Equal("$.certificate.acknowledgeRisk", diagnostic.Path);
    }

    [Fact]
    public async Task CheckAsync_PreCancelledToken_ThrowsOperationCanceled()
    {
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned());
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ServerHostCheck.CheckAsync(config, cancellationToken: cancellation.Token));
    }

    [Fact]
    public async Task CheckAsync_StaticMode_ReportsConfiguredModeAndListener()
    {
        using var directory = new TestDirectory();
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned(mode: "static", staticRoot: directory.Root));

        var result = await ServerHostCheck.CheckAsync(config);

        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        Assert.Equal(CoverSiteMode.Static, result.Mode);
        Assert.Equal("primary", Assert.Single(result.Listeners).Id);
    }
}
