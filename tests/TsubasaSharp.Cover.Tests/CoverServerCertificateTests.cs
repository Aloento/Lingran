using System.Net;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TsubasaSharp.Cover.Certificates;
using Xunit;

namespace TsubasaSharp.Cover.Tests;

public sealed class CoverServerCertificateTests
{
    private static string Fingerprint(X509Certificate2 certificate) => Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));

    [Fact]
    public async Task Server_SendsIntermediate_AndHotReloadSwapsNewConnectionsWhileExistingConnectionStaysOpen()
    {
        using var root = TestCertificateAuthority.CreateRoot();
        using var intermediate = root.CreateIntermediate();
        using var leafA = intermediate.IssueLeaf(["cover.example"]);
        using var leafB = intermediate.IssueLeaf(["cover.example"]);
        using var leafC = intermediate.IssueLeaf(["cover.example"]);
        using var directory = new TestDirectory();
        string Bundle(IssuedTestCertificate leaf) => TestPem.Bundle(leaf, intermediate.Certificate, root.Certificate);
        var pemPath = directory.WriteText("live.pem", Bundle(leafA));
        var logs = new TestLoggerFactory();
        var fingerprintA = Fingerprint(leafA.Certificate);
        var fingerprintB = Fingerprint(leafB.Certificate);
        var fingerprintC = Fingerprint(leafC.Certificate);

        await using var server = new CoverServer(new CoverServerOptions
        {
            Mode = CoverSiteMode.Welcome,
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            ManagementPort = 0,
            TlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            Certificates = new CoverCertificateOptions
            {
                Source = ManualCertificateSource.Create(new ManualCertificateOptions { PemPath = pemPath, WatchForChanges = false }),
                Domains = ["cover.example"],
            },
        }, logs);
        await server.StartAsync();
        var initial = server.CertificateStatus;
        Assert.Equal(fingerprintA, initial.Sha256Fingerprint);
        Assert.Equal(CertificateTrustLevel.UntrustedChain, initial.TrustLevel);
        Assert.False(initial.AntiDetectionEligible);
        Assert.False(initial.HighRiskSelfSignedInUse);
        Assert.Contains(initial.Warnings, warning => warning.Code == CertificateWarningCode.UntrustedChain);

        await using var existing = await RawTlsConnection.ConnectAsync(server.BoundPort, "cover.example");
        Assert.Equal(fingerprintA, Fingerprint(existing.RemoteLeaf!));
        var intermediateRaw = intermediate.Certificate.RawData;
        Assert.Contains(existing.RemoteChainRaw, raw => raw.AsSpan().SequenceEqual(intermediateRaw));
        await existing.SendRequestAsync("GET", "/", "cover.example");
        var firstResponse = await existing.ReadResponseAsync();
        Assert.Equal(200, firstResponse.StatusCode);

        // Replacing the PEM file must be visible to new handshakes without disturbing existing connections.
        File.WriteAllText(pemPath, Bundle(leafB));
        var reloaded = await server.ReloadCertificateAsync();
        Assert.Null(reloaded.LastReloadError);
        Assert.Equal(fingerprintB, reloaded.Sha256Fingerprint);
        Assert.True(reloaded.HasActiveCertificate);
        Assert.Equal(0, reloaded.ConsecutiveReloadFailures);
        Assert.False(reloaded.HighRiskSelfSignedInUse);
        Assert.Contains(logs.Entries, entry => entry.Message.Contains("Cover certificate accepted from manual-pem", StringComparison.Ordinal));

        await existing.SendRequestAsync("GET", "/about", "cover.example");
        var afterReload = await existing.ReadResponseAsync();
        Assert.Equal(200, afterReload.StatusCode);
        Assert.Contains("A small studio with a simple brief.", afterReload.BodyText, StringComparison.Ordinal);

        await using (var fresh = await RawTlsConnection.ConnectAsync(server.BoundPort, "cover.example"))
        {
            Assert.Equal(fingerprintB, Fingerprint(fresh.RemoteLeaf!));
            await fresh.SendRequestAsync("GET", "/", "cover.example");
            var freshResponse = await fresh.ReadResponseAsync();
            Assert.Equal(200, freshResponse.StatusCode);
            Assert.Contains("Example Studio", freshResponse.BodyText, StringComparison.Ordinal);
        }

        // A failed reload keeps B active for both existing and fresh connections.
        File.WriteAllText(pemPath, "not a PEM certificate");
        var failed = await server.ReloadCertificateAsync();
        Assert.True(failed.HasActiveCertificate);
        Assert.Equal(fingerprintB, failed.Sha256Fingerprint);
        Assert.NotNull(failed.LastReloadError);
        Assert.Contains("CERTIFICATE", failed.LastReloadError, StringComparison.Ordinal);
        Assert.Equal(1, failed.ConsecutiveReloadFailures);
        Assert.Contains(failed.Warnings, warning => warning.Code == CertificateWarningCode.ReloadFailed);
        Assert.Equal(fingerprintB, server.GetStatus().Certificate.Sha256Fingerprint);
        Assert.True(server.GetStatus().Running);

        await existing.SendRequestAsync("GET", "/contact", "cover.example");
        var afterFailure = await existing.ReadResponseAsync();
        Assert.Equal(200, afterFailure.StatusCode);
        Assert.Contains("mailto:", afterFailure.BodyText, StringComparison.Ordinal);

        await using (var stillB = await RawTlsConnection.ConnectAsync(server.BoundPort, "cover.example"))
        {
            Assert.Equal(fingerprintB, Fingerprint(stillB.RemoteLeaf!));
            await stillB.SendRequestAsync("GET", "/", "cover.example");
            Assert.Equal(200, (await stillB.ReadResponseAsync()).StatusCode);
        }

        // Recovery publishes the next certificate without restarting the listener or changing its port.
        var boundPort = server.BoundPort;
        File.WriteAllText(pemPath, Bundle(leafC));
        var recovered = await server.ReloadCertificateAsync();
        Assert.Null(recovered.LastReloadError);
        Assert.Equal(fingerprintC, recovered.Sha256Fingerprint);
        Assert.Equal(0, recovered.ConsecutiveReloadFailures);
        Assert.DoesNotContain(recovered.Warnings, warning => warning.Code == CertificateWarningCode.ReloadFailed);
        Assert.Equal(boundPort, server.BoundPort);
        Assert.True(server.GetStatus().Running);

        await existing.SendRequestAsync("GET", "/", "cover.example");
        Assert.Equal(200, (await existing.ReadResponseAsync()).StatusCode);

        await using (var freshC = await RawTlsConnection.ConnectAsync(server.BoundPort, "cover.example"))
        {
            Assert.Equal(fingerprintC, Fingerprint(freshC.RemoteLeaf!));
            await freshC.SendRequestAsync("GET", "/", "cover.example");
            var response = await freshC.ReadResponseAsync();
            Assert.Equal(200, response.StatusCode);
            Assert.Contains("Example Studio", response.BodyText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Server_WithNoDevelopmentCertificate_UsesConfiguredCertificateAndReloadsIt()
    {
        using var root = TestCertificateAuthority.CreateRoot();
        using var leafA = root.IssueLeaf(["cover.example"]);
        using var leafB = root.IssueLeaf(["cover.example"]);
        using var directory = new TestDirectory();
        var pemPath = directory.WriteText("live.pem", TestPem.Bundle(leafA, root.Certificate));
        var fingerprintA = Fingerprint(leafA.Certificate);
        var fingerprintB = Fingerprint(leafB.Certificate);

        // Model a clean Linux worker where Kestrel's CurrentUser store has no development certificate.
        // Kestrel's public UseHttps validation runs inside ConfigureKestrel after earlier options hooks.
        static void SimulateNoDevelopmentCertificate(IServiceCollection services)
        {
            services.Configure<KestrelServerOptions>(kestrel =>
            {
                const BindingFlags flags = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
                var loaded = typeof(KestrelServerOptions).GetProperty("IsDevelopmentCertificateLoaded", flags)
                    ?? throw new InvalidOperationException("Kestrel development-certificate state was not found.");
                var developmentCertificate = typeof(KestrelServerOptions).GetProperty("DevelopmentCertificate", flags)
                    ?? throw new InvalidOperationException("Kestrel development-certificate property was not found.");
                loaded.SetValue(kestrel, true);
                developmentCertificate.SetValue(kestrel, null);
            });
        }

        await using var server = new CoverServer(new CoverServerOptions
        {
            Mode = CoverSiteMode.Welcome,
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            // Cross-platform real handshakes; production defaults to TLS 1.3 and are covered separately.
            TlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            ConfigureServices = SimulateNoDevelopmentCertificate,
            Certificates = new CoverCertificateOptions
            {
                Source = ManualCertificateSource.Create(new ManualCertificateOptions { PemPath = pemPath, WatchForChanges = false }),
                Domains = ["cover.example"],
            },
        });

        await server.StartAsync();
        Assert.True(server.GetStatus().Running);
        Assert.True(server.BoundPort > 0);
        Assert.Equal(fingerprintA, server.CertificateStatus.Sha256Fingerprint);

        await using (var connection = await RawTlsConnection.ConnectAsync(server.BoundPort, "cover.example"))
        {
            Assert.Equal(fingerprintA, Fingerprint(connection.RemoteLeaf!));
            await connection.SendRequestAsync("GET", "/", "cover.example");
            var response = await connection.ReadResponseAsync();
            Assert.Equal(200, response.StatusCode);
            Assert.Contains("Example Studio", response.BodyText, StringComparison.Ordinal);
        }

        File.WriteAllText(pemPath, TestPem.Bundle(leafB, root.Certificate));
        var reloaded = await server.ReloadCertificateAsync();
        Assert.Null(reloaded.LastReloadError);
        Assert.Equal(fingerprintB, reloaded.Sha256Fingerprint);

        await using (var connection = await RawTlsConnection.ConnectAsync(server.BoundPort, "cover.example"))
        {
            Assert.Equal(fingerprintB, Fingerprint(connection.RemoteLeaf!));
            await connection.SendRequestAsync("GET", "/about", "cover.example");
            var response = await connection.ReadResponseAsync();
            Assert.Equal(200, response.StatusCode);
            Assert.Contains("A small studio with a simple brief.", response.BodyText, StringComparison.Ordinal);
        }
    }
}
