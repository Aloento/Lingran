using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Config;
using TsubasaSharp.Cover;
using TsubasaSharp.Cover.Certificates;

namespace TsubasaSharp.ServerHost.Tests;

/// <summary>
/// Real Kestrel loopback tests. TLS 1.2 is enabled explicitly as a functional compatibility
/// lane on Windows 10 Schannel; a negotiated TLS 1.2 session is never evidence of production TLS 1.3 readiness.
/// </summary>
public sealed class ServerHostLoopbackIntegrationTests
{
    private const string HostName = HostConfigJson.Domain;

    private static bool IsPlatformTls13Unsupported(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (OperatingSystem.IsWindows())
            {
                if (current is Win32Exception { NativeErrorCode: unchecked((int)0x80090331) }) return true;
                if (current is AuthenticationException && current.Message.Contains("ALGORITHMS", StringComparison.OrdinalIgnoreCase)) return true;
            }
            // .NET 11 macOS defaults to SecureTransport (TLS 1.2 maximum), where explicit TLS 1.3
            // is rejected. The Network.framework opt-in supports TLS 1.3; when enabled, failures
            // must surface when the runtime carries the Network.framework TLS 1.3 fixes.
            if (OperatingSystem.IsMacOS() && !IsMacOsNetworkFrameworkEnabled() &&
                current is PlatformNotSupportedException &&
                current.Message.Contains("security protocol", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsMacOsNetworkFrameworkEnabled()
    {
        if (!OperatingSystem.IsMacOS()) return false;
        if (AppContext.TryGetSwitch("System.Net.Security.UseNetworkFramework", out bool enabled) && enabled)
            return true;
        string? value = Environment.GetEnvironmentVariable("DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK");
        return string.Equals(value, "1", StringComparison.Ordinal) ||
            string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
    }

    // .NET 11's Network.framework SslStream adapter drops a peer's first TLS flight when it arrives
    // before the framer starts; in-process TLS 1.3 server/client handshakes consequently stall or fail
    // (dotnet/runtime#138774). dotnet/runtime#134260 fixes this only on main for .NET 12, not release/11.0.
    private static bool IsMacOsNetworkFrameworkNet11Runtime() =>
        OperatingSystem.IsMacOS() && IsMacOsNetworkFrameworkEnabled() && Environment.Version.Major < 12;

    private static string Fingerprint(X509Certificate2 certificate)
        => Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));

    private static ServerHostOptions FunctionalCompatibility(bool ephemeral = true) => new()
    {
        AllowTls12Compatibility = true,
        UseEphemeralPortsForTesting = ephemeral,
    };

    [Fact]
    public async Task StartAsync_ExplicitLoopbackPort_RealTlsAndWelcomeThenStopReleasesPort()
    {
        var port = HostProcess.FindFreeLoopbackPort();
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned(
            port: port, bind: "127.0.0.1", mode: "welcome", brandName: "Explicit Loopback Brand"));
        var created = await ServerHost.CreateAsync(config, FunctionalCompatibility(ephemeral: false));
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        var host = created.Host!;
        await using (host)
        {
            await host.StartAsync();
            var status = host.GetStatus();
            Assert.True(status.Running);
            Assert.Equal(CoverSiteMode.Welcome, status.Mode);
            Assert.Equal(port, host.BoundPort);
            Assert.Null(host.BoundManagementPort);
            Assert.Equal(["TLS 1.3", "TLS 1.2"], status.TlsProtocols);
            var listener = Assert.Single(status.Listeners);
            Assert.Equal("primary", listener.Id);
            Assert.Equal("127.0.0.1", listener.ListenAddress);
            Assert.Equal(port, listener.ListenPort);
            Assert.Equal(port, Assert.Single(host.BoundListeners).ListenPort);
            Assert.Contains("HTTP/1.1", listener.HttpProtocols);
            Assert.True(status.HighRiskSelfSignedInUse);
            Assert.True(status.Certificate.HighRiskSelfSignedInUse);
            Assert.Equal(CertificateTrustLevel.SelfSigned, status.Certificate.TrustLevel);
            Assert.False(status.AntiDetectionEligible);
            Assert.Contains(status.Warnings, warning => warning.Contains("HIGH RISK", StringComparison.Ordinal));
            Assert.Contains(HostWarnings.Tls12Compatibility, status.Warnings);

            await using var tls = await RawTlsConnection.ConnectAsync(port, HostName, SslProtocols.Tls12, alpn: "http/1.1");
            Assert.Equal(SslProtocols.Tls12, tls.SslProtocol);
            await tls.SendRequestAsync("GET", "/", HostName);
            var response = await tls.ReadResponseAsync();
            Assert.Equal(200, response.StatusCode);
            Assert.Contains("Explicit Loopback Brand", response.BodyText, StringComparison.Ordinal);
            Assert.Contains("text/html", response.Header("Content-Type"), StringComparison.OrdinalIgnoreCase);

            await host.StopAsync();
            Assert.False(host.GetStatus().Running);
            Assert.Equal(port, Assert.Single(host.BoundListeners).ListenPort);
            HostProcess.WaitUntilPortCanBindAsync(port);
        }
        HostProcess.WaitUntilPortCanBindAsync(port);
    }

    [Fact]
    public async Task StartAsync_DefaultSelfSigned_IsTls13OnlyAndRejectsTls12()
    {
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned(port: 18443));
        var created = await ServerHost.CreateAsync(config, new ServerHostOptions { UseEphemeralPortsForTesting = true });
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        var host = created.Host!;
        await using (host)
        {
            await host.StartAsync();
            var status = host.GetStatus();
            Assert.True(status.Running);
            Assert.Equal(["TLS 1.3"], status.TlsProtocols);
            Assert.DoesNotContain(HostWarnings.Tls12Compatibility, status.Warnings);
            Assert.True(status.HighRiskSelfSignedInUse);
            Assert.False(status.AntiDetectionEligible);
            var listener = Assert.Single(status.Listeners);
            Assert.True(listener.ListenPort > 0);
            Assert.NotEqual(18443, listener.ListenPort);
            Assert.Equal(host.BoundPort, listener.ListenPort);

            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using var rejected = await RawTlsConnection.ConnectAsync(
                    host.BoundPort, HostName, SslProtocols.Tls12, alpn: "http/1.1");
            });

            // Only the positive TLS 1.3 handshake is gated on the broken .NET 11 Network.framework
            // runtime path; the host configuration and TLS 1.2 rejection assertions above still run.
            if (!IsMacOsNetworkFrameworkNet11Runtime())
            {
                try
                {
                    await using var tls13 = await RawTlsConnection.ConnectAsync(
                        host.BoundPort, HostName, SslProtocols.Tls13, alpn: "http/1.1");
                    Assert.Equal(SslProtocols.Tls13, tls13.SslProtocol);
                    await tls13.SendRequestAsync("GET", "/", HostName);
                    var response = await tls13.ReadResponseAsync();
                    Assert.Equal(200, response.StatusCode);
                    Assert.Contains(HostConfigJson.BrandName, response.BodyText, StringComparison.Ordinal);
                }
                catch (Exception exception) when (IsPlatformTls13Unsupported(exception))
                {
                    // Windows 10 Schannel cannot negotiate TLS 1.3. The host still advertised
                    // only TLS 1.3 and rejected TLS 1.2; this is not production TLS 1.3 evidence.
                }
            }

            await host.StopAsync();
            Assert.False(host.GetStatus().Running);
            HostProcess.WaitUntilPortCanBindAsync(listener.ListenPort);
        }
    }

    [Fact]
    public async Task StartAsync_StaticMode_ServesConfiguredRoot()
    {
        using var directory = new TestDirectory();
        var root = Path.Combine(directory.Root, "site");
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "index.html"), "<!doctype html><title>Static Host</title><p>synthetic static host marker</p>");
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned(mode: "static", staticRoot: root));
        var created = await ServerHost.CreateAsync(config, FunctionalCompatibility());
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var host = created.Host!;
        await host.StartAsync();
        Assert.Equal(CoverSiteMode.Static, host.GetStatus().Mode);

        await using var tls = await RawTlsConnection.ConnectAsync(host.BoundPort, HostName, SslProtocols.Tls12);
        await tls.SendRequestAsync("GET", "/", HostName);
        var response = await tls.ReadResponseAsync();
        Assert.Equal(200, response.StatusCode);
        Assert.Contains("synthetic static host marker", response.BodyText, StringComparison.Ordinal);
        await host.StopAsync();
    }

    [Fact]
    public async Task StartAsync_MirrorMode_RejectsPostBeforeAnyUpstreamContact()
    {
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned(
            mode: "mirror", upstreamUrl: "https://origin.example/"));
        var created = await ServerHost.CreateAsync(config, FunctionalCompatibility());
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var host = created.Host!;
        await host.StartAsync();
        Assert.Equal(CoverSiteMode.Mirror, host.GetStatus().Mode);

        await using var tls = await RawTlsConnection.ConnectAsync(host.BoundPort, HostName, SslProtocols.Tls12);
        await tls.SendRequestAsync("POST", "/unused-test-path", HostName, body: "synthetic");
        var response = await tls.ReadResponseAsync("POST");
        Assert.Equal(405, response.StatusCode);
        Assert.Contains("mirror", response.BodyText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("GET", response.Header("Allow"), StringComparison.OrdinalIgnoreCase);
        await host.StopAsync();
    }

    [Fact]
    public async Task StartAsync_ReloadableScriptedSource_SwapsLeafAndKeepsItAfterFailedReload()
    {
        var initial = await ScriptedCertificates.CreateSelfSignedAsync();
        var replacement = await ScriptedCertificates.CreateSelfSignedAsync();
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial, "scripted-synthetic");
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned());
        var options = new ServerHostOptions
        {
            AllowTls12Compatibility = true,
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        };
        var created = await ServerHost.CreateAsync(config, options);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        var host = created.Host!;
        try
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => host.ReloadCertificateAsync());
            await host.StartAsync();
            var initialFingerprint = host.CertificateStatus.Sha256Fingerprint;
            Assert.NotNull(initialFingerprint);
            await using (var before = await RawTlsConnection.ConnectAsync(host.BoundPort, HostName, SslProtocols.Tls12))
            {
                Assert.NotNull(before.RemoteLeaf);
                Assert.Equal(initialFingerprint, Fingerprint(before.RemoteLeaf!));
            }

            source.SetNext(replacement);
            var afterReload = await host.ReloadCertificateAsync();
            Assert.True(afterReload.HasActiveCertificate);
            Assert.Null(afterReload.LastReloadError);
            Assert.NotEqual(initialFingerprint, afterReload.Sha256Fingerprint);
            var replacementFingerprint = afterReload.Sha256Fingerprint;
            Assert.NotNull(replacementFingerprint);
            await using (var after = await RawTlsConnection.ConnectAsync(host.BoundPort, HostName, SslProtocols.Tls12))
            {
                Assert.NotNull(after.RemoteLeaf);
                Assert.Equal(replacementFingerprint, Fingerprint(after.RemoteLeaf!));
            }

            source.SetNext(ScriptedCertificates.Failure());
            var failedReload = await host.ReloadCertificateAsync();
            Assert.True(failedReload.HasActiveCertificate);
            Assert.Equal(replacementFingerprint, failedReload.Sha256Fingerprint);
            Assert.False(string.IsNullOrWhiteSpace(failedReload.LastReloadError));
            Assert.Equal(1, failedReload.ConsecutiveReloadFailures);
            await using (var afterFailure = await RawTlsConnection.ConnectAsync(host.BoundPort, HostName, SslProtocols.Tls12))
            {
                Assert.NotNull(afterFailure.RemoteLeaf);
                Assert.Equal(replacementFingerprint, Fingerprint(afterFailure.RemoteLeaf!));
            }

            await host.StopAsync();
        }
        finally
        {
            await host.DisposeAsync();
        }
        Assert.True(source.Disposed);
    }

    [Fact]
    public async Task StartAsync_InvalidManualPem_ReportsSanitizedHttpsDiagnosticAndDoesNotLeakPort()
    {
        using var directory = new TestDirectory();
        var certPath = directory.WriteText("startup-cert-sentinel.pem", "this is not a certificate");
        var keyPath = directory.WriteText("startup-key-sentinel.pem", "this is not a key");
        var port = HostProcess.FindFreeLoopbackPort();
        var document = HostConfigJson.WithCertificate(
            HostConfigJson.SelfSigned(port: port),
            HostConfigJson.ManualPem(HostConfigJson.PathReference(certPath), HostConfigJson.PathReference(keyPath)));
        var options = new ServerHostOptions { AllowExternalCertificateFiles = true, AllowTls12Compatibility = true };
        var created = await ServerHost.CreateAsync(HostConfigJson.Parse(document), options);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        var host = created.Host!;
        try
        {
            var exception = await Assert.ThrowsAsync<ServerHostStartException>(() => host.StartAsync());
            Assert.Equal(HostErrorCodes.HttpsStartupFailed, exception.Diagnostic.Code);
            Assert.Equal("$.certificate", exception.Diagnostic.Path);
            Assert.DoesNotContain("sentinel", exception.Diagnostic.ToString(), StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(directory.Root, exception.Diagnostic.ToString(), StringComparison.Ordinal);
            Assert.False(host.GetStatus().Running);
            HostProcess.WaitUntilPortCanBindAsync(port);
        }
        finally
        {
            await host.DisposeAsync();
        }
    }

    [Fact]
    public async Task StartAsync_PortAlreadyInUse_ReportsSanitizedListenerDiagnostic()
    {
        using var occupied = new TcpListener(IPAddress.Loopback, 0);
        occupied.Start();
        var port = ((IPEndPoint)occupied.LocalEndpoint).Port;
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned(port: port));
        var created = await ServerHost.CreateAsync(config, FunctionalCompatibility(ephemeral: false));
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        var host = created.Host!;
        try
        {
            var exception = await Assert.ThrowsAsync<ServerHostStartException>(() => host.StartAsync());
            Assert.Equal(HostErrorCodes.ListenerBindFailed, exception.Diagnostic.Code);
            Assert.Equal("$.listeners", exception.Diagnostic.Path);
            Assert.DoesNotContain(port.ToString(System.Globalization.CultureInfo.InvariantCulture), exception.Diagnostic.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain("127.0.0.1", exception.Diagnostic.ToString(), StringComparison.Ordinal);
            Assert.False(host.GetStatus().Running);
        }
        finally
        {
            await host.DisposeAsync();
            occupied.Stop();
        }
        HostProcess.WaitUntilPortCanBindAsync(port);
    }

    [Fact]
    public async Task StartAsync_ManualPemEncryptedKey_UsesInjectedEnvironmentSecretAndServesIt()
    {
        using var directory = new TestDirectory();
        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostName]);
        const string pemMaterial = "synthetic-pem-password-never-log";
        var pki = TestPkiFilesFactory.Write(directory, authority, leaf, pemPassword: pemMaterial);
        const string environmentName = "HOST_TEST_PEM_PASSWORD";
        var document = HostConfigJson.WithCertificate(
            HostConfigJson.SelfSigned(),
            HostConfigJson.ManualPem(
                HostConfigJson.PathReference(pki.CertificatePath),
                HostConfigJson.PathReference(pki.KeyPath),
                HostConfigJson.Secret("environment", environmentName)));
        var options = new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            AllowTls12Compatibility = true,
            UseEphemeralPortsForTesting = true,
            EnvironmentSecretResolver = new InMemorySecretResolver().AddEnvironment(environmentName, pemMaterial),
        };
        var created = await ServerHost.CreateAsync(HostConfigJson.Parse(document), options);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var host = created.Host!;
        await host.StartAsync();
        Assert.Equal("manual-pem", host.CertificateStatus.SourceName);
        Assert.DoesNotContain(pemMaterial, HostConfigJson.Describe(created.Diagnostics), StringComparison.Ordinal);
        await using (var tls = await RawTlsConnection.ConnectAsync(host.BoundPort, HostName, SslProtocols.Tls12))
        {
            Assert.NotNull(tls.RemoteLeaf);
            Assert.Equal(Fingerprint(leaf.Certificate), Fingerprint(tls.RemoteLeaf!));
            await tls.SendRequestAsync("GET", "/", HostName);
            var response = await tls.ReadResponseAsync();
            Assert.Equal(200, response.StatusCode);
        }
        await host.StopAsync();
    }

    [Fact]
    public async Task StartAsync_ManualPfxWithSecretBackedPathAndPassword_LoadsAndServesIt()
    {
        using var directory = new TestDirectory();
        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostName]);
        const string pfxMaterial = "synthetic-pfx-password-never-log";
        var pki = TestPkiFilesFactory.Write(directory, authority, leaf, pfxPassword: pfxMaterial);
        const string fileSecretName = "cover-pfx-password.txt";
        directory.WriteText("secrets/" + fileSecretName, pfxMaterial + "\n");
        const string environmentName = "HOST_TEST_PFX_PATH";
        var document = HostConfigJson.WithCertificate(
            HostConfigJson.SelfSigned(),
            HostConfigJson.ManualPfx(
                HostConfigJson.SecretReference(HostConfigJson.Secret("environment", environmentName)),
                HostConfigJson.Secret("file", fileSecretName)));
        var options = new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            AllowTls12Compatibility = true,
            UseEphemeralPortsForTesting = true,
            EnvironmentSecretResolver = new InMemorySecretResolver().AddEnvironment(environmentName, pki.PfxPath),
            FileSecretResolver = new FileSecretResolver(directory.DirectoryOf("secrets")),
        };
        var created = await ServerHost.CreateAsync(HostConfigJson.Parse(document), options);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var host = created.Host!;
        await host.StartAsync();
        Assert.Equal("manual-pfx", host.CertificateStatus.SourceName);
        await using (var tls = await RawTlsConnection.ConnectAsync(host.BoundPort, HostName, SslProtocols.Tls12))
        {
            Assert.NotNull(tls.RemoteLeaf);
            Assert.Equal(Fingerprint(leaf.Certificate), Fingerprint(tls.RemoteLeaf!));
            await tls.SendRequestAsync("GET", "/", HostName);
            var response = await tls.ReadResponseAsync();
            Assert.Equal(200, response.StatusCode);
        }
        Assert.DoesNotContain(pfxMaterial, HostConfigJson.Describe(created.Diagnostics), StringComparison.Ordinal);
        await host.StopAsync();
    }
}
