using System.ComponentModel;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using TsubasaSharp.Cover.Certificates;
using Xunit;

namespace TsubasaSharp.Cover.Tests;

[Collection("CoverServer")]
public sealed class CoverServerTests
{
    private static string Fingerprint(X509Certificate2 certificate) => Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));

    private static CoverServerOptions WelcomeOptions(ICertificateSource source, string[] domains, bool allowSelfSigned = true, SslProtocols? tlsProtocols = null) => new()
    {
        Mode = CoverSiteMode.Welcome,
        ListenAddress = IPAddress.Loopback,
        ListenPort = 0,
        ManagementPort = 0,
        TlsProtocols = tlsProtocols ?? (SslProtocols.Tls12 | SslProtocols.Tls13),
        Certificates = new CoverCertificateOptions
        {
            Source = source,
            Domains = domains,
            ExplicitlyAllowSelfSigned = allowSelfSigned,
        },
    };

    private static HttpClient CreateHttpsClient(int port, string? expectedFingerprint, string host = "127.0.0.1")
    {
        var authority = host.Contains(':', StringComparison.Ordinal) ? "[" + host + "]" : host;
        var handler = new HttpClientHandler
        {
            SslProtocols = IsMacOsNetworkFrameworkNet11Runtime() ? SslProtocols.Tls12 : SslProtocols.None,
            ServerCertificateCustomValidationCallback = (_, certificate, _, _) =>
            {
                if (certificate is null || expectedFingerprint is null) return false;
                var leaf = certificate as X509Certificate2 ?? X509CertificateLoader.LoadCertificate(certificate.RawData);
                return string.Equals(Fingerprint(leaf), expectedFingerprint, StringComparison.Ordinal);
            },
        };
        return new HttpClient(handler)
        {
            BaseAddress = new Uri("https://" + authority + ":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            Timeout = TimeSpan.FromSeconds(15),
        };
    }

    private static HttpRequestMessage Get(string target, Version version, HttpVersionPolicy policy = HttpVersionPolicy.RequestVersionOrLower)
        => new(HttpMethod.Get, target) { Version = version, VersionPolicy = policy };

    private static bool IsPlatformTls13Unsupported(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (OperatingSystem.IsWindows() &&
                current is Win32Exception { NativeErrorCode: unchecked((int)0x80090331) })
            {
                return true;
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
    // before the framer starts; any NW-eligible in-process TLS handshake can consequently stall or fail
    // (dotnet/runtime#138774), not only TLS 1.3. dotnet/runtime#134260 fixes this only on main for
    // .NET 12, not release/11.0. The PAL admits only None/Tls13/Tls12|Tls13 to Network.framework, so
    // explicit TLS 1.2 is routed to SecureTransport on both sides. Under that runtime this test uses
    // the TLS 1.2 compatibility configuration to keep HTTP/2, HTTP/1.1, raw keep-alive and management
    // coverage running, and gates only its positive TLS 1.3 handshake. Linux and .NET 12+ Network.framework
    // keep the default TLS 1.3 + TLS 1.2 configuration and positive TLS 1.3 assertion.
    private static bool IsMacOsNetworkFrameworkNet11Runtime() =>
        OperatingSystem.IsMacOS() && IsMacOsNetworkFrameworkEnabled() && Environment.Version.Major < 12;

    [Fact]
    public async Task WelcomeMode_ServesTlsHttp2AndHttp11_WithPersistentSelfSignedRiskVisible()
    {
        var logs = new TestLoggerFactory();
        var options = WelcomeOptions(
            SelfSignedCertificateSource.Create(["cover.example"]),
            ["cover.example"],
            tlsProtocols: IsMacOsNetworkFrameworkNet11Runtime() ? SslProtocols.Tls12 : null);
        await using var server = new CoverServer(options, logs);
        await server.StartAsync();

        Assert.True(server.BoundPort > 0);
        Assert.True(server.BoundManagementPort.HasValue && server.BoundManagementPort.Value > 0);
        var managementPort = server.BoundManagementPort!.Value;
        Assert.NotEqual(server.BoundPort, managementPort);
        var status = server.GetStatus();
        Assert.True(status.Running);
        Assert.Equal(CoverSiteMode.Welcome, status.Mode);
        Assert.Equal("127.0.0.1", status.ListenAddress);
        Assert.Equal(server.BoundPort, status.ListenPort);
        Assert.Equal(new[] { "HTTP/1.1", "HTTP/2" }, status.HttpProtocols);
        var expectedTlsProtocols = IsMacOsNetworkFrameworkNet11Runtime()
            ? new[] { "TLS 1.2" }
            : new[] { "TLS 1.3", "TLS 1.2" };
        Assert.Equal(expectedTlsProtocols, status.TlsProtocols);
        Assert.True(status.HighRiskSelfSignedInUse);
        Assert.False(status.AntiDetectionEligible);
        Assert.True(status.Certificate.HasActiveCertificate);
        Assert.Equal(CertificateSourceKind.SelfSigned, status.Certificate.SourceKind);
        Assert.Equal(CertificateTrustLevel.SelfSigned, status.Certificate.TrustLevel);
        Assert.False(status.Certificate.AntiDetectionEligible);
        var selfSignedWarning = Assert.Single(status.Certificate.Warnings, warning => warning.Code == CertificateWarningCode.SelfSignedInUse);
        Assert.Contains("HIGH RISK", selfSignedWarning.Message, StringComparison.Ordinal);
        Assert.Contains("does not count as anti-detection readiness", selfSignedWarning.Message, StringComparison.Ordinal);
        Assert.Contains(status.Warnings, warning => warning.Contains("HIGH RISK", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, entry => entry.Level == LogLevel.Warning
            && entry.Message.Contains("HIGH RISK", StringComparison.Ordinal)
            && entry.Message.Contains("self-signed", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(logs.Entries, entry => entry.Level == LogLevel.Information && entry.Message.Contains("Cover server listening", StringComparison.Ordinal));

        using var h2Client = CreateHttpsClient(server.BoundPort, status.Certificate.Sha256Fingerprint);
        using var h2Response = await h2Client.SendAsync(Get("/", HttpVersion.Version20));
        Assert.Equal(HttpVersion.Version20, h2Response.Version);
        Assert.Equal(HttpStatusCode.OK, h2Response.StatusCode);
        var home = await h2Response.Content.ReadAsStringAsync();
        Assert.Contains("Example Studio", home, StringComparison.Ordinal);
        Assert.Equal("text/html", h2Response.Content.Headers.ContentType?.MediaType);
        Assert.Contains("default-src 'none'", h2Response.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.False(h2Response.Headers.Contains("Server"));
        Assert.False(h2Response.Headers.Contains("X-Powered-By"));

        using var h1Client = CreateHttpsClient(server.BoundPort, status.Certificate.Sha256Fingerprint);
        using var aboutResponse = await h1Client.SendAsync(Get("/about", HttpVersion.Version11));
        Assert.Equal(HttpVersion.Version11, aboutResponse.Version);
        Assert.Equal(HttpStatusCode.OK, aboutResponse.StatusCode);
        var about = await aboutResponse.Content.ReadAsStringAsync();
        Assert.Contains("A small studio with a simple brief.", about, StringComparison.Ordinal);
        Assert.DoesNotContain("VPN", home + about, StringComparison.OrdinalIgnoreCase);

        var rawProtocols = IsMacOsNetworkFrameworkNet11Runtime()
            ? SslProtocols.Tls12
            : SslProtocols.Tls12 | SslProtocols.Tls13;
        await using var raw = await RawTlsConnection.ConnectAsync(server.BoundPort, "cover.example", rawProtocols, alpn: "http/1.1");
        Assert.True(raw.SslProtocol is SslProtocols.Tls12 or SslProtocols.Tls13);
        Assert.Equal("http/1.1", raw.NegotiatedApplicationProtocol.ToString());
        Assert.NotNull(raw.RemoteLeaf);
        Assert.Equal(status.Certificate.Sha256Fingerprint, Fingerprint(raw.RemoteLeaf!));
        // On the .NET 11 Network.framework path the server and client are explicit TLS 1.2
        // (SecureTransport fallback). Elsewhere the server offers both TLS 1.2 and TLS 1.3: Windows 10
        // Schannel negotiates TLS 1.2, while OpenSSL and newer Schannel versions prefer TLS 1.3.
        Assert.True(raw.SslProtocol is SslProtocols.Tls12 or SslProtocols.Tls13);
        await raw.SendRequestAsync("GET", "/contact", "cover.example");
        var contact = await raw.ReadResponseAsync();
        Assert.Equal(200, contact.StatusCode);
        Assert.Contains("mailto:", contact.BodyText, StringComparison.Ordinal);
        Assert.Equal("no-referrer", contact.Header("Referrer-Policy"));

        // A second request reuses the same TLS connection, proving keep-alive parsing and stable service.
        await raw.SendRequestAsync("GET", "/", "cover.example");
        var second = await raw.ReadResponseAsync();
        Assert.Equal(200, second.StatusCode);
        Assert.Contains("Example Studio", second.BodyText, StringComparison.Ordinal);

        if (!IsMacOsNetworkFrameworkNet11Runtime())
        {
            try
            {
                await using var tls13 = await RawTlsConnection.ConnectAsync(server.BoundPort, "cover.example", SslProtocols.Tls13);
                Assert.Equal(SslProtocols.Tls13, tls13.SslProtocol);
            }
            catch (Exception exception) when (IsPlatformTls13Unsupported(exception))
            {
                // Windows 10 Schannel has no TLS 1.3 implementation (SEC_E_ALGORITHM_MISMATCH).
                // The server still offers TLS 1.2 and is configured to offer TLS 1.3 on capable platforms.
            }
        }

        using var management = new HttpClient { BaseAddress = new Uri("http://127.0.0.1:" + managementPort.ToString(System.Globalization.CultureInfo.InvariantCulture)), Timeout = TimeSpan.FromSeconds(10) };
        using var healthResponse = await management.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, healthResponse.StatusCode);
        Assert.Equal("application/json", healthResponse.Content.Headers.ContentType?.MediaType);
        Assert.Contains("no-store", healthResponse.Headers.GetValues("Cache-Control"));
        using (var health = JsonDocument.Parse(await healthResponse.Content.ReadAsStringAsync()))
        {
            Assert.Equal("ok", health.RootElement.GetProperty("status").GetString());
        }

        using var statusResponse = await management.GetAsync("/status");
        Assert.Equal(HttpStatusCode.OK, statusResponse.StatusCode);
        using (var statusJson = JsonDocument.Parse(await statusResponse.Content.ReadAsStringAsync()))
        {
            var root = statusJson.RootElement;
            Assert.True(root.GetProperty("running").GetBoolean());
            Assert.Equal("Welcome", root.GetProperty("mode").GetString());
            Assert.True(root.GetProperty("highRiskSelfSignedInUse").GetBoolean());
            Assert.False(root.GetProperty("antiDetectionEligible").GetBoolean());
            var expectedActiveTls = IsMacOsNetworkFrameworkNet11Runtime() ? "TLS 1.2" : "TLS 1.3";
            Assert.Contains(root.GetProperty("tlsProtocols").EnumerateArray(), item => item.GetString() == expectedActiveTls);
            var certificate = root.GetProperty("certificate");
            Assert.Equal("SelfSigned", certificate.GetProperty("trustLevel").GetString());
            Assert.True(certificate.GetProperty("highRiskSelfSignedInUse").GetBoolean());
            Assert.False(certificate.GetProperty("antiDetectionEligible").GetBoolean());
            Assert.Contains(certificate.GetProperty("warnings").EnumerateArray(), item => item.GetProperty("code").GetString() == "SelfSignedInUse");
            Assert.Contains(root.GetProperty("warnings").EnumerateArray(), item => item.GetString()?.Contains("HIGH RISK", StringComparison.Ordinal) == true);
        }

        using var headHealth = await management.SendAsync(new HttpRequestMessage(HttpMethod.Head, "/health"));
        Assert.Equal(HttpStatusCode.OK, headHealth.StatusCode);
        Assert.Equal(string.Empty, await headHealth.Content.ReadAsStringAsync());

        using var postHealth = await management.PostAsync("/health", new StringContent(string.Empty));
        Assert.Equal(HttpStatusCode.MethodNotAllowed, postHealth.StatusCode);
        Assert.Equal("GET, HEAD", string.Join(", ", postHealth.Content.Headers.GetValues("Allow")));
        Assert.Contains("method_not_allowed", await postHealth.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        using var missing = await management.GetAsync("/missing");
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Contains("not_found", await missing.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // The public listener is isolated from the status listener: those paths are ordinary 404 pages there.
        foreach (var isolatedPath in new[] { "/health", "/status" })
        {
            using var isolated = await h1Client.SendAsync(Get(isolatedPath, HttpVersion.Version11));
            Assert.Equal(HttpStatusCode.NotFound, isolated.StatusCode);
            Assert.Equal("text/html", isolated.Content.Headers.ContentType?.MediaType);
            var body = await isolated.Content.ReadAsStringAsync();
            Assert.Contains("This page could not be found.", body, StringComparison.Ordinal);
            Assert.DoesNotContain("\"status\":\"ok\"", body, StringComparison.Ordinal);
            Assert.DoesNotContain("highRiskSelfSignedInUse", body, StringComparison.Ordinal);
        }

        var stoppedPort = server.BoundPort;
        await server.StopAsync();
        Assert.False(server.GetStatus().Running);
        await server.StopAsync();
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            using var probe = new TcpClient();
            await probe.ConnectAsync(IPAddress.Loopback, stoppedPort).WaitAsync(TimeSpan.FromSeconds(5));
        });
    }

    [Fact]
    public void NoCertificateSource_FailsFast_WithoutGeneratingSelfSignedFallback()
    {
        var logs = new TestLoggerFactory();
        var options = new CoverServerOptions { ListenAddress = IPAddress.Loopback, ListenPort = 0 };
        Assert.Null(options.Certificates.Source);
        var exception = Assert.Throws<ArgumentException>(() => new CoverServer(options, logs));
        Assert.Contains("Source is required", exception.Message, StringComparison.Ordinal);
        Assert.Contains("never generates", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, entry => entry.Message.Contains("accepted from", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task SelfSignedCertificate_WithoutExplicitOptIn_FailsStartup()
    {
        var logs = new TestLoggerFactory();
        await using var server = new CoverServer(WelcomeOptions(SelfSignedCertificateSource.Create(["cover.example"]), ["cover.example"], allowSelfSigned: false), logs);
        var exception = await Assert.ThrowsAsync<CoverServerStartupException>(() => server.StartAsync());
        Assert.Contains("Refusing a self-signed certificate", exception.Message, StringComparison.Ordinal);
        Assert.False(server.GetStatus().Running);
        Assert.False(server.CertificateStatus.HasActiveCertificate);
        Assert.False(server.CertificateStatus.HighRiskSelfSignedInUse);
        Assert.Contains(logs.Entries, entry => entry.Level == LogLevel.Error && entry.Message.Contains("initial load failed; HTTPS cannot start", StringComparison.Ordinal));
        Assert.DoesNotContain(logs.Entries, entry => entry.Message.Contains("Cover certificate accepted", StringComparison.Ordinal));
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.StartAsync());
        await server.StopAsync();
    }

    [Fact]
    public async Task ExplicitPort_AndHttp2Only_AreApplied()
    {
        var reserved = new TcpListener(IPAddress.Loopback, 0);
        reserved.Start();
        int chosenPort;
        try { chosenPort = ((IPEndPoint)reserved.LocalEndpoint).Port; }
        finally { reserved.Stop(); }

        await using var server = new CoverServer(new CoverServerOptions
        {
            ListenAddress = IPAddress.Loopback,
            ListenPort = chosenPort,
            EnableHttp1 = false,
            EnableHttp2 = true,
            TlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            Certificates = new CoverCertificateOptions
            {
                Source = SelfSignedCertificateSource.Create(["cover.example"]),
                Domains = ["cover.example"],
                ExplicitlyAllowSelfSigned = true,
            },
        });
        await server.StartAsync();
        Assert.Equal(chosenPort, server.BoundPort);
        var status = server.GetStatus();
        Assert.Equal(new[] { "HTTP/2" }, status.HttpProtocols);
        Assert.Equal(chosenPort, status.ListenPort);
        Assert.Null(status.ManagementPort);
        Assert.Null(server.BoundManagementPort);

        using var client = CreateHttpsClient(server.BoundPort, status.Certificate.Sha256Fingerprint);
        using var response = await client.SendAsync(Get("/", HttpVersion.Version20));
        Assert.Equal(HttpVersion.Version20, response.Version);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Example Studio", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Tls12OnlyOption_NegotiatesTls12()
    {
        var logs = new TestLoggerFactory();
        await using var server = new CoverServer(new CoverServerOptions
        {
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            TlsProtocols = SslProtocols.Tls12,
            EnableHttp2 = false,
            Certificates = new CoverCertificateOptions
            {
                Source = SelfSignedCertificateSource.Create(["cover.example"]),
                Domains = ["cover.example"],
                ExplicitlyAllowSelfSigned = true,
            },
        }, logs);
        await server.StartAsync();
        Assert.Equal(new[] { "TLS 1.2" }, server.GetStatus().TlsProtocols);
        try
        {
            await using var raw = await RawTlsConnection.ConnectAsync(server.BoundPort, "cover.example");
            Assert.Equal(SslProtocols.Tls12, raw.SslProtocol);
            await raw.SendRequestAsync("GET", "/", "cover.example");
            var response = await raw.ReadResponseAsync();
            Assert.Equal(200, response.StatusCode);
        }
        catch (Exception exception)
        {
            var transcript = string.Join(" || ", logs.Entries.Select(entry => $"{entry.Level} {entry.Category}: {entry.Message}"));
            throw new InvalidOperationException("TLS handshake diagnostic transcript: " + transcript, exception);
        }
    }

    [Fact]
    public async Task Ipv6LoopbackAddress_IsSupported()
    {
        if (!Socket.OSSupportsIPv6) return;
        await using var server = new CoverServer(new CoverServerOptions
        {
            ListenAddress = IPAddress.IPv6Loopback,
            ListenPort = 0,
            EnableHttp2 = false,
            TlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            Certificates = new CoverCertificateOptions
            {
                Source = SelfSignedCertificateSource.Create(["cover.example"]),
                Domains = ["cover.example"],
                ExplicitlyAllowSelfSigned = true,
            },
        });
        await server.StartAsync();
        Assert.Equal("::1", server.GetStatus().ListenAddress);
        using var client = CreateHttpsClient(server.BoundPort, server.CertificateStatus.Sha256Fingerprint, "::1");
        using var response = await client.GetAsync("/");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Example Studio", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    // Raw flag values avoid referencing obsolete protocol members: None=0, Tls=192, Tls11=768, Ssl3=48, Tls12=3072.
    [Theory]
    [InlineData(0)]
    [InlineData(192)]
    [InlineData(768)]
    [InlineData(3072 | 192)]
    [InlineData(3072 | 48)]
    public async Task UnsupportedTlsVersions_AreRejected(int rawProtocols)
    {
        var tlsProtocols = (SslProtocols)rawProtocols;
        await using var source = SelfSignedCertificateSource.Create(["cover.example"]);
        var exception = Assert.Throws<ArgumentException>(() => new CoverServer(new CoverServerOptions
        {
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            TlsProtocols = tlsProtocols,
            Certificates = new CoverCertificateOptions { Source = source, Domains = ["cover.example"], ExplicitlyAllowSelfSigned = true },
        }));
        Assert.Contains("TLS 1.2 and/or TLS 1.3", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task InvalidServerOptions_AreRejected()
    {
        await using var source = SelfSignedCertificateSource.Create(["cover.example"]);
        CoverServerOptions Valid() => new()
        {
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            Certificates = new CoverCertificateOptions { Source = source, Domains = ["cover.example"], ExplicitlyAllowSelfSigned = true },
        };
        var noneProtocols = Valid();
        Assert.Throws<ArgumentException>(() => new CoverServer(new CoverServerOptions
        {
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            EnableHttp1 = false,
            EnableHttp2 = false,
            Certificates = new CoverCertificateOptions { Source = source, Domains = ["cover.example"], ExplicitlyAllowSelfSigned = true },
        }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new CoverServer(new CoverServerOptions { ListenAddress = IPAddress.Loopback, ListenPort = -1, Certificates = Valid().Certificates }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new CoverServer(new CoverServerOptions { ListenAddress = IPAddress.Loopback, ListenPort = 65536, Certificates = Valid().Certificates }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new CoverServer(new CoverServerOptions { ListenAddress = IPAddress.Loopback, ListenPort = 8443, ManagementPort = -1, Certificates = Valid().Certificates }));
        Assert.Throws<ArgumentException>(() => new CoverServer(new CoverServerOptions { ListenAddress = IPAddress.Loopback, ListenPort = 8443, ManagementPort = 8443, Certificates = Valid().Certificates }));
        Assert.Throws<ArgumentException>(() => new CoverServer(new CoverServerOptions { Mode = CoverSiteMode.Static, ListenAddress = IPAddress.Loopback, ListenPort = 0, Certificates = Valid().Certificates }));
        Assert.Throws<ArgumentException>(() => new CoverServer(new CoverServerOptions { Mode = CoverSiteMode.Mirror, ListenAddress = IPAddress.Loopback, ListenPort = 0, Certificates = Valid().Certificates }));
        Assert.Throws<ArgumentException>(() => new CoverServer(new CoverServerOptions { Mode = (CoverSiteMode)42, ListenAddress = IPAddress.Loopback, ListenPort = 0, Certificates = Valid().Certificates }));
        Assert.NotNull(noneProtocols);
    }

    [Fact]
    public async Task StaticMode_ServesFilesOverTls_WithPrefixPreprocessorAndTraversalBlocked()
    {
        using var root = new TestDirectory();
        root.WriteText("site/index.html", "<!DOCTYPE html><title>Static fixture</title><h1>Static home</h1>");
        root.WriteText("site/docs/readme.txt", "static-readme-content");
        root.WriteText("outside-secret.txt", "must-not-be-served");
        var logs = new TestLoggerFactory();
        await using var server = new CoverServer(new CoverServerOptions
        {
            Mode = CoverSiteMode.Static,
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            TlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            Static = new StaticSiteOptions { RootDirectory = root.DirectoryOf("site"), PathPrefix = "/site" },
            Certificates = new CoverCertificateOptions
            {
                Source = SelfSignedCertificateSource.Create(["cover.example"]),
                Domains = ["cover.example"],
                ExplicitlyAllowSelfSigned = true,
            },
            Preprocessor = async (context, cancellationToken) =>
            {
                if (context.Request.Path != "/gate") return false;
                context.Response.StatusCode = StatusCodes.Status200OK;
                context.Response.ContentType = "text/plain; charset=utf-8";
                await context.Response.WriteAsync("gate-ok", cancellationToken);
                return true;
            },
        }, logs);
        await server.StartAsync();

        using var client = CreateHttpsClient(server.BoundPort, server.CertificateStatus.Sha256Fingerprint);
        using (var home = await client.GetAsync("/site/"))
        {
            Assert.Equal(HttpStatusCode.OK, home.StatusCode);
            Assert.Contains("Static home", await home.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }
        using (var readme = await client.GetAsync("/site/docs/readme.txt"))
        {
            Assert.Equal(HttpStatusCode.OK, readme.StatusCode);
            Assert.Equal("static-readme-content", await readme.Content.ReadAsStringAsync());
            Assert.Equal("text/plain", readme.Content.Headers.ContentType?.MediaType);
        }
        using (var gate = await client.GetAsync("/gate"))
        {
            Assert.Equal(HttpStatusCode.OK, gate.StatusCode);
            Assert.Equal("gate-ok", await gate.Content.ReadAsStringAsync());
        }
        using (var outside = await client.GetAsync("/site/../outside-secret.txt"))
        {
            Assert.Equal(HttpStatusCode.NotFound, outside.StatusCode);
            Assert.DoesNotContain("must-not-be-served", await outside.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }

        await using var raw = await RawTlsConnection.ConnectAsync(server.BoundPort, "cover.example");
        await raw.SendRequestAsync("GET", "/site/%2e%2e/outside-secret.txt", "cover.example");
        var traversal = await raw.ReadResponseAsync();
        Assert.Equal(404, traversal.StatusCode);
        Assert.DoesNotContain("must-not-be-served", traversal.BodyText, StringComparison.Ordinal);
    }
}
