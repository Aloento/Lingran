using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using TsubasaSharp.Cover.Certificates;
using Xunit;

namespace TsubasaSharp.Cover.Tests;

[Collection("CoverServer")]
public sealed class CoverServerListenerTests
{
    private const SslProtocols CompatibilityTls = SslProtocols.Tls12 | SslProtocols.Tls13;

    private static string Fingerprint(X509Certificate2 certificate) => Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));

    private static CoverCertificateOptions Certificate() => new()
    {
        Source = SelfSignedCertificateSource.Create(["cover.example"]),
        Domains = ["cover.example"],
        ExplicitlyAllowSelfSigned = true,
    };

    private static HttpClient CreateHttpsClient(int port, string expectedFingerprint)
    {
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, certificate, _, _) =>
            {
                if (certificate is null) return false;
                var leaf = certificate as X509Certificate2 ?? X509CertificateLoader.LoadCertificate(certificate.RawData);
                return string.Equals(Fingerprint(leaf), expectedFingerprint, StringComparison.Ordinal);
            },
        };
        return new HttpClient(handler)
        {
            BaseAddress = new Uri("https://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture)),
            Timeout = TimeSpan.FromSeconds(15),
        };
    }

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

    [Fact]
    public async Task DefaultTlsConfiguration_OffersOnlyTls13_AndRejectsTls12()
    {
        var logs = new TestLoggerFactory();
        await using var server = new CoverServer(new CoverServerOptions
        {
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            ManagementPort = 0,
            Certificates = Certificate(),
        }, logs);
        await server.StartAsync();

        var status = server.GetStatus();
        Assert.Equal(new[] { "TLS 1.3" }, status.TlsProtocols);
        Assert.False(status.AntiDetectionEligible);
        Assert.DoesNotContain(status.Warnings, warning => warning.Contains("TLS 1.2 is explicitly enabled", StringComparison.Ordinal));
        Assert.Equal("public", Assert.Single(status.Listeners).Id);
        Assert.Equal(server.BoundPort, status.Listeners[0].ListenPort);

        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using var tls12 = await RawTlsConnection.ConnectAsync(server.BoundPort, "cover.example", SslProtocols.Tls12, alpn: "http/1.1");
        });

        // Only the positive TLS 1.3 handshake is gated on the broken .NET 11 Network.framework
        // runtime path; the listener configuration and TLS 1.2 rejection assertions above still run.
        if (!IsMacOsNetworkFrameworkNet11Runtime())
        {
            try
            {
                await using var tls13 = await RawTlsConnection.ConnectAsync(server.BoundPort, "cover.example", SslProtocols.Tls13, alpn: "http/1.1");
                Assert.Equal(SslProtocols.Tls13, tls13.SslProtocol);
                await tls13.SendRequestAsync("GET", "/about", "cover.example");
                var response = await tls13.ReadResponseAsync();
                Assert.Equal(200, response.StatusCode);
                Assert.Contains("Example Studio", response.BodyText, StringComparison.Ordinal);
            }
            catch (Exception exception) when (IsPlatformTls13Unsupported(exception))
            {
                // Windows 10 Schannel has no TLS 1.3 provider. Linux/OpenSSL and newer Windows
                // installations exercise the complete TLS 1.3 request path; this host still proves
                // that the server rejected TLS 1.2 and advertised TLS 1.3 as its only protocol.
            }
        }
    }

    [Fact]
    public async Task ExplicitTls12_IsACompatibilityMode_WithPersistentWarningAndNoAntiDetectionEligibility()
    {
        var logs = new TestLoggerFactory();
        await using var server = new CoverServer(new CoverServerOptions
        {
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            TlsProtocols = CompatibilityTls,
            Certificates = Certificate(),
        }, logs);
        await server.StartAsync();

        var status = server.GetStatus();
        Assert.Equal(new[] { "TLS 1.3", "TLS 1.2" }, status.TlsProtocols);
        Assert.Contains(status.Warnings, warning => warning.Contains("TLS 1.2 is explicitly enabled", StringComparison.Ordinal));
        Assert.Contains(status.Warnings, warning => warning.Contains("HIGH RISK", StringComparison.Ordinal));
        Assert.False(status.AntiDetectionEligible);
        Assert.Contains(logs.Entries, entry => entry.Level == LogLevel.Warning
            && entry.Message.Contains("TLS 1.2 is explicitly enabled", StringComparison.Ordinal));
    }

    [Fact]
    public async Task SelfSignedModeWithoutALogger_WritesTheHighRiskNoticeToStderrOnEveryStart()
    {
        var original = Console.Error;
        using var capture = new StringWriter(CultureInfo.InvariantCulture);
        try
        {
            Console.SetError(capture);
            for (var attempt = 0; attempt < 2; attempt++)
            {
                await using var server = new CoverServer(new CoverServerOptions
                {
                    ListenAddress = IPAddress.Loopback,
                    ListenPort = 0,
                    TlsProtocols = CompatibilityTls,
                    Certificates = Certificate(),
                });
                await server.StartAsync();
                await server.StopAsync();
            }
        }
        finally
        {
            Console.SetError(original);
        }

        var written = capture.ToString();
        var highRiskLines = written.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(line => line.Contains("HIGH RISK", StringComparison.Ordinal)).ToArray();
        Assert.True(highRiskLines.Length >= 2, "Expected a visible high-risk line for each of the two starts. Output: " + written);
        Assert.All(highRiskLines, line => Assert.Contains("self-signed", line, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(written.Split('\n'), warning => warning.Contains("TLS 1.2 is explicitly enabled", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ListenerArray_BindsEnabledListenersIndependently_AndMapsTheirPortsAndProtocols()
    {
        var logs = new TestLoggerFactory();
        await using var server = new CoverServer(new CoverServerOptions
        {
            Mode = CoverSiteMode.Welcome,
            ManagementPort = 0,
            TlsProtocols = CompatibilityTls,
            Certificates = Certificate(),
            Listeners =
            [
                new CoverListenerOptions
                {
                    Id = "http2-only",
                    ListenAddress = IPAddress.Loopback,
                    ListenPort = 0,
                    EnableHttp1 = false,
                    EnableHttp2 = true,
                    PublicHostNames = ["cover.example"],
                },
                new CoverListenerOptions
                {
                    Id = "http1-only",
                    ListenAddress = IPAddress.Loopback,
                    ListenPort = 0,
                    EnableHttp1 = true,
                    EnableHttp2 = false,
                    PublicHostNames = ["notes.example"],
                },
                new CoverListenerOptions
                {
                    Id = "disabled",
                    ListenAddress = IPAddress.Loopback,
                    ListenPort = 0,
                    Enabled = false,
                },
            ],
        }, logs);
        await server.StartAsync();

        var status = server.GetStatus();
        Assert.Equal(2, status.Listeners.Count);
        Assert.Equal("http2-only", status.Listeners[0].Id);
        Assert.Equal(new[] { "HTTP/2" }, status.Listeners[0].HttpProtocols);
        Assert.Equal(new[] { "cover.example" }, status.Listeners[0].PublicHostNames);
        Assert.Equal("http1-only", status.Listeners[1].Id);
        Assert.Equal(new[] { "HTTP/1.1" }, status.Listeners[1].HttpProtocols);
        Assert.Equal(new[] { "notes.example" }, status.Listeners[1].PublicHostNames);
        Assert.DoesNotContain(status.Listeners, listener => listener.Id == "disabled");
        Assert.All(status.Listeners, listener => Assert.True(listener.ListenPort > 0));
        Assert.NotEqual(status.Listeners[0].ListenPort, status.Listeners[1].ListenPort);
        Assert.Equal(status.Listeners[0].ListenPort, server.BoundPort);
        Assert.Equal(status.Listeners[0].ListenPort, status.ListenPort);
        Assert.Equal("127.0.0.1", status.ListenAddress);
        Assert.NotNull(server.BoundManagementPort);

        var fingerprint = server.CertificateStatus.Sha256Fingerprint!;
        using (var h2Client = CreateHttpsClient(status.Listeners[0].ListenPort, fingerprint))
        {
            using var response = await h2Client.SendAsync(new HttpRequestMessage(HttpMethod.Get, "/")
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            });
            Assert.Equal(HttpVersion.Version20, response.Version);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Contains("Example Studio", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }
        using (var h1Client = CreateHttpsClient(status.Listeners[1].ListenPort, fingerprint))
        {
            using var response = await h1Client.SendAsync(new HttpRequestMessage(HttpMethod.Get, "/about")
            {
                Version = HttpVersion.Version11,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            });
            Assert.Equal(HttpVersion.Version11, response.Version);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Contains("A small studio with a simple brief.", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task InvalidListenerArrays_AreRejectedBeforeAnyListenerStarts()
    {
        await using var source = SelfSignedCertificateSource.Create(["cover.example"]);
        CoverServerOptions Options(IReadOnlyList<CoverListenerOptions> listeners, int? managementPort = null) => new()
        {
            Listeners = listeners,
            ManagementPort = managementPort,
            Certificates = new CoverCertificateOptions { Source = source, Domains = ["cover.example"], ExplicitlyAllowSelfSigned = true },
        };
        CoverListenerOptions Valid(string id = "one", int port = 0) => new() { Id = id, ListenAddress = IPAddress.Loopback, ListenPort = port };

        Assert.ThrowsAny<ArgumentException>(() => new CoverServer(Options([])));
        Assert.ThrowsAny<ArgumentException>(() => new CoverServer(Options([new CoverListenerOptions { Id = "disabled", ListenAddress = IPAddress.Loopback, Enabled = false }])));
        Assert.ThrowsAny<ArgumentException>(() => new CoverServer(Options([Valid("same"), Valid("SAME")])));
        Assert.ThrowsAny<ArgumentException>(() => new CoverServer(Options([Valid(" ")])));
        Assert.ThrowsAny<ArgumentException>(() => new CoverServer(Options([Valid("bad id")])));
        Assert.ThrowsAny<ArgumentOutOfRangeException>(() => new CoverServer(Options([Valid("bad-port", 65536)])));
        Assert.ThrowsAny<ArgumentException>(() => new CoverServer(Options([new CoverListenerOptions { Id = "none", ListenAddress = IPAddress.Loopback, EnableHttp1 = false, EnableHttp2 = false }])));
        Assert.ThrowsAny<ArgumentException>(() => new CoverServer(Options([new CoverListenerOptions { Id = "duplicate", ListenAddress = IPAddress.Loopback, ListenPort = 8443 }, new CoverListenerOptions { Id = "duplicate-bind", ListenAddress = IPAddress.Loopback, ListenPort = 8443 }])));
        Assert.ThrowsAny<ArgumentException>(() => new CoverServer(Options([new CoverListenerOptions { Id = "host", ListenAddress = IPAddress.Loopback, PublicHostNames = ["localhost"] }])));
        Assert.ThrowsAny<ArgumentException>(() => new CoverServer(Options([new CoverListenerOptions { Id = "host", ListenAddress = IPAddress.Loopback, PublicHostNames = ["bad host.example"] }])));
        Assert.ThrowsAny<ArgumentException>(() => new CoverServer(Options([new CoverListenerOptions { Id = "one", ListenAddress = IPAddress.Loopback, ListenPort = 8443 }], managementPort: 8443)));
        await Task.CompletedTask;
    }

    [Fact]
    public async Task StartFailureOnALaterListener_RollsBackEveryEarlierListener()
    {
        var firstProbe = new TcpListener(IPAddress.Loopback, 0);
        firstProbe.Start();
        var firstPort = ((IPEndPoint)firstProbe.LocalEndpoint).Port;
        firstProbe.Stop();
        using var occupied = new TcpListener(IPAddress.Loopback, 0);
        occupied.Start();
        var occupiedPort = ((IPEndPoint)occupied.LocalEndpoint).Port;

        await using var server = new CoverServer(new CoverServerOptions
        {
            ManagementPort = 0,
            TlsProtocols = CompatibilityTls,
            Certificates = Certificate(),
            Listeners =
            [
                new CoverListenerOptions { Id = "first", ListenAddress = IPAddress.Loopback, ListenPort = firstPort },
                new CoverListenerOptions { Id = "blocked", ListenAddress = IPAddress.Loopback, ListenPort = occupiedPort },
            ],
        });

        await Assert.ThrowsAnyAsync<Exception>(() => server.StartAsync());
        Assert.False(server.GetStatus().Running);
        Assert.Equal(0, server.BoundPort);
        Assert.Null(server.BoundManagementPort);

        var rebound = false;
        var deadline = DateTime.UtcNow.AddSeconds(3);
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                var probe = new TcpListener(IPAddress.Loopback, firstPort);
                probe.Start();
                probe.Stop();
                rebound = true;
                break;
            }
            catch (SocketException)
            {
                await Task.Delay(50);
            }
        }
        Assert.True(rebound, "The earlier listener stayed bound after a later listener failed to start.");
    }
}
