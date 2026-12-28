using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using TsubasaSharp.V1.Cover.Certificates;
using Xunit;

namespace TsubasaSharp.V1.Cover.Tests;

[Collection("CoverServer")]
public sealed class ManagementRequestPolicyTests
{
    private sealed record ManagementResponse(int StatusCode, IReadOnlyDictionary<string, string> Headers, string Body);

    private static CoverServerOptions Options() => new()
    {
        Mode = CoverSiteMode.Welcome,
        ListenAddress = IPAddress.Loopback,
        ListenPort = 0,
        ManagementPort = 0,
        TlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        Certificates = new CoverCertificateOptions
        {
            Source = SelfSignedCertificateSource.Create(["cover.example"]),
            Domains = ["cover.example"],
            ExplicitlyAllowSelfSigned = true,
        },
    };

    private static async Task<CoverServer> StartAsync()
    {
        var server = new CoverServer(Options());
        try
        {
            await server.StartAsync();
            return server;
        }
        catch
        {
            await server.DisposeAsync();
            throw;
        }
    }

    private static string Request(string method, string path, string? host, IEnumerable<string>? origins = null)
    {
        var builder = new StringBuilder();
        builder.Append(method).Append(' ').Append(path).Append(" HTTP/1.1\r\n");
        if (host is not null) builder.Append("Host: ").Append(host).Append("\r\n");
        if (origins is not null)
        {
            foreach (var origin in origins) builder.Append("Origin: ").Append(origin).Append("\r\n");
        }
        builder.Append("Connection: close\r\n\r\n");
        return builder.ToString();
    }

    private static async Task<ManagementResponse> SendRawAsync(int port, string request)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        await using var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request));
        await stream.FlushAsync();
        using var reader = new StreamReader(stream, new UTF8Encoding(false, true), detectEncodingFromByteOrderMarks: false, bufferSize: 1024, leaveOpen: false);
        var statusLine = await reader.ReadLineAsync();
        Assert.False(string.IsNullOrEmpty(statusLine));
        var statusParts = statusLine!.Split(' ', 3);
        var statusCode = int.Parse(statusParts[1], CultureInfo.InvariantCulture);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? line;
        while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync()))
        {
            var separator = line.IndexOf(':');
            if (separator > 0) headers[line[..separator].Trim()] = line[(separator + 1)..].Trim();
        }
        return new ManagementResponse(statusCode, headers, await reader.ReadToEndAsync());
    }

    private static string Expand(string template, int port, int otherPort) => template
        .Replace("{PORT}", port.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
        .Replace("{OTHER}", otherPort.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal);

    private static int OtherPort(int port) => port == 65535 ? 1 : port + 1;

    private static void AssertNoCors(ManagementResponse response)
    {
        Assert.DoesNotContain("Access-Control-Allow-Origin", response.Headers.Keys, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain("Access-Control-Allow-Credentials", response.Headers.Keys, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain("Vary", response.Headers.Keys, StringComparer.OrdinalIgnoreCase);
    }

    private static void AssertManagementHeaders(ManagementResponse response)
    {
        Assert.Equal("application/json", response.Headers["Content-Type"].Split(';')[0].Trim());
        Assert.Equal("no-store", response.Headers["Cache-Control"]);
        Assert.Equal("nosniff", response.Headers["X-Content-Type-Options"]);
        Assert.Equal("no-referrer", response.Headers["Referrer-Policy"]);
        AssertNoCors(response);
    }

    private static void AssertValidStatus(ManagementResponse response)
    {
        Assert.Equal(200, response.StatusCode);
        AssertManagementHeaders(response);
        using var document = JsonDocument.Parse(response.Body);
        Assert.True(document.RootElement.GetProperty("running").GetBoolean());
    }

    private static void AssertRejected(ManagementResponse response, int statusCode, string error, string? forbidden)
    {
        Assert.Equal(statusCode, response.StatusCode);
        AssertManagementHeaders(response);
        Assert.Contains("\"error\":\"" + error + "\"", response.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("\"running\"", response.Body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\"certificate\"", response.Body, StringComparison.OrdinalIgnoreCase);
        if (forbidden is not null)
        {
            Assert.DoesNotContain(forbidden, response.Body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(forbidden, string.Join("\n", response.Headers.Select(pair => pair.Key + ": " + pair.Value)), StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task LoopbackAuthoritiesWithoutOrigin_AreAcceptedForStatusAndHealth()
    {
        await using var server = await StartAsync();
        var port = server.BoundManagementPort!.Value;
        var authorities = new[]
        {
            "127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture),
            "localhost:" + port.ToString(CultureInfo.InvariantCulture),
            "LOCALHOST:" + port.ToString(CultureInfo.InvariantCulture),
            "[::1]:" + port.ToString(CultureInfo.InvariantCulture),
            "[0:0:0:0:0:0:0:1]:" + port.ToString(CultureInfo.InvariantCulture),
        };
        foreach (var authority in authorities)
        {
            var status = await SendRawAsync(port, Request("GET", "/status", authority));
            AssertValidStatus(status);
            var health = await SendRawAsync(port, Request("GET", "/health", authority));
            Assert.Equal(200, health.StatusCode);
            AssertManagementHeaders(health);
            Assert.Equal("{\"status\":\"ok\"}", health.Body);
        }

        var head = await SendRawAsync(port, Request("HEAD", "/status", "localhost:" + port.ToString(CultureInfo.InvariantCulture)));
        Assert.Equal(200, head.StatusCode);
        AssertManagementHeaders(head);
        Assert.Equal(string.Empty, head.Body);
    }

    [Fact]
    public async Task MatchingSameOriginOrigins_AreAccepted()
    {
        await using var server = await StartAsync();
        var port = server.BoundManagementPort!.Value;
        var portText = port.ToString(CultureInfo.InvariantCulture);
        var pairs = new[]
        {
            (Host: "127.0.0.1:" + portText, Origin: "http://127.0.0.1:" + portText),
            (Host: "localhost:" + portText, Origin: "http://LOCALHOST:" + portText),
            (Host: "LOCALHOST:" + portText, Origin: "HTTP://localhost:" + portText),
            (Host: "[::1]:" + portText, Origin: "http://[::1]:" + portText),
        };
        foreach (var pair in pairs)
        {
            var status = await SendRawAsync(port, Request("GET", "/status", pair.Host, [pair.Origin]));
            AssertValidStatus(status);
            var health = await SendRawAsync(port, Request("GET", "/health", pair.Host, [pair.Origin]));
            Assert.Equal(200, health.StatusCode);
            AssertManagementHeaders(health);
        }
    }

    [Fact]
    public void OmittedPorts_AreAcceptedOnlyForBoundPort80()
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Host = "localhost";
        Assert.Equal(ManagementRequestRejection.None, ManagementRequestPolicy.Validate(context, 80));
        Assert.Equal(ManagementRequestRejection.InvalidHost, ManagementRequestPolicy.Validate(context, 81));

        context.Request.Headers.Host = "[::1]";
        context.Request.Headers.Origin = "http://[::1]";
        Assert.Equal(ManagementRequestRejection.None, ManagementRequestPolicy.Validate(context, 80));
        Assert.Equal(ManagementRequestRejection.InvalidHost, ManagementRequestPolicy.Validate(context, 8080));

        context.Request.Headers.Host = "127.0.0.1:80";
        context.Request.Headers.Origin = "http://127.0.0.1";
        Assert.Equal(ManagementRequestRejection.None, ManagementRequestPolicy.Validate(context, 80));

        context.Request.Headers.Host = "127.0.0.1:80";
        context.Request.Headers.Origin = "http://127.0.0.1:80";
        Assert.Equal(ManagementRequestRejection.None, ManagementRequestPolicy.Validate(context, 80));
    }

    [Theory]
    [InlineData("attacker.example:{PORT}")]
    [InlineData("attacker.example")]
    [InlineData("127.0.0.1:{OTHER}")]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.2:{PORT}")]
    [InlineData("localhost")]
    [InlineData("localhost.:{PORT}")]
    [InlineData("localhost.attacker.example:{PORT}")]
    [InlineData("[::1]:{OTHER}")]
    [InlineData("[::1]")]
    [InlineData("[::ffff:127.0.0.1]:{PORT}")]
    [InlineData("127.000.000.001:{PORT}")]
    public async Task InvalidLoopbackAuthorities_AreRejectedBeforeEveryManagementEndpoint(string hostTemplate)
    {
        await using var server = await StartAsync();
        var port = server.BoundManagementPort!.Value;
        var host = Expand(hostTemplate, port, OtherPort(port));
        var forbidden = host.Contains("attacker", StringComparison.OrdinalIgnoreCase) ? "attacker" : null;
        foreach (var target in new[] { ("GET", "/status"), ("GET", "/health"), ("GET", "/missing"), ("POST", "/status") })
        {
            var response = await SendRawAsync(port, Request(target.Item1, target.Item2, host));
            AssertRejected(response, 400, "invalid_host", forbidden);
        }
    }

    [Fact]
    public async Task MalformedAndMissingHostHeaders_AreRejectedWithoutReflectionOrStatus()
    {
        await using var server = await StartAsync();
        var port = server.BoundManagementPort!.Value;
        var portText = port.ToString(CultureInfo.InvariantCulture);
        var malformed = new[]
        {
            "user@127.0.0.1:" + portText,
            "127.0.0.1:0" + portText,
            "bad host:" + portText,
            "127.0.0.1:99999",
            "127.0.0.1:" + portText + ":80",
            "127.0.0.1:" + portText + ",evil.example",
        };
        foreach (var host in malformed)
        {
            var response = await SendRawAsync(port, Request("GET", "/status", host));
            Assert.Equal(400, response.StatusCode);
            // Kestrel rejects some malformed header syntax itself with an empty 400;
            // syntactically valid but non-local authorities are covered by the strict theory above.
            if (response.Body.Length > 0)
                Assert.Contains("\"error\":\"invalid_host\"", response.Body, StringComparison.Ordinal);
            Assert.DoesNotContain("\"running\"", response.Body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("evil.example", response.Body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(response.Headers, pair => pair.Key.Contains("evil.example", StringComparison.OrdinalIgnoreCase) || pair.Value.Contains("evil.example", StringComparison.OrdinalIgnoreCase));
        }

        var missing = await SendRawAsync(port, "GET /status HTTP/1.1\r\nConnection: close\r\n\r\n");
        Assert.Equal(400, missing.StatusCode);
        Assert.DoesNotContain("\"running\"", missing.Body, StringComparison.OrdinalIgnoreCase);

        var http10WithoutHost = await SendRawAsync(port, "GET /status HTTP/1.0\r\n\r\n");
        AssertRejected(http10WithoutHost, 400, "invalid_host", null);

        var duplicate = await SendRawAsync(port, "GET /status HTTP/1.1\r\nHost: 127.0.0.1:" + portText + "\r\nHost: localhost:" + portText + "\r\nConnection: close\r\n\r\n");
        Assert.Equal(400, duplicate.StatusCode);
        Assert.DoesNotContain("\"running\"", duplicate.Body, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("127.0.0.1:{PORT}", "http://attacker.example:{PORT}")]
    [InlineData("127.0.0.1:{PORT}", "http://localhost:{PORT}")]
    [InlineData("localhost:{PORT}", "http://127.0.0.1:{PORT}")]
    [InlineData("127.0.0.1:{PORT}", "http://127.0.0.1:{OTHER}")]
    [InlineData("127.0.0.1:{PORT}", "http://127.0.0.1")]
    [InlineData("127.0.0.1:{PORT}", "https://127.0.0.1:{PORT}")]
    [InlineData("127.0.0.1:{PORT}", "null")]
    [InlineData("127.0.0.1:{PORT}", "")]
    [InlineData("127.0.0.1:{PORT}", "http://127.0.0.1:{PORT}/")]
    [InlineData("127.0.0.1:{PORT}", "http://127.0.0.1:{PORT}/path")]
    [InlineData("127.0.0.1:{PORT}", "http://user@127.0.0.1:{PORT}")]
    [InlineData("127.0.0.1:{PORT}", "http://127.0.0.1:{PORT},http://localhost:{PORT}")]
    [InlineData("[::1]:{PORT}", "http://[::1]:{OTHER}")]
    [InlineData("[::1]:{PORT}", "http://localhost:{PORT}")]
    [InlineData("[::1]:{PORT}", "http://127.0.0.1:{PORT}")]
    [InlineData("localhost:{PORT}", "http://localhost:{OTHER}")]
    [InlineData("localhost:{PORT}", "http://localhost")]
    [InlineData("127.0.0.1:{PORT}", "http://[::ffff:127.0.0.1]:{PORT}")]
    public async Task CrossOriginOrMalformedOrigins_AreRejectedWithoutStatusOrReflection(string hostTemplate, string originTemplate)
    {
        await using var server = await StartAsync();
        var port = server.BoundManagementPort!.Value;
        var host = Expand(hostTemplate, port, OtherPort(port));
        var origin = Expand(originTemplate, port, OtherPort(port));
        var forbidden = origin.Contains("attacker", StringComparison.OrdinalIgnoreCase) ? "attacker" : null;
        var response = await SendRawAsync(port, Request("GET", "/status", host, [origin]));
        AssertRejected(response, 403, "invalid_origin", forbidden);
    }

    [Fact]
    public async Task CrossOrigin_IsRejectedAcrossManagementPathsAndMethods()
    {
        await using var server = await StartAsync();
        var port = server.BoundManagementPort!.Value;
        var portText = port.ToString(CultureInfo.InvariantCulture);
        var host = "localhost:" + portText;
        var origin = "http://attacker.example:" + portText;
        foreach (var target in new[] { ("GET", "/status"), ("GET", "/health"), ("GET", "/missing"), ("POST", "/status"), ("POST", "/health") })
        {
            var response = await SendRawAsync(port, Request(target.Item1, target.Item2, host, [origin]));
            AssertRejected(response, 403, "invalid_origin", "attacker");
        }

        var head = await SendRawAsync(port, Request("HEAD", "/status", host, [origin]));
        Assert.Equal(403, head.StatusCode);
        AssertManagementHeaders(head);
        Assert.Equal(string.Empty, head.Body);

        var sameOrigin = "http://" + host;
        var duplicate = await SendRawAsync(port, Request("GET", "/status", host, [sameOrigin, sameOrigin]));
        AssertRejected(duplicate, 403, "invalid_origin", "attacker");
    }

    [Fact]
    public async Task ForeignHostWithForeignOrigin_IsRejectedWithoutLeakingStatus()
    {
        await using var server = await StartAsync();
        var port = server.BoundManagementPort!.Value;
        var portText = port.ToString(CultureInfo.InvariantCulture);
        var cases = new[]
        {
            (Host: "attacker.example", Origin: "http://attacker.example"),
            (Host: "attacker.example:" + portText, Origin: "http://attacker.example:" + portText),
            (Host: "attacker.example", Origin: "http://attacker.example:" + portText),
        };
        foreach (var testCase in cases)
        {
            var response = await SendRawAsync(port, Request("GET", "/status", testCase.Host, [testCase.Origin]));
            AssertRejected(response, 400, "invalid_host", "attacker");
        }
    }

    [Fact]
    public async Task PublicHttpsHostHeaderAndOrigin_CannotReachManagementSurface()
    {
        await using var server = await StartAsync();
        var port = server.BoundPort;
        var managementPort = server.BoundManagementPort!.Value;
        await using var tls = await RawTlsConnection.ConnectAsync(port, "cover.example");
        var forgedHost = "attacker.example:" + managementPort.ToString(CultureInfo.InvariantCulture);
        var forgedOrigin = "http://attacker.example:" + managementPort.ToString(CultureInfo.InvariantCulture);
        foreach (var path in new[] { "/status", "/health" })
        {
            await tls.SendRequestAsync("GET", path, forgedHost, new Dictionary<string, string> { ["Origin"] = forgedOrigin });
            var response = await tls.ReadResponseAsync();
            Assert.Equal(404, response.StatusCode);
            Assert.StartsWith("text/html", response.Header("Content-Type"), StringComparison.OrdinalIgnoreCase);
            Assert.Contains("This page could not be found.", response.BodyText, StringComparison.Ordinal);
            Assert.DoesNotContain("\"running\"", response.BodyText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("antiDetectionEligible", response.BodyText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Access-Control-Allow-Origin", response.Headers.Keys, StringComparer.OrdinalIgnoreCase);
        }
    }
}
