using System.Net;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Telemetry.Management;
using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

public sealed class ManagementRouterTests
{
    private static readonly TelemetrySnapshot Sample = new()
    {
        MinRtt = TimeSpan.FromMilliseconds(8),
        LastRtt = TimeSpan.FromMilliseconds(12.5),
        BottleneckBytesPerSecond = 1_500_000,
        Loss = 0.0125,
        Window = new WindowRange(100, 1200),
        MaxWire = 1200,
        Delivered = 10,
        Recovered = 2,
        BytesUp = 100,
        BytesDown = 200,
        Secured = true,
    };

    private static HopStatus[] Hops =>
    [
        new HopStatus { Hop = 1, MinRtt = TimeSpan.FromMilliseconds(3), Loss = 0.001, BottleneckBytesPerSecond = 500_000, Window = new WindowRange(1, 2) },
    ];

    private static Task<ManagementResponse> Send(ManagementRouter router, string method, string path, IReadOnlyDictionary<string, string>? query = null, IReadOnlyDictionary<string, string>? headers = null, byte[]? body = null) =>
        ManagementTestSupport.Send(router, method, path, query, headers, body);

    private static string Body(ManagementResponse response) => ManagementTestSupport.Text(response);

    private static ManagementRequest Raw(IPAddress? remote, bool unix, string? host, string? fetchSite = null, string? origin = null, string path = "/healthz")
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (host is not null) headers["Host"] = host;
        if (fetchSite is not null) headers["Sec-Fetch-Site"] = fetchSite;
        if (origin is not null) headers["Origin"] = origin;
        return new ManagementRequest { Method = "GET", Path = path, Headers = headers, RemoteAddress = remote, ViaUnixSocket = unix };
    }

    [Fact]
    public async Task GuardMatrixRefusesNonLocalPeersHostsSitesAndOrigins()
    {
        var router = new ManagementRouter(new ManagementState());
        (string Name, IPAddress? Remote, bool Unix, string? Host, string? FetchSite, string? Origin, int Status, string Body)[] cases =
        [
            ("non-loopback peer", IPAddress.Parse("10.1.2.3"), false, "localhost", null, null, 403, "control plane is loopback-only\n"),
            ("public peer", IPAddress.Parse("203.0.113.9"), false, "127.0.0.1", null, null, 403, "control plane is loopback-only\n"),
            ("default remote allowed", null, false, "localhost", null, null, 200, "ok\n"),
            ("loopback v4 peer", IPAddress.Loopback, false, "localhost", null, null, 200, "ok\n"),
            ("loopback v6 peer", IPAddress.IPv6Loopback, false, "localhost", null, null, 200, "ok\n"),
            ("unix socket with arbitrary peer", IPAddress.Parse("10.1.2.3"), true, "localhost", null, null, 200, "ok\n"),
            ("foreign host", IPAddress.Loopback, false, "evil.example", null, null, 403, "control plane requires a loopback host\n"),
            ("foreign host with localhost prefix", IPAddress.Loopback, false, "localhost.evil.example", null, null, 403, "control plane requires a loopback host\n"),
            ("userinfo host", IPAddress.Loopback, false, "user@localhost", null, null, 403, "control plane requires a loopback host\n"),
            ("missing host", IPAddress.Loopback, false, null, null, null, 403, "control plane requires a loopback host\n"),
            ("port host", IPAddress.Loopback, false, "localhost:8080", null, null, 200, "ok\n"),
            ("upper case host", IPAddress.Loopback, false, "LOCALHOST", null, null, 200, "ok\n"),
            ("ipv4 host with port", IPAddress.Loopback, false, "127.0.0.1:99", null, null, 200, "ok\n"),
            ("ipv6 host with port", IPAddress.Loopback, false, "[::1]:8080", null, null, 200, "ok\n"),
            ("ipv6 host bare", IPAddress.Loopback, false, "[::1]", null, null, 200, "ok\n"),
            ("cross-site fetch", IPAddress.Loopback, false, "localhost", "cross-site", null, 403, "cross-site request blocked\n"),
            ("cross-site fetch upper case", IPAddress.Loopback, false, "localhost", "CROSS-SITE", null, 403, "cross-site request blocked\n"),
            ("same-origin fetch", IPAddress.Loopback, false, "localhost", "same-origin", null, 200, "ok\n"),
            ("cross origin", IPAddress.Loopback, false, "localhost", null, "http://example.com", 403, "cross-origin request blocked\n"),
            ("null origin", IPAddress.Loopback, false, "localhost", null, "null", 403, "cross-origin request blocked\n"),
            ("file origin", IPAddress.Loopback, false, "localhost", null, "file://localhost/x", 403, "cross-origin request blocked\n"),
            ("origin with userinfo", IPAddress.Loopback, false, "localhost", null, "http://user@localhost:5173", 403, "cross-origin request blocked\n"),
            ("loopback http origin", IPAddress.Loopback, false, "localhost", null, "http://localhost:5173", 200, "ok\n"),
            ("loopback https origin", IPAddress.Loopback, false, "localhost", null, "https://127.0.0.1:8443", 200, "ok\n"),
            ("loopback ipv6 origin", IPAddress.Loopback, false, "localhost", null, "http://[::1]:5173", 200, "ok\n"),
            ("empty origin ignored", IPAddress.Loopback, false, "localhost", null, "", 200, "ok\n"),
            ("cross-site wins over same host", IPAddress.Loopback, false, "localhost", "cross-site", "http://localhost", 403, "cross-site request blocked\n"),
        ];
        foreach ((string name, IPAddress? remote, bool unix, string? host, string? fetchSite, string? origin, int status, string body) in cases)
        {
            ManagementResponse response = await router.HandleAsync(Raw(remote, unix, host, fetchSite, origin));
            Assert.True(status == response.StatusCode, name + ": status " + response.StatusCode);
            Assert.True(body == Body(response), name + ": body '" + Body(response) + "'");
        }
    }

    [Theory]
    [InlineData("localhost", true)]
    [InlineData("localhost:80", true)]
    [InlineData("127.0.0.1:1", true)]
    [InlineData("[::1]:65535", true)]
    [InlineData("[::1]", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("localhost.", false)]
    [InlineData("localhost:port", false)]
    [InlineData("localhost/x", false)]
    [InlineData("evil@localhost", false)]
    [InlineData("10.0.0.1", false)]
    [InlineData("::1", false)]
    [InlineData("[::1]:", true)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData(null, false)]
    public void LoopbackAuthorityMatchesLocalhostAndLoopbackIp(string? authority, bool expected)
    {
        Assert.Equal(expected, ManagementRouter.IsLoopbackAuthority(authority));
    }

    [Theory]
    [InlineData("http://localhost", true)]
    [InlineData("https://localhost:8443", true)]
    [InlineData("http://127.0.0.1:5173", true)]
    [InlineData("http://[::1]:5173", true)]
    [InlineData("HTTP://LOCALHOST:80", true)]
    [InlineData("http://example.com", false)]
    [InlineData("http://localhost.example.com", false)]
    [InlineData("http://user@localhost:5173", false)]
    [InlineData("ws://localhost:5173", false)]
    [InlineData("null", false)]
    [InlineData("//localhost", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void LoopbackOriginAcceptsOnlyHttpLoopbackWithoutUserInfo(string? origin, bool expected)
    {
        Assert.Equal(expected, ManagementRouter.IsLoopbackOrigin(origin));
    }

    [Fact]
    public async Task EveryResponseCarriesNoStoreAndNosniffEvenWhenRefused()
    {
        var router = new ManagementRouter(new ManagementState());
        var responses = new List<ManagementResponse>
        {
            await router.HandleAsync(Raw(IPAddress.Loopback, false, "localhost")),
            await router.HandleAsync(Raw(IPAddress.Parse("10.0.0.9"), false, "localhost")),
            await Send(router, "GET", "/healthz"),
            await Send(router, "GET", "/metrics"),
            await Send(router, "POST", "/v1/reload"),
            await Send(router, "GET", "/does-not-exist"),
            await Send(router, "POST", "/healthz"),
        };
        Assert.All(responses, response =>
        {
            Assert.Equal("no-store", response.Headers["Cache-Control"]);
            Assert.Equal("nosniff", response.Headers["X-Content-Type-Options"]);
            Assert.False(response.Headers.ContainsKey("Access-Control-Allow-Origin"));
        });
    }

    [Fact]
    public async Task HealthAndReadinessFollowLivenessAndReadiness()
    {
        var state = new ManagementState();
        var router = new ManagementRouter(state);

        ManagementResponse healthy = await Send(router, "GET", "/healthz");
        Assert.Equal(200, healthy.StatusCode);
        Assert.Equal("ok\n", Body(healthy));
        Assert.Equal("text/plain; charset=utf-8", healthy.ContentType);

        ManagementResponse ready = await Send(router, "GET", "/readyz");
        Assert.Equal(200, ready.StatusCode);
        Assert.Equal("ready\n", Body(ready));

        state.Health = () => HealthReport.NotReady("waiting for a session");
        ManagementResponse degraded = await Send(router, "GET", "/healthz");
        Assert.Equal(200, degraded.StatusCode);
        Assert.Equal("ok\n", Body(degraded));
        ManagementResponse notReady = await Send(router, "GET", "/readyz");
        Assert.Equal(503, notReady.StatusCode);
        Assert.Equal("not ready\n", Body(notReady));

        state.Health = () => HealthReport.Down("socket closed");
        ManagementResponse down = await Send(router, "GET", "/healthz");
        Assert.Equal(503, down.StatusCode);
        Assert.Equal("not live\n", Body(down));
        ManagementResponse downReady = await Send(router, "GET", "/readyz");
        Assert.Equal(503, downReady.StatusCode);
        Assert.Equal("not ready\n", Body(downReady));
    }

    [Fact]
    public async Task HealthJsonIsOptInByQueryOrAcceptHeader()
    {
        var state = new ManagementState { Health = () => HealthReport.NotReady("warming up") };
        var router = new ManagementRouter(state);

        ManagementResponse json = await Send(router, "GET", "/healthz", ManagementTestSupport.Query(("format", "json")));
        Assert.Equal(200, json.StatusCode);
        Assert.Equal("application/json; charset=utf-8", json.ContentType);
        Assert.Equal(state.Health()!.ToJson() + "\n", Body(json));

        ManagementResponse byAccept = await Send(router, "GET", "/readyz", headers: ManagementTestSupport.Headers(("Accept", "application/json")));
        Assert.Equal(503, byAccept.StatusCode);
        Assert.Equal("application/json; charset=utf-8", byAccept.ContentType);
        using JsonDocument parsed = JsonDocument.Parse(Body(byAccept));
        Assert.False(parsed.RootElement.GetProperty("ready").GetBoolean());
        Assert.Equal("degraded", parsed.RootElement.GetProperty("status").GetString());
        Assert.Equal("warming up", parsed.RootElement.GetProperty("reasons")[0].GetString());
    }

    [Fact]
    public async Task HealthRejectsNonGetMethodsWithAllowGet()
    {
        var router = new ManagementRouter(new ManagementState());
        foreach (string path in new[] { "/healthz", "/readyz", "/metrics" })
        {
            ManagementResponse response = await Send(router, "POST", path);
            Assert.Equal(405, response.StatusCode);
            Assert.Equal("method not allowed\n", Body(response));
            Assert.Equal("GET", response.Headers["Allow"]);
            Assert.Equal("text/plain; charset=utf-8", response.ContentType);
        }
    }

    [Fact]
    public async Task MetricsServePrometheusTextFromHooks()
    {
        var state = new ManagementState { Snapshot = () => Sample, Hops = () => Hops };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "GET", "/metrics");
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("text/plain; version=0.0.4", response.ContentType);
        Assert.Equal(TelemetryExposition.Prometheus(Sample, Hops), Body(response));

        ManagementResponse head = await Send(router, "HEAD", "/metrics");
        Assert.Equal(200, head.StatusCode);
        Assert.Equal(Body(response), Body(head));

        var empty = new ManagementRouter(new ManagementState());
        ManagementResponse zeros = await Send(empty, "GET", "/metrics");
        Assert.Equal(200, zeros.StatusCode);
        Assert.Equal(TelemetryExposition.Prometheus(TelemetrySnapshot.Empty), Body(zeros));
        Assert.DoesNotContain("tsubasa_hop_", Body(zeros));
    }

    [Fact]
    public async Task RootServesSnapshotJsonWithoutStatusHook()
    {
        var state = new ManagementState { Snapshot = () => Sample, Hops = () => Hops };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "GET", "/");
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        Assert.Equal(TelemetryExposition.SnapshotJson(Sample, Hops), Body(response));
        Assert.Contains("\"loss_pct\": 1.25", Body(response));
    }

    [Fact]
    public async Task RootAndStatusServeYamabikoStatusJsonWithProductExtensions()
    {
        var status = new YamabikoStatus
        {
            Active = "direct",
            Version = "1.2.3",
            Exits = ["direct", "fast"],
            Stats = Sample,
            Hops = Hops,
            Extensions = new System.Text.Json.Nodes.JsonObject
            {
                ["waiting"] = new System.Text.Json.Nodes.JsonObject { ["name"] = "fast", ["problem"] = "refused" },
                ["lanes"] = new System.Text.Json.Nodes.JsonArray("default", "video"),
                ["active"] = "must-not-override",
                ["stats"] = "must-not-override",
                ["moved"] = "must-not-appear",
            },
        };
        var state = new ManagementState { Status = () => status, Snapshot = () => TelemetrySnapshot.Empty };
        var router = new ManagementRouter(state);

        ManagementResponse root = await Send(router, "GET", "/");
        Assert.Equal(200, root.StatusCode);
        Assert.Equal("application/json; charset=utf-8", root.ContentType);
        Assert.Equal(Body(root), Body(await Send(router, "GET", "/status")));
        Assert.EndsWith("}\n", Body(root));
        Assert.DoesNotContain("\r", Body(root));

        using JsonDocument parsed = JsonDocument.Parse(Body(root));
        JsonElement element = parsed.RootElement;
        Assert.Equal("direct", element.GetProperty("active").GetString());
        Assert.Equal("1.2.3", element.GetProperty("version").GetString());
        Assert.Equal(2, element.GetProperty("exits").GetArrayLength());
        Assert.Equal(12.5, element.GetProperty("stats").GetProperty("rtt_ms").GetDouble());
        Assert.Equal(1, element.GetProperty("stats").GetProperty("hops").GetArrayLength());
        Assert.Equal("fast", element.GetProperty("waiting").GetProperty("name").GetString());
        Assert.Equal(2, element.GetProperty("lanes").GetArrayLength());
        Assert.False(element.TryGetProperty("moved", out _));
        Assert.Contains("\n  \"active\": \"direct\",", Body(root));
    }

    [Fact]
    public async Task StatusWithoutHookIsNotFound()
    {
        var router = new ManagementRouter(new ManagementState());
        ManagementResponse response = await Send(router, "GET", "/status");
        Assert.Equal(404, response.StatusCode);
        Assert.Equal("status is not available\n", Body(response));
    }

    [Fact]
    public async Task UnknownPathIsNotFound()
    {
        var router = new ManagementRouter(new ManagementState());
        ManagementResponse response = await Send(router, "GET", "/v2/users");
        Assert.Equal(404, response.StatusCode);
        Assert.Equal("404 page not found\n", Body(response));
        Assert.Equal("text/plain; charset=utf-8", response.ContentType);
    }

    [Fact]
    public async Task HookFailuresAreSanitizedAndUnexpectedExceptionsStayGeneric()
    {
        var state = new ManagementState();
        var router = new ManagementRouter(state, new ManagementOptions { MaxErrorMessageLength = 40 });

        state.Status = () => throw new ManagementHookException(409, "line one\r\nline\ttwo with a very long tail that must be truncated");
        ManagementResponse hook = await Send(router, "GET", "/status");
        Assert.Equal(409, hook.StatusCode);
        Assert.Equal("line one line two with a very long tail\n", Body(hook));
        Assert.Equal("text/plain; charset=utf-8", hook.ContentType);

        state.Status = () => throw new InvalidOperationException("secret-value-in-exception");
        ManagementResponse unexpected = await Send(router, "GET", "/status");
        Assert.Equal(500, unexpected.StatusCode);
        Assert.Equal("internal error\n", Body(unexpected));

        state.Status = () => throw new ManagementHookException(302, "not a failure status");
        ManagementResponse normalized = await Send(router, "GET", "/status");
        Assert.Equal(500, normalized.StatusCode);
        Assert.Equal("not a failure status\n", Body(normalized));
    }

    [Fact]
    public async Task CancelledRequestBecomesServiceUnavailable()
    {
        var state = new ManagementState();
        var router = new ManagementRouter(state);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        ManagementResponse response = await router.HandleAsync(ManagementRequest.Local("GET", "/healthz"), cts.Token);
        Assert.Equal(200, response.StatusCode);
        state.ReloadAsync = async cancellationToken => { await Task.Delay(Timeout.Infinite, cancellationToken); return new ClientReloadResult(); };
        ManagementResponse cancelled = await router.HandleAsync(ManagementRequest.Local("POST", "/v1/reload"), cts.Token);
        Assert.Equal(503, cancelled.StatusCode);
        Assert.Equal("{\"error\":\"request cancelled\"}\n", Body(cancelled));

        state.CutFlowsAsync = async (name, cancellationToken) =>
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return 0;
        };
        ManagementResponse hookCancelled = await router.HandleAsync(ManagementRequest.Local("POST", "/flows/cut", ManagementTestSupport.Query(("name", "alice"))), cts.Token);
        Assert.Equal(503, hookCancelled.StatusCode);
        Assert.Equal("request cancelled\n", Body(hookCancelled));
    }
}
