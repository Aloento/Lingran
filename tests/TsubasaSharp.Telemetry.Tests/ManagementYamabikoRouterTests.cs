using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.Telemetry.Management;
using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

public sealed class ManagementYamabikoRouterTests
{
    private static Task<ManagementResponse> Send(ManagementRouter router, string method, string path, IReadOnlyDictionary<string, string>? query = null, IReadOnlyDictionary<string, string>? headers = null, byte[]? body = null) =>
        ManagementTestSupport.Send(router, method, path, query, headers, body);

    private static string Body(ManagementResponse response) => ManagementTestSupport.Text(response);

    [Fact]
    public async Task SwitchWithoutHookUsesKnownExitsToChooseBetweenUnknownAndUnavailable()
    {
        var state = new ManagementState
        {
            Status = () => new YamabikoStatus { Active = "direct", Exits = ["direct", "fast"] },
        };
        var router = new ManagementRouter(state);

        ManagementResponse unknown = await Send(router, "POST", "/switch", ManagementTestSupport.Query(("exit", "nowhere")));
        Assert.Equal(400, unknown.StatusCode);
        Assert.Equal("unknown exit nowhere\n", Body(unknown));

        ManagementResponse known = await Send(router, "POST", "/switch", ManagementTestSupport.Query(("exit", "fast")));
        Assert.Equal(500, known.StatusCode);
        Assert.Equal("exit switching is not available in this run\n", Body(known));

        ManagementResponse lane = await Send(router, "POST", "/switch", ManagementTestSupport.Query(("exit", "fast"), ("lane", "video")));
        Assert.Equal(400, lane.StatusCode);
        Assert.Equal("this run has no lanes\n", Body(lane));

        ManagementResponse wrongMethod = await Send(router, "GET", "/switch");
        Assert.Equal(405, wrongMethod.StatusCode);
        Assert.Equal("POST", wrongMethod.Headers["Allow"]);
        Assert.Equal("method not allowed\n", Body(wrongMethod));
    }

    [Fact]
    public async Task SwitchWithoutHookOrStatusIsUnknownExit()
    {
        var router = new ManagementRouter(new ManagementState());
        ManagementResponse response = await Send(router, "POST", "/switch", ManagementTestSupport.Query(("exit", "x")));
        Assert.Equal(400, response.StatusCode);
        Assert.Equal("unknown exit x\n", Body(response));
    }

    [Fact]
    public async Task SwitchHookGetsExitAndNormalizedLaneAndSwitchedResponseIsStatusPlusMoved()
    {
        string? seenExit = null;
        string? seenLane = null;
        var state = new ManagementState
        {
            Status = () => new YamabikoStatus
            {
                Active = "fast",
                Version = "9.9",
                Exits = ["direct", "fast"],
                Stats = new TelemetrySnapshot { LastRtt = TimeSpan.FromMilliseconds(4) },
            },
            SwitchAsync = (exit, lane, cancellationToken) =>
            {
                seenExit = exit;
                seenLane = lane;
                return Task.FromResult(SwitchOutcome.Switched(JsonValue.Create("via:fast")));
            },
        };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "POST", "/switch", ManagementTestSupport.Query(("exit", "fast"), ("lane", " FAST ")));
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("application/json; charset=utf-8", response.ContentType);
        Assert.Equal("fast", seenExit);
        Assert.Equal("fast", seenLane);
        using JsonDocument parsed = JsonDocument.Parse(Body(response));
        JsonElement root = parsed.RootElement;
        Assert.Equal("fast", root.GetProperty("active").GetString());
        Assert.Equal("9.9", root.GetProperty("version").GetString());
        Assert.Equal("via:fast", root.GetProperty("moved").GetString());
        Assert.Equal(4, root.GetProperty("stats").GetProperty("rtt_ms").GetDouble());
        Assert.Contains("\n  \"moved\": \"via:fast\"", Body(response));
        Assert.EndsWith("}\n", Body(response));
        Assert.DoesNotContain("\r", Body(response));
    }

    [Fact]
    public async Task SwitchWithoutStatusHookReturnsOnlyTheMovedDocument()
    {
        var state = new ManagementState
        {
            SwitchAsync = (exit, lane, cancellationToken) => Task.FromResult(SwitchOutcome.Switched(JsonNode.Parse("{\"exit\":\"fast\",\"ms\":5}"))),
        };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "POST", "/switch", ManagementTestSupport.Query(("exit", "fast")));
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("application/json; charset=utf-8", response.ContentType);
        JsonNode node = JsonNode.Parse(Body(response))!;
        Assert.Equal("fast", node["moved"]!["exit"]!.GetValue<string>());
        Assert.Equal(5, node["moved"]!["ms"]!.GetValue<int>());
        Assert.Null(node["active"]);
    }

    [Fact]
    public async Task SwitchOutcomesMapToUpstreamStatusesAndSanitizedMessages()
    {
        var state = new ManagementState();
        var router = new ManagementRouter(state);
        var query = ManagementTestSupport.Query(("exit", "x"));

        state.SwitchAsync = (exit, lane, cancellationToken) => Task.FromResult(SwitchOutcome.Pending("saved for the next start"));
        ManagementResponse pending = await Send(router, "POST", "/switch", query);
        Assert.Equal(202, pending.StatusCode);
        Assert.Equal("saved for the next start", Body(pending));
        Assert.Equal("text/plain; charset=utf-8", pending.ContentType);

        state.SwitchAsync = (exit, lane, cancellationToken) => Task.FromResult(SwitchOutcome.UnknownExit("no such exit X"));
        ManagementResponse unknown = await Send(router, "POST", "/switch", query);
        Assert.Equal(400, unknown.StatusCode);
        Assert.Equal("no such exit X\n", Body(unknown));

        state.SwitchAsync = (exit, lane, cancellationToken) => Task.FromResult(SwitchOutcome.UnknownExit());
        ManagementResponse defaultUnknown = await Send(router, "POST", "/switch", query);
        Assert.Equal(400, defaultUnknown.StatusCode);
        Assert.Equal("unknown exit x\n", Body(defaultUnknown));

        state.SwitchAsync = (exit, lane, cancellationToken) => Task.FromResult(SwitchOutcome.Failed("the exit refused\r\nsecond line"));
        ManagementResponse failed = await Send(router, "POST", "/switch", query);
        Assert.Equal(502, failed.StatusCode);
        Assert.Equal("the exit refused second line\n", Body(failed));

        state.SwitchAsync = (exit, lane, cancellationToken) => Task.FromResult(SwitchOutcome.Failed(""));
        ManagementResponse defaultFailed = await Send(router, "POST", "/switch", query);
        Assert.Equal(502, defaultFailed.StatusCode);
        Assert.Equal("exit switch failed\n", Body(defaultFailed));
    }

    [Fact]
    public async Task YamabikoFlowsNeedAReadHookAndGetOnly()
    {
        var state = new ManagementState();
        var router = new ManagementRouter(state);
        ManagementResponse missing = await Send(router, "GET", "/flows");
        Assert.Equal(404, missing.StatusCode);
        Assert.Equal("this run keeps no book of its connections\n", Body(missing));

        state.YamabikoFlows = () => null;
        ManagementResponse nullHook = await Send(router, "GET", "/flows");
        Assert.Equal(404, nullHook.StatusCode);
        Assert.Equal("this run keeps no book of its connections\n", Body(nullHook));

        state.YamabikoFlows = () => JsonNode.Parse("[{\"id\":\"1\",\"proto\":\"tcp\"}]")!;
        ManagementResponse wrongMethod = await Send(router, "POST", "/flows");
        Assert.Equal(405, wrongMethod.StatusCode);
        Assert.Equal("GET", wrongMethod.Headers["Allow"]);

        ManagementResponse flows = await Send(router, "GET", "/flows");
        Assert.Equal(200, flows.StatusCode);
        Assert.Equal("application/json; charset=utf-8", flows.ContentType);
        Assert.Equal("{\n  \"flows\": [\n    {\n      \"id\": \"1\",\n      \"proto\": \"tcp\"\n    }\n  ]\n}\n", Body(flows));
    }

    [Fact]
    public async Task CutFlowsNeedsPostAUserNameAndAHookAndReturnsTheClosedCount()
    {
        string? seenName = null;
        var state = new ManagementState();
        var router = new ManagementRouter(state);
        ManagementResponse noHook = await Send(router, "POST", "/flows/cut", ManagementTestSupport.Query(("name", "alice")));
        Assert.Equal(400, noHook.StatusCode);
        Assert.Equal("name= says whose connections to close\n", Body(noHook));

        state.CutFlowsAsync = (name, cancellationToken) =>
        {
            seenName = name;
            return Task.FromResult(3);
        };
        ManagementResponse noName = await Send(router, "POST", "/flows/cut");
        Assert.Equal(400, noName.StatusCode);
        Assert.Equal("name= says whose connections to close\n", Body(noName));
        Assert.Null(seenName);

        ManagementResponse wrongMethod = await Send(router, "GET", "/flows/cut", ManagementTestSupport.Query(("name", "alice")));
        Assert.Equal(405, wrongMethod.StatusCode);
        Assert.Equal("POST", wrongMethod.Headers["Allow"]);

        ManagementResponse cut = await Send(router, "POST", "/flows/cut", ManagementTestSupport.Query(("name", "alice")));
        Assert.Equal(200, cut.StatusCode);
        Assert.Equal("application/json; charset=utf-8", cut.ContentType);
        Assert.Equal("alice", seenName);
        Assert.Equal("{\n  \"closed\": 3\n}\n", Body(cut));
    }

    [Fact]
    public async Task ConfigWithoutFileHooksIsNotFoundForEveryMethod()
    {
        var router = new ManagementRouter(new ManagementState());
        foreach (string method in new[] { "GET", "POST", "PUT" })
        {
            ManagementResponse response = await Send(router, method, "/config");
            Assert.Equal(404, response.StatusCode);
            Assert.Equal("no config file (yamabiko was started without -config)\n", Body(response));
        }
    }

    [Fact]
    public async Task ConfigGetReturnsTheRawConfigText()
    {
        var state = new ManagementState { ReadConfigAsync = _ => Task.FromResult<string?>("name: direct\nnode: \"\u4e1c\u4eac\"\n") };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "GET", "/config");
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("text/plain; charset=utf-8", response.ContentType);
        Assert.Equal("name: direct\nnode: \"\u4e1c\u4eac\"\n", Body(response));

        state.ReadConfigAsync = _ => Task.FromResult<string?>(null);
        ManagementResponse gone = await Send(router, "GET", "/config");
        Assert.Equal(404, gone.StatusCode);
        Assert.Equal("no config file (yamabiko was started without -config)\n", Body(gone));

        state.ReadConfigAsync = null;
        state.WriteConfigAsync = (text, cancellationToken) => Task.FromResult(new ConfigSaveOutcome("saved"));
        ManagementResponse readOnly = await Send(router, "GET", "/config");
        Assert.Equal(404, readOnly.StatusCode);
    }

    [Fact]
    public async Task ConfigPostPassesBodyTextToTheWriterAndReturnsItsNote()
    {
        string? received = null;
        var state = new ManagementState
        {
            ReadConfigAsync = _ => Task.FromResult<string?>("old: 1\n"),
            WriteConfigAsync = (text, cancellationToken) =>
            {
                received = text;
                return Task.FromResult(new ConfigSaveOutcome("saved 9 bytes to /tmp/y.conf \u2014 exit switching is live; restart yamabiko to apply other changes"));
            },
        };
        var router = new ManagementRouter(state);
        byte[] body = Encoding.UTF8.GetBytes("new: 12\n");
        ManagementResponse response = await Send(router, "POST", "/config", body: body);
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("text/plain; charset=utf-8", response.ContentType);
        Assert.Equal("saved 9 bytes to /tmp/y.conf \u2014 exit switching is live; restart yamabiko to apply other changes", Body(response));
        Assert.Equal("new: 12\n", received);

        state.WriteConfigAsync = (text, cancellationToken) => Task.FromResult(new ConfigSaveOutcome("saved\r\nsecond\tline"));
        ManagementResponse sanitized = await Send(router, "POST", "/config", body: body);
        Assert.Equal(200, sanitized.StatusCode);
        Assert.Equal("saved second line", Body(sanitized));
    }

    [Fact]
    public async Task ConfigPostRejectsInvalidUtf8WithoutCallingTheWriter()
    {
        int calls = 0;
        var state = new ManagementState
        {
            WriteConfigAsync = (text, cancellationToken) =>
            {
                calls++;
                return Task.FromResult(new ConfigSaveOutcome("saved"));
            },
        };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "POST", "/config", body: [0xFF, 0xFE]);
        Assert.Equal(400, response.StatusCode);
        Assert.Equal("invalid config: request body is not valid UTF-8\n", Body(response));
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task ConfigRejectsUnsupportedMethodsWithAllowGetPost()
    {
        var state = new ManagementState
        {
            ReadConfigAsync = _ => Task.FromResult<string?>("a: 1\n"),
            WriteConfigAsync = (text, cancellationToken) => Task.FromResult(new ConfigSaveOutcome("saved")),
        };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "PUT", "/config", body: [1]);
        Assert.Equal(405, response.StatusCode);
        Assert.Equal("method not allowed\n", Body(response));
        Assert.Equal("GET, POST", response.Headers["Allow"]);
    }

    [Fact]
    public async Task ConfigValidationFailuresFromTheHookBecomePlainBadRequests()
    {
        var state = new ManagementState
        {
            WriteConfigAsync = (text, cancellationToken) => throw new ManagementHookException(400, "invalid config: unknown key \"x\"\r\nsecond line"),
        };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "POST", "/config", body: Encoding.UTF8.GetBytes("x: 1"));
        Assert.Equal(400, response.StatusCode);
        Assert.Equal("text/plain; charset=utf-8", response.ContentType);
        Assert.Equal("invalid config: unknown key \"x\" second line\n", Body(response));
    }

    [Fact]
    public async Task QuitWithoutHookIs501AndTheWrongMethodIs405()
    {
        var router = new ManagementRouter(new ManagementState());
        ManagementResponse wrongMethod = await Send(router, "GET", "/quit");
        Assert.Equal(405, wrongMethod.StatusCode);
        Assert.Equal("POST", wrongMethod.Headers["Allow"]);
        Assert.Equal("method not allowed\n", Body(wrongMethod));

        ManagementResponse response = await Send(router, "POST", "/quit");
        Assert.Equal(501, response.StatusCode);
        Assert.Equal("this yamabiko cannot be stopped through the control plane\n", Body(response));
    }

    [Fact]
    public async Task QuitAnswersStoppingAndRunsTheHookOnceOnlyAfterSend()
    {
        int calls = 0;
        var called = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var state = new ManagementState
        {
            QuitAsync = () =>
            {
                Interlocked.Increment(ref calls);
                called.TrySetResult(true);
                return Task.CompletedTask;
            },
        };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "POST", "/quit");
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("text/plain; charset=utf-8", response.ContentType);
        Assert.Equal("stopping\n", Body(response));
        Assert.Equal(0, calls);

        response.AfterSend!();
        response.AfterSend!();
        await called.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Task.Delay(50);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task QuitHookFailuresAreContained()
    {
        var state = new ManagementState { QuitAsync = () => throw new InvalidOperationException("shutdown hook failed") };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "POST", "/quit");
        Assert.Equal("stopping\n", Body(response));
        response.AfterSend!();
        await Task.Delay(100);
    }

    [Fact]
    public async Task CustomRoutesRunBeforeBuiltInsBehindTheGuardAndSupportPost()
    {
        var router = new ManagementRouter(new ManagementState());
        router.MapGet("/healthz", (request, cancellationToken) => Task.FromResult(ManagementResponse.Text(200, "custom\n")));
        router.MapPost("/v1/reload", (request, cancellationToken) => Task.FromResult(ManagementResponse.Text(201, "custom:" + request.BodyText())));

        ManagementResponse health = await Send(router, "GET", "/healthz");
        Assert.Equal(200, health.StatusCode);
        Assert.Equal("custom\n", Body(health));
        Assert.Equal("no-store", health.Headers["Cache-Control"]);

        ManagementResponse reload = await Send(router, "POST", "/v1/reload", body: Encoding.UTF8.GetBytes("x"));
        Assert.Equal(201, reload.StatusCode);
        Assert.Equal("custom:x", Body(reload));

        ManagementResponse wrongMethod = await Send(router, "POST", "/healthz");
        Assert.Equal(405, wrongMethod.StatusCode);
        Assert.Equal("GET", wrongMethod.Headers["Allow"]);

        var blocked = new ManagementRequest
        {
            Method = "GET",
            Path = "/healthz",
            Headers = new Dictionary<string, string> { ["Host"] = "localhost" },
            RemoteAddress = IPAddress.Parse("10.0.0.7"),
        };
        ManagementResponse refused = await router.HandleAsync(blocked);
        Assert.Equal(403, refused.StatusCode);
        Assert.Equal("control plane is loopback-only\n", Body(refused));

        Assert.Throws<ArgumentException>(() => router.MapGet("healthz", (request, cancellationToken) => Task.FromResult(ManagementResponse.Empty(200))));
    }
}
