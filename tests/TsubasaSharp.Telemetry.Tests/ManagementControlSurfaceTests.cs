using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.Telemetry.Management;
using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

public sealed class ManagementControlSurfaceTests
{
    private static Task<ManagementResponse> Send(
        ManagementRouter router, string method, string path, IReadOnlyDictionary<string, string>? query = null,
        IReadOnlyDictionary<string, string>? headers = null, byte[]? body = null, CancellationToken cancellationToken = default) =>
        ManagementTestSupport.Send(router, method, path, query, headers, body, cancellationToken);

    private static string Body(ManagementResponse response) => ManagementTestSupport.Text(response);
    private static Dictionary<string, string> Query(params (string Key, string Value)[] pairs) => ManagementTestSupport.Query(pairs);
    private static byte[] Json(string text) => Encoding.UTF8.GetBytes(text);

    private static JsonElement Parse(ManagementResponse response)
    {
        using JsonDocument document = JsonDocument.Parse(Body(response));
        return document.RootElement.Clone();
    }

    [Fact]
    public async Task AboutReportsIdentityProtocolStartAndUptime()
    {
        var state = new ManagementState
        {
            About = () => new AboutInfo
            {
                Version = "1.2.3",
                Build = "abc1234",
                StartedAt = new DateTimeOffset(2026, 1, 2, 3, 4, 5, 123, TimeSpan.FromHours(2)),
                UptimeMs = 98765,
            },
        };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "GET", "/v1/about");
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        Assert.Equal("no-store", response.Headers["Cache-Control"]);
        Assert.Equal("nosniff", response.Headers["X-Content-Type-Options"]);
        Assert.Equal(
            "{\"program\":\"tsubasa-sharp\",\"version\":\"1.2.3\",\"build\":\"abc1234\",\"protocol\":\"latest-server\",\"started_at\":\"2026-01-02T01:04:05.123Z\",\"uptime_ms\":98765}\n",
            Body(response));

        Assert.Equal(200, (await Send(router, "HEAD", "/v1/about")).StatusCode);
        ManagementResponse wrongMethod = await Send(router, "POST", "/v1/about");
        Assert.Equal(405, wrongMethod.StatusCode);
        Assert.Equal("GET", wrongMethod.Headers["Allow"]);

        ManagementResponse missing = await Send(new ManagementRouter(new ManagementState()), "GET", "/v1/about");
        Assert.Equal(404, missing.StatusCode);
        Assert.Equal("about is not available\n", Body(missing));
        ManagementResponse nullHook = await Send(new ManagementRouter(new ManagementState { About = () => null }), "GET", "/v1/about");
        Assert.Equal(404, nullHook.StatusCode);
    }

    [Fact]
    public void LogRingSequencesCapacityAndCursorSemantics()
    {
        var ring = new ManagementLogRing(capacity: 3, maxLineLength: 200);
        ManagementLogSnapshot empty = ring.Read(0);
        Assert.Equal(0UL, ring.LastSequence);
        Assert.Equal(0UL, empty.Last);
        Assert.Empty(empty.Lines);
        ring.Add("one");
        ring.Add("two");
        ring.Add("three");
        ring.Add("four");
        Assert.Equal(4UL, ring.LastSequence);
        ManagementLogSnapshot all = ring.Read(0);
        Assert.Equal(4UL, all.Last);
        Assert.Equal(new ulong[] { 2, 3, 4 }, all.Lines.Select(line => line.Sequence).ToArray());
        Assert.Equal(new[] { "two", "three", "four" }, all.Lines.Select(line => line.Text).ToArray());
        Assert.Equal(new ulong[] { 3, 4 }, ring.Read(2).Lines.Select(line => line.Sequence).ToArray());
        Assert.Empty(ring.Read(4).Lines);
        Assert.Equal(4UL, ring.Read(4).Last);
        Assert.Equal(new ulong[] { 2, 3, 4 }, ring.Read(99).Lines.Select(line => line.Sequence).ToArray());
    }

    [Fact]
    public void LogRingNormalizesAndCapsLineLengthAfterRedaction()
    {
        var ring = new ManagementLogRing(capacity: 8, maxLineLength: 32);
        ring.Add("a\r\nb\nc\rd");
        Assert.Equal("a b c d", ring.Read(0).Lines[0].Text);
        string longSecret = "secret-" + new string('x', 70);
        ring.SetSecrets([longSecret]);
        ring.Add("before " + longSecret + " after");
        ManagementLogEntry entry = ring.Read(1).Lines[0];
        Assert.True(entry.Text.Length <= 32);
        Assert.DoesNotContain("secret-", entry.Text, StringComparison.Ordinal);
        Assert.Contains("[redacted]", entry.Text, StringComparison.Ordinal);
        ring.Add(new string('z', 200));
        Assert.Equal(32, ring.Read(2).Lines[0].Text.Length);
    }

    [Fact]
    public void LogRingRedactsConfiguredSecretsAndCommonSecretSyntax()
    {
        const string configured = "configured-shared-password-0123456789";
        var ring = new ManagementLogRing(capacity: 32, maxLineLength: 2048);
        ring.SetSecrets([configured]);
        string[] samples =
        [
            "hello " + configured + " world",
            "pass" + "word=hunter2 and api_" + "key: 'key-value-123' and psk=\"quoted value\"",
            "\"password\": \"quoted-json-secret\"",
            "Authorization: Bearer topsecretbearer",
            "Cookie: session=session-cookie-secret",
            "https://alice:topsecreturl@example.com/path?token=urltoken",
            "run --pass" + "word flagsecret --token tok123",
        ];
        foreach (string sample in samples) ring.Add(sample);
        ManagementLogSnapshot snapshot = ring.Read(0);
        Assert.Equal((ulong)samples.Length, snapshot.Last);
        string joined = string.Join("\n", snapshot.Lines.Select(line => line.Text));
        foreach (string secret in new[]
                 {
                     configured, "hunter2", "key-value-123", "quoted value", "quoted-json-secret",
                     "topsecretbearer", "session-cookie-secret", "alice", "topsecreturl", "urltoken",
                     "flagsecret", "tok123",
                 })
            Assert.DoesNotContain(secret, joined, StringComparison.Ordinal);
        Assert.Equal(samples.Length, snapshot.Lines.Count(line => line.Text.Contains("[redacted]", StringComparison.Ordinal)));
        Assert.Equal("hello [redacted] world", snapshot.Lines[0].Text);
        Assert.Equal("Authorization: [redacted]", snapshot.Lines[3].Text);
        Assert.Equal("Cookie: [redacted]", snapshot.Lines[4].Text);
        Assert.DoesNotContain("topsecret", snapshot.Lines[5].Text, StringComparison.Ordinal);
        Assert.Contains("[redacted]@example.com", snapshot.Lines[5].Text, StringComparison.Ordinal);
        Assert.Contains("[redacted]", snapshot.Lines[6].Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LogRingWaitReturnsOnLineTimeoutAndCancellation()
    {
        var ring = new ManagementLogRing(capacity: 4, maxLineLength: 200);
        ring.Add("first");
        Assert.Single(ring.Wait(0, TimeSpan.FromSeconds(1)).Lines);
        var watch = Stopwatch.StartNew();
        ManagementLogSnapshot timedOut = ring.Wait(1, TimeSpan.FromMilliseconds(60));
        watch.Stop();
        Assert.Equal(1UL, timedOut.Last);
        Assert.Empty(timedOut.Lines);
        Assert.True(watch.ElapsedMilliseconds >= 15, $"wait returned after {watch.ElapsedMilliseconds}ms");

        Task<ManagementLogSnapshot> waiter = Task.Run(() => ring.Wait(1, TimeSpan.FromSeconds(3)));
        await Task.Delay(40);
        ring.Add("second");
        ManagementLogSnapshot woke = await waiter.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal("second", Assert.Single(woke.Lines).Text);
        Assert.Equal(2UL, woke.Last);

        var asyncWaiter = ring.WaitAsync(2, TimeSpan.FromSeconds(3));
        await Task.Delay(40);
        ring.Add("third");
        ManagementLogSnapshot asyncWoke = await asyncWaiter.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal("third", Assert.Single(asyncWoke.Lines).Text);

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(60));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ring.WaitAsync(3, TimeSpan.FromSeconds(5), cts.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ring.WaitAsync(3, TimeSpan.FromSeconds(5), new CancellationToken(canceled: true)));
        watch.Restart();
        ManagementLogSnapshot asyncTimeout = await ring.WaitAsync(3, TimeSpan.FromMilliseconds(50));
        watch.Stop();
        Assert.Empty(asyncTimeout.Lines);
        Assert.Equal(3UL, asyncTimeout.Last);
        Assert.True(watch.ElapsedMilliseconds >= 15, $"async wait returned after {watch.ElapsedMilliseconds}ms");
    }

    [Fact]
    public async Task LogsEndpointServesSequenceCursorAndRedactedLines()
    {
        var ring = new ManagementLogRing();
        ring.SetSecrets(["configured-shared-password-0123456789"]);
        ring.Add("first line configured-shared-password-0123456789");
        ring.Add("password=hunter2");
        var router = new ManagementRouter(new ManagementState { Logs = ring });

        ManagementResponse initial = await Send(router, "GET", "/v1/logs", Query(("after", "0")));
        Assert.Equal(200, initial.StatusCode);
        Assert.Equal("application/json", initial.ContentType);
        using (JsonDocument document = JsonDocument.Parse(Body(initial)))
        {
            Assert.Equal(2UL, document.RootElement.GetProperty("last").GetUInt64());
            JsonElement lines = document.RootElement.GetProperty("lines");
            Assert.Equal(2, lines.GetArrayLength());
            Assert.Equal(1UL, lines[0].GetProperty("n").GetUInt64());
            Assert.Equal("first line [redacted]", lines[0].GetProperty("text").GetString());
            Assert.Equal(2UL, lines[1].GetProperty("n").GetUInt64());
            Assert.Equal("password= [redacted]", lines[1].GetProperty("text").GetString());
        }
        Assert.DoesNotContain("hunter2", Body(initial), StringComparison.Ordinal);
        Assert.DoesNotContain("configured-shared-password", Body(initial), StringComparison.Ordinal);

        ManagementResponse afterOne = await Send(router, "GET", "/v1/logs", Query(("after", "1")));
        Assert.Equal("{\"last\":2,\"lines\":[{\"n\":2,\"text\":\"password= [redacted]\"}]}\n", Body(afterOne));
        ManagementResponse beyond = await Send(router, "GET", "/v1/logs", Query(("after", "999")));
        Assert.Equal(2, Parse(beyond).GetProperty("lines").GetArrayLength());
        ManagementResponse missingCursor = await Send(router, "GET", "/v1/logs");
        Assert.Equal(2, Parse(missingCursor).GetProperty("lines").GetArrayLength());
        ManagementResponse withWaitButExistingLines = await Send(router, "GET", "/v1/logs", Query(("after", "0"), ("wait", "")));
        Assert.Equal(2, Parse(withWaitButExistingLines).GetProperty("lines").GetArrayLength());
    }

    [Fact]
    public async Task LogsEndpointValidatesQueryMethodsAndMissingRing()
    {
        var ring = new ManagementLogRing();
        ring.Add("one");
        var router = new ManagementRouter(new ManagementState { Logs = ring });
        foreach (string bad in new[] { "-1", "abc", "1.5", "+1", "18446744073709551616" })
        {
            ManagementResponse invalid = await Send(router, "GET", "/v1/logs", Query(("after", bad)));
            Assert.Equal(400, invalid.StatusCode);
            Assert.Equal("after must be a non-negative integer\n", Body(invalid));
        }
        foreach (string bad in new[] { "bogus", "-1", "1.5", "1m", "false" })
        {
            ManagementResponse invalid = await Send(router, "GET", "/v1/logs", Query(("after", "1"), ("wait", bad)));
            Assert.Equal(400, invalid.StatusCode);
            Assert.Contains("wait must be", Body(invalid), StringComparison.Ordinal);
        }
        ManagementResponse wrong = await Send(router, "POST", "/v1/logs");
        Assert.Equal(405, wrong.StatusCode);
        Assert.Equal("GET", wrong.Headers["Allow"]);
        ManagementResponse noRing = await Send(new ManagementRouter(new ManagementState()), "GET", "/v1/logs");
        Assert.Equal(404, noRing.StatusCode);
        ManagementResponse head = await Send(router, "HEAD", "/v1/logs");
        Assert.Equal(200, head.StatusCode);
    }

    [Fact]
    public async Task LogsLongPollTimesOutWakesAndCancels()
    {
        var ring = new ManagementLogRing();
        ring.Add("seed");
        var router = new ManagementRouter(new ManagementState { Logs = ring });
        var watch = Stopwatch.StartNew();
        ManagementResponse timeout = await Send(router, "GET", "/v1/logs", Query(("after", "1"), ("wait", "40ms")));
        watch.Stop();
        Assert.Equal(200, timeout.StatusCode);
        Assert.Equal(1UL, Parse(timeout).GetProperty("last").GetUInt64());
        Assert.Equal(0, Parse(timeout).GetProperty("lines").GetArrayLength());
        Assert.True(watch.ElapsedMilliseconds >= 10, $"long poll returned after {watch.ElapsedMilliseconds}ms");

        Task<ManagementResponse> waiting = Send(router, "GET", "/v1/logs", Query(("after", "1"), ("wait", "2000")));
        await Task.Delay(50);
        Assert.False(waiting.IsCompleted);
        ring.Add("woken line");
        ManagementResponse woke = await waiting.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(200, woke.StatusCode);
        using (JsonDocument document = JsonDocument.Parse(Body(woke)))
        {
            Assert.Equal(2UL, document.RootElement.GetProperty("last").GetUInt64());
            JsonElement line = Assert.Single(document.RootElement.GetProperty("lines").EnumerateArray());
            Assert.Equal(2UL, line.GetProperty("n").GetUInt64());
            Assert.Equal("woken line", line.GetProperty("text").GetString());
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(80));
        ManagementResponse cancelled = await Send(router, "GET", "/v1/logs", Query(("after", "2"), ("wait", "5000")), cancellationToken: cts.Token);
        Assert.Equal(503, cancelled.StatusCode);
        Assert.Equal("request cancelled\n", Body(cancelled));
        ManagementResponse immediate = await Send(router, "GET", "/v1/logs", Query(("after", "2"), ("wait", "0")));
        Assert.Equal(200, immediate.StatusCode);
        Assert.Equal(0, Parse(immediate).GetProperty("lines").GetArrayLength());
    }

    private static IReadOnlyList<SettingInfo> SampleCatalog() =>
    [
        new SettingInfo
        {
            Name = "name", Value = JsonValue.Create("before"), Default = null, Meaning = "Server name.", Source = "config", Reload = "live",
        },
        new SettingInfo
        {
            Name = "gateway.dnsUpstream",
            Value = new JsonArray(JsonValue.Create("1.1.1.1"), JsonValue.Create("9.9.9.9")),
            Default = new JsonArray(JsonValue.Create("1.1.1.1"), JsonValue.Create("9.9.9.9")),
            Meaning = "DNS servers.",
            Source = "config",
            Reload = "restart",
        },
        new SettingInfo
        {
            Name = "control.address", Value = null, Default = null, Meaning = "Control endpoint.", Source = "command-line", Reload = "restart",
        },
    ];

    [Fact]
    public async Task SettingsGetReturnsCatalogMetadataWithTypedValues()
    {
        var state = new ManagementState { Settings = SampleCatalog };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "GET", "/v1/settings");
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        JsonElement root = Parse(response);
        JsonElement settings = root.GetProperty("settings");
        Assert.Equal(3, settings.GetArrayLength());
        Assert.Equal(new[] { "name", "gateway.dnsUpstream", "control.address" },
            settings.EnumerateArray().Select(setting => setting.GetProperty("name").GetString()).ToArray());
        JsonElement first = settings[0];
        Assert.Equal("before", first.GetProperty("value").GetString());
        Assert.Equal(JsonValueKind.Null, first.GetProperty("default").ValueKind);
        Assert.Equal("Server name.", first.GetProperty("meaning").GetString());
        Assert.Equal("config", first.GetProperty("source").GetString());
        Assert.Equal("live", first.GetProperty("reload").GetString());
        Assert.Equal(new[] { "1.1.1.1", "9.9.9.9" },
            settings[1].GetProperty("value").EnumerateArray().Select(item => item.GetString()).ToArray());
        Assert.Equal("restart", settings[1].GetProperty("reload").GetString());
        Assert.Equal("command-line", settings[2].GetProperty("source").GetString());
        Assert.Equal(JsonValueKind.Null, settings[2].GetProperty("value").ValueKind);
        Assert.Equal(200, (await Send(router, "HEAD", "/v1/settings")).StatusCode);

        ManagementRouter empty = new(new ManagementState());
        Assert.Equal(404, (await Send(empty, "GET", "/v1/settings")).StatusCode);
        Assert.Equal(404, (await Send(router, "POST", "/v1/settings", body: Json("{}"))).StatusCode);
        ManagementResponse wrong = await Send(router, "PUT", "/v1/settings");
        Assert.Equal(405, wrong.StatusCode);
        Assert.Equal("GET, POST", wrong.Headers["Allow"]);
    }

    [Fact]
    public async Task SettingsPostParsesTypedValuesAndReturnsRefreshedCatalog()
    {
        Dictionary<string, JsonNode?>? received = null;
        var state = new ManagementState
        {
            Settings = SampleCatalog,
            ApplySettingsAsync = async (values, cancellationToken) =>
            {
                await Task.Yield();
                cancellationToken.ThrowIfCancellationRequested();
                received = values.ToDictionary(pair => pair.Key, pair => pair.Value?.DeepClone(), StringComparer.Ordinal);
                return SettingsUpdateOutcome.Succeeded(["name"], 2,
                [
                    new SettingInfo { Name = "name", Value = JsonValue.Create("after"), Default = null, Meaning = "Server name.", Source = "config", Reload = "live" },
                ]);
            },
        };
        var router = new ManagementRouter(state);
        ManagementResponse response = await Send(router, "POST", "/v1/settings",
            body: Json("{\"name\":\"after\",\"gateway.dnsUpstream\":[\"1.1.1.1\",\"8.8.8.8\"],\"fecRepairs\":null}"));
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        Assert.NotNull(received);
        Assert.Equal(3, received!.Count);
        Assert.Equal("after", received["name"]!.GetValue<string>());
        Assert.True(received.ContainsKey("fecRepairs"));
        Assert.Null(received["fecRepairs"]);
        Assert.Equal(new[] { "1.1.1.1", "8.8.8.8" }, received["gateway.dnsUpstream"]!.AsArray().Select(node => node!.GetValue<string>()).ToArray());
        JsonElement root = Parse(response);
        Assert.Equal(new[] { "name" }, root.GetProperty("applied").EnumerateArray().Select(item => item.GetString()).ToArray());
        Assert.Equal(2, root.GetProperty("sessions_closed").GetInt32());
        Assert.Equal("after", root.GetProperty("settings")[0].GetProperty("value").GetString());
        Assert.Equal("live", root.GetProperty("settings")[0].GetProperty("reload").GetString());

        received = null;
        ManagementResponse empty = await Send(router, "POST", "/v1/settings", body: Json("{}"));
        Assert.Equal(200, empty.StatusCode);
        Assert.NotNull(received);
        Assert.Empty(received!);
    }

    [Fact]
    public async Task SettingsPostRejectsMalformedJsonBeforeCallingHook()
    {
        int calls = 0;
        var state = new ManagementState
        {
            Settings = SampleCatalog,
            ApplySettingsAsync = (values, cancellationToken) =>
            {
                calls++;
                return Task.FromResult(SettingsUpdateOutcome.Succeeded([], 0, SampleCatalog()));
            },
        };
        var router = new ManagementRouter(state);
        foreach (string body in new[] { "", "null", "[]", "{\"name\":}", "{\"name\":\"a\",\"name\":\"b\"}", "{\"name\":\"a\"} trailing" })
        {
            ManagementResponse response = await Send(router, "POST", "/v1/settings", body: Encoding.UTF8.GetBytes(body));
            Assert.Equal(400, response.StatusCode);
            Assert.Equal("application/json", response.ContentType);
            JsonElement root = Parse(response);
            Assert.Equal("invalid_json", root.GetProperty("code").GetString());
            Assert.False(root.GetProperty("restart_required").GetBoolean());
            Assert.False(root.TryGetProperty("applied", out _));
            Assert.True(root.GetProperty("error").GetString()!.Length > 0);
        }
        ManagementResponse invalidUtf8 = await Send(router, "POST", "/v1/settings", body: new byte[] { 0xff, 0xfe, 0x7b, 0x7d });
        Assert.Equal(400, invalidUtf8.StatusCode);
        Assert.Equal("invalid_json", Parse(invalidUtf8).GetProperty("code").GetString());
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task SettingsPostSerializesRestartRequiredAndFieldErrors()
    {
        var state = new ManagementState
        {
            Settings = SampleCatalog,
            ApplySettingsAsync = (values, cancellationToken) =>
            {
                string? requested = values.ContainsKey("transport") ? "transport" : values.ContainsKey("fecRepairs") ? "fecRepairs" : null;
                return Task.FromResult(requested switch
                {
                    "transport" => SettingsUpdateOutcome.Failed(new SettingsFailure
                    {
                        StatusCode = 409,
                        Code = "restart_required",
                        Message = "changing transport requires a server restart; no settings were changed.",
                        Fields = ["transport"],
                        RestartRequired = true,
                    }),
                    "fecRepairs" => SettingsUpdateOutcome.Failed(new SettingsFailure
                    {
                        StatusCode = 400,
                        Code = "invalid_value",
                        Message = "fecRepairs must be in 0..64.\n",
                        Field = "fecRepairs",
                    }),
                    _ => throw new InvalidOperationException("unexpected request"),
                });
            },
        };
        var router = new ManagementRouter(state);
        ManagementResponse restart = await Send(router, "POST", "/v1/settings", body: Json("{\"transport\":\"faketcp\"}"));
        Assert.Equal(409, restart.StatusCode);
        Assert.Equal("application/json", restart.ContentType);
        Assert.Equal(
            "{\"error\":\"changing transport requires a server restart; no settings were changed.\",\"code\":\"restart_required\",\"restart_required\":true,\"fields\":[\"transport\"]}\n",
            Body(restart));
        Assert.False(Parse(restart).TryGetProperty("applied", out _));

        ManagementResponse invalid = await Send(router, "POST", "/v1/settings", body: Json("{\"fecRepairs\":999}"));
        Assert.Equal(400, invalid.StatusCode);
        JsonElement bad = Parse(invalid);
        Assert.Equal("invalid_value", bad.GetProperty("code").GetString());
        Assert.Equal("fecRepairs", bad.GetProperty("field").GetString());
        Assert.Equal("fecRepairs must be in 0..64.", bad.GetProperty("error").GetString());
        Assert.False(bad.GetProperty("restart_required").GetBoolean());
        Assert.False(bad.TryGetProperty("fields", out _));
    }

    [Fact]
    public async Task SettingsPostMapsHookAndCancellationFailuresToStructuredErrors()
    {
        ManagementState State(Func<IReadOnlyDictionary<string, JsonNode?>, CancellationToken, Task<SettingsUpdateOutcome>> hook) =>
            new() { Settings = SampleCatalog, ApplySettingsAsync = hook };

        var throwing = new ManagementRouter(State((_, _) => throw new ManagementHookException(422, "no\nway")));
        ManagementResponse hookError = await Send(throwing, "POST", "/v1/settings", body: Json("{\"name\":\"x\"}"));
        Assert.Equal(422, hookError.StatusCode);
        Assert.Equal("application/json", hookError.ContentType);
        Assert.Equal("no way", Parse(hookError).GetProperty("error").GetString());
        Assert.Equal("settings_failed", Parse(hookError).GetProperty("code").GetString());

        var unexpected = new ManagementRouter(State((_, _) => Task.FromException<SettingsUpdateOutcome>(new InvalidOperationException("secret internal detail"))));
        ManagementResponse internalError = await Send(unexpected, "POST", "/v1/settings", body: Json("{\"name\":\"x\"}"));
        Assert.Equal(500, internalError.StatusCode);
        Assert.Equal("internal_error", Parse(internalError).GetProperty("code").GetString());
        Assert.Equal("settings update failed", Parse(internalError).GetProperty("error").GetString());
        Assert.DoesNotContain("secret internal detail", Body(internalError), StringComparison.Ordinal);

        var slow = new ManagementRouter(State(async (_, cancellationToken) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(5), cancellationToken);
            return SettingsUpdateOutcome.Succeeded([], 0, SampleCatalog());
        }));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(60));
        ManagementResponse cancelled = await Send(slow, "POST", "/v1/settings", body: Json("{\"name\":\"x\"}"), cancellationToken: cts.Token);
        Assert.Equal(503, cancelled.StatusCode);
        Assert.Equal("application/json", cancelled.ContentType);
        Assert.Equal("cancelled", Parse(cancelled).GetProperty("code").GetString());
    }
}
