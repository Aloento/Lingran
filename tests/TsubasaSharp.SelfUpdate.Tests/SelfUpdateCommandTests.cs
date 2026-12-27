using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.Cli;
using TsubasaSharp.Update;
using Xunit;

namespace TsubasaSharp.SelfUpdate.Tests;

public sealed class SelfUpdateCommandTests
{
    private sealed record RunResult(int Exit, string Stdout, string Stderr)
    {
        public JsonNode Json => JsonNode.Parse(Stdout) ?? throw new InvalidOperationException("stdout was not JSON");
    }

    private static string WriteTrust(SelfUpdateHarness h)
    {
        var store = new JsonObject
        {
            ["schema"] = "tsubasa.self-update-trust",
            ["version"] = 1,
            ["keys"] = new JsonArray(new JsonObject
            {
                ["keyId"] = h.Key.KeyId,
                ["publicKeyPem"] = h.Key.Key.ExportSubjectPublicKeyInfoPem(),
            }),
        };
        string path = Path.Combine(h.Root, "trust.json");
        File.WriteAllText(path, store.ToJsonString(), new UTF8Encoding(false));
        return path;
    }

    private static string[] Layout(SelfUpdateHarness h) =>
    [
        "--install-dir", h.Layout.InstallDirectory,
        "--state-dir", h.Layout.StateDirectory,
        "--binary", SelfUpdateHarness.BinaryName,
        "--installed-version", SelfUpdateHarness.InitialVersion,
    ];

    private static string[] Online(SelfUpdateHarness h, string trust) =>
    [
        .. Layout(h),
        "--platform", "linux",
        "--rid", "linux-x64",
        "--feed", h.FeedUri.AbsoluteUri,
        "--trust", trust,
    ];

    private static async Task<RunResult> RunAsync(SelfUpdateHarness h, string[] args, CancellationToken cancellationToken = default)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        int exit = await SelfUpdateCommand.RunAsync(
            args, stdout, stderr, cancellationToken,
            serviceFactory: config => config.HasFeed
                ? new SelfUpdateService(config.Layout, config.ToOptions(h.Clock.Read), h.Http)
                : SelfUpdateService.CreateLocal(config.Layout, config.InstalledVersion, config.TrialDuration, h.Clock.Read),
            workflowFactory: options => new UpdateWorkflow(options with
            {
                FeedFetch = (uri, _) =>
                {
                    if (h.Routes.TryGetValue(uri.AbsoluteUri, out byte[]? bytes)) return Task.FromResult(bytes);
                    throw new HttpRequestException("no route for " + uri.AbsoluteUri);
                },
            }),
            getEnvironmentVariable: _ => null,
            utcNow: h.Clock.Read);
        return new RunResult(exit, stdout.ToString(), stderr.ToString());
    }

    private static string[] WithJson(params string[] args) => [.. args, "--json"];

    [Fact]
    public async Task TriggerKeepStatus_JsonFlowNeverPrintsTokenExceptOnceInTicket()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrust(h);
        h.PublishRelease("1.1.0");

        RunResult trigger = await RunAsync(h, WithJson(["trigger", .. Online(h, trust)]));
        Assert.Equal(0, trigger.Exit);
        Assert.EndsWith("\n", trigger.Stdout, StringComparison.Ordinal);
        Assert.Equal(string.Empty, trigger.Stderr);
        JsonNode json = trigger.Json;
        Assert.Equal("tsubasa-sharp.self-update", json["schema"]!.GetValue<string>());
        Assert.Equal(1, json["v"]!.GetValue<int>());
        Assert.Equal("trigger", json["operation"]!.GetValue<string>());
        Assert.True(json["ok"]!.GetValue<bool>());
        Assert.Equal("trialStarted", json["status"]!.GetValue<string>());
        Assert.Null(json["failureCode"]);
        Assert.False(json["state"]!.AsObject().ContainsKey("confirmationToken"));
        Assert.False(json["trial"]!.AsObject().ContainsKey("confirmationToken"));
        string token = json["ticket"]!["confirmationToken"]!.GetValue<string>();
        Assert.False(string.IsNullOrWhiteSpace(token));
        long generation = json["ticket"]!["generation"]!.GetValue<long>();
        Assert.Equal(1, generation);
        Assert.Equal("1.1.0", json["ticket"]!["targetVersion"]!.GetValue<string>());
        Assert.Equal("1.0.0", json["ticket"]!["previousVersion"]!.GetValue<string>());
        Assert.Equal("2026-06-02T12:01:00.0000000Z", json["ticket"]!["deadline"]!.GetValue<string>());
        Assert.Equal("1.1.0", json["state"]!["installedVersion"]!.GetValue<string>());
        Assert.Equal("1.0.0", json["state"]!["previousVersion"]!.GetValue<string>());
        Assert.True(json["state"]!["trialActive"]!.GetValue<bool>());
        Assert.True(json["state"]!["canRollback"]!.GetValue<bool>());
        Assert.Equal("1.1.0", json["trial"]!["targetVersion"]!.GetValue<string>());
        Assert.False(json["trial"]!["expired"]!.GetValue<bool>());
        Assert.Equal(1, CountOccurrences(trigger.Stdout, token));
        Assert.Single(trigger.Stdout.TrimEnd('\n').Split('\n'));
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, File.ReadAllText(h.Layout.BackupPath));
        Assert.True(File.Exists(h.Layout.StatePath));

        RunResult status = await RunAsync(h, WithJson(["status", .. Layout(h)]));
        Assert.Equal(0, status.Exit);
        Assert.Equal("status", status.Json["operation"]!.GetValue<string>());
        Assert.True(status.Json["ok"]!.GetValue<bool>());
        Assert.Equal("trialPending", status.Json["status"]!.GetValue<string>());
        Assert.Null(status.Json["ticket"]);
        Assert.True(status.Json["state"]!["trialActive"]!.GetValue<bool>());
        Assert.Equal("1.1.0", status.Json["trial"]!["targetVersion"]!.GetValue<string>());
        Assert.Equal("2026-06-02T12:01:00.0000000Z", status.Json["trial"]!["deadline"]!.GetValue<string>());
        Assert.DoesNotContain(token, status.Stdout, StringComparison.Ordinal);
        // Layout-only commands do not accept feed/trust options, so their context carries layout fields only.
        Assert.Null(status.Json["context"]!["feedUrl"]);
        Assert.Null(status.Json["context"]!["trustedKeyIds"]);
        Assert.Equal(h.Layout.InstallDirectory, status.Json["context"]!["installDirectory"]!.GetValue<string>());
        Assert.Equal(60_000, status.Json["context"]!["trialDurationMs"]!.GetValue<long>());

        RunResult statusHuman = await RunAsync(h, ["status", .. Layout(h)]);
        Assert.Equal(0, statusHuman.Exit);
        Assert.Contains("installed: 1.1.0", statusHuman.Stdout, StringComparison.Ordinal);
        Assert.Contains("trial: generation 1 target=1.1.0", statusHuman.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain(token, statusHuman.Stdout, StringComparison.Ordinal);
        Assert.Equal(string.Empty, statusHuman.Stderr);

        // A wrong generation is refused without touching the trial.
        RunResult wrongGeneration = await RunAsync(h, WithJson(["keep", .. Layout(h), "--generation", (generation + 1).ToString(), "--token", token]));
        Assert.Equal(1, wrongGeneration.Exit);
        Assert.False(wrongGeneration.Json["ok"]!.GetValue<bool>());
        Assert.Equal("invalidTrialToken", wrongGeneration.Json["failureCode"]!.GetValue<string>());
        Assert.Null(wrongGeneration.Json["ticket"]);
        Assert.DoesNotContain(token, wrongGeneration.Stdout, StringComparison.Ordinal);

        RunResult wrongToken = await RunAsync(h, WithJson(["keep", .. Layout(h), "--generation", generation.ToString(), "--token", "wrong-SECRET-token"]));
        Assert.Equal(1, wrongToken.Exit);
        Assert.Equal("invalidTrialToken", wrongToken.Json["failureCode"]!.GetValue<string>());
        Assert.DoesNotContain("wrong-SECRET-token", wrongToken.Stdout + wrongToken.Stderr, StringComparison.Ordinal);
        Assert.Equal("binary-1.1.0", h.BinaryText);

        RunResult humanWrong = await RunAsync(h, ["keep", .. Layout(h), "--generation", generation.ToString(), "--token", "wrong-SECRET-token"]);
        Assert.Equal(1, humanWrong.Exit);
        Assert.Contains("invalidTrialToken", humanWrong.Stderr, StringComparison.Ordinal);
        Assert.DoesNotContain("wrong-SECRET-token", humanWrong.Stdout + humanWrong.Stderr, StringComparison.Ordinal);

        RunResult keep = await RunAsync(h, WithJson(["keep", .. Layout(h), "--generation", generation.ToString(), "--token", token]));
        Assert.Equal(0, keep.Exit);
        Assert.Equal("keep", keep.Json["operation"]!.GetValue<string>());
        Assert.True(keep.Json["ok"]!.GetValue<bool>());
        Assert.Equal("kept", keep.Json["status"]!.GetValue<string>());
        Assert.Null(keep.Json["failureCode"]);
        Assert.Null(keep.Json["ticket"]);
        Assert.False(keep.Json["state"]!["trialActive"]!.GetValue<bool>());
        Assert.Equal(generation, keep.Json["state"]!["lastConfirmation"]!["generation"]!.GetValue<long>());
        Assert.Equal("1.1.0", keep.Json["state"]!["lastConfirmation"]!["targetVersion"]!.GetValue<string>());
        Assert.Null(keep.Json["trial"]);
        Assert.DoesNotContain(token, keep.Stdout, StringComparison.Ordinal);
        Assert.Equal(2, keep.Json["state"]!["generation"]!.GetValue<long>());

        RunResult again = await RunAsync(h, WithJson(["keep", .. Layout(h), "--generation", generation.ToString(), "--token", token]));
        Assert.Equal(0, again.Exit);
        Assert.Equal("alreadyKept", again.Json["status"]!.GetValue<string>());
        Assert.Null(again.Json["trial"]);

        RunResult otherToken = await RunAsync(h, WithJson(["keep", .. Layout(h), "--generation", generation.ToString(), "--token", "another-token"]));
        Assert.Equal(1, otherToken.Exit);
        Assert.Equal("invalidTrialToken", otherToken.Json["failureCode"]!.GetValue<string>());

        RunResult upToDate = await RunAsync(h, WithJson(["trigger", .. Online(h, trust)]));
        Assert.Equal(0, upToDate.Exit);
        Assert.Equal("upToDate", upToDate.Json["status"]!.GetValue<string>());
        Assert.Null(upToDate.Json["ticket"]);

        RunResult idle = await RunAsync(h, WithJson(["status", .. Layout(h)]));
        Assert.Equal(0, idle.Exit);
        Assert.Equal("idle", idle.Json["status"]!.GetValue<string>());
        Assert.Equal("1.1.0", idle.Json["state"]!["installedVersion"]!.GetValue<string>());
        Assert.Equal("1.1.0", idle.Json["state"]!["lastConfirmation"]!["targetVersion"]!.GetValue<string>());
        Assert.Equal(2, idle.Json["state"]!["generation"]!.GetValue<long>());
    }

    private static int CountOccurrences(string text, string needle)
    {
        int count = 0;
        int index = 0;
        while ((index = text.IndexOf(needle, index, StringComparison.Ordinal)) >= 0)
        {
            count++;
            index += needle.Length;
        }
        return count;
    }

    [Fact]
    public async Task TicketFiles_EnvelopeAndTicketObjectDriveKeep()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrust(h);
        h.PublishRelease("1.1.0");
        RunResult trigger = await RunAsync(h, WithJson(["trigger", .. Online(h, trust)]));
        Assert.Equal(0, trigger.Exit);
        string envelopePath = Path.Combine(h.Root, "trigger-output.json");
        File.WriteAllText(envelopePath, trigger.Stdout, new UTF8Encoding(false));

        RunResult keep = await RunAsync(h, WithJson(["keep", .. Layout(h), "--ticket", envelopePath]));
        Assert.Equal(0, keep.Exit);
        Assert.Equal("kept", keep.Json["status"]!.GetValue<string>());
        Assert.Equal("binary-1.1.0", h.BinaryText);

        h.PublishRelease("1.2.0");
        RunResult second = await RunAsync(h, WithJson(["trigger", .. Online(h, trust)]));
        Assert.Equal(0, second.Exit);
        JsonNode ticket = second.Json["ticket"]!;
        var ticketOnly = new JsonObject
        {
            ["generation"] = ticket["generation"]!.GetValue<long>(),
            ["confirmationToken"] = ticket["confirmationToken"]!.GetValue<string>(),
        };
        string ticketPath = Path.Combine(h.Root, "ticket.json");
        File.WriteAllText(ticketPath, ticketOnly.ToJsonString(), new UTF8Encoding(false));

        RunResult keepSecond = await RunAsync(h, WithJson(["keep", .. Layout(h), "--ticket", ticketPath]));
        Assert.Equal(0, keepSecond.Exit);
        Assert.Equal("kept", keepSecond.Json["status"]!.GetValue<string>());
        Assert.Equal("binary-1.2.0", h.BinaryText);
        Assert.Equal("binary-1.1.0", File.ReadAllText(h.Layout.BackupPath));
        Assert.Equal("1.1.0", keepSecond.Json["state"]!["previousVersion"]!.GetValue<string>());
    }

    [Fact]
    public async Task TicketFile_MalformedOrConflictingInputsAreUsageErrors()
    {
        using var h = new SelfUpdateHarness();
        string valid = Path.Combine(h.Root, "valid-ticket.json");
        File.WriteAllText(valid, "{\"generation\":1,\"confirmationToken\":\"token-abc\"}", new UTF8Encoding(false));
        var cases = new (string Name, string Content)[]
        {
            ("missing-generation", "{\"confirmationToken\":\"token-abc\"}"),
            ("zero-generation", "{\"generation\":0,\"confirmationToken\":\"token-abc\"}"),
            ("unknown-field", "{\"generation\":1,\"confirmationToken\":\"token-abc\",\"extra\":1}"),
            ("duplicate", "{\"generation\":1,\"generation\":2,\"confirmationToken\":\"token-abc\"}"),
            ("bad-token", "{\"generation\":1,\"confirmationToken\":\"bad token\"}"),
            ("not-object", "[1,2]"),
            ("not-json", "{"),
            ("bad-version", "{\"generation\":1,\"confirmationToken\":\"token-abc\",\"targetVersion\":\"nope\"}"),
            ("bad-deadline", "{\"generation\":1,\"confirmationToken\":\"token-abc\",\"deadline\":\"yesterday\"}"),
            ("nested-bad", "{\"ticket\":{\"generation\":1}}"),
        };
        foreach ((string name, string content) in cases)
        {
            string path = Path.Combine(h.Root, name + ".json");
            File.WriteAllText(path, content, new UTF8Encoding(false));
            RunResult run = await RunAsync(h, ["keep", .. Layout(h), "--ticket", path]);
            Assert.Equal(2, run.Exit);
            Assert.Contains("ticket file", run.Stderr, StringComparison.Ordinal);
            Assert.Equal(string.Empty, run.Stdout);
        }

        RunResult missing = await RunAsync(h, ["keep", .. Layout(h), "--ticket", Path.Combine(h.Root, "nope.json")]);
        Assert.Equal(2, missing.Exit);
        Assert.Contains("ticket file not found", missing.Stderr, StringComparison.Ordinal);

        RunResult conflict = await RunAsync(h, ["keep", .. Layout(h), "--ticket", valid, "--generation", "1", "--token", "token-abc"]);
        Assert.Equal(2, conflict.Exit);
        Assert.Contains("cannot be combined", conflict.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task KeepAfterDeadline_RollsBackAndExitsThree()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrust(h);
        h.PublishRelease("1.1.0");
        RunResult trigger = await RunAsync(h, WithJson(["trigger", .. Online(h, trust)]));
        Assert.Equal(0, trigger.Exit);
        long generation = trigger.Json["ticket"]!["generation"]!.GetValue<long>();
        string token = trigger.Json["ticket"]!["confirmationToken"]!.GetValue<string>();

        h.Clock.Advance(TimeSpan.FromSeconds(61));
        RunResult status = await RunAsync(h, WithJson(["status", .. Layout(h)]));
        Assert.Equal("trialExpired", status.Json["status"]!.GetValue<string>());
        Assert.True(status.Json["trial"]!["expired"]!.GetValue<bool>());

        RunResult keep = await RunAsync(h, WithJson(["keep", .. Layout(h), "--generation", generation.ToString(), "--token", token]));
        Assert.Equal(3, keep.Exit);
        Assert.Equal("keep", keep.Json["operation"]!.GetValue<string>());
        Assert.False(keep.Json["ok"]!.GetValue<bool>());
        Assert.Equal("rolledBack", keep.Json["status"]!.GetValue<string>());
        Assert.Equal("trialExpired", keep.Json["failureCode"]!.GetValue<string>());
        Assert.Equal("1.0.0", keep.Json["state"]!["installedVersion"]!.GetValue<string>());
        Assert.False(keep.Json["state"]!["trialActive"]!.GetValue<bool>());
        Assert.False(keep.Json["state"]!["canRollback"]!.GetValue<bool>());
        Assert.Null(keep.Json["trial"]);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.Equal(0, h.Handler.RequestCount - 2); // one feed request and one asset request only; keep used no network

        RunResult rollback = await RunAsync(h, WithJson(["rollback", .. Layout(h)]));
        Assert.Equal(0, rollback.Exit);
        Assert.Equal("nothingToDo", rollback.Json["status"]!.GetValue<string>());
        Assert.Null(rollback.Json["failureCode"]);

        RunResult human = await RunAsync(h, ["keep", .. Layout(h), "--generation", generation.ToString(), "--token", token]);
        Assert.Equal(1, human.Exit);
        Assert.Equal(string.Empty, human.Stdout);
        Assert.Contains("noActiveTrial", human.Stderr, StringComparison.Ordinal);
        Assert.DoesNotContain(token, human.Stdout + human.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EvaluateTrial_AppliesHealthAndDeadline()
    {
        var cases = new (string Health, int ExpectedExit, string ExpectedStatus, string? ExpectedFailure, bool Restored)[]
        {
            ("start-failed", 3, "rolledBack", "trialStartFailed", true),
            ("unhealthy", 3, "rolledBack", "trialUnhealthy", true),
            ("unreachable", 3, "rolledBack", "trialUnreachable", true),
        };
        foreach ((string health, int expectedExit, string expectedStatus, string? expectedFailure, bool restored) in cases)
        {
            using var h = new SelfUpdateHarness();
            string trust = WriteTrust(h);
            h.PublishRelease("1.1.0");
            Assert.Equal(0, (await RunAsync(h, WithJson(["trigger", .. Online(h, trust)]))).Exit);

            RunResult evaluate = await RunAsync(h, WithJson(["evaluate", .. Layout(h), "--health", health]));
            Assert.Equal(expectedExit, evaluate.Exit);
            Assert.Equal("evaluate", evaluate.Json["operation"]!.GetValue<string>());
            Assert.False(evaluate.Json["ok"]!.GetValue<bool>());
            Assert.Equal(expectedStatus, evaluate.Json["status"]!.GetValue<string>());
            Assert.Equal(expectedFailure, evaluate.Json["failureCode"]!.GetValue<string>());
            Assert.Equal("1.0.0", evaluate.Json["state"]!["installedVersion"]!.GetValue<string>());
            Assert.Equal(restored ? SelfUpdateHarness.InitialBinaryText : "binary-1.1.0", h.BinaryText);
            Assert.False(File.Exists(h.Layout.BackupPath));
            Assert.Null(evaluate.Json["ticket"]);
        }

        using (var h = new SelfUpdateHarness())
        {
            string trust = WriteTrust(h);
            h.PublishRelease("1.1.0");
            Assert.Equal(0, (await RunAsync(h, WithJson(["trigger", .. Online(h, trust)]))).Exit);
            RunResult healthy = await RunAsync(h, WithJson(["evaluate", .. Layout(h), "--health", "healthy"]));
            Assert.Equal(0, healthy.Exit);
            Assert.True(healthy.Json["ok"]!.GetValue<bool>());
            Assert.Equal("trialPending", healthy.Json["status"]!.GetValue<string>());
            Assert.True(healthy.Json["state"]!["trialActive"]!.GetValue<bool>());
            Assert.Equal("binary-1.1.0", h.BinaryText);

            h.Clock.Advance(TimeSpan.FromSeconds(60));
            RunResult expired = await RunAsync(h, WithJson(["evaluate", .. Layout(h), "--health", "healthy"]));
            Assert.Equal(3, expired.Exit);
            Assert.Equal("rolledBack", expired.Json["status"]!.GetValue<string>());
            Assert.Equal("trialExpired", expired.Json["failureCode"]!.GetValue<string>());
            Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);

            RunResult nothing = await RunAsync(h, WithJson(["evaluate", .. Layout(h), "--health", "healthy"]));
            Assert.Equal(0, nothing.Exit);
            Assert.Equal("nothingToDo", nothing.Json["status"]!.GetValue<string>());
        }
    }

    [Fact]
    public async Task ExplicitRollback_RestoresPreviousReleaseAndIsIdempotent()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrust(h);
        h.PublishRelease("1.1.0");
        RunResult first = await RunAsync(h, WithJson(["trigger", .. Online(h, trust)]));
        Assert.Equal(0, first.Exit);
        // Rollback during the trial: the normal exit code is zero for an operator-requested rollback.
        RunResult trialRollback = await RunAsync(h, WithJson(["rollback", .. Layout(h)]));
        Assert.Equal(0, trialRollback.Exit);
        Assert.True(trialRollback.Json["ok"]!.GetValue<bool>());
        Assert.Equal("rolledBack", trialRollback.Json["status"]!.GetValue<string>());
        Assert.Null(trialRollback.Json["failureCode"]);
        Assert.Equal("1.0.0", trialRollback.Json["state"]!["installedVersion"]!.GetValue<string>());
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));

        RunResult repeat = await RunAsync(h, WithJson(["rollback", .. Layout(h)]));
        Assert.Equal(0, repeat.Exit);
        Assert.Equal("nothingToDo", repeat.Json["status"]!.GetValue<string>());

        // Two confirmed updates then rollback returns the immediately previous release and clears the backup.
        h.PublishRelease("1.2.0");
        RunResult two = await RunAsync(h, WithJson(["trigger", .. Online(h, trust)]));
        Assert.Equal(0, two.Exit);
        Assert.Equal(0, (await RunAsync(h, WithJson(["keep", .. Layout(h), "--ticket", TicketFile(h, two)]))).Exit);
        h.PublishRelease("1.3.0");
        RunResult three = await RunAsync(h, WithJson(["trigger", .. Online(h, trust)]));
        Assert.Equal(0, three.Exit);
        Assert.Equal(0, (await RunAsync(h, WithJson(["keep", .. Layout(h), "--ticket", TicketFile(h, three)]))).Exit);
        Assert.Equal("binary-1.3.0", h.BinaryText);
        Assert.Equal("binary-1.2.0", File.ReadAllText(h.Layout.BackupPath));

        RunResult keptRollback = await RunAsync(h, WithJson(["rollback", .. Layout(h)]));
        Assert.Equal(0, keptRollback.Exit);
        Assert.Equal("rolledBack", keptRollback.Json["status"]!.GetValue<string>());
        Assert.Equal("1.2.0", keptRollback.Json["state"]!["installedVersion"]!.GetValue<string>());
        Assert.Null(keptRollback.Json["state"]!["previousVersion"]);
        Assert.Equal("binary-1.2.0", h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));

        RunResult after = await RunAsync(h, WithJson(["rollback", .. Layout(h)]));
        Assert.Equal(0, after.Exit);
        Assert.Equal("nothingToDo", after.Json["status"]!.GetValue<string>());
    }

    private static string TicketFile(SelfUpdateHarness h, RunResult trigger)
    {
        string path = Path.Combine(h.Root, "ticket-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, trigger.Json["ticket"]!.ToJsonString(), new UTF8Encoding(false));
        return path;
    }

    [Fact]
    public async Task Check_ReportsSignedFeedWithoutInstallingAnything()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrust(h);
        h.PublishRelease("1.1.0");

        RunResult check = await RunAsync(h, WithJson(["check", .. Online(h, trust)]));
        Assert.Equal(0, check.Exit);
        JsonNode json = check.Json;
        Assert.Equal("check", json["operation"]!.GetValue<string>());
        Assert.True(json["ok"]!.GetValue<bool>());
        Assert.Equal("available", json["status"]!.GetValue<string>());
        Assert.Null(json["failureCode"]);
        Assert.Null(json["state"]);
        Assert.Null(json["trial"]);
        Assert.Null(json["ticket"]);
        Assert.Equal("available", json["check"]!["status"]!.GetValue<string>());
        Assert.Equal("1.0.0", json["check"]!["currentVersion"]!.GetValue<string>());
        Assert.Equal("1.1.0", json["check"]!["latestVersion"]!.GetValue<string>());
        Assert.Equal("1.1.0", json["check"]!["feed"]!["version"]!.GetValue<string>());
        Assert.Equal(h.Key.KeyId, json["check"]!["feed"]!["keyId"]!.GetValue<string>());
        Assert.Equal("TsubasaSharp-1.1.0-linux-x64.tar.gz", json["check"]!["asset"]!["file"]!.GetValue<string>());
        Assert.Equal("https://updates.example.test/channels/stable/latest.json", json["context"]!["feedUrl"]!.GetValue<string>());
        Assert.Equal("linux-x64", json["context"]!["runtimeIdentifier"]!.GetValue<string>());
        // check never downloads, stages, creates state or changes the installed binary.
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.False(Directory.Exists(h.Layout.ReleaseDirectory) && Directory.EnumerateDirectories(h.Layout.ReleaseDirectory).Any());
        Assert.Equal(0, h.Handler.RequestCount);

        RunResult human = await RunAsync(h, ["check", .. Online(h, trust)]);
        Assert.Equal(0, human.Exit);
        Assert.Contains("available", human.Stdout, StringComparison.Ordinal);

        string[] upToDateArgs = WithJson(["check", .. Online(h, trust)]);
        upToDateArgs[Array.IndexOf(upToDateArgs, SelfUpdateHarness.InitialVersion)] = "1.1.0";
        RunResult upToDate = await RunAsync(h, upToDateArgs);
        Assert.Equal(0, upToDate.Exit);
        Assert.Equal("upToDate", upToDate.Json["status"]!.GetValue<string>());
        Assert.Equal("upToDate", upToDate.Json["check"]!["status"]!.GetValue<string>());
    }

    [Fact]
    public async Task Check_UnsignedOrTamperedFeedIsRejected()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrust(h);
        h.PublishRelease("1.1.0");
        RunResult ok = await RunAsync(h, WithJson(["check", .. Online(h, trust)]));
        Assert.Equal(0, ok.Exit);

        h.PublishFeedOnly("1.2.0", sign: false);
        RunResult unsigned = await RunAsync(h, WithJson(["check", .. Online(h, trust)]));
        Assert.Equal(1, unsigned.Exit);
        Assert.False(unsigned.Json["ok"]!.GetValue<bool>());
        Assert.Equal("feedRejected", unsigned.Json["failureCode"]!.GetValue<string>());
        Assert.Equal("invalidFeed", unsigned.Json["check"]!["error"]!.GetValue<string>());
        Assert.Null(unsigned.Json["state"]);

        h.PublishRelease("1.3.0");
        // Mutate the already signed feed bytes (releaseNotes was not covered by the signature).
        var tamperedFeed = JsonNode.Parse(Encoding.UTF8.GetString(h.Routes[h.FeedUri.AbsoluteUri]))!.AsObject();
        tamperedFeed["releaseNotes"] = "tampered-after-signing";
        h.Routes[h.FeedUri.AbsoluteUri] = Encoding.UTF8.GetBytes(tamperedFeed.ToJsonString());
        RunResult tampered = await RunAsync(h, WithJson(["check", .. Online(h, trust)]));
        Assert.Equal(1, tampered.Exit);
        Assert.NotEqual("none", tampered.Json["check"]!["error"]!.GetValue<string>());

        h.PublishFeedOnly("1.4.0", sign: false);
        RunResult human = await RunAsync(h, ["check", .. Online(h, trust)]);
        Assert.Equal(1, human.Exit);
        Assert.Equal(string.Empty, human.Stderr);
        Assert.Contains("ok: false", human.Stdout, StringComparison.Ordinal);
        Assert.Contains("failureCode: feedRejected", human.Stdout, StringComparison.Ordinal);
        Assert.Contains("error=invalidFeed", human.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UsageErrors_ExitTwoWithoutCallingService()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrust(h);

        RunResult noArgs = await RunAsync(h, []);
        Assert.Equal(2, noArgs.Exit);
        Assert.Equal(string.Empty, noArgs.Stdout);
        Assert.Contains("missing self-update command", noArgs.Stderr, StringComparison.Ordinal);
        Assert.Contains("self-update --help", noArgs.Stderr, StringComparison.Ordinal);

        RunResult help = await RunAsync(h, ["--help"]);
        Assert.Equal(0, help.Exit);
        Assert.Contains("self-update", help.Stdout, StringComparison.Ordinal);
        Assert.Contains("trigger", help.Stdout, StringComparison.Ordinal);
        Assert.Equal(string.Empty, help.Stderr);

        RunResult unknownCommand = await RunAsync(h, ["frobnicate"]);
        Assert.Equal(2, unknownCommand.Exit);
        Assert.Contains("unknown self-update command", unknownCommand.Stderr, StringComparison.Ordinal);

        RunResult noTrust = await RunAsync(h, WithJson(["trigger", .. Layout(h), "--feed", h.FeedUri.AbsoluteUri]));
        Assert.Equal(2, noTrust.Exit);
        Assert.Equal(string.Empty, noTrust.Stdout);
        Assert.Contains("no built-in demo key", noTrust.Stderr, StringComparison.Ordinal);

        RunResult noFeed = await RunAsync(h, WithJson(["trigger", .. Layout(h), "--trust", trust]));
        Assert.Equal(2, noFeed.Exit);
        Assert.Contains("feed", noFeed.Stderr, StringComparison.OrdinalIgnoreCase);

        RunResult insecure = await RunAsync(h, WithJson(["trigger", .. Layout(h), "--trust", trust, "--feed", "http://updates.example.test/feed.json"]));
        Assert.Equal(2, insecure.Exit);
        Assert.Contains("HTTPS", insecure.Stderr, StringComparison.Ordinal);

        RunResult keepNoCredentials = await RunAsync(h, WithJson(["keep", .. Layout(h)]));
        Assert.Equal(2, keepNoCredentials.Exit);
        Assert.Contains("keep requires either --ticket FILE or both", keepNoCredentials.Stderr, StringComparison.Ordinal);

        RunResult keepHalf = await RunAsync(h, WithJson(["keep", .. Layout(h), "--generation", "1"]));
        Assert.Equal(2, keepHalf.Exit);
        Assert.Contains("keep requires either --ticket FILE or both", keepHalf.Stderr, StringComparison.Ordinal);

        RunResult badGeneration = await RunAsync(h, WithJson(["keep", .. Layout(h), "--generation", "0", "--token", "tok"]));
        Assert.Equal(2, badGeneration.Exit);
        Assert.Contains("positive integer", badGeneration.Stderr, StringComparison.Ordinal);

        RunResult badToken = await RunAsync(h, WithJson(["keep", .. Layout(h), "--generation", "1", "--token", "bad token"]));
        Assert.Equal(2, badToken.Exit);
        Assert.Contains("printable ASCII", badToken.Stderr, StringComparison.Ordinal);

        RunResult badHealth = await RunAsync(h, WithJson(["evaluate", .. Layout(h), "--health", "great"]));
        Assert.Equal(2, badHealth.Exit);
        Assert.Contains("must be one of: healthy, start-failed, unhealthy, unreachable", badHealth.Stderr, StringComparison.Ordinal);

        RunResult missingHealth = await RunAsync(h, WithJson(["evaluate", .. Layout(h)]));
        Assert.Equal(2, missingHealth.Exit);
        Assert.Contains("requires --health", missingHealth.Stderr, StringComparison.Ordinal);

        RunResult feedWithKeep = await RunAsync(h, WithJson(["keep", .. Layout(h), "--feed", h.FeedUri.AbsoluteUri, "--generation", "1", "--token", "tok"]));
        Assert.Equal(2, feedWithKeep.Exit);
        Assert.Contains("valid only with check and trigger", feedWithKeep.Stderr, StringComparison.Ordinal);

        RunResult unknownOption = await RunAsync(h, WithJson(["trigger", .. Online(h, trust), "--frobnicate", "1"]));
        Assert.Equal(2, unknownOption.Exit);
        Assert.Contains("unknown option", unknownOption.Stderr, StringComparison.Ordinal);

        RunResult positional = await RunAsync(h, ["status", "extra", .. Layout(h)]);
        Assert.Equal(2, positional.Exit);
        Assert.Contains("unexpected argument", positional.Stderr, StringComparison.Ordinal);

        RunResult badFlagValue = await RunAsync(h, ["status", .. Layout(h), "--allow-insecure-loopback=1"]);
        Assert.Equal(2, badFlagValue.Exit);
        Assert.Contains("takes no value", badFlagValue.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CorruptStateAndCancellation_AreReportedAsJsonErrors()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrust(h);
        h.PublishRelease("1.1.0");
        Directory.CreateDirectory(h.Layout.StateDirectory);
        File.WriteAllText(h.Layout.StatePath, "{ this is not state", new UTF8Encoding(false));

        RunResult status = await RunAsync(h, WithJson(["status", .. Layout(h)]));
        Assert.Equal(1, status.Exit);
        Assert.False(status.Json["ok"]!.GetValue<bool>());
        Assert.Equal("status", status.Json["operation"]!.GetValue<string>());
        Assert.Equal("stateCorrupt", status.Json["failureCode"]!.GetValue<string>());
        Assert.Null(status.Json["state"]);
        Assert.Null(status.Json["ticket"]);

        RunResult statusHuman = await RunAsync(h, ["status", .. Layout(h)]);
        Assert.Equal(1, statusHuman.Exit);
        Assert.Equal(string.Empty, statusHuman.Stdout);
        Assert.Contains("stateCorrupt", statusHuman.Stderr, StringComparison.Ordinal);

        RunResult trigger = await RunAsync(h, WithJson(["trigger", .. Online(h, trust)]));
        Assert.Equal(1, trigger.Exit);
        Assert.Equal("stateCorrupt", trigger.Json["failureCode"]!.GetValue<string>());
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.Null(trigger.Json["ticket"]);

        RunResult check = await RunAsync(h, WithJson(["check", .. Online(h, trust)]));
        Assert.Equal(1, check.Exit);
        Assert.Equal("stateCorrupt", check.Json["failureCode"]!.GetValue<string>());

        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        RunResult keep = await RunAsync(h, WithJson(["keep", .. Layout(h), "--generation", "1", "--token", "tok"]), cancelled.Token);
        Assert.Equal(1, keep.Exit);
        Assert.False(keep.Json["ok"]!.GetValue<bool>());
        Assert.Equal("cancelled", keep.Json["status"]!.GetValue<string>());
        Assert.Equal("cancelled", keep.Json["failureCode"]!.GetValue<string>());
    }

    [Fact]
    public async Task HumanTrigger_PrintsTicketOnceAndNeverOnStatus()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrust(h);
        h.PublishRelease("1.1.0");

        RunResult trigger = await RunAsync(h, ["trigger", .. Online(h, trust)]);
        Assert.Equal(0, trigger.Exit);
        Assert.Equal(string.Empty, trigger.Stderr);
        Assert.Contains("operation: trigger", trigger.Stdout, StringComparison.Ordinal);
        Assert.Contains("status: trialStarted", trigger.Stdout, StringComparison.Ordinal);
        Assert.Contains("installed: 1.1.0", trigger.Stdout, StringComparison.Ordinal);
        Assert.Contains("confirmationToken: ", trigger.Stdout, StringComparison.Ordinal);
        string token = trigger.Stdout.Split('\n').First(line => line.StartsWith("confirmationToken: ", StringComparison.Ordinal))["confirmationToken: ".Length..].Trim();
        Assert.NotEmpty(token);
        Assert.Contains("confirmBefore: 2026-06-02T12:01:00.0000000Z", trigger.Stdout, StringComparison.Ordinal);
        Assert.Contains("signedFeed: ", trigger.Stdout, StringComparison.Ordinal);

        RunResult status = await RunAsync(h, ["status", .. Layout(h)]);
        Assert.Equal(0, status.Exit);
        Assert.DoesNotContain(token, status.Stdout, StringComparison.Ordinal);

        RunResult keep = await RunAsync(h, ["keep", .. Layout(h), "--generation", "1", "--token", token]);
        Assert.Equal(0, keep.Exit);
        Assert.Contains("status: kept", keep.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain(token, keep.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain(token, keep.Stderr, StringComparison.Ordinal);
    }
}
