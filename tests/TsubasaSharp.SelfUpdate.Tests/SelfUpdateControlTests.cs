using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.Cli;
using TsubasaSharp.SelfUpdate;
using TsubasaSharp.Telemetry.Management;
using Xunit;

namespace TsubasaSharp.SelfUpdate.Tests;

public sealed class SelfUpdateControlTests
{
    private static (ManagementRouter Router, Func<int> Restarts) CreateRouter(SelfUpdateService service, Func<DateTimeOffset> now)
    {
        int restarts = 0;
        var plane = new SelfUpdateControlPlane(service, now, () => Interlocked.Increment(ref restarts));
        var router = new ManagementRouter(new ManagementState());
        plane.Map(router);
        return (router, () => Volatile.Read(ref restarts));
    }

    private static async Task<(ManagementResponse Response, string Text, JsonNode Json)> SendAsync(
        ManagementRouter router, string method, string path, string? body = null)
    {
        ManagementResponse response = await router.HandleAsync(ManagementRequest.Local(method, path,
            body: body is null ? null : Encoding.UTF8.GetBytes(body)));
        string text = Encoding.UTF8.GetString(response.Body);
        return (response, text, JsonNode.Parse(text)!);
    }

    private static string KeepBody(long generation, string token) =>
        "{\"generation\":" + generation.ToString(CultureInfo.InvariantCulture) + ",\"confirmationToken\":\"" + token + "\"}";

    private static async Task<(SelfUpdateResult Trigger, string Token)> TriggerAsync(SelfUpdateHarness h)
    {
        using var service = h.CreateService();
        SelfUpdateResult result = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, result.Status);
        Assert.True(result.IsSuccess);
        return (result, result.Trial!.ConfirmationToken);
    }

    private static Action<string> CrashAt(string target) => step =>
    {
        if (step == target) throw new SelfUpdateSimulatedCrashException("crash at " + step);
    };

    [Fact]
    public async Task Control_Trigger_Keep_Rollback_Flow()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using var service = h.CreateService();
        var (router, restarts) = CreateRouter(service, h.Clock.Read);

        var status = await SendAsync(router, "GET", "/v1/update");
        Assert.Equal(200, status.Response.StatusCode);
        Assert.Equal("application/json; charset=utf-8", status.Response.ContentType);
        Assert.Equal("status", status.Json["operation"]!.GetValue<string>());
        Assert.True(status.Json["ok"]!.GetValue<bool>());
        Assert.Equal("idle", status.Json["status"]!.GetValue<string>());
        Assert.Equal("1.0.0", status.Json["state"]!["installedVersion"]!.GetValue<string>());
        Assert.Null(status.Json["ticket"]);
        Assert.Null(status.Json["trial"]);
        Assert.Null(status.Json["context"]);

        // The control plane stays loopback-only and cross-origin safe before any handler runs.
        ManagementResponse badHost = await router.HandleAsync(ManagementRequest.Local("POST", "/v1/update/trigger",
            headers: new Dictionary<string, string> { ["Host"] = "evil.example" }));
        Assert.Equal(403, badHost.StatusCode);
        Assert.Equal("control plane requires a loopback host\n", Encoding.UTF8.GetString(badHost.Body));
        ManagementResponse badOrigin = await router.HandleAsync(ManagementRequest.Local("POST", "/v1/update/trigger",
            headers: new Dictionary<string, string> { ["Origin"] = "https://evil.example" }));
        Assert.Equal(403, badOrigin.StatusCode);
        Assert.Equal("cross-origin request blocked\n", Encoding.UTF8.GetString(badOrigin.Body));
        ManagementResponse remotePeer = await router.HandleAsync(new ManagementRequest
        {
            Method = "POST",
            Path = "/v1/update/trigger",
            Headers = new Dictionary<string, string> { ["Host"] = "localhost" },
            RemoteAddress = IPAddress.Parse("192.0.2.10"),
        });
        Assert.Equal(403, remotePeer.StatusCode);
        Assert.Equal("control plane is loopback-only\n", Encoding.UTF8.GetString(remotePeer.Body));
        Assert.Equal(0, h.Handler.RequestCount);

        var badBody = await SendAsync(router, "POST", "/v1/update/trigger", "not-json");
        Assert.Equal(400, badBody.Response.StatusCode);
        Assert.Equal("invalidRequest", badBody.Json["failureCode"]!.GetValue<string>());
        Assert.False(badBody.Json["ok"]!.GetValue<bool>());
        Assert.Null(badBody.Json["state"]);
        Assert.Null(badBody.Response.AfterSend);
        Assert.Equal(0, h.Handler.RequestCount);

        var trigger = await SendAsync(router, "POST", "/v1/update/trigger", "{}");
        Assert.Equal(200, trigger.Response.StatusCode);
        Assert.Equal("trigger", trigger.Json["operation"]!.GetValue<string>());
        Assert.Equal("trialStarted", trigger.Json["status"]!.GetValue<string>());
        Assert.True(trigger.Json["ok"]!.GetValue<bool>());
        string token = trigger.Json["ticket"]!["confirmationToken"]!.GetValue<string>();
        long generation = trigger.Json["ticket"]!["generation"]!.GetValue<long>();
        Assert.Equal(1, generation);
        Assert.Equal("1.1.0", trigger.Json["ticket"]!["targetVersion"]!.GetValue<string>());
        Assert.Equal("1.0.0", trigger.Json["ticket"]!["previousVersion"]!.GetValue<string>());
        Assert.Equal("2026-06-02T12:01:00.0000000Z", trigger.Json["ticket"]!["deadline"]!.GetValue<string>());
        Assert.True(trigger.Json["state"]!["trialActive"]!.GetValue<bool>());
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.Equal(0, restarts());
        Assert.NotNull(trigger.Response.AfterSend);
        trigger.Response.AfterSend!();
        Assert.Equal(1, restarts());
        trigger.Response.AfterSend!();
        Assert.Equal(1, restarts());

        var pending = await SendAsync(router, "GET", "/v1/update");
        Assert.Equal("trialPending", pending.Json["status"]!.GetValue<string>());
        Assert.True(pending.Json["state"]!["trialActive"]!.GetValue<bool>());
        Assert.Equal(trigger.Json["trial"]!["deadline"]!.GetValue<string>(), pending.Json["trial"]!["deadline"]!.GetValue<string>());
        Assert.Null(pending.Json["ticket"]);
        Assert.DoesNotContain(token, pending.Text, StringComparison.Ordinal);
        Assert.DoesNotContain(token, status.Text, StringComparison.Ordinal);

        var second = await SendAsync(router, "POST", "/v1/update/trigger");
        Assert.Equal(409, second.Response.StatusCode);
        Assert.Equal("trialInProgress", second.Json["failureCode"]!.GetValue<string>());
        Assert.False(second.Json["ok"]!.GetValue<bool>());
        Assert.Null(second.Response.AfterSend);

        string[] invalidKeep =
        [
            "not json",
            "[]",
            "{}",
            "{\"generation\":1}",
            "{\"confirmationToken\":\"x\"}",
            "{\"generation\":1,\"confirmationToken\":\"x\",\"extra\":true}",
            "{\"generation\":1,\"generation\":1,\"confirmationToken\":\"x\"}",
            "{\"generation\":1.5,\"confirmationToken\":\"x\"}",
            "{\"generation\":\"1\",\"confirmationToken\":\"x\"}",
            "{\"generation\":true,\"confirmationToken\":\"x\"}",
            "{\"generation\":0,\"confirmationToken\":\"" + token + "\"}",
            "{\"generation\":-1,\"confirmationToken\":\"" + token + "\"}",
            "{\"generation\":1,\"confirmationToken\":\"\"}",
            "{\"generation\":1,\"confirmationToken\":\"bad\\nline\"}",
            "{\"generation\":1,\"confirmationToken\":\"" + new string('a', 257) + "\"}",
        ];
        foreach (string body in invalidKeep)
        {
            var invalid = await SendAsync(router, "POST", "/v1/update/keep", body);
            Assert.Equal(400, invalid.Response.StatusCode);
            Assert.Equal("keep", invalid.Json["operation"]!.GetValue<string>());
            Assert.Equal("invalidRequest", invalid.Json["failureCode"]!.GetValue<string>());
            Assert.False(invalid.Json["ok"]!.GetValue<bool>());
            Assert.Null(invalid.Response.AfterSend);
        }
        Assert.Equal("binary-1.1.0", h.BinaryText);
        var stillPending = await SendAsync(router, "GET", "/v1/update");
        Assert.Equal("trialPending", stillPending.Json["status"]!.GetValue<string>());

        var wrongGen = await SendAsync(router, "POST", "/v1/update/keep", KeepBody(generation + 1, token));
        Assert.Equal(409, wrongGen.Response.StatusCode);
        Assert.Equal("invalidTrialToken", wrongGen.Json["failureCode"]!.GetValue<string>());
        Assert.False(wrongGen.Json["ok"]!.GetValue<bool>());
        Assert.DoesNotContain(token, wrongGen.Text, StringComparison.Ordinal);
        var wrongToken = await SendAsync(router, "POST", "/v1/update/keep", KeepBody(generation, "not-the-token"));
        Assert.Equal(409, wrongToken.Response.StatusCode);
        Assert.Equal("invalidTrialToken", wrongToken.Json["failureCode"]!.GetValue<string>());
        Assert.Equal("binary-1.1.0", h.BinaryText);

        var keep = await SendAsync(router, "POST", "/v1/update/keep", KeepBody(generation, token));
        Assert.Equal(200, keep.Response.StatusCode);
        Assert.Equal("keep", keep.Json["operation"]!.GetValue<string>());
        Assert.Equal("kept", keep.Json["status"]!.GetValue<string>());
        Assert.True(keep.Json["ok"]!.GetValue<bool>());
        Assert.Null(keep.Response.AfterSend);
        Assert.False(keep.Json["state"]!["trialActive"]!.GetValue<bool>());
        Assert.Equal("1.1.0", keep.Json["state"]!["lastConfirmation"]!["targetVersion"]!.GetValue<string>());
        Assert.DoesNotContain(token, keep.Text, StringComparison.Ordinal);
        Assert.Equal(1, restarts());
        var afterKeep = await SendAsync(router, "GET", "/v1/update");
        Assert.Equal("idle", afterKeep.Json["status"]!.GetValue<string>());
        Assert.DoesNotContain(token, afterKeep.Text, StringComparison.Ordinal);

        var again = await SendAsync(router, "POST", "/v1/update/keep", KeepBody(generation, token));
        Assert.Equal(200, again.Response.StatusCode);
        Assert.Equal("alreadyKept", again.Json["status"]!.GetValue<string>());
        Assert.Null(again.Response.AfterSend);
        Assert.DoesNotContain(token, again.Text, StringComparison.Ordinal);

        var rollbackBadBody = await SendAsync(router, "POST", "/v1/update/rollback", "{} extra");
        Assert.Equal(400, rollbackBadBody.Response.StatusCode);
        Assert.Equal("invalidRequest", rollbackBadBody.Json["failureCode"]!.GetValue<string>());

        var rollback = await SendAsync(router, "POST", "/v1/update/rollback", "{}");
        Assert.Equal(200, rollback.Response.StatusCode);
        Assert.Equal("rollback", rollback.Json["operation"]!.GetValue<string>());
        Assert.Equal("rolledBack", rollback.Json["status"]!.GetValue<string>());
        Assert.True(rollback.Json["ok"]!.GetValue<bool>());
        Assert.Null(rollback.Json["failureCode"]);
        Assert.Equal("1.0.0", rollback.Json["state"]!["installedVersion"]!.GetValue<string>());
        Assert.Null(rollback.Json["state"]!["previousVersion"]);
        Assert.Equal("binary-1.0.0", h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.NotNull(rollback.Response.AfterSend);
        rollback.Response.AfterSend!();
        rollback.Response.AfterSend!();
        // The restart callback fires at most once per control-plane lifetime; the trigger already used it.
        Assert.Equal(1, restarts());

        var nothing = await SendAsync(router, "POST", "/v1/update/rollback");
        Assert.Equal(200, nothing.Response.StatusCode);
        Assert.Equal("nothingToDo", nothing.Json["status"]!.GetValue<string>());
        Assert.Null(nothing.Response.AfterSend);
        Assert.Equal(1, restarts());

        var trailingBad = await SendAsync(router, "POST", "/v1/update/trigger", "x");
        Assert.Equal(400, trailingBad.Response.StatusCode);
        Assert.Null(trailingBad.Response.AfterSend);
        Assert.Equal("binary-1.0.0", h.BinaryText);
    }

    [Fact]
    public async Task Control_RollbackAfterKeptActivation_InFreshProcess_RequestsRestartOnce()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using (var first = h.CreateService())
        {
            SelfUpdateResult triggered = await first.TriggerAsync();
            Assert.Equal(SelfUpdateStatus.TrialStarted, triggered.Status);
            SelfUpdateResult kept = await first.KeepAsync(triggered.Trial!.Generation, triggered.Trial.ConfirmationToken);
            Assert.Equal(SelfUpdateStatus.Kept, kept.Status);
        }
        Assert.Equal("binary-1.1.0", h.BinaryText);

        using var second = h.CreateService();
        var (router, restarts) = CreateRouter(second, h.Clock.Read);
        var idle = await SendAsync(router, "GET", "/v1/update");
        Assert.Equal("idle", idle.Json["status"]!.GetValue<string>());

        var rollback = await SendAsync(router, "POST", "/v1/update/rollback", "");
        Assert.Equal(200, rollback.Response.StatusCode);
        Assert.Equal("rolledBack", rollback.Json["status"]!.GetValue<string>());
        Assert.Equal("1.0.0", rollback.Json["state"]!["installedVersion"]!.GetValue<string>());
        Assert.Equal("binary-1.0.0", h.BinaryText);
        Assert.NotNull(rollback.Response.AfterSend);
        Assert.Equal(0, restarts());
        rollback.Response.AfterSend!();
        rollback.Response.AfterSend!();
        Assert.Equal(1, restarts());
    }

    [Fact]
    public async Task Control_KeepAfterDeadline_ReturnsConflictAndRollsBack()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using var service = h.CreateService();
        var (router, restarts) = CreateRouter(service, h.Clock.Read);

        var trigger = await SendAsync(router, "POST", "/v1/update/trigger");
        Assert.Equal(200, trigger.Response.StatusCode);
        string token = trigger.Json["ticket"]!["confirmationToken"]!.GetValue<string>();
        long generation = trigger.Json["ticket"]!["generation"]!.GetValue<long>();

        h.Clock.Advance(TimeSpan.FromSeconds(60));
        var expired = await SendAsync(router, "GET", "/v1/update");
        Assert.Equal("trialExpired", expired.Json["status"]!.GetValue<string>());
        Assert.True(expired.Json["trial"]!["expired"]!.GetValue<bool>());
        Assert.DoesNotContain(token, expired.Text, StringComparison.Ordinal);

        var keep = await SendAsync(router, "POST", "/v1/update/keep", KeepBody(generation, token));
        Assert.Equal(409, keep.Response.StatusCode);
        Assert.Equal("keep", keep.Json["operation"]!.GetValue<string>());
        Assert.Equal("rolledBack", keep.Json["status"]!.GetValue<string>());
        Assert.Equal("trialExpired", keep.Json["failureCode"]!.GetValue<string>());
        Assert.False(keep.Json["ok"]!.GetValue<bool>());
        Assert.Null(keep.Response.AfterSend);
        Assert.Equal("binary-1.0.0", h.BinaryText);
        Assert.Equal("1.0.0", keep.Json["state"]!["installedVersion"]!.GetValue<string>());
        Assert.False(keep.Json["state"]!["trialActive"]!.GetValue<bool>());
        Assert.Null(keep.Json["state"]!["previousVersion"]);
        Assert.DoesNotContain(token, keep.Text, StringComparison.Ordinal);

        var idle = await SendAsync(router, "GET", "/v1/update");
        Assert.Equal("idle", idle.Json["status"]!.GetValue<string>());
        Assert.Null(idle.Json["trial"]);

        var rollback = await SendAsync(router, "POST", "/v1/update/rollback");
        Assert.Equal(200, rollback.Response.StatusCode);
        Assert.Equal("nothingToDo", rollback.Json["status"]!.GetValue<string>());
        Assert.Null(rollback.Response.AfterSend);
        Assert.Equal(0, restarts());
    }

    [Fact]
    public async Task Control_RollbackDuringTrial_RestoresAndRequestsRestartOnce()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using var service = h.CreateService();
        var (router, restarts) = CreateRouter(service, h.Clock.Read);

        var trigger = await SendAsync(router, "POST", "/v1/update/trigger");
        Assert.Equal(200, trigger.Response.StatusCode);
        string token = trigger.Json["ticket"]!["confirmationToken"]!.GetValue<string>();
        long generation = trigger.Json["ticket"]!["generation"]!.GetValue<long>();
        Assert.Equal("binary-1.1.0", h.BinaryText);

        var rollback = await SendAsync(router, "POST", "/v1/update/rollback");
        Assert.Equal(200, rollback.Response.StatusCode);
        Assert.Equal("rolledBack", rollback.Json["status"]!.GetValue<string>());
        Assert.True(rollback.Json["ok"]!.GetValue<bool>());
        Assert.Equal("1.0.0", rollback.Json["state"]!["installedVersion"]!.GetValue<string>());
        Assert.Null(rollback.Json["state"]!["previousVersion"]);
        Assert.Equal("binary-1.0.0", h.BinaryText);
        Assert.NotNull(rollback.Response.AfterSend);
        rollback.Response.AfterSend!();
        Assert.Equal(1, restarts());

        var keep = await SendAsync(router, "POST", "/v1/update/keep", KeepBody(generation, token));
        Assert.Equal(409, keep.Response.StatusCode);
        Assert.Equal("noActiveTrial", keep.Json["failureCode"]!.GetValue<string>());
        Assert.Null(keep.Response.AfterSend);
        Assert.Equal(1, restarts());

        var second = await SendAsync(router, "POST", "/v1/update/rollback");
        Assert.Equal(200, second.Response.StatusCode);
        Assert.Equal("nothingToDo", second.Json["status"]!.GetValue<string>());
        Assert.Null(second.Response.AfterSend);
        Assert.Equal(1, restarts());
    }

    [Fact]
    public async Task Control_CorruptState_ReturnsStateCorrupt()
    {
        using var h = new SelfUpdateHarness();
        Directory.CreateDirectory(h.Layout.StateDirectory);
        File.WriteAllText(h.Layout.StatePath, "not json");
        using var service = h.CreateService();
        var (router, restarts) = CreateRouter(service, h.Clock.Read);

        var get = await SendAsync(router, "GET", "/v1/update");
        Assert.Equal(500, get.Response.StatusCode);
        Assert.False(get.Json["ok"]!.GetValue<bool>());
        Assert.Equal("stateCorrupt", get.Json["failureCode"]!.GetValue<string>());

        var trigger = await SendAsync(router, "POST", "/v1/update/trigger");
        Assert.Equal(500, trigger.Response.StatusCode);
        Assert.Equal("stateCorrupt", trigger.Json["failureCode"]!.GetValue<string>());
        Assert.Null(trigger.Response.AfterSend);

        var keep = await SendAsync(router, "POST", "/v1/update/keep", KeepBody(1, "abcdefgh"));
        Assert.Equal(500, keep.Response.StatusCode);
        Assert.Equal("stateCorrupt", keep.Json["failureCode"]!.GetValue<string>());

        var rollback = await SendAsync(router, "POST", "/v1/update/rollback");
        Assert.Equal(500, rollback.Response.StatusCode);
        Assert.Equal("stateCorrupt", rollback.Json["failureCode"]!.GetValue<string>());
        Assert.Null(rollback.Response.AfterSend);
        Assert.Equal(0, restarts());
        Assert.Equal(0, h.Handler.RequestCount);
        Assert.False(File.Exists(h.Layout.BinaryPath + ".missing"));
    }

    [Theory]
    [InlineData(SelfUpdateFailureCode.OperationInProgress, SelfUpdateStatus.Failed, 409)]
    [InlineData(SelfUpdateFailureCode.TrialInProgress, SelfUpdateStatus.Failed, 409)]
    [InlineData(SelfUpdateFailureCode.NoActiveTrial, SelfUpdateStatus.Failed, 409)]
    [InlineData(SelfUpdateFailureCode.InvalidTrialToken, SelfUpdateStatus.Failed, 409)]
    [InlineData(SelfUpdateFailureCode.VersionConflict, SelfUpdateStatus.Failed, 409)]
    [InlineData(SelfUpdateFailureCode.TrialExpired, SelfUpdateStatus.RolledBack, 409)]
    [InlineData(SelfUpdateFailureCode.DowngradeRejected, SelfUpdateStatus.Failed, 422)]
    [InlineData(SelfUpdateFailureCode.MinimumVersionNotMet, SelfUpdateStatus.Failed, 422)]
    [InlineData(SelfUpdateFailureCode.NoMatchingAsset, SelfUpdateStatus.Failed, 422)]
    [InlineData(SelfUpdateFailureCode.AssetRejected, SelfUpdateStatus.Failed, 422)]
    [InlineData(SelfUpdateFailureCode.FeedRejected, SelfUpdateStatus.Failed, 422)]
    [InlineData(SelfUpdateFailureCode.StateCorrupt, SelfUpdateStatus.Failed, 500)]
    [InlineData(SelfUpdateFailureCode.UnexpectedError, SelfUpdateStatus.Failed, 500)]
    [InlineData(SelfUpdateFailureCode.JournalFailed, SelfUpdateStatus.Failed, 500)]
    [InlineData(SelfUpdateFailureCode.None, SelfUpdateStatus.Failed, 500)]
    [InlineData(SelfUpdateFailureCode.Cancelled, SelfUpdateStatus.Cancelled, 503)]
    [InlineData(SelfUpdateFailureCode.None, SelfUpdateStatus.Cancelled, 503)]
    public void StatusFor_MapsFailureCodes(SelfUpdateFailureCode code, SelfUpdateStatus status, int expected)
    {
        Assert.Equal(expected, SelfUpdateControlPlane.StatusFor(code, status));
    }
}
