using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.Update;
using Xunit;

namespace TsubasaSharp.SelfUpdate.Tests;

public sealed class ApiAndStateTests
{
    private static readonly string ValidSha = new('a', 64);

    // ---------- options ----------

    [Theory]
    [InlineData("feed-url-null")]
    [InlineData("feed-url-blank")]
    [InlineData("trust-store-null")]
    [InlineData("installed-version-null")]
    [InlineData("installed-version-invalid")]
    [InlineData("channel-blank")]
    [InlineData("platform-android")]
    [InlineData("rid-null")]
    [InlineData("rid-separator")]
    [InlineData("rid-backslash")]
    [InlineData("asset-kind-invalid")]
    [InlineData("payload-parent")]
    [InlineData("payload-rooted")]
    [InlineData("payload-dot-segment")]
    [InlineData("payload-backslash")]
    [InlineData("payload-empty")]
    [InlineData("payload-trailing-slash")]
    [InlineData("trial-zero")]
    [InlineData("trial-negative")]
    [InlineData("request-timeout-zero")]
    [InlineData("download-timeout-zero")]
    [InlineData("redirects-negative")]
    [InlineData("redirects-too-many")]
    [InlineData("feed-bytes-zero")]
    [InlineData("feed-bytes-too-large")]
    [InlineData("asset-bytes-zero")]
    [InlineData("asset-bytes-too-large")]
    [InlineData("archive-limits-null")]
    public void Options_Are_Validated_At_Construction(string caseName)
    {
        using var h = new SelfUpdateHarness();
        SelfUpdateOptions o = h.Options();
        SelfUpdateOptions bad = caseName switch
        {
            "feed-url-null" => o with { FeedUrl = null },
            "feed-url-blank" => o with { FeedUrl = "   " },
            "trust-store-null" => o with { TrustStore = null },
            "installed-version-null" => o with { InstalledVersion = null },
            "installed-version-invalid" => o with { InstalledVersion = "not-a-version" },
            "channel-blank" => o with { Channel = "" },
            "platform-android" => o with { Platform = UpdatePlatform.Android },
            "rid-null" => o with { RuntimeIdentifier = null },
            "rid-separator" => o with { RuntimeIdentifier = "linux/x64" },
            "rid-backslash" => o with { RuntimeIdentifier = "linux\\x64" },
            "asset-kind-invalid" => o with { AssetKind = (UpdateAssetKind)99 },
            "payload-parent" => o with { PayloadEntryPath = "../tsubasa-sharp" },
            "payload-rooted" => o with { PayloadEntryPath = "/usr/bin/tsubasa-sharp" },
            "payload-dot-segment" => o with { PayloadEntryPath = "payload/../tsubasa-sharp" },
            "payload-backslash" => o with { PayloadEntryPath = "payload\\tsubasa-sharp" },
            "payload-empty" => o with { PayloadEntryPath = "" },
            "payload-trailing-slash" => o with { PayloadEntryPath = "payload/" },
            "trial-zero" => o with { TrialDuration = TimeSpan.Zero },
            "trial-negative" => o with { TrialDuration = TimeSpan.FromSeconds(-1) },
            "request-timeout-zero" => o with { RequestTimeout = TimeSpan.Zero },
            "download-timeout-zero" => o with { DownloadTimeout = TimeSpan.Zero },
            "redirects-negative" => o with { MaxRedirects = -1 },
            "redirects-too-many" => o with { MaxRedirects = 21 },
            "feed-bytes-zero" => o with { MaxFeedBytes = 0 },
            "feed-bytes-too-large" => o with { MaxFeedBytes = UpdateLimits.MaxFeedBytes + 1 },
            "asset-bytes-zero" => o with { AbsoluteMaximumBytes = 0 },
            "asset-bytes-too-large" => o with { AbsoluteMaximumBytes = UpdateLimits.MaxAssetBytes + 1 },
            "archive-limits-null" => o with { ArchiveLimits = null! },
            _ => throw new ArgumentOutOfRangeException(nameof(caseName)),
        };

        Assert.ThrowsAny<ArgumentException>(() => new SelfUpdateService(h.Layout, bad));
    }

    [Fact]
    public void Valid_Options_Construct_And_Do_Not_Touch_Disk_Until_Triggered()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = new(h.Layout, h.Options());

        Assert.Equal(h.Layout, service.Layout);
        Assert.False(File.Exists(h.Layout.StatePath));
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.NotNull(h.Options().TrustStore);
        Assert.Equal(UpdateLimits.MaxFeedBytes, h.Options().MaxFeedBytes);
        Assert.Equal(SelfUpdateOptions.DefaultTrialDuration, h.Options().TrialDuration);
    }

    [Fact]
    public async Task Service_Can_Be_Constructed_With_Options_Only_And_Owns_Its_Transport()
    {
        using var h = new SelfUpdateHarness();
        using var service = new SelfUpdateService(h.Layout, h.Options());
        SelfUpdateState state = await service.GetStateAsync();
        Assert.Equal(0, state.Generation);
        Assert.Equal("1.0.0", state.InstalledVersion);
        Assert.False(File.Exists(h.Layout.StatePath));
        // The feed-fetch seam is honoured without an HttpClient: a fetch that returns a non-JSON body fails as an
        // invalid feed but proves the seam is wired through.
        int calls = 0;
        SelfUpdateOptions seam = h.Options() with
        {
            FeedFetch = (_, _) =>
            {
                calls++;
                return Task.FromResult(Encoding.UTF8.GetBytes("{}"));
            },
        };
        using var seamService = new SelfUpdateService(h.Layout, seam);
        SelfUpdateResult result = await seamService.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(SelfUpdateFailureCode.FeedRejected, result.FailureCode);
        Assert.Equal(1, calls);
    }

    // ---------- layout ----------

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("..")]
    [InlineData("nested/binary")]
    [InlineData("nested\\binary")]
    [InlineData("a:binary")]
    public void Layout_Rejects_Unsafe_Binary_File_Names(string binaryName)
    {
        using var h = new SelfUpdateHarness();
        Assert.ThrowsAny<ArgumentException>(() => new SelfUpdateLayout(h.Root, binaryName));
    }

    [Fact]
    public void Layout_Default_State_Directory_And_Paths_Are_Derived_From_Install_Directory()
    {
        using var h = new SelfUpdateHarness();
        var layout = new SelfUpdateLayout(h.Root, "tsubasa-sharp");
        Assert.Equal(Path.Combine(Path.GetFullPath(h.Root), ".self-update"), layout.StateDirectory);
        Assert.Equal(Path.Combine(layout.InstallDirectory, "tsubasa-sharp.before"), layout.BackupPath);
        Assert.Equal(Path.Combine(layout.StateDirectory, "state.json"), layout.StatePath);
        Assert.Equal(Path.Combine(layout.StateDirectory, "transaction.json"), layout.JournalPath);
        Assert.Equal(Path.Combine(layout.InstallDirectory, "releases", "1.0.0-abcdef012345"), layout.GetReleaseDirectory("1.0.0-abcdef012345"));
        Assert.Equal(Path.Combine(layout.BackupsDirectory, ValidSha + ".bin"), layout.GetPreservedBackupPath(ValidSha));
        Assert.Equal(Path.GetFullPath(h.Root), layout.InstallDirectory);
        Assert.Equal("tsubasa-sharp", layout.BinaryFileName);
    }

    [Theory]
    [InlineData("../escape")]
    [InlineData("a/b")]
    [InlineData("a\\b")]
    [InlineData("..")]
    [InlineData("")]
    public void Layout_Rejects_Unsafe_Release_Ids(string releaseId)
    {
        using var h = new SelfUpdateHarness();
        Assert.ThrowsAny<ArgumentException>(() => h.Layout.GetReleaseDirectory(releaseId));
    }

    [Theory]
    [InlineData("abc")]
    [InlineData("")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    [InlineData("gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg")]
    public void Layout_Rejects_Invalid_Backup_Digests(string sha)
    {
        using var h = new SelfUpdateHarness();
        Assert.ThrowsAny<ArgumentException>(() => h.Layout.GetPreservedBackupPath(sha));
    }

    [Fact]
    public void Layout_Path_Rules_Are_Static_And_Pure()
    {
        Assert.True(SelfUpdateLayout.IsLowerHexSha256(ValidSha));
        Assert.True(SelfUpdateLayout.IsLowerHexSha256("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
        Assert.False(SelfUpdateLayout.IsLowerHexSha256(null));
        Assert.False(SelfUpdateLayout.IsLowerHexSha256(ValidSha.ToUpperInvariant()));
        Assert.False(SelfUpdateLayout.IsLowerHexSha256(ValidSha[..63]));
        Assert.False(SelfUpdateLayout.IsLowerHexSha256(ValidSha + "a"));

        Assert.True(SelfUpdateLayout.IsSafePlainFileName("tsubasa-sharp.before"));
        Assert.False(SelfUpdateLayout.IsSafePlainFileName(".."));
        Assert.False(SelfUpdateLayout.IsSafePlainFileName("."));
        Assert.False(SelfUpdateLayout.IsSafePlainFileName("a/b"));
        Assert.False(SelfUpdateLayout.IsSafePlainFileName("a\\b"));
        Assert.False(SelfUpdateLayout.IsSafePlainFileName("a: b"));
        Assert.False(SelfUpdateLayout.IsSafePlainFileName("trailing."));
        Assert.False(SelfUpdateLayout.IsSafePlainFileName(null));
        Assert.False(SelfUpdateLayout.IsSafePlainFileName(""));

        Assert.True(SelfUpdateLayout.IsSafeRelativePath("payload/tsubasa-sharp"));
        Assert.True(SelfUpdateLayout.IsSafeRelativePath("tsubasa-sharp"));
        Assert.False(SelfUpdateLayout.IsSafeRelativePath("../x"));
        Assert.False(SelfUpdateLayout.IsSafeRelativePath("a/../b"));
        Assert.False(SelfUpdateLayout.IsSafeRelativePath("a/./b"));
        Assert.False(SelfUpdateLayout.IsSafeRelativePath("/abs"));
        Assert.False(SelfUpdateLayout.IsSafeRelativePath("a//b"));
        Assert.False(SelfUpdateLayout.IsSafeRelativePath("a\\b"));
        Assert.False(SelfUpdateLayout.IsSafeRelativePath("C:/x"));
        Assert.False(SelfUpdateLayout.IsSafeRelativePath("."));
        Assert.False(SelfUpdateLayout.IsSafeRelativePath("a/"));
        Assert.False(SelfUpdateLayout.IsSafeRelativePath(""));

        Assert.Equal("1.2.3-abcdef012345", SelfUpdateLayout.CreateReleaseId("1.2.3", "abcdef012345" + new string('0', 52)));
        Assert.ThrowsAny<ArgumentException>(() => SelfUpdateLayout.CreateReleaseId("1.2.3/evil", ValidSha));
        Assert.ThrowsAny<ArgumentException>(() => SelfUpdateLayout.CreateReleaseId("1.2.3", "not-a-sha"));
    }

    // ---------- state json round-trip / strict validation ----------

    [Fact]
    public async Task State_Round_Trips_Through_Json_Before_And_During_A_Trial()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();

        SelfUpdateState initial = await service.GetStateAsync();
        byte[] initialBytes = SelfUpdateJson.SerializeState(initial);
        string initialText = Encoding.UTF8.GetString(initialBytes);
        Assert.Contains(SelfUpdateState.Schema, initialText);
        Assert.Equal(initial, SelfUpdateJson.ParseState(initialBytes));

        SelfUpdateResult trigger = await service.TriggerAsync();
        SelfUpdateState trial = trigger.State!;
        byte[] trialBytes = SelfUpdateJson.SerializeState(trial);
        string trialText = Encoding.UTF8.GetString(trialBytes);
        Assert.Contains("\"trial\"", trialText);
        Assert.Contains("\"stateBefore\"", trialText);
        SelfUpdateState reparsed = SelfUpdateJson.ParseState(trialBytes);
        Assert.Equal(trial, reparsed);
        Assert.Equal(trial.Trial, reparsed.Trial);
        Assert.Equal(trial.Trial!.StateBefore, reparsed.Trial!.StateBefore);
        Assert.NotNull(reparsed.Trial!.StateBefore.InstalledBinarySha256);
        Assert.True(SelfUpdateJson.IsValidToken(reparsed.Trial!.Token));
        Assert.Equal(trigger.Trial, SelfUpdateTrialTicket.FromTrial(reparsed.Trial!));
        Assert.Equal("1.0.0", SelfUpdateTrialTicket.FromTrial(reparsed.Trial!).PreviousVersion);

        // Persisted state is exactly what SerializeState produces and parse accepts with surrounding whitespace.
        Assert.Equal(trialBytes, File.ReadAllBytes(h.Layout.StatePath));
        Assert.Equal(trial, SelfUpdateJson.ParseState(Encoding.UTF8.GetBytes("  \n" + trialText + "\n  ")));
    }

    [Fact]
    public async Task State_Parser_Rejects_Unknown_Missing_Duplicate_And_Invalid_Fields()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateState trial = (await service.TriggerAsync()).State!;
        string good = Encoding.UTF8.GetString(SelfUpdateJson.SerializeState(trial));

        AssertInvalidState(good.Replace(SelfUpdateState.Schema, "tsubasa.other-state"));
        AssertInvalidState(good.Replace("\"installedVersion\"", "\"installedVersionX\""));
        AssertInvalidState(good.Replace("\"schemaVersion\": 1", "\"schemaVersion\": 2"));
        AssertInvalidState(good.Replace(trial.InstalledBinarySha256!, "XYZ"));
        AssertInvalidState(good.Replace("\"installedVersion\": \"" + trial.InstalledVersion + "\"", "\"installedVersion\": \"not-a-version\""));
        AssertInvalidState(good.Replace("\"generation\": " + trial.Generation, "\"generation\": " + trial.Generation + ",\n\"generation\": " + trial.Generation));
        AssertInvalidState("not json");
        AssertInvalidState("{}");
        AssertInvalidState("[]");
        AssertInvalidState("null");
        AssertInvalidState("");
        AssertInvalidState(good + " trailing");

        JsonObject Mutated(Action<JsonObject> mutate)
        {
            JsonObject root = JsonNode.Parse(good)!.AsObject();
            mutate(root);
            return root;
        }

        AssertInvalidState(Mutated(r => r["unknownField"] = "x").ToJsonString());
        AssertInvalidState(Mutated(r => r.Remove("generation")).ToJsonString());
        AssertInvalidState(Mutated(r => r.Remove("updatedAt")).ToJsonString());
        AssertInvalidState(Mutated(r => r.Remove("installedVersion")).ToJsonString());
        AssertInvalidState(Mutated(r => r["installedBinarySha256"] = "ABC").ToJsonString());
        AssertInvalidState(Mutated(r => r["generation"] = -5).ToJsonString());
        AssertInvalidState(Mutated(r => r["previousVersion"] = "9.9.9").ToJsonString());
        AssertInvalidState(Mutated(r => r["trial"]!["generation"] = trial.Generation + 7).ToJsonString());
        AssertInvalidState(Mutated(r => r["trial"]!["deadline"] = r["trial"]!["startedAt"]!.GetValue<string>()).ToJsonString());
        AssertInvalidState(Mutated(r => r["trial"]!["deadline"] = "2020-01-01T00:00:00Z").ToJsonString());
        AssertInvalidState(Mutated(r => r["trial"]!["token"] = "not-a-valid-token").ToJsonString());
        AssertInvalidState(Mutated(r => r["trial"]!["targetVersion"] = "not-a-version").ToJsonString());
        AssertInvalidState(Mutated(r => r["trial"]!["stateBefore"]!["installedVersion"] = "9.9.9").ToJsonString());
        AssertInvalidState(Mutated(r => r["trial"]!["extra"] = 1).ToJsonString());
        AssertInvalidState(Mutated(r => r["trial"]!.AsObject().Remove("stateBefore")).ToJsonString());
        AssertInvalidState(Mutated(r => r["trial"]!.AsObject().Remove("deadline")).ToJsonString());
        AssertInvalidState(Mutated(r => r["lastConfirmation"] = new JsonObject
        {
            ["generation"] = 1, ["token"] = "x", ["confirmedAt"] = "2026-06-02T12:00:00Z", ["targetVersion"] = "1.1.0",
        }).ToJsonString());
    }

    [Fact]
    public async Task Journal_Round_Trips_And_Parser_Rejects_Broken_Or_Inconsistent_Transactions()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        var hooks = new SelfUpdateHooks
        {
            AfterStep = s => { if (s == SelfUpdateSteps.TriggerJournalAfter) throw new SelfUpdateSimulatedCrashException("crash after journal"); },
        };
        using SelfUpdateService crashing = h.CreateService(hooks);
        await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashing.TriggerAsync());
        Assert.True(File.Exists(h.Layout.JournalPath));

        SelfUpdateStore store = new(h.Layout);
        SelfUpdateJournal journal = store.ReadJournal()!;
        Assert.Equal(SelfUpdateJournalKinds.Activate, journal.Kind);
        Assert.Equal(SelfUpdateJournal.Schema, SelfUpdateJournal.Schema);
        byte[] goodBytes = SelfUpdateJson.SerializeJournal(journal);
        string good = Encoding.UTF8.GetString(goodBytes);
        SelfUpdateJournal reparsed = SelfUpdateJson.ParseJournal(goodBytes);
        Assert.Equal(journal, reparsed);
        Assert.Equal(journal.StateBefore, reparsed.StateBefore);
        Assert.Equal(journal.StateAfter, reparsed.StateAfter);
        Assert.Equal(goodBytes, File.ReadAllBytes(h.Layout.JournalPath));
        Assert.Throws<FormatException>(() => SelfUpdateJson.ParseJournal(Encoding.UTF8.GetBytes("{}")));
        Assert.Throws<FormatException>(() => SelfUpdateJson.ParseJournal(Encoding.UTF8.GetBytes("not json")));
        Assert.Throws<FormatException>(() => SelfUpdateJson.ParseJournal(Encoding.UTF8.GetBytes(good.Replace(SelfUpdateJournal.Schema, "tsubasa.other-journal"))));

        JsonObject Mutated(Action<JsonObject> mutate)
        {
            JsonObject root = JsonNode.Parse(good)!.AsObject();
            mutate(root);
            return root;
        }

        AssertInvalidJournal(Mutated(r => r["kind"] = "unknown").ToJsonString());
        AssertInvalidJournal(Mutated(r => r["kind"] = SelfUpdateJournalKinds.Rollback.ToLowerInvariant()).ToJsonString());
        AssertInvalidJournal(Mutated(r => r["kind"] = SelfUpdateJournalKinds.Rollback).ToJsonString());
        AssertInvalidJournal(Mutated(r => r["transactionId"] = "xyz").ToJsonString());
        AssertInvalidJournal(Mutated(r => r["previousBinarySha256"] = new string('b', 64)).ToJsonString());
        AssertInvalidJournal(Mutated(r => r.Remove("stateAfter")).ToJsonString());
        AssertInvalidJournal(Mutated(r => r["stateAfter"]!["generation"] = journal.StateAfter.Generation + 4).ToJsonString());
        AssertInvalidJournal(Mutated(r => r["stateBefore"]!["generation"] = journal.StateBefore.Generation + 1).ToJsonString());
        AssertInvalidJournal(Mutated(r => r["stateAfter"]!["previousVersion"] = "9.9.9").ToJsonString());
        AssertInvalidJournal(Mutated(r => r["stateAfter"]!["trial"] = null).ToJsonString());
        AssertInvalidJournal(Mutated(r => r["stateBefore"]!["trial"] = r["stateAfter"]!["trial"]!.DeepClone()).ToJsonString());
        AssertInvalidJournal(Mutated(r => r["extra"] = true).ToJsonString());

        // The real journal file is parsed strictly by the service: corrupting it is reported, not acted on.
        File.WriteAllText(h.Layout.JournalPath, "{}");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult recoverCorrupt = await service.RecoverAsync();
        Assert.Equal(SelfUpdateStatus.Failed, recoverCorrupt.Status);
        Assert.Equal(SelfUpdateFailureCode.StateCorrupt, recoverCorrupt.FailureCode);
        SelfUpdateResult triggerCorrupt = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.Failed, triggerCorrupt.Status);
        Assert.Equal(SelfUpdateFailureCode.StateCorrupt, triggerCorrupt.FailureCode);
        Assert.Equal("{}", File.ReadAllText(h.Layout.JournalPath));

        File.WriteAllBytes(h.Layout.JournalPath, goodBytes);
        SelfUpdateResult recovered = await service.RecoverAsync();
        Assert.Equal(SelfUpdateStatus.Recovered, recovered.Status);
        Assert.Equal(SelfUpdateRecoveryOutcome.RolledBack, recovered.Recovery!.Outcome);
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal("1.0.0", recovered.State!.InstalledVersion);
        Assert.Null(recovered.State.Trial);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
    }

    // ---------- corrupt state across every operation ----------

    [Fact]
    public async Task Corrupt_State_Is_Reported_By_Every_Operation_And_Never_Overwritten()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        Directory.CreateDirectory(h.Layout.StateDirectory);
        const string corrupt = "{ this is not self-update state";
        File.WriteAllText(h.Layout.StatePath, corrupt);
        using SelfUpdateService service = h.CreateService();

        await Assert.ThrowsAsync<InvalidDataException>(() => service.GetStateAsync());

        SelfUpdateResult trigger = await service.TriggerAsync();
        AssertFailed(trigger, SelfUpdateOperation.Trigger, SelfUpdateFailureCode.StateCorrupt);

        SelfUpdateResult keep = await service.KeepAsync(0, new string('A', 43));
        AssertFailed(keep, SelfUpdateOperation.Keep, SelfUpdateFailureCode.StateCorrupt);

        SelfUpdateResult rollback = await service.RollbackAsync();
        AssertFailed(rollback, SelfUpdateOperation.Rollback, SelfUpdateFailureCode.StateCorrupt);

        SelfUpdateResult evaluate = await service.EvaluateTrialAsync(SelfUpdateTrialHealth.Healthy);
        AssertFailed(evaluate, SelfUpdateOperation.Evaluate, SelfUpdateFailureCode.StateCorrupt);

        SelfUpdateResult recover = await service.RecoverAsync();
        AssertFailed(recover, SelfUpdateOperation.Recover, SelfUpdateFailureCode.StateCorrupt);

        Assert.Equal(corrupt, File.ReadAllText(h.Layout.StatePath));
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.JournalPath));

        File.WriteAllText(h.Layout.StatePath, "{}");
        AssertFailed(await service.TriggerAsync(), SelfUpdateOperation.Trigger, SelfUpdateFailureCode.StateCorrupt);
        AssertFailed(await service.RecoverAsync(), SelfUpdateOperation.Recover, SelfUpdateFailureCode.StateCorrupt);
    }

    [Fact]
    public async Task Evaluate_And_Recover_With_Corrupt_State_Do_Not_Throw()
    {
        using var h = new SelfUpdateHarness();
        Directory.CreateDirectory(h.Layout.StateDirectory);
        File.WriteAllText(h.Layout.StatePath, "null");
        using SelfUpdateService service = h.CreateService();
        Assert.Equal(SelfUpdateFailureCode.StateCorrupt, (await service.EvaluateTrialAsync(SelfUpdateTrialHealth.Unhealthy)).FailureCode);
        Assert.Equal(SelfUpdateFailureCode.StateCorrupt, (await service.RecoverAsync()).FailureCode);
    }

    [Fact]
    public async Task Undefined_Trial_Health_Is_Rejected_Without_Changing_State()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult trigger = await service.TriggerAsync();
        Assert.ThrowsAny<ArgumentException>(() => service.EvaluateTrialAsync((SelfUpdateTrialHealth)42).GetAwaiter().GetResult());
        Assert.Equal(trigger.State, await service.GetStateAsync());
        Assert.Equal("binary-1.1.0", h.BinaryText);
    }

    // ---------- lock contention ----------

    [Fact]
    public async Task Concurrent_Operations_Report_OperationInProgress_And_Change_Nothing()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult trigger = await service.TriggerAsync();
        SelfUpdateState trialState = trigger.State!;
        SelfUpdateState before = await service.GetStateAsync();

        using (var held = new FileStream(h.Layout.LockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
        {
            AssertFailed(await service.TriggerAsync(), SelfUpdateOperation.Trigger, SelfUpdateFailureCode.OperationInProgress);
            AssertFailed(await service.KeepAsync(trigger.Trial!), SelfUpdateOperation.Keep, SelfUpdateFailureCode.OperationInProgress);
            AssertFailed(await service.RollbackAsync(), SelfUpdateOperation.Rollback, SelfUpdateFailureCode.OperationInProgress);
            AssertFailed(await service.EvaluateTrialAsync(SelfUpdateTrialHealth.Healthy), SelfUpdateOperation.Evaluate, SelfUpdateFailureCode.OperationInProgress);
            AssertFailed(await service.RecoverAsync(), SelfUpdateOperation.Recover, SelfUpdateFailureCode.OperationInProgress);
        }

        Assert.Equal(before, await service.GetStateAsync());
        Assert.Equal(trialState, await service.GetStateAsync());
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.False(File.Exists(h.Layout.JournalPath));

        SelfUpdateResult keep = await service.KeepAsync(trigger.Trial!);
        Assert.Equal(SelfUpdateStatus.Kept, keep.Status);
    }

    // ---------- disposal and cancellation ----------

    [Fact]
    public async Task Disposed_Service_Rejects_Every_Operation()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        SelfUpdateService service = h.CreateService();
        SelfUpdateResult trigger = await service.TriggerAsync();
        SelfUpdateTrialTicket ticket = trigger.Trial!;
        service.Dispose();
        service.Dispose(); // idempotent

        await Assert.ThrowsAsync<ObjectDisposedException>(() => service.TriggerAsync());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => service.KeepAsync(ticket));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => service.KeepAsync(ticket.Generation, ticket.ConfirmationToken));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => service.RollbackAsync());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => service.EvaluateTrialAsync(SelfUpdateTrialHealth.Healthy));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => service.RecoverAsync());
        Assert.Throws<ObjectDisposedException>(() => { _ = service.GetStateAsync(); });

        using SelfUpdateService fresh = h.CreateService();
        Assert.Equal(SelfUpdateStatus.Kept, (await fresh.KeepAsync(ticket)).Status);
    }

    [Fact]
    public async Task PreCancelled_Token_Cancels_Every_Operation_Before_Touching_Disk()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        foreach (SelfUpdateResult result in new[]
        {
            await service.TriggerAsync(cts.Token),
            await service.KeepAsync(0, new string('A', 43), cts.Token),
            await service.RollbackAsync(cts.Token),
            await service.EvaluateTrialAsync(SelfUpdateTrialHealth.Healthy, cts.Token),
            await service.RecoverAsync(cts.Token),
        })
        {
            Assert.Equal(SelfUpdateStatus.Cancelled, result.Status);
            Assert.Equal(SelfUpdateFailureCode.Cancelled, result.FailureCode);
            Assert.False(result.IsSuccess);
        }
        Assert.ThrowsAny<OperationCanceledException>(() => { _ = service.GetStateAsync(cts.Token); });

        Assert.False(File.Exists(h.Layout.StatePath));
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.Equal(0, h.Handler.RequestCount);

        SelfUpdateResult after = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, after.Status);
        Assert.NotNull(after.Trial);
    }

    [Fact]
    public async Task Null_Ticket_And_Empty_Token_Are_Handled_Predictably()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        await Assert.ThrowsAsync<ArgumentNullException>(() => service.KeepAsync(null!));
        AssertFailed(await service.KeepAsync(0, ""), SelfUpdateOperation.Keep, SelfUpdateFailureCode.NoActiveTrial);
        AssertFailed(await service.KeepAsync(0, "short"), SelfUpdateOperation.Keep, SelfUpdateFailureCode.NoActiveTrial);
        Assert.False(File.Exists(h.Layout.StatePath));

        SelfUpdateResult trigger = await service.TriggerAsync();
        AssertFailed(await service.KeepAsync(trigger.Trial!.Generation, ""), SelfUpdateOperation.Keep, SelfUpdateFailureCode.InvalidTrialToken);
        AssertFailed(await service.KeepAsync(trigger.Trial!.Generation, "short"), SelfUpdateOperation.Keep, SelfUpdateFailureCode.InvalidTrialToken);
        AssertFailed(await service.KeepAsync(trigger.Trial!.Generation + 1, trigger.Trial!.ConfirmationToken), SelfUpdateOperation.Keep, SelfUpdateFailureCode.InvalidTrialToken);
        Assert.Equal(trigger.State, await service.GetStateAsync());
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.Equal(SelfUpdateStatus.Kept, (await service.KeepAsync(trigger.Trial!)).Status);
        Assert.Equal(SelfUpdateStatus.AlreadyKept, (await service.KeepAsync(trigger.Trial!)).Status);
    }

    // ---------- helpers ----------

    private static void AssertFailed(SelfUpdateResult result, SelfUpdateOperation operation, SelfUpdateFailureCode code)
    {
        Assert.Equal(operation, result.Operation);
        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(code, result.FailureCode);
        Assert.False(result.IsSuccess);
        Assert.False(string.IsNullOrWhiteSpace(result.Detail));
    }

    private static void AssertInvalidState(string json) =>
        Assert.Throws<FormatException>(() => SelfUpdateJson.ParseState(Encoding.UTF8.GetBytes(json)));

    private static void AssertInvalidJournal(string json) =>
        Assert.Throws<FormatException>(() => SelfUpdateJson.ParseJournal(Encoding.UTF8.GetBytes(json)));
}
