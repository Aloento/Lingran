using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.Update;
using Xunit;

namespace TsubasaSharp.SelfUpdate.Tests;

public sealed class TriggerTests
{
    [Fact]
    public async Task Trigger_Stages_Switches_On_Trial_Then_Keep_Confirms_And_Is_Idempotent()
    {
        using var h = new SelfUpdateHarness();
        PublishedRelease release = h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.True(result.Status == SelfUpdateStatus.TrialStarted, $"{result.FailureCode}: {result.Detail} | check={result.Check?.Status}/{result.Check?.Error}: {result.Check?.Message} | download={result.DownloadError} | warnings={string.Join(";", result.Warnings)}");
        Assert.Equal(SelfUpdateOperation.Trigger, result.Operation);
        Assert.Equal(SelfUpdateStatus.TrialStarted, result.Status);
        Assert.Equal(SelfUpdateFailureCode.None, result.FailureCode);
        Assert.True(result.IsSuccess);
        Assert.Equal("1.1.0", result.State!.InstalledVersion);
        Assert.Equal("1.0.0", result.State.PreviousVersion);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, File.ReadAllText(h.Layout.BackupPath));
        Assert.Equal(release.PayloadText, h.BinaryText);
        Assert.Equal(release.ArchiveSha256, result.State.InstalledArtifactSha256);
        Assert.Equal(release.PayloadSha256, result.State.InstalledBinarySha256);
        string releaseDirectory = h.Layout.GetReleaseDirectory(SelfUpdateLayout.CreateReleaseId("1.1.0", release.ArchiveSha256));
        Assert.Equal(release.PayloadText, File.ReadAllText(Path.Combine(releaseDirectory, SelfUpdateHarness.BinaryName)));
        Assert.Null(result.State.LastConfirmation);
        SelfUpdateTrialTicket ticket = Assert.IsType<SelfUpdateTrialTicket>(result.Trial);
        Assert.Equal("1.1.0", ticket.TargetVersion);
        Assert.Equal("1.0.0", ticket.PreviousVersion);
        Assert.Equal(h.Clock.Now, ticket.StartedAt);
        Assert.Equal(h.Clock.Now.AddSeconds(60), ticket.Deadline);
        Assert.Equal(43, ticket.ConfirmationToken.Length);
        Assert.Equal(result.State.Generation, ticket.Generation);
        Assert.NotNull(result.State.Trial);
        Assert.Equal(ticket.ConfirmationToken, result.State.Trial!.Token);
        Assert.Equal(h.Clock.Now.AddSeconds(60), result.State.Trial.Deadline);
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(result.State, await service.GetStateAsync());

        h.Clock.Advance(TimeSpan.FromSeconds(30));
        SelfUpdateResult keep = await service.KeepAsync(ticket);

        Assert.Equal(SelfUpdateOperation.Keep, keep.Operation);
        Assert.Equal(SelfUpdateStatus.Kept, keep.Status);
        Assert.Equal(SelfUpdateFailureCode.None, keep.FailureCode);
        Assert.True(keep.IsSuccess);
        Assert.Null(keep.State!.Trial);
        Assert.Equal(result.State.Generation + 1, keep.State.Generation);
        Assert.NotNull(keep.State.LastConfirmation);
        Assert.Equal(ticket.ConfirmationToken, keep.State.LastConfirmation!.Token);
        Assert.Equal(h.Clock.Now, keep.State.LastConfirmation.ConfirmedAt);
        Assert.Equal("1.1.0", keep.State.LastConfirmation.TargetVersion);
        Assert.Equal(release.PayloadText, h.BinaryText);
        Assert.True(File.Exists(h.Layout.BackupPath));
        Assert.Equal(keep.State, await service.GetStateAsync());

        SelfUpdateResult again = await service.KeepAsync(ticket);
        Assert.Equal(SelfUpdateStatus.AlreadyKept, again.Status);
        Assert.Equal(keep.State, again.State);

        int requestsBefore = h.Handler.RequestCount;
        SelfUpdateResult upToDate = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.UpToDate, upToDate.Status);
        Assert.Equal(SelfUpdateFailureCode.None, upToDate.FailureCode);
        Assert.Equal(requestsBefore + 1, h.Handler.RequestCount);
        Assert.Equal(release.PayloadText, h.BinaryText);
        Assert.Equal(keep.State, upToDate.State);
    }

    [Fact]
    public async Task Trigger_Supports_Zip_And_Nested_Payload_Entry()
    {
        using var h = new SelfUpdateHarness();
        const string entry = "payload/bin/tsubasa-sharp";
        PublishedRelease release = h.PublishRelease("1.2.0", payloadText: "zip-binary-1.2.0",
            fileName: "TsubasaSharp-1.2.0-linux-x64.zip", entryName: entry);
        using SelfUpdateService service = h.CreateService(h.Options() with { PayloadEntryPath = entry });

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.TrialStarted, result.Status);
        Assert.Equal("zip-binary-1.2.0", h.BinaryText);
        string releaseDirectory = h.Layout.GetReleaseDirectory(SelfUpdateLayout.CreateReleaseId("1.2.0", release.ArchiveSha256));
        Assert.Equal("zip-binary-1.2.0", File.ReadAllText(Path.Combine(releaseDirectory, "payload", "bin", "tsubasa-sharp")));
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, File.ReadAllText(h.Layout.BackupPath));
    }

    [Fact]
    public async Task Trigger_Rejects_Unsigned_Feed_And_Does_Not_Download_The_Asset()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0", sign: false);
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(SelfUpdateFailureCode.FeedRejected, result.FailureCode);
        Assert.Equal(1, h.Handler.RequestCount);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));
        Assert.Equal(SelfUpdateHarness.InitialVersion, result.State!.InstalledVersion);
    }

    [Fact]
    public async Task Trigger_Rejects_Feed_Signed_By_An_Unknown_Key()
    {
        using var h = new SelfUpdateHarness();
        using var stranger = new TestKey("stranger-key-2026");
        h.PublishRelease("1.1.0", signingKey: stranger);
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateFailureCode.FeedRejected, result.FailureCode);
        Assert.Equal(1, h.Handler.RequestCount);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));
    }

    [Fact]
    public async Task Trigger_Rejects_Feed_Signed_With_A_Different_Key_For_A_Known_KeyId()
    {
        using var h = new SelfUpdateHarness();
        using var impostor = new TestKey();
        h.PublishRelease("1.1.0", signingKey: impostor);
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(SelfUpdateFailureCode.FeedRejected, result.FailureCode);
        Assert.Equal(1, h.Handler.RequestCount);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
    }

    [Fact]
    public async Task Trigger_Rejects_A_Tampered_Signed_Feed()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        string tampered = Encoding.UTF8.GetString(h.Routes[h.FeedUri.AbsoluteUri]).Replace("1.1.0", "1.1.1", StringComparison.Ordinal);
        h.Routes[h.FeedUri.AbsoluteUri] = Encoding.UTF8.GetBytes(tampered);
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(SelfUpdateFailureCode.FeedRejected, result.FailureCode);
        Assert.Equal(1, h.Handler.RequestCount);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));
    }

    [Fact]
    public async Task Trigger_Rejects_An_Artifact_Whose_Hash_Does_Not_Match_The_Signed_Feed()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0", customize: feed => feed["assets"]![0]!["sha256"] = new string('0', 64));
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(SelfUpdateFailureCode.DownloadFailed, result.FailureCode);
        Assert.Equal(UpdateDownloadError.HashMismatch, result.DownloadError);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));
    }

    [Fact]
    public async Task Trigger_Rejects_An_Artifact_Whose_Size_Does_Not_Match_The_Signed_Feed()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0", customize: feed => feed["assets"]![0]!["size"] = 100000);
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateFailureCode.DownloadFailed, result.FailureCode);
        Assert.Equal(UpdateDownloadError.SizeMismatch, result.DownloadError);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));
    }

    [Fact]
    public async Task Trigger_Rejects_A_Downgrade_Even_When_The_Feed_Is_Validly_Signed()
    {
        using var h = new SelfUpdateHarness();
        File.WriteAllText(h.Layout.BinaryPath, "binary-2.0.0");
        h.PublishRelease("1.9.0");
        using SelfUpdateService service = h.CreateService(h.Options() with { InstalledVersion = "2.0.0" });

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(SelfUpdateFailureCode.DowngradeRejected, result.FailureCode);
        Assert.Equal(1, h.Handler.RequestCount);
        Assert.Equal("binary-2.0.0", h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));
        Assert.False(File.Exists(h.Layout.BackupPath));
    }

    [Fact]
    public async Task Trigger_Rejects_Same_Version_With_A_Different_Artifact_And_Accepts_Same_Artifact_As_UpToDate()
    {
        using var h = new SelfUpdateHarness();
        PublishedRelease first = h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult trigger = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, trigger.Status);
        Assert.Equal(SelfUpdateStatus.Kept, (await service.KeepAsync(trigger.Trial!)).Status);

        h.PublishRelease("1.1.0", payloadText: "binary-1.1.0-repacked");
        SelfUpdateResult conflict = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, conflict.Status);
        Assert.Equal(SelfUpdateFailureCode.VersionConflict, conflict.FailureCode);
        Assert.Equal(first.PayloadText, h.BinaryText);

        h.PublishRelease("1.1.0", payloadText: first.PayloadText, customize: feed => feed["assets"]![0]!["sha256"] = first.ArchiveSha256);
        SelfUpdateResult upToDate = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.UpToDate, upToDate.Status);
        Assert.Equal(first.PayloadText, h.BinaryText);
    }

    [Fact]
    public async Task Trigger_Rejects_A_Release_Whose_Minimum_Version_Is_Not_Met()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0", minVersion: "1.1.0");
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(SelfUpdateFailureCode.MinimumVersionNotMet, result.FailureCode);
        Assert.Equal(1, h.Handler.RequestCount);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));
    }

    [Fact]
    public async Task Trigger_Accepts_A_Release_Whose_Minimum_Version_Is_Met()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0", minVersion: "1.0.0");
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.TrialStarted, result.Status);
        Assert.Equal("1.1.0", result.State!.InstalledVersion);
    }

    [Fact]
    public async Task Trigger_Rejects_A_Release_With_No_Matching_Asset_For_The_Platform()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0", customize: feed => feed["assets"]![0]!["rid"] = "win-x64");
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(SelfUpdateFailureCode.NoMatchingAsset, result.FailureCode);
        Assert.Equal(1, h.Handler.RequestCount);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));
    }

    [Fact]
    public async Task Trigger_Rejects_An_Unsupported_Archive_Type()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0", fileName: "TsubasaSharp-1.1.0-linux-x64.apk");
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(SelfUpdateFailureCode.AssetRejected, result.FailureCode);
        Assert.Equal(1, h.Handler.RequestCount);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));
    }

    [Fact]
    public async Task Trigger_Rejects_A_Zip_With_A_Path_Traversal_Entry()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0", fileName: "TsubasaSharp-1.1.0-linux-x64.zip",
            extraEntries: entries => entries.Add(("../evil.txt", "escaped")));
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(SelfUpdateFailureCode.ArchiveRejected, result.FailureCode);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));
        Assert.False(File.Exists(Path.Combine(h.Root, "evil.txt")));
        Assert.False(File.Exists(Path.Combine(h.Layout.InstallDirectory, "evil.txt")));
        Assert.False(File.Exists(Path.Combine(h.Layout.StateDirectory, "evil.txt")));
        Assert.False(Directory.Exists(h.Layout.ReleaseDirectory) && Directory.EnumerateFiles(h.Layout.ReleaseDirectory, "*", SearchOption.AllDirectories).Any());
    }

    [Fact]
    public async Task Trigger_Rejects_A_Tar_With_A_Path_Traversal_Entry()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0", extraEntries: entries => entries.Add(("../../evil.txt", "escaped")));
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateFailureCode.ArchiveRejected, result.FailureCode);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(Path.Combine(h.Root, "evil.txt")));
        Assert.False(File.Exists(Path.Combine(Directory.GetParent(h.Layout.InstallDirectory)!.FullName, "evil.txt")));
        Assert.False(File.Exists(h.Layout.StatePath));
    }

    [Fact]
    public async Task Trigger_Rejects_An_Archive_Without_The_Configured_Payload()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0", entryName: "bin/another-program");
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(SelfUpdateFailureCode.PayloadMissing, result.FailureCode);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        if (Directory.Exists(h.Layout.ReleaseDirectory))
        {
            Assert.Empty(Directory.EnumerateFileSystemEntries(h.Layout.ReleaseDirectory));
        }
    }

    [Fact]
    public async Task Trigger_Refuses_To_Replace_A_Binary_That_Does_Not_Match_The_Recorded_Installed_Hash()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult first = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, first.Status);
        Assert.Equal(SelfUpdateStatus.Kept, (await service.KeepAsync(first.Trial!)).Status);

        File.WriteAllText(h.Layout.BinaryPath, "locally-modified-binary");
        SelfUpdateResult second = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, second.Status);
        Assert.Equal(SelfUpdateFailureCode.InstalledBinaryMismatch, second.FailureCode);
        Assert.Equal("locally-modified-binary", h.BinaryText);
    }

    [Fact]
    public async Task Trigger_Reports_TrialInProgress_Without_Contacting_The_Feed()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult first = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, first.Status);
        int requests = h.Handler.RequestCount;

        SelfUpdateResult second = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, second.Status);
        Assert.Equal(SelfUpdateFailureCode.TrialInProgress, second.FailureCode);
        Assert.Equal(requests, h.Handler.RequestCount);
        Assert.Equal(first.State, second.State);
        Assert.Equal("binary-1.1.0", h.BinaryText);
    }

    [Fact]
    public async Task Trial_State_Survives_A_Service_Restart()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        SelfUpdateTrialTicket ticket;
        using (SelfUpdateService first = h.CreateService())
        {
            SelfUpdateResult trigger = await first.TriggerAsync();
            Assert.Equal(SelfUpdateStatus.TrialStarted, trigger.Status);
            ticket = trigger.Trial!;
        }

        using SelfUpdateService second = h.CreateService();
        SelfUpdateState state = await second.GetStateAsync();
        Assert.NotNull(state.Trial);
        Assert.Equal(ticket.ConfirmationToken, state.Trial!.Token);
        Assert.Equal("1.1.0", state.InstalledVersion);

        SelfUpdateResult keep = await second.KeepAsync(ticket);
        Assert.Equal(SelfUpdateStatus.Kept, keep.Status);
        Assert.Null((await second.GetStateAsync()).Trial);
    }
}
