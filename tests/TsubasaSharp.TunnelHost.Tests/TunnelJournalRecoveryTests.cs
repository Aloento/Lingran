using System.Net;
using System.Text.Json;
using Xunit;

namespace TsubasaSharp.TunnelHost.Tests;

public sealed class TunnelJournalRecoveryTests
{
    private sealed class RecordingPlatform : ITunnelPlatform
    {
        public string Id { get; init; } = "test-platform";
        public int Restores;
        public bool FailRestore;
        public TunnelPlatformSnapshot? RestoredSnapshot;
        public TunnelPlatformRequest? RestoredRequest;

        public ValueTask<TunnelPlatformSnapshot> CaptureAsync(TunnelPlatformRequest request, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("recovery must not capture or create a device");
        public ValueTask ApplyAsync(TunnelPlatformSnapshot original, TunnelPlatformRequest request, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("recovery must not apply a new tunnel");
        public ValueTask RestoreAsync(TunnelPlatformSnapshot original, TunnelPlatformRequest request, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref Restores);
            if (FailRestore) throw new IOException("restore failed");
            RestoredSnapshot = original;
            RestoredRequest = request;
            return ValueTask.CompletedTask;
        }
    }

    private static (TunnelJournalStore Store, TunnelPlatformSnapshot Snapshot, TunnelPlatformRequest Request) WritePendingJournal(string path)
    {
        var store = new TunnelJournalStore(path);
        var snapshot = new TunnelPlatformSnapshot
        {
            PlatformId = "test-platform",
            InterfaceName = "tun-test",
            OriginalState = JsonDocument.Parse("{\"id\":7}").RootElement.Clone(),
        };
        var request = new TunnelPlatformRequest
        {
            InterfaceName = "tun-test",
            TunnelAddress = IPAddress.Parse("10.0.0.1"),
            PrefixLength = 30,
            EnableIpv6 = true,
            Ipv6TunnelAddress = IPAddress.Parse("fd00::1"),
            Ipv6PrefixLength = 64,
            Mtu = 1380,
            DnsServers = [IPAddress.Parse("1.1.1.1")],
            BypassAddresses = [IPAddress.Parse("192.0.2.10")],
        };
        store.Write(new TunnelJournal { CreatedAtUtc = DateTimeOffset.UtcNow, PlatformSnapshot = snapshot, Request = request });
        return (store, snapshot, request);
    }

    [Fact]
    public async Task RecoverAsync_WithoutJournal_IsNoOpAndDoesNotRestoreAnything()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-recovery-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string path = Path.Combine(directory, "journal.json");
            var platform = new RecordingPlatform();
            TunnelRecoveryResult result = await TunnelJournalRecovery.RecoverAsync(path, platform);
            Assert.Equal(TunnelRecoveryOutcome.NothingToRecover, result.Outcome);
            Assert.Equal(path, result.JournalPath);
            Assert.Equal(0, platform.Restores);
            Assert.False(File.Exists(path));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task RecoverAsync_PendingJournal_RestoresCapturedSnapshotThenDeletesJournal_AndIsIdempotent()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-recovery-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string path = Path.Combine(directory, "journal.json");
            (TunnelJournalStore store, TunnelPlatformSnapshot snapshot, TunnelPlatformRequest request) = WritePendingJournal(path);
            var platform = new RecordingPlatform();
            TunnelRecoveryResult result = await TunnelJournalRecovery.RecoverAsync(path, platform);
            Assert.Equal(TunnelRecoveryOutcome.Restored, result.Outcome);
            Assert.Equal("test-platform", result.PlatformId);
            Assert.Equal("tun-test", result.InterfaceName);
            Assert.Equal(1, platform.Restores);
            Assert.Equal(7, platform.RestoredSnapshot!.OriginalState.GetProperty("id").GetInt32());
            Assert.Equal(request.InterfaceName, platform.RestoredRequest!.InterfaceName);
            Assert.Equal(request.Routes, platform.RestoredRequest.Routes);
            Assert.False(store.Exists);

            TunnelRecoveryResult second = await TunnelJournalRecovery.RecoverAsync(path, platform);
            Assert.Equal(TunnelRecoveryOutcome.NothingToRecover, second.Outcome);
            Assert.Equal(1, platform.Restores);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task RecoverAsync_ForeignPlatform_RefusesRestoreAndKeepsJournal()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-recovery-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string path = Path.Combine(directory, "journal.json");
            (TunnelJournalStore store, _, _) = WritePendingJournal(path);
            var platform = new RecordingPlatform { Id = "another-platform" };
            TunnelHostException error = await Assert.ThrowsAsync<TunnelHostException>(() => TunnelJournalRecovery.RecoverAsync(path, platform));
            Assert.Equal(TunnelHostErrorCode.RecoveryFailed, error.Code);
            Assert.Equal(0, platform.Restores);
            Assert.True(store.Exists);
            Assert.NotNull(store.Read());
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task RecoverAsync_RestoreFailure_ReportsRecoveryFailedAndKeepsJournal()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-recovery-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string path = Path.Combine(directory, "journal.json");
            (TunnelJournalStore store, _, _) = WritePendingJournal(path);
            var platform = new RecordingPlatform { FailRestore = true };
            TunnelHostException error = await Assert.ThrowsAsync<TunnelHostException>(() => TunnelJournalRecovery.RecoverAsync(path, platform));
            Assert.Equal(TunnelHostErrorCode.RecoveryFailed, error.Code);
            Assert.Equal(1, platform.Restores);
            Assert.IsType<IOException>(error.InnerException);
            Assert.True(store.Exists);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }
}