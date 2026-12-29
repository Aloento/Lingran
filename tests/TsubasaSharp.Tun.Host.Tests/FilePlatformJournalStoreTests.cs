using System.Collections.Immutable;
using TsubasaSharp.SplitTun.Platform;

namespace TsubasaSharp.Tun.Host.Tests;

public sealed class FilePlatformJournalStoreTests
{
    [Fact]
    public async Task Durable_store_roundtrips_journals_and_excludes_them_while_locked()
    {
        string directory = CreateStateDirectory();
        try
        {
            PlatformTransactionJournal prepared = Journal("tx-1", PlatformTransactionStatus.Prepared);
            PlatformTransactionJournal rolledBack = Journal("tx-2", PlatformTransactionStatus.RolledBack);
            PlatformTransactionJournal applied = Journal("tx-3", PlatformTransactionStatus.Applied);
            using (FilePlatformJournalStore store = FilePlatformJournalStore.Open(directory))
            {
                await store.SaveAsync(rolledBack);
                await store.SaveAsync(prepared);
                await store.SaveAsync(applied);

                PlatformTransactionJournal loaded = Assert.IsType<PlatformTransactionJournal>(await store.LoadAsync("tx-1"));
                Assert.Equal("tx-1", loaded.TransactionId);
                Assert.Equal(PlatformTransactionStatus.Prepared, loaded.Status);
                Assert.Equal("old-value", loaded.Entries[0].OriginalValue);
                Assert.Equal("new-value", loaded.Entries[0].NewValue);
                Assert.Equal(["tx-1"], (await store.LoadIncompleteAsync()).Select(static journal => journal.TransactionId).ToArray());
                Assert.Equal(3, (await store.LoadAllAsync()).Count);
                Assert.Equal(3, Directory.GetFiles(Path.Combine(directory, "journals"), "*.json").Length);
                Assert.Empty(Directory.GetFiles(Path.Combine(directory, "journals"), "*.tmp"));
                Assert.True(File.Exists(Path.Combine(directory, "tun-host.lock")));

                WindowsTunHostException locked = Assert.Throws<WindowsTunHostException>(() => FilePlatformJournalStore.Open(directory));
                Assert.Equal("tun.state_locked", locked.Code);
            }

            using (FilePlatformJournalStore reopened = FilePlatformJournalStore.Open(directory))
            {
                Assert.Equal(["tx-1"], (await reopened.LoadIncompleteAsync()).Select(static journal => journal.TransactionId).ToArray());
                PlatformTransactionJournal terminal = Assert.IsType<PlatformTransactionJournal>(await reopened.LoadAsync("tx-2"));
                Assert.Equal(PlatformTransactionStatus.RolledBack, terminal.Status);
            }
        }
        finally
        {
            DeleteStateDirectory(directory);
        }
    }

    [Fact]
    public async Task Corrupt_journal_fails_closed_and_rejects_invalid_names_and_directories()
    {
        string directory = CreateStateDirectory();
        try
        {
            using (FilePlatformJournalStore store = FilePlatformJournalStore.Open(directory))
            {
                File.WriteAllText(Path.Combine(directory, "journals", "corrupt.json"), "{ not-json");
                WindowsTunHostException corrupt = await Assert.ThrowsAsync<WindowsTunHostException>(() => store.LoadAllAsync().AsTask());
                Assert.Equal("tun.journal_corrupt", corrupt.Code);
                await Assert.ThrowsAsync<ArgumentException>(() => store.SaveAsync(Journal("bad\u0001id", PlatformTransactionStatus.Prepared)).AsTask());
            }

            Assert.Throws<ArgumentException>(() => FilePlatformJournalStore.Open("relative-state-dir"));
            Assert.Throws<ArgumentException>(() => FilePlatformJournalStore.Open(Path.GetPathRoot(directory)!));
            string existingFile = Path.Combine(directory, "state-file");
            File.WriteAllText(existingFile, "x");
            WindowsTunHostException existing = Assert.Throws<WindowsTunHostException>(() => FilePlatformJournalStore.Open(existingFile));
            Assert.Equal("tun.state_directory_invalid", existing.Code);
        }
        finally
        {
            DeleteStateDirectory(directory);
        }
    }

    [Fact]
    public async Task Stored_journal_filename_must_be_the_canonical_transaction_hash()
    {
        string directory = CreateStateDirectory();
        try
        {
            using FilePlatformJournalStore store = FilePlatformJournalStore.Open(directory);
            await store.SaveAsync(Journal("tx-canonical", PlatformTransactionStatus.Applied));
            string journalsDirectory = Path.Combine(directory, "journals");
            string saved = Assert.Single(Directory.GetFiles(journalsDirectory, "*.json"));
            string nonCanonical = Path.Combine(journalsDirectory, "not-the-canonical-hash.json");
            File.Copy(saved, nonCanonical);

            WindowsTunHostException exception = await Assert.ThrowsAsync<WindowsTunHostException>(() => store.LoadAllAsync().AsTask());

            Assert.Equal("tun.journal_corrupt", exception.Code);
            File.Delete(nonCanonical);
            Assert.Single(await store.LoadAllAsync());
        }
        finally
        {
            DeleteStateDirectory(directory);
        }
    }

    [Fact]
    public async Task Save_rejects_an_uninitialized_or_duplicate_entry_journal()
    {
        string directory = CreateStateDirectory();
        try
        {
            using FilePlatformJournalStore store = FilePlatformJournalStore.Open(directory);
            PlatformTransactionJournal duplicateKeys = Journal("tx-dup", PlatformTransactionStatus.Prepared);
            duplicateKeys = duplicateKeys with
            {
                Entries = [duplicateKeys.Entries[0], duplicateKeys.Entries[0]],
            };
            await Assert.ThrowsAsync<ArgumentException>(() => store.SaveAsync(duplicateKeys).AsTask());
            Assert.Empty(Directory.GetFiles(Path.Combine(directory, "journals"), "*.json"));
            Assert.Empty(Directory.GetFiles(Path.Combine(directory, "journals"), "*.tmp"));
        }
        finally
        {
            DeleteStateDirectory(directory);
        }
    }

    private static PlatformTransactionJournal Journal(string id, PlatformTransactionStatus status) => new()
    {
        TransactionId = id,
        PlatformId = "windows-tun",
        Description = "scripted journal",
        Status = status,
        Entries = ImmutableArray.Create(new PlatformJournalEntry
        {
            Key = new PlatformResourceKey("test", "route"),
            OriginalValue = "old-value",
            NewValue = "new-value",
        }),
    };

    private static string CreateStateDirectory()
    {
        string directory = Path.Combine(Path.GetTempPath(), "ts-tun-journal-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        return directory;
    }

    private static void DeleteStateDirectory(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
