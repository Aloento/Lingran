namespace TsubasaSharp.TunnelHost;

/// <summary>Outcome of a standalone journal recovery.</summary>
public enum TunnelRecoveryOutcome
{
    /// <summary>No journal existed, so no OS state was touched.</summary>
    NothingToRecover,
    /// <summary>The captured OS state was restored and the journal removed.</summary>
    Restored,
}

/// <summary>Evidence returned by <see cref="TunnelJournalRecovery.RecoverAsync"/>.</summary>
public sealed record TunnelRecoveryResult
{
    public required TunnelRecoveryOutcome Outcome { get; init; }
    public required string JournalPath { get; init; }
    public string? PlatformId { get; init; }
    public string? InterfaceName { get; init; }
}

/// <summary>
/// Restores one pending TUN journal without opening a new TUN device or transport. Uses the same
/// exclusive journal lock, platform identity check and idempotent platform restore as the live host.
/// The journal is removed only after the platform restore succeeds.
/// </summary>
public static class TunnelJournalRecovery
{
    public static async Task<TunnelRecoveryResult> RecoverAsync(
        string? journalPath = null,
        ITunnelPlatform? platform = null,
        ITunnelProcessRunner? processRunner = null,
        LinuxDnsBackend linuxDnsBackend = LinuxDnsBackend.Resolvectl,
        CancellationToken cancellationToken = default)
    {
        var store = new TunnelJournalStore(journalPath);
        using TunnelJournalLock journalLock = store.AcquireLock();
        TunnelJournal? journal = store.Read();
        if (journal is null)
        {
            return new TunnelRecoveryResult
            {
                Outcome = TunnelRecoveryOutcome.NothingToRecover,
                JournalPath = store.FilePath,
            };
        }
        ITunnelPlatform backend = platform ?? TunnelPlatformFactory.Create(new TunnelHostOptions
        {
            ProcessRunner = processRunner,
            LinuxDnsBackend = linuxDnsBackend,
        });
        if (!string.Equals(journal.PlatformSnapshot.PlatformId, backend.Id, StringComparison.Ordinal))
        {
            throw new TunnelHostException(TunnelHostErrorCode.RecoveryFailed,
                $"The recovery journal belongs to the {journal.PlatformSnapshot.PlatformId} platform backend, not {backend.Id}; it was left in place.");
        }
        try
        {
            await backend.RestoreAsync(journal.PlatformSnapshot, journal.Request, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new TunnelHostException(TunnelHostErrorCode.RecoveryFailed,
                TunnelHostException.FailureMessage(TunnelHostErrorCode.RecoveryFailed), ex);
        }
        try
        {
            store.Delete();
        }
        catch (Exception ex)
        {
            throw new TunnelHostException(TunnelHostErrorCode.RecoveryFailed,
                "The OS state was restored but the recovery journal could not be deleted.", ex);
        }
        return new TunnelRecoveryResult
        {
            Outcome = TunnelRecoveryOutcome.Restored,
            JournalPath = store.FilePath,
            PlatformId = backend.Id,
            InterfaceName = journal.Request.InterfaceName,
        };
    }
}
