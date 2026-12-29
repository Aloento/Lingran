using System.Globalization;
using System.Text;

namespace TsubasaSharp.V1.SystemTuning;

/// <summary>
/// Explicit-administrator Linux TCP autotuning. Every mutating entry point requires consent=true,
/// Linux, effective root, a parsed current vector, a verified journal and read-back verification.
/// Nothing runs implicitly at startup and net.core.* is never read or written.
/// </summary>
public sealed class TcpAutotuneManager
{
    private const int MaxVectorFileBytes = 4096;
    private const int MaxDropInBytes = 64 * 1024;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly TcpAutotuneEnvironment _environment;

    public TcpAutotuneManager(TcpAutotuneEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        _environment = environment;
    }

    /// <summary>The production backend: Linux only, effective-root consent gate and direct file APIs.</summary>
    public static TcpAutotuneManager CreateLinux() => new(TcpAutotunePlatform.CreateCurrent());

    /// <summary>Read-only preview/status. Never creates a directory, journal, drop-in or sysctl value.</summary>
    public TcpAutotuneInspection Inspect()
    {
        try
        {
            return InspectCore();
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return new TcpAutotuneInspection(true, TcpAutotuneCodes.IoFailure,
                "The tcp-autotune inspection could not be completed (" + exception.GetType().Name + ").");
        }
    }

    /// <summary>Applies the bounded raise to the current network namespace; optionally installs the owned drop-in.</summary>
    public TcpAutotuneOperationResult Apply(bool consent, bool persist = false, CancellationToken cancellationToken = default)
    {
        if (!consent)
            return Failure(TcpAutotuneCodes.ConsentRequired, "Explicit administrator consent is required (pass consent=true / --consent).", persist);
        if (!_environment.IsLinux)
            return Failure(TcpAutotuneCodes.UnsupportedPlatform, "TCP autotuning is supported only on Linux; no host value was read or changed.", persist);
        if (!_environment.IsAdministrator)
            return Failure(TcpAutotuneCodes.AdministratorRequired, "TCP autotuning apply requires effective root (an administrator); run it explicitly with sufficient privileges.", persist);
        if (!_environment.Paths.IsValid(out _))
            return Failure(TcpAutotuneCodes.InvalidPath, "The configured tcp-autotune paths are not safe absolute paths.", persist);
        try
        {
            return ApplyCore(persist, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            return Failure(TcpAutotuneCodes.Cancelled, "The tcp-autotune apply was cancelled before any change was made.", persist);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return Failure(TcpAutotuneCodes.IoFailure,
                "The tcp-autotune apply could not be completed (" + exception.GetType().Name + "). Inspect the current state and use restore if a journal remains.", persist);
        }
    }

    /// <summary>Restores the exact journal baseline and removes only the owned drop-in.</summary>
    public TcpAutotuneOperationResult Restore(bool consent, CancellationToken cancellationToken = default)
    {
        if (!consent)
            return Failure(TcpAutotuneCodes.ConsentRequired, "Explicit administrator consent is required (pass consent=true / --consent).", false);
        if (!_environment.IsLinux)
            return Failure(TcpAutotuneCodes.UnsupportedPlatform, "TCP autotuning is supported only on Linux; no host value was read or changed.", false);
        if (!_environment.IsAdministrator)
            return Failure(TcpAutotuneCodes.AdministratorRequired, "TCP autotuning restore requires effective root (an administrator); run it explicitly with sufficient privileges.", false);
        if (!_environment.Paths.IsValid(out _))
            return Failure(TcpAutotuneCodes.InvalidPath, "The configured tcp-autotune paths are not safe absolute paths.", false);
        try
        {
            return RestoreCore(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            return Failure(TcpAutotuneCodes.Cancelled, "The tcp-autotune restore was cancelled before any change was made.", false);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return Failure(TcpAutotuneCodes.IoFailure,
                "The tcp-autotune restore could not be completed (" + exception.GetType().Name + "). Inspect the retained journal and retry restore.", false);
        }
    }

    private TcpAutotuneInspection InspectCore()
    {
        TcpAutotunePaths paths = _environment.Paths;
        if (!_environment.IsLinux)
            return new TcpAutotuneInspection(true, TcpAutotuneCodes.UnsupportedPlatform,
                "TCP autotuning is supported only on Linux; no host value was read or changed.");
        if (!paths.IsValid(out _))
            return new TcpAutotuneInspection(true, TcpAutotuneCodes.InvalidPath, "The configured tcp-autotune paths are not safe absolute paths.");

        VectorRead wmem = LoadVector(paths.WmemFile, "net.ipv4.tcp_wmem");
        if (!wmem.Ok)
            return new TcpAutotuneInspection(true, wmem.Code!, wmem.Message!);
        VectorRead rmem = LoadVector(paths.RmemFile, "net.ipv4.tcp_rmem");
        if (!rmem.Ok)
            return new TcpAutotuneInspection(true, rmem.Code!, rmem.Message!, wmem.Vector);

        TcpAutotuneTarget target = TcpAutotunePolicy.Plan(wmem.Vector, rmem.Vector);
        bool changeRequired = target.Wmem != wmem.Vector || target.Rmem != rmem.Vector;

        JournalRead journalRead = LoadJournal();
        if (journalRead.ErrorCode is not null)
            return new TcpAutotuneInspection(true, journalRead.ErrorCode, journalRead.ErrorMessage!,
                wmem.Vector, rmem.Vector, target.Wmem, target.Rmem, changeRequired);
        DropInRead dropIn = LoadDropIn();
        if (dropIn.ErrorCode is not null)
            return new TcpAutotuneInspection(true, dropIn.ErrorCode, dropIn.ErrorMessage!,
                wmem.Vector, rmem.Vector, target.Wmem, target.Rmem, changeRequired);

        if (journalRead.Journal is null)
        {
            if (dropIn.Exists)
                return new TcpAutotuneInspection(true, TcpAutotuneCodes.DropInConflict,
                    "A drop-in file exists at the managed path without an ownership journal; TsubasaSharp refuses to treat it as its own.",
                    wmem.Vector, rmem.Vector, target.Wmem, target.Rmem, changeRequired,
                    Managed: false, DropInPresent: true, DropInOwned: false);
            if (!changeRequired)
                return new TcpAutotuneInspection(false, TcpAutotuneCodes.AlreadyAtTarget,
                    "The current tcp_wmem/tcp_rmem maxima already meet the 32 MiB target; no change is needed.",
                    wmem.Vector, rmem.Vector, target.Wmem, target.Rmem, false);
            return new TcpAutotuneInspection(false, TcpAutotuneCodes.Ready,
                "The current tcp_wmem/tcp_rmem can be raised: only the maximum is raised to 32 MiB (or kept if higher); minimum and default are preserved.",
                wmem.Vector, rmem.Vector, target.Wmem, target.Rmem, true);
        }

        TcpAutotuneJournal journal = journalRead.Journal;
        byte[] expectedDropIn = ExpectedDropIn(journal);
        bool dropInOwned = journal.Persisted && dropIn.Exists && BytesEqual(dropIn.Content, expectedDropIn);

        if (journal.Persisted)
        {
            if (dropIn.Exists && !dropInOwned)
                return new TcpAutotuneInspection(true, TcpAutotuneCodes.DropInTampered,
                    "The tcp-autotune drop-in was modified outside TsubasaSharp; no change was made.",
                    wmem.Vector, rmem.Vector, journal.DesiredWmem, journal.DesiredRmem, true, true, true, false, journal);
            if (!dropIn.Exists && journal.Phase is not (TcpAutotunePhase.Applying or TcpAutotunePhase.Restoring))
                return new TcpAutotuneInspection(true, TcpAutotuneCodes.DropInTampered,
                    "The owned tcp-autotune drop-in is missing; no change was made.",
                    wmem.Vector, rmem.Vector, journal.DesiredWmem, journal.DesiredRmem, true, true, false, false, journal);
        }
        else if (dropIn.Exists)
        {
            return new TcpAutotuneInspection(true, TcpAutotuneCodes.DropInConflict,
                "A drop-in file exists at the managed path but the journal does not own one; no change was made.",
                wmem.Vector, rmem.Vector, journal.DesiredWmem, journal.DesiredRmem, true, true, true, false, journal);
        }

        bool allowedWmem = wmem.Vector == journal.PreviousWmem || wmem.Vector == journal.DesiredWmem;
        bool allowedRmem = rmem.Vector == journal.PreviousRmem || rmem.Vector == journal.DesiredRmem;
        if (!allowedWmem || !allowedRmem)
            return new TcpAutotuneInspection(true, TcpAutotuneCodes.JournalConflict,
                "A current tcp_wmem/tcp_rmem value is neither the recorded previous value nor the recorded target; another writer changed it. No change was made.",
                wmem.Vector, rmem.Vector, journal.DesiredWmem, journal.DesiredRmem, true, true, dropIn.Exists, dropInOwned, journal);

        if (journal.Phase == TcpAutotunePhase.Applying)
            return new TcpAutotuneInspection(true, TcpAutotuneCodes.ApplyInterrupted,
                "An apply did not finish. Run network-tuning restore --consent to roll back to the recorded previous values.",
                wmem.Vector, rmem.Vector, journal.DesiredWmem, journal.DesiredRmem, true, true, dropIn.Exists, dropInOwned, journal);
        if (journal.Phase == TcpAutotunePhase.Restoring)
            return new TcpAutotuneInspection(true, TcpAutotuneCodes.RestoreInterrupted,
                "A restore did not finish. Rerun network-tuning restore --consent to complete it.",
                wmem.Vector, rmem.Vector, journal.DesiredWmem, journal.DesiredRmem, true, true, dropIn.Exists, dropInOwned, journal);

        if (wmem.Vector == journal.DesiredWmem && rmem.Vector == journal.DesiredRmem)
            return new TcpAutotuneInspection(false, TcpAutotuneCodes.Applied,
                "TsubasaSharp owns an applied tcp_wmem/tcp_rmem change; the host-global effect is active in this network namespace.",
                wmem.Vector, rmem.Vector, journal.DesiredWmem, journal.DesiredRmem, false, true, dropIn.Exists, dropInOwned, journal);
        if (wmem.Vector == journal.PreviousWmem && rmem.Vector == journal.PreviousRmem)
            return new TcpAutotuneInspection(false, TcpAutotuneCodes.AppliedInactive,
                "A tcp-autotune journal is applied, but the current values are the recorded previous baseline (for example after a reboot of a runtime-only apply). Apply again to reactivate, or restore.",
                wmem.Vector, rmem.Vector, journal.DesiredWmem, journal.DesiredRmem, true, true, dropIn.Exists, dropInOwned, journal);

        return new TcpAutotuneInspection(true, TcpAutotuneCodes.JournalConflict,
            "The current tcp_wmem and tcp_rmem values are a mixed state not recorded by the journal; no change was made.",
            wmem.Vector, rmem.Vector, journal.DesiredWmem, journal.DesiredRmem, true, true, dropIn.Exists, dropInOwned, journal);
    }

    private TcpAutotuneOperationResult ApplyCore(bool persist, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TcpAutotunePaths paths = _environment.Paths;
        VectorRead wmemRead = LoadVector(paths.WmemFile, "net.ipv4.tcp_wmem");
        if (!wmemRead.Ok)
            return Failure(wmemRead.Code!, wmemRead.Message!, persist);
        VectorRead rmemRead = LoadVector(paths.RmemFile, "net.ipv4.tcp_rmem");
        if (!rmemRead.Ok)
            return Failure(rmemRead.Code!, rmemRead.Message!, persist, wmemRead.Vector);

        TcpAutotuneVector currentWmem = wmemRead.Vector;
        TcpAutotuneVector currentRmem = rmemRead.Vector;
        JournalRead journalRead = LoadJournal();
        if (journalRead.ErrorCode is not null)
            return Failure(journalRead.ErrorCode, journalRead.ErrorMessage!, persist, currentWmem, currentRmem);
        DropInRead dropIn = LoadDropIn();
        if (dropIn.ErrorCode is not null)
            return Failure(dropIn.ErrorCode, dropIn.ErrorMessage!, persist, currentWmem, currentRmem);

        TcpAutotuneJournal journal;
        if (journalRead.Journal is null)
        {
            if (dropIn.Exists)
                return Failure(TcpAutotuneCodes.DropInConflict,
                    "A drop-in file already exists at the managed path without an ownership journal; refusing to overwrite or remove it.",
                    persist, currentWmem, currentRmem);
            TcpAutotuneTarget target = TcpAutotunePolicy.Plan(currentWmem, currentRmem);
            if (target.Wmem == currentWmem && target.Rmem == currentRmem && !persist)
                return new TcpAutotuneOperationResult(true, false, false, TcpAutotuneCodes.AlreadyAtTarget,
                    "The current tcp_wmem/tcp_rmem maxima already meet the target; nothing was changed.", persist, currentWmem, currentRmem);
            journal = new TcpAutotuneJournal
            {
                Phase = TcpAutotunePhase.Applying,
                OwnerId = Guid.NewGuid().ToString("N"),
                PreviousWmem = currentWmem,
                PreviousRmem = currentRmem,
                DesiredWmem = target.Wmem,
                DesiredRmem = target.Rmem,
                Persisted = persist,
                DropInFile = paths.DropInFile,
                CreatedAtUtc = _environment.Time.GetUtcNow().ToUniversalTime(),
            };
        }
        else
        {
            journal = journalRead.Journal;
            if (journal.Persisted != persist)
                return Failure(TcpAutotuneCodes.JournalConflict,
                    "An existing tcp-autotune journal was created with persistence=" + (journal.Persisted ? "on" : "off") +
                    "; rerun apply with the same persistence setting, or restore first.",
                    persist, currentWmem, currentRmem);
            if (journal.Phase == TcpAutotunePhase.Restoring)
                return Failure(TcpAutotuneCodes.RestoreInterrupted,
                    "A restore was interrupted; run network-tuning restore --consent to finish before applying again.",
                    persist, currentWmem, currentRmem);

            byte[] expectedDropIn = ExpectedDropIn(journal);
            if (journal.Persisted)
            {
                if (dropIn.Exists && !BytesEqual(dropIn.Content, expectedDropIn))
                    return Failure(TcpAutotuneCodes.DropInTampered,
                        "The tcp-autotune drop-in was modified outside TsubasaSharp; refusing to continue.",
                        persist, currentWmem, currentRmem);
                if (!dropIn.Exists && journal.Phase == TcpAutotunePhase.Applying &&
                    (currentWmem != journal.PreviousWmem || currentRmem != journal.PreviousRmem))
                    return Failure(TcpAutotuneCodes.JournalConflict,
                        "The owned drop-in is missing after the managed values changed; refusing to guess ownership.",
                        persist, currentWmem, currentRmem);
                if (!dropIn.Exists && journal.Phase != TcpAutotunePhase.Applying)
                    return Failure(TcpAutotuneCodes.DropInTampered,
                        "The owned tcp-autotune drop-in is missing; refusing to continue.",
                        persist, currentWmem, currentRmem);
            }
            else if (dropIn.Exists)
            {
                return Failure(TcpAutotuneCodes.DropInConflict,
                    "A drop-in file exists at the managed path but the journal does not own one; refusing to overwrite or remove it.",
                    persist, currentWmem, currentRmem);
            }

            if (!IsAllowed(currentWmem, currentRmem, journal))
                return Failure(TcpAutotuneCodes.JournalConflict,
                    "A current tcp_wmem/tcp_rmem value is neither the recorded previous value nor the recorded target; another writer changed it.",
                    persist, currentWmem, currentRmem);

            bool desired = currentWmem == journal.DesiredWmem && currentRmem == journal.DesiredRmem;
            bool dropInMatches = !journal.Persisted || (dropIn.Exists && BytesEqual(dropIn.Content, expectedDropIn));
            if (desired && dropInMatches)
            {
                if (journal.Phase != TcpAutotunePhase.Applied)
                {
                    if (!TryWriteJournal(journal with { Phase = TcpAutotunePhase.Applied }, out string? code))
                        return Failure(code!, "The journal state could not be finalized.", persist, currentWmem, currentRmem);
                }
                return new TcpAutotuneOperationResult(true, false, false, TcpAutotuneCodes.AlreadyApplied,
                    "The requested tcp_wmem/tcp_rmem maxima are already applied and owned by the journal.", persist, currentWmem, currentRmem);
            }
        }

        TcpAutotuneIoStatus created = _environment.FileSystem.CreateDirectory(paths.StateDirectory);
        if (created != TcpAutotuneIoStatus.Success)
            return Failure(FailureCode(created), "The tcp-autotune state directory could not be created or opened.", persist, currentWmem, currentRmem);
        if (!TryWriteJournal(journal with { Phase = TcpAutotunePhase.Applying }, out string? journalCode))
            return Failure(journalCode!, "The tcp-autotune journal could not be written; no host value was changed.", persist, currentWmem, currentRmem);
        journal = journal with { Phase = TcpAutotunePhase.Applying };

        string failureCode;
        string failureMessage;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            DropInRead dropNow = LoadDropIn();
            if (dropNow.ErrorCode is not null)
                throw new TuningFailure(dropNow.ErrorCode, dropNow.ErrorMessage!);
            byte[] expectedDropIn = ExpectedDropIn(journal);
            if (journal.Persisted)
            {
                if (dropNow.Exists)
                {
                    if (!BytesEqual(dropNow.Content, expectedDropIn))
                        throw new TuningFailure(TcpAutotuneCodes.DropInTampered, "The tcp-autotune drop-in was modified outside TsubasaSharp.");
                }
                else
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    TcpAutotuneIoStatus write = _environment.FileSystem.WriteAtomic(paths.DropInFile, expectedDropIn);
                    if (write != TcpAutotuneIoStatus.Success)
                        throw new TuningFailure(FailureCode(write), "The tcp-autotune drop-in could not be written.");
                    DropInRead verify = LoadDropIn();
                    if (verify.ErrorCode is not null)
                        throw new TuningFailure(verify.ErrorCode, verify.ErrorMessage!);
                    if (!verify.Exists || !BytesEqual(verify.Content, expectedDropIn))
                        throw new TuningFailure(TcpAutotuneCodes.ReadbackMismatch, "The tcp-autotune drop-in read-back did not match the owned content.");
                }
            }
            else if (dropNow.Exists)
            {
                throw new TuningFailure(TcpAutotuneCodes.DropInConflict, "A drop-in file exists at the managed path but the journal does not own one.");
            }

            cancellationToken.ThrowIfCancellationRequested();
            WriteVectorInPlace(paths.WmemFile, "net.ipv4.tcp_wmem", journal.DesiredWmem, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            WriteVectorInPlace(paths.RmemFile, "net.ipv4.tcp_rmem", journal.DesiredRmem, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryWriteJournal(journal with { Phase = TcpAutotunePhase.Applied }, out string? appliedCode))
                throw new TuningFailure(appliedCode!, "The final tcp-autotune journal state could not be written and verified.");

            return new TcpAutotuneOperationResult(true, true, false, TcpAutotuneCodes.Applied,
                "Applied the bounded tcp_wmem/tcp_rmem maximum raise and verified both read-backs.",
                persist, journal.DesiredWmem, journal.DesiredRmem);
        }
        catch (OperationCanceledException)
        {
            failureCode = TcpAutotuneCodes.Cancelled;
            failureMessage = "The apply was cancelled before completion; automatic rollback was attempted.";
        }
        catch (TuningFailure failure)
        {
            failureCode = failure.Code;
            failureMessage = failure.Message;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            failureCode = TcpAutotuneCodes.IoFailure;
            failureMessage = "The apply failed unexpectedly (" + exception.GetType().Name + "); automatic rollback was attempted.";
        }

        if (TryRollback(journal))
        {
            return new TcpAutotuneOperationResult(false, false, true, failureCode,
                failureMessage + " Automatic rollback verified the previous tcp_wmem/tcp_rmem and drop-in state.",
                persist, currentWmem, currentRmem);
        }
        return new TcpAutotuneOperationResult(false, true, false, TcpAutotuneCodes.RollbackFailed,
            "The apply failed (" + failureCode + ") and automatic rollback could not be verified. Run network-tuning restore --consent to recover from the retained journal.",
            persist);
    }

    private TcpAutotuneOperationResult RestoreCore(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TcpAutotunePaths paths = _environment.Paths;
        JournalRead journalRead = LoadJournal();
        if (journalRead.ErrorCode is not null)
            return Failure(journalRead.ErrorCode, journalRead.ErrorMessage!, false);

        if (journalRead.Journal is null)
        {
            DropInRead noJournalDropIn = LoadDropIn();
            if (noJournalDropIn.ErrorCode is not null)
                return Failure(noJournalDropIn.ErrorCode, noJournalDropIn.ErrorMessage!, false);
            if (noJournalDropIn.Exists)
                return Failure(TcpAutotuneCodes.DropInConflict,
                    "A drop-in exists at the managed path without an ownership journal; TsubasaSharp refuses to remove a file it cannot prove it owns.", false);
            return new TcpAutotuneOperationResult(true, false, false, TcpAutotuneCodes.NothingToRestore,
                "No tcp-autotune journal exists; there is nothing to restore.", false);
        }

        TcpAutotuneJournal journal = journalRead.Journal;
        VectorRead wmemRead = LoadVector(paths.WmemFile, "net.ipv4.tcp_wmem");
        if (!wmemRead.Ok)
            return Failure(wmemRead.Code!, wmemRead.Message!, journal.Persisted);
        VectorRead rmemRead = LoadVector(paths.RmemFile, "net.ipv4.tcp_rmem");
        if (!rmemRead.Ok)
            return Failure(rmemRead.Code!, rmemRead.Message!, journal.Persisted, wmemRead.Vector);

        DropInRead dropIn = LoadDropIn();
        if (dropIn.ErrorCode is not null)
            return Failure(dropIn.ErrorCode, dropIn.ErrorMessage!, journal.Persisted, wmemRead.Vector, rmemRead.Vector);
        byte[] expectedDropIn = ExpectedDropIn(journal);
        if (journal.Persisted)
        {
            if (dropIn.Exists && !BytesEqual(dropIn.Content, expectedDropIn))
                return Failure(TcpAutotuneCodes.DropInTampered,
                    "The tcp-autotune drop-in was modified outside TsubasaSharp; refusing to remove it or change the sysctls.",
                    true, wmemRead.Vector, rmemRead.Vector);
            if (!dropIn.Exists && journal.Phase == TcpAutotunePhase.Applied)
                return Failure(TcpAutotuneCodes.DropInTampered,
                    "The owned tcp-autotune drop-in is missing; refusing to change the sysctls.", true,
                    wmemRead.Vector, rmemRead.Vector);
        }
        else if (dropIn.Exists)
        {
            return Failure(TcpAutotuneCodes.DropInConflict,
                "A drop-in file exists at the managed path but the journal does not own one; refusing to remove it.",
                false, wmemRead.Vector, rmemRead.Vector);
        }

        if (!IsAllowed(wmemRead.Vector, rmemRead.Vector, journal))
            return Failure(TcpAutotuneCodes.JournalConflict,
                "A current tcp_wmem/tcp_rmem value is neither the recorded previous value nor the recorded target; another writer changed it. Refusing to overwrite it.",
                journal.Persisted, wmemRead.Vector, rmemRead.Vector);

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (journal.Phase != TcpAutotunePhase.Restoring)
            {
                if (!TryWriteJournal(journal with { Phase = TcpAutotunePhase.Restoring }, out string? code))
                    return Failure(code!, "The tcp-autotune journal could not record the restore phase; no host value was changed.", journal.Persisted, wmemRead.Vector, rmemRead.Vector);
                journal = journal with { Phase = TcpAutotunePhase.Restoring };
            }

            cancellationToken.ThrowIfCancellationRequested();
            if (journal.Persisted)
            {
                DropInRead dropNow = LoadDropIn();
                if (dropNow.ErrorCode is not null)
                    throw new TuningFailure(dropNow.ErrorCode, dropNow.ErrorMessage!);
                if (dropNow.Exists)
                {
                    if (!BytesEqual(dropNow.Content, expectedDropIn))
                        throw new TuningFailure(TcpAutotuneCodes.DropInTampered, "The tcp-autotune drop-in changed during restore; refusing to delete it.");
                    TcpAutotuneIoStatus deleted = _environment.FileSystem.Delete(paths.DropInFile);
                    if (deleted != TcpAutotuneIoStatus.Success)
                        throw new TuningFailure(FailureCode(deleted), "The owned tcp-autotune drop-in could not be deleted.");
                    DropInRead verify = LoadDropIn();
                    if (verify.ErrorCode is not null)
                        throw new TuningFailure(verify.ErrorCode, verify.ErrorMessage!);
                    if (verify.Exists)
                        throw new TuningFailure(TcpAutotuneCodes.ReadbackMismatch, "The tcp-autotune drop-in still exists after delete; restore is incomplete.");
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
            WriteVectorInPlace(paths.WmemFile, "net.ipv4.tcp_wmem", journal.PreviousWmem, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            WriteVectorInPlace(paths.RmemFile, "net.ipv4.tcp_rmem", journal.PreviousRmem, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();

            TcpAutotuneIoStatus journalDeleted = _environment.FileSystem.Delete(paths.JournalFile);
            if (journalDeleted != TcpAutotuneIoStatus.Success)
                throw new TuningFailure(FailureCode(journalDeleted), "The tcp-autotune journal could not be deleted; restore is incomplete.");
            TcpAutotuneFileRead journalAfter = _environment.FileSystem.Read(paths.JournalFile, TcpAutotuneJournalCodec.MaximumJournalBytes);
            if (journalAfter.Status != TcpAutotuneIoStatus.Missing)
                throw new TuningFailure(TcpAutotuneCodes.ReadbackMismatch, "The tcp-autotune journal is still readable after delete; restore is incomplete.");

            return new TcpAutotuneOperationResult(true, true, false, TcpAutotuneCodes.Restored,
                "Restored the previous tcp_wmem/tcp_rmem vectors and the previous drop-in state, and removed the ownership journal.",
                journal.Persisted, journal.PreviousWmem, journal.PreviousRmem);
        }
        catch (OperationCanceledException)
        {
            return new TcpAutotuneOperationResult(false, true, false, TcpAutotuneCodes.Cancelled,
                "Restore was cancelled after it started; the journal is retained and rerunning restore continues safely.",
                journal.Persisted, wmemRead.Vector, rmemRead.Vector);
        }
        catch (TuningFailure failure)
        {
            return new TcpAutotuneOperationResult(false, true, false, failure.Code,
                failure.Message + " The journal is retained; rerun network-tuning restore --consent to complete the restore.",
                journal.Persisted, wmemRead.Vector, rmemRead.Vector);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return new TcpAutotuneOperationResult(false, true, false, TcpAutotuneCodes.IoFailure,
                "Restore failed unexpectedly (" + exception.GetType().Name + "); the journal is retained and rerunning restore is safe.",
                journal.Persisted, wmemRead.Vector, rmemRead.Vector);
        }
    }

    private bool TryRollback(TcpAutotuneJournal journal)
    {
        try
        {
            TcpAutotunePaths paths = _environment.Paths;
            // The journal on disk may already say Applied even though this invocation is
            // rolling back after a failed finalization verification. Re-establish Applying
            // before deleting the drop-in so a later interrupted rollback is resumable.
            if (!TryWriteJournal(journal with { Phase = TcpAutotunePhase.Applying }, out _))
                return false;
            if (!EnsureVector(paths.WmemFile, journal.PreviousWmem))
                return false;
            if (!EnsureVector(paths.RmemFile, journal.PreviousRmem))
                return false;
            if (journal.Persisted)
            {
                DropInRead dropIn = LoadDropIn();
                if (dropIn.ErrorCode is not null)
                    return false;
                if (dropIn.Exists)
                {
                    if (!BytesEqual(dropIn.Content, ExpectedDropIn(journal)))
                        return false;
                    if (_environment.FileSystem.Delete(paths.DropInFile) != TcpAutotuneIoStatus.Success)
                        return false;
                    DropInRead after = LoadDropIn();
                    if (after.ErrorCode is not null || after.Exists)
                        return false;
                }
            }
            if (_environment.FileSystem.Delete(paths.JournalFile) != TcpAutotuneIoStatus.Success)
                return false;
            TcpAutotuneFileRead afterJournal = _environment.FileSystem.Read(paths.JournalFile, TcpAutotuneJournalCodec.MaximumJournalBytes);
            return afterJournal.Status == TcpAutotuneIoStatus.Missing;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return false;
        }
    }

    private bool EnsureVector(string path, TcpAutotuneVector expected)
    {
        VectorRead current = LoadVector(path, path);
        if (current.Ok && current.Vector == expected)
            return true;
        TcpAutotuneIoStatus written = _environment.FileSystem.WriteInPlace(path, Encoding.ASCII.GetBytes(expected.ToCanonicalString() + "\n"));
        if (written != TcpAutotuneIoStatus.Success)
            return false;
        VectorRead verify = LoadVector(path, path);
        return verify.Ok && verify.Vector == expected;
    }

    private void WriteVectorInPlace(string path, string name, TcpAutotuneVector desired, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TcpAutotuneIoStatus written = _environment.FileSystem.WriteInPlace(path, Encoding.ASCII.GetBytes(desired.ToCanonicalString() + "\n"));
        if (written != TcpAutotuneIoStatus.Success)
            throw new TuningFailure(FailureCode(written), "Writing " + name + " failed; the value was not verified.");
        cancellationToken.ThrowIfCancellationRequested();
        VectorRead verify = LoadVector(path, name);
        if (!verify.Ok)
            throw new TuningFailure(TcpAutotuneCodes.ReadbackMismatch, "The read-back of " + name + " could not be validly parsed; the change is not verified.");
        if (verify.Vector != desired)
            throw new TuningFailure(TcpAutotuneCodes.ReadbackMismatch, "The read-back of " + name + " did not match the requested vector; another source may have changed it.");
    }

    private VectorRead LoadVector(string path, string name)
    {
        TcpAutotuneFileRead read = _environment.FileSystem.Read(path, MaxVectorFileBytes);
        if (read.Status == TcpAutotuneIoStatus.Missing)
            return VectorRead.Failure(TcpAutotuneCodes.InvalidCurrentValue, name + " is missing from the configured procfs path.");
        if (read.Status != TcpAutotuneIoStatus.Success)
            return VectorRead.Failure(FailureCode(read.Status), "Could not read " + name + ".");
        if (read.Content is null)
            return VectorRead.Failure(TcpAutotuneCodes.InvalidCurrentValue, name + " could not be read as a vector.");
        string text;
        try
        {
            text = StrictUtf8.GetString(read.Content);
        }
        catch (DecoderFallbackException)
        {
            return VectorRead.Failure(TcpAutotuneCodes.InvalidCurrentValue, name + " is not valid UTF-8.");
        }
        return TcpAutotuneVector.TryParse(text, out TcpAutotuneVector vector)
            ? VectorRead.Success(vector)
            : VectorRead.Failure(TcpAutotuneCodes.InvalidCurrentValue, name + " is not a valid three-number positive nondecreasing vector.");
    }

    private JournalRead LoadJournal()
    {
        TcpAutotuneFileRead read = _environment.FileSystem.Read(_environment.Paths.JournalFile, TcpAutotuneJournalCodec.MaximumJournalBytes);
        if (read.Status == TcpAutotuneIoStatus.Missing)
            return new JournalRead(null, null, null);
        if (read.Status != TcpAutotuneIoStatus.Success)
            return new JournalRead(null, FailureCode(read.Status), "The tcp-autotune journal could not be read.");
        if (read.Content is null || !TcpAutotuneJournalCodec.TryDecode(read.Content, out TcpAutotuneJournal? journal) || journal is null)
            return new JournalRead(null, TcpAutotuneCodes.JournalCorrupt,
                "The tcp-autotune journal is missing required fields, fails its integrity check, or is otherwise invalid; no change was made.");
        if (!string.Equals(journal.DropInFile, _environment.Paths.DropInFile, StringComparison.Ordinal))
            return new JournalRead(null, TcpAutotuneCodes.JournalConflict,
                "The tcp-autotune journal records a different drop-in path; no change was made.");
        return new JournalRead(journal, null, null);
    }

    private DropInRead LoadDropIn()
    {
        TcpAutotuneFileRead read = _environment.FileSystem.Read(_environment.Paths.DropInFile, MaxDropInBytes);
        if (read.Status == TcpAutotuneIoStatus.Missing)
            return new DropInRead(false, null, null, null);
        if (read.Status != TcpAutotuneIoStatus.Success)
            return new DropInRead(false, null, FailureCode(read.Status), "The tcp-autotune drop-in could not be read.");
        return new DropInRead(true, read.Content ?? [], null, null);
    }

    private bool TryWriteJournal(TcpAutotuneJournal journal, out string? errorCode)
    {
        errorCode = null;
        try
        {
            byte[] bytes = TcpAutotuneJournalCodec.Encode(journal);
            TcpAutotuneIoStatus written = _environment.FileSystem.WriteAtomic(_environment.Paths.JournalFile, bytes);
            if (written != TcpAutotuneIoStatus.Success)
            {
                errorCode = FailureCode(written);
                return false;
            }
            TcpAutotuneFileRead read = _environment.FileSystem.Read(_environment.Paths.JournalFile, TcpAutotuneJournalCodec.MaximumJournalBytes);
            if (read.Status != TcpAutotuneIoStatus.Success || read.Content is null ||
                !TcpAutotuneJournalCodec.TryDecode(read.Content, out TcpAutotuneJournal? decoded) || decoded != journal)
            {
                errorCode = TcpAutotuneCodes.JournalReadbackMismatch;
                return false;
            }
            return true;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            errorCode = TcpAutotuneCodes.IoFailure;
            return false;
        }
    }

    private static byte[] ExpectedDropIn(TcpAutotuneJournal journal) =>
        Encoding.UTF8.GetBytes(TcpAutotuneJournalCodec.DropInText(journal.OwnerId, journal.DesiredWmem, journal.DesiredRmem));

    private static bool BytesEqual(byte[]? left, byte[] right) =>
        left is not null && left.AsSpan().SequenceEqual(right);

    private static bool IsAllowed(TcpAutotuneVector wmem, TcpAutotuneVector rmem, TcpAutotuneJournal journal) =>
        (wmem == journal.PreviousWmem || wmem == journal.DesiredWmem) &&
        (rmem == journal.PreviousRmem || rmem == journal.DesiredRmem);

    private static TcpAutotuneOperationResult Failure(string code, string message, bool persisted = false,
        TcpAutotuneVector? currentWmem = null, TcpAutotuneVector? currentRmem = null) =>
        new(false, false, false, code, message, persisted, currentWmem, currentRmem);

    private static string FailureCode(TcpAutotuneIoStatus status) => status switch
    {
        TcpAutotuneIoStatus.AccessDenied => TcpAutotuneCodes.AccessDenied,
        TcpAutotuneIoStatus.ReadOnly => TcpAutotuneCodes.ReadOnlyFileSystem,
        TcpAutotuneIoStatus.TooLarge => TcpAutotuneCodes.TooLarge,
        _ => TcpAutotuneCodes.IoFailure,
    };

    private readonly record struct VectorRead(bool Ok, TcpAutotuneVector Vector, string? Code, string? Message)
    {
        internal static VectorRead Success(TcpAutotuneVector vector) => new(true, vector, null, null);
        internal static VectorRead Failure(string code, string message) => new(false, default, code, message);
    }

    private readonly record struct JournalRead(TcpAutotuneJournal? Journal, string? ErrorCode, string? ErrorMessage);

    private readonly record struct DropInRead(bool Exists, byte[]? Content, string? ErrorCode, string? ErrorMessage);

    private sealed class TuningFailure : Exception
    {
        internal TuningFailure(string code, string message)
            : base(message)
        {
            Code = code;
        }

        internal string Code { get; }
    }
}
