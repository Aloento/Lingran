using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.SelfUpdate;

public sealed partial class SelfUpdateService
{
    /// <summary>Confirms the active trial with the ticket returned by <see cref="TriggerAsync"/>.</summary>
    public Task<SelfUpdateResult> KeepAsync(SelfUpdateTrialTicket ticket, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        return KeepAsync(ticket.Generation, ticket.ConfirmationToken, cancellationToken);
    }

    /// <summary>
    /// Confirms (Keep) the active trial. The confirmation token and generation must match the durable trial, and the
    /// deadline must not have passed; an expired trial is rolled back instead of kept.
    /// </summary>
    public async Task<SelfUpdateResult> KeepAsync(long generation, string confirmationToken, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(confirmationToken);
        ThrowIfDisposed();
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Cancelled(SelfUpdateOperation.Keep, DiagnosticState());
        }

        try
        {
            using FileStream? layoutLock = _store.TryAcquireLock();
            if (layoutLock is null)
            {
                return Failed(SelfUpdateOperation.Keep, SelfUpdateFailureCode.OperationInProgress,
                    "Another self-update operation is already in progress for this layout.", DiagnosticState());
            }
            return KeepLocked(generation, confirmationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return Cancelled(SelfUpdateOperation.Keep, DiagnosticState());
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Keep, SelfUpdateFailureCode.UnexpectedError,
                "The confirmation failed: " + ex.Message, DiagnosticState());
        }
        finally
        {
            _gate.Release();
        }
    }

    private SelfUpdateResult KeepLocked(long generation, string confirmationToken)
    {
        SelfUpdateState state;
        try
        {
            state = _store.ReadState() ?? CreateInitialState();
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Keep, SelfUpdateFailureCode.StateCorrupt,
                "The self-update state is unreadable or corrupt: " + ex.Message, DiagnosticState());
        }

        DateTimeOffset now = Now();
        SelfUpdateTrialState? trial = state.Trial;
        if (trial is null)
        {
            SelfUpdateConfirmation? confirmation = state.LastConfirmation;
            if (confirmation is not null && confirmation.Generation == generation &&
                TokensEqual(confirmation.Token, confirmationToken) && state.InstalledVersion == confirmation.TargetVersion)
            {
                return Ok(SelfUpdateOperation.Keep, SelfUpdateStatus.AlreadyKept, state,
                    "Version " + state.InstalledVersion + " was already confirmed as kept.");
            }
            if (confirmation is null)
            {
                return Failed(SelfUpdateOperation.Keep, SelfUpdateFailureCode.NoActiveTrial,
                    "There is no active trial to confirm.", state);
            }
            return Failed(SelfUpdateOperation.Keep, SelfUpdateFailureCode.InvalidTrialToken,
                "The confirmation token or generation does not match the recorded confirmation.", state);
        }

        if (trial.Generation != generation || !TokensEqual(trial.Token, confirmationToken))
        {
            return Failed(SelfUpdateOperation.Keep, SelfUpdateFailureCode.InvalidTrialToken,
                "The confirmation token or generation does not match the active trial.", state);
        }

        if (now >= trial.Deadline)
        {
            return RollbackInternal(state, now, SelfUpdateOperation.Keep, SelfUpdateFailureCode.TrialExpired,
                detailOverride: "The trial deadline passed before confirmation; version " + trial.TargetVersion + " was rolled back.");
        }

        var newState = state with
        {
            Generation = state.Generation + 1,
            Trial = null,
            LastConfirmation = new SelfUpdateConfirmation
            {
                Generation = trial.Generation,
                Token = trial.Token,
                ConfirmedAt = now,
                TargetVersion = trial.TargetVersion,
            },
            UpdatedAt = now,
        };

        try
        {
            _hooks.Before(SelfUpdateSteps.KeepWriteBefore);
            _store.WriteState(newState);
        }
        catch (SelfUpdateSimulatedCrashException)
        {
            throw;
        }
        catch (Exception ex)
        {
            SelfUpdateState reread = _store.TryReadStateForDiagnostics() ?? state;
            return Failed(SelfUpdateOperation.Keep, SelfUpdateFailureCode.CommitFailed,
                "The confirmation could not be recorded; the trial remains active: " + ex.Message, reread);
        }

        try
        {
            _hooks.After(SelfUpdateSteps.KeepWriteAfter);
        }
        catch (SelfUpdateSimulatedCrashException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return Ok(SelfUpdateOperation.Keep, SelfUpdateStatus.Kept, newState,
                "Version " + trial.TargetVersion + " was confirmed and kept.",
                warnings: ["The confirmation was recorded, but a post-commit hook failed: " + ex.Message]);
        }

        CleanupBackups();
        return Ok(SelfUpdateOperation.Keep, SelfUpdateStatus.Kept, newState,
            "Version " + trial.TargetVersion + " was confirmed and kept. The previous version remains available at .before.");
    }

    /// <summary>
    /// Reports whether the trial binary started and stayed healthy. A healthy, unconfirmed trial before its deadline
    /// stays pending; any start failure, unhealthy/unreachable report, or a healthy check after the deadline rolls back.
    /// </summary>
    public async Task<SelfUpdateResult> EvaluateTrialAsync(SelfUpdateTrialHealth health, CancellationToken cancellationToken = default)
    {
        if (!Enum.IsDefined(health)) throw new ArgumentOutOfRangeException(nameof(health));
        ThrowIfDisposed();
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Cancelled(SelfUpdateOperation.Evaluate, DiagnosticState());
        }

        try
        {
            using FileStream? layoutLock = _store.TryAcquireLock();
            if (layoutLock is null)
            {
                return Failed(SelfUpdateOperation.Evaluate, SelfUpdateFailureCode.OperationInProgress,
                    "Another self-update operation is already in progress for this layout.", DiagnosticState());
            }
            return EvaluateTrialLocked(health);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return Cancelled(SelfUpdateOperation.Evaluate, DiagnosticState());
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Evaluate, SelfUpdateFailureCode.UnexpectedError,
                "The trial evaluation failed: " + ex.Message, DiagnosticState());
        }
        finally
        {
            _gate.Release();
        }
    }

    private SelfUpdateResult EvaluateTrialLocked(SelfUpdateTrialHealth health)
    {
        SelfUpdateState state;
        try
        {
            state = _store.ReadState() ?? CreateInitialState();
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Evaluate, SelfUpdateFailureCode.StateCorrupt,
                "The self-update state is unreadable or corrupt: " + ex.Message, DiagnosticState());
        }

        DateTimeOffset now = Now();
        SelfUpdateTrialState? trial = state.Trial;
        if (trial is null)
        {
            return Ok(SelfUpdateOperation.Evaluate, SelfUpdateStatus.NothingToDo, state,
                "There is no active trial to evaluate.");
        }

        if (health == SelfUpdateTrialHealth.Healthy && now < trial.Deadline)
        {
            return Ok(SelfUpdateOperation.Evaluate, SelfUpdateStatus.TrialPending, state,
                "Version " + trial.TargetVersion + " is healthy but still on trial until " + trial.Deadline.ToString("O") +
                "; it must be confirmed with Keep before the deadline.", SelfUpdateTrialTicket.FromTrial(trial));
        }

        (SelfUpdateFailureCode code, string detail) = health switch
        {
            SelfUpdateTrialHealth.Healthy => (SelfUpdateFailureCode.TrialExpired,
                "The trial deadline passed without confirmation; version " + trial.TargetVersion + " was rolled back."),
            SelfUpdateTrialHealth.StartFailed => (SelfUpdateFailureCode.TrialStartFailed,
                "The trial binary failed to start; version " + trial.TargetVersion + " was rolled back."),
            SelfUpdateTrialHealth.Unhealthy => (SelfUpdateFailureCode.TrialUnhealthy,
                "The trial binary reported itself unhealthy; version " + trial.TargetVersion + " was rolled back."),
            _ => (SelfUpdateFailureCode.TrialUnreachable,
                "The trial binary could not be reached for confirmation; version " + trial.TargetVersion + " was rolled back."),
        };
        return RollbackInternal(state, now, SelfUpdateOperation.Evaluate, code, detailOverride: detail);
    }

    private static bool TokensEqual(string left, string right)
    {
        byte[] leftBytes = Encoding.UTF8.GetBytes(left);
        byte[] rightBytes = Encoding.UTF8.GetBytes(right);
        return leftBytes.Length == rightBytes.Length && CryptographicOperations.FixedTimeEquals(leftBytes, rightBytes);
    }
}
