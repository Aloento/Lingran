using System.Net;
using TsubasaSharp.Update;

namespace TsubasaSharp.SelfUpdate;

/// <summary>Failure carrying a fixed <see cref="SelfUpdateFailureCode"/> from a phase or recovery step.</summary>
internal sealed class SelfUpdateStepException(SelfUpdateFailureCode code, string message) : Exception(message)
{
    public SelfUpdateFailureCode Code { get; } = code;
}

/// <summary>
/// Explicit, on-demand signed self-update with a durable trial. All operations are caller-triggered; there is no
/// polling, background timer, server lifecycle hook or process supervisor in this library. The host is expected to
/// call <see cref="TriggerAsync"/> for an explicit update, start the new binary, then call
/// <see cref="KeepAsync"/> when it is reachable, or <see cref="EvaluateTrialAsync"/> /
/// <see cref="RollbackAsync"/> on failures and timeouts. <see cref="RecoverAsync"/> must run at startup before the
/// installed binary is launched so an interrupted transaction is finished.
/// </summary>
public sealed partial class SelfUpdateService : IDisposable
{
    private readonly SelfUpdateOptions _options;
    private readonly SelfUpdateLayout _layout;
    private readonly SelfUpdateStore _store;
    private readonly SelfUpdateHooks _hooks;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _disposed;

    public SelfUpdateService(SelfUpdateLayout layout, SelfUpdateOptions options, HttpClient? httpClient = null)
        : this(layout, options, httpClient, new SelfUpdateHooks())
    {
    }

    internal SelfUpdateService(SelfUpdateLayout layout, SelfUpdateOptions options, HttpClient? httpClient, SelfUpdateHooks hooks)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(hooks);
        options.Validate();
        _layout = layout;
        _options = options;
        _hooks = hooks;
        _store = new SelfUpdateStore(layout);
        _ownsHttpClient = httpClient is null;
        _httpClient = httpClient ?? CreateOwnedHttpClient();
    }

    /// <summary>
    /// Creates a service restricted to local state operations: status, Keep, explicit rollback, recovery and trial
    /// evaluation. It carries no feed URL and no trust anchor, so <see cref="TriggerAsync"/> is refused with
    /// <see cref="SelfUpdateFailureCode.FeedRejected"/>; use the normal constructor with a configured signed feed for
    /// check/trigger. No network request is ever made by this service.
    /// </summary>
    public static SelfUpdateService CreateLocal(SelfUpdateLayout layout, string installedVersion,
        TimeSpan? trialDuration = null, Func<DateTimeOffset>? utcNow = null)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ArgumentNullException.ThrowIfNull(installedVersion);
        return new SelfUpdateService(layout, new SelfUpdateOptions
        {
            LocalStateOnly = true,
            InstalledVersion = installedVersion,
            TrialDuration = trialDuration ?? SelfUpdateOptions.DefaultTrialDuration,
            UtcNow = utcNow,
        });
    }

    public SelfUpdateLayout Layout => _layout;

    private static HttpClient CreateOwnedHttpClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            ConnectTimeout = TimeSpan.FromSeconds(15),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
        return new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    private DateTimeOffset Now() => _options.UtcNow is { } clock ? clock() : DateTimeOffset.UtcNow;

    private SelfUpdateState CreateInitialState() => new()
    {
        Generation = 0,
        InstalledVersion = _options.InstalledVersion!,
        UpdatedAt = DateTimeOffset.UnixEpoch,
    };

    private SelfUpdateState? DiagnosticState() => _store.TryReadStateForDiagnostics();

    /// <summary>
    /// Returns the durable state, or an in-memory initial state seeded from
    /// <see cref="SelfUpdateOptions.InstalledVersion"/> when no update has been started yet.
    /// </summary>
    /// <exception cref="InvalidDataException">The state file exists but is corrupt or unreadable.</exception>
    public Task<SelfUpdateState> GetStateAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            return Task.FromResult(_store.ReadState() ?? CreateInitialState());
        }
        catch (Exception ex) when (ex is FormatException or IOException or UnauthorizedAccessException)
        {
            throw new InvalidDataException("The self-update state is unreadable or corrupt: " + ex.Message, ex);
        }
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _gate.Dispose();
        if (_ownsHttpClient) _httpClient.Dispose();
    }

    private static SelfUpdateResult Ok(
        SelfUpdateOperation operation, SelfUpdateStatus status, SelfUpdateState? state, string? detail = null,
        SelfUpdateTrialTicket? trial = null, UpdateCheckResult? check = null, UpdateDownloadError? downloadError = null,
        SelfUpdateRecoveryReport? recovery = null, List<string>? warnings = null)
    {
        return new SelfUpdateResult
        {
            Operation = operation,
            Status = status,
            Detail = detail,
            State = state,
            Trial = trial,
            Check = check,
            DownloadError = downloadError,
            Recovery = recovery,
            Warnings = warnings is null ? [] : warnings.ToArray(),
        };
    }

    private static SelfUpdateResult Failed(
        SelfUpdateOperation operation, SelfUpdateFailureCode code, string detail, SelfUpdateState? state,
        UpdateCheckResult? check = null, UpdateDownloadError? downloadError = null,
        SelfUpdateRecoveryReport? recovery = null, List<string>? warnings = null,
        SelfUpdateStatus status = SelfUpdateStatus.Failed)
    {
        return new SelfUpdateResult
        {
            Operation = operation,
            Status = status,
            FailureCode = code,
            Detail = detail,
            State = state,
            Check = check,
            DownloadError = downloadError,
            Recovery = recovery,
            Warnings = warnings is null ? [] : warnings.ToArray(),
        };
    }

    private static SelfUpdateResult Cancelled(SelfUpdateOperation operation, SelfUpdateState? state, List<string>? warnings = null, UpdateCheckResult? check = null)
    {
        return Failed(operation, SelfUpdateFailureCode.Cancelled, "The operation was cancelled before any irreversible change.", state, check: check, warnings: warnings, status: SelfUpdateStatus.Cancelled);
    }

    private static SelfUpdateFailureCode FailureCodeFromRecoveryException(Exception exception)
    {
        return exception is SelfUpdateStepException step ? step.Code : SelfUpdateFailureCode.RecoveryFailed;
    }

    private static string GenerateToken()
    {
        Span<byte> bytes = stackalloc byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(bytes);
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
