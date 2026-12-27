using System.Globalization;
using System.Text;
using System.Text.Json;
using TsubasaSharp.SelfUpdate;
using TsubasaSharp.Telemetry.Management;

namespace TsubasaSharp.Cli;

/// <summary>
/// Loopback-only HTTP control surface for the self-update core: GET /v1/update and explicit POST endpoints for
/// trigger, keep and rollback. Every route goes through <see cref="ManagementRouter"/>'s loopback guard. Responses
/// never include the confirmation token except the one-time ticket returned by a successful trigger.
/// </summary>
internal sealed class SelfUpdateControlPlane
{
    private readonly SelfUpdateService _service;
    private readonly Func<DateTimeOffset> _now;
    private readonly Action? _onRestartRequested;
    private int _restartRequested;

    public SelfUpdateControlPlane(SelfUpdateService service, Func<DateTimeOffset>? now = null, Action? onRestartRequested = null)
    {
        ArgumentNullException.ThrowIfNull(service);
        _service = service;
        _now = now ?? (() => DateTimeOffset.UtcNow);
        _onRestartRequested = onRestartRequested;
    }

    public void Map(ManagementRouter router)
    {
        ArgumentNullException.ThrowIfNull(router);
        router.MapGet("/v1/update", GetAsync);
        router.MapPost("/v1/update/trigger", TriggerAsync);
        router.MapPost("/v1/update/keep", KeepAsync);
        router.MapPost("/v1/update/rollback", RollbackAsync);
    }

    private async Task<ManagementResponse> GetAsync(ManagementRequest request, CancellationToken cancellationToken)
    {
        try
        {
            SelfUpdateState state = await _service.GetStateAsync(cancellationToken).ConfigureAwait(false);
            return Json(200, SelfUpdateView.StatusJson(state, _now(), null));
        }
        catch (OperationCanceledException)
        {
            return Error(503, "status", "cancelled", "cancelled", "the self-update status request was cancelled.");
        }
        catch (InvalidDataException)
        {
            return Error(500, "status", "failed", "stateCorrupt", "The durable self-update state is unreadable or corrupt.");
        }
        catch (Exception)
        {
            return Error(500, "status", "failed", "unexpectedError", "the self-update status request failed.");
        }
    }

    private async Task<ManagementResponse> TriggerAsync(ManagementRequest request, CancellationToken cancellationToken)
    {
        if (!IsEmptyJsonBody(request.Body))
            return Error(400, "trigger", "failed", "invalidRequest", "trigger expects an empty request body or {}.");
        SelfUpdateResult result;
        try
        {
            result = await _service.TriggerAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Error(503, "trigger", "cancelled", "cancelled", "the self-update trigger request was cancelled.");
        }
        catch (Exception)
        {
            return Error(500, "trigger", "failed", "unexpectedError", "the self-update trigger failed unexpectedly.");
        }
        bool ok = SelfUpdateCommand.ResultSucceeded(result);
        int status = ok ? 200 : StatusFor(result.FailureCode, result.Status);
        bool restart = ok && result.Status == SelfUpdateStatus.TrialStarted;
        return Json(status, SelfUpdateView.ResultJson(result, _now()), restart ? RestartOnce : null);
    }

    private async Task<ManagementResponse> KeepAsync(ManagementRequest request, CancellationToken cancellationToken)
    {
        if (!TryReadKeepRequest(request.Body, out long generation, out string? token, out string? error))
            return Error(400, "keep", "failed", "invalidRequest", error ?? "keep requires generation and confirmationToken.");
        SelfUpdateResult result;
        try
        {
            result = await _service.KeepAsync(generation, token!, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Error(503, "keep", "cancelled", "cancelled", "the self-update keep request was cancelled.");
        }
        catch (Exception)
        {
            return Error(500, "keep", "failed", "unexpectedError", "the self-update keep request failed unexpectedly.");
        }
        bool ok = SelfUpdateCommand.ResultSucceeded(result);
        int status = ok ? 200 : StatusFor(result.FailureCode, result.Status);
        return Json(status, SelfUpdateView.ResultJson(result, _now()));
    }

    private async Task<ManagementResponse> RollbackAsync(ManagementRequest request, CancellationToken cancellationToken)
    {
        if (!IsEmptyJsonBody(request.Body))
            return Error(400, "rollback", "failed", "invalidRequest", "rollback expects an empty request body or {}.");
        SelfUpdateResult result;
        try
        {
            result = await _service.RollbackAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Error(503, "rollback", "cancelled", "cancelled", "the self-update rollback request was cancelled.");
        }
        catch (Exception)
        {
            return Error(500, "rollback", "failed", "unexpectedError", "the self-update rollback failed unexpectedly.");
        }
        bool ok = SelfUpdateCommand.ResultSucceeded(result);
        int status = ok ? 200 : StatusFor(result.FailureCode, result.Status);
        bool restart = ok && result.Status == SelfUpdateStatus.RolledBack;
        return Json(status, SelfUpdateView.ResultJson(result, _now()), restart ? RestartOnce : null);
    }

    internal static int StatusFor(SelfUpdateFailureCode failureCode, SelfUpdateStatus status)
    {
        if (status == SelfUpdateStatus.Cancelled || failureCode == SelfUpdateFailureCode.Cancelled) return 503;
        return failureCode switch
        {
            SelfUpdateFailureCode.OperationInProgress or SelfUpdateFailureCode.TrialInProgress or
            SelfUpdateFailureCode.NoActiveTrial or SelfUpdateFailureCode.InvalidTrialToken or
            SelfUpdateFailureCode.VersionConflict or SelfUpdateFailureCode.TrialExpired => 409,
            SelfUpdateFailureCode.DowngradeRejected or SelfUpdateFailureCode.MinimumVersionNotMet or
            SelfUpdateFailureCode.NoMatchingAsset or SelfUpdateFailureCode.AssetRejected or
            SelfUpdateFailureCode.FeedRejected => 422,
            _ => 500,
        };
    }

    private ManagementResponse Json(int status, string json, Action? afterSend = null)
        => new()
        {
            StatusCode = status,
            ContentType = "application/json; charset=utf-8",
            Body = Encoding.UTF8.GetBytes(json + "\n"),
            AfterSend = afterSend,
        };

    private ManagementResponse Error(int status, string operation, string failureStatus, string failureCode, string detail)
        => Json(status, SelfUpdateView.ErrorJson(operation, failureStatus, failureCode, detail));

    private static bool TryReadKeepRequest(byte[]? body, out long generation, out string? token, out string? error)
    {
        generation = 0;
        token = null;
        error = null;
        if (body is null || body.Length == 0)
        {
            error = "keep requires a JSON body with generation and confirmationToken.";
            return false;
        }
        try
        {
            using JsonDocument document = JsonDocument.Parse(body, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 8,
            });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                error = "keep body must be a JSON object.";
                return false;
            }
            bool haveGeneration = false;
            bool haveToken = false;
            foreach (JsonProperty property in root.EnumerateObject())
            {
                switch (property.Name)
                {
                    case "generation":
                        if (haveGeneration) { error = "keep body repeats generation."; return false; }
                        if (property.Value.ValueKind != JsonValueKind.Number || !property.Value.TryGetInt64(out generation) || generation <= 0)
                        {
                            error = "keep body generation must be a positive integer.";
                            return false;
                        }
                        haveGeneration = true;
                        break;
                    case "confirmationToken":
                        if (haveToken) { error = "keep body repeats confirmationToken."; return false; }
                        if (property.Value.ValueKind != JsonValueKind.String)
                        {
                            error = "keep body confirmationToken must be a string.";
                            return false;
                        }
                        token = property.Value.GetString() ?? string.Empty;
                        if (token.Length is 0 or > 256 || token.Any(character => character <= 0x20 || character >= 0x7F))
                        {
                            error = "keep body confirmationToken is not a valid token.";
                            return false;
                        }
                        haveToken = true;
                        break;
                    default:
                        error = "keep body has an unknown field.";
                        return false;
                }
            }
            if (!haveGeneration || !haveToken)
            {
                error = "keep body must contain generation and confirmationToken.";
                return false;
            }
            return true;
        }
        catch (JsonException)
        {
            error = "keep body is not valid JSON.";
            return false;
        }
    }

    private static bool IsEmptyJsonBody(byte[]? body)
    {
        if (body is null || body.Length == 0) return true;
        int start = 0;
        int end = body.Length;
        while (start < end && IsWhitespace(body[start])) start++;
        while (end > start && IsWhitespace(body[end - 1])) end--;
        if (start == end) return true;
        return end - start == 2 && body[start] == (byte)'{' && body[start + 1] == (byte)'}';
    }

    private static bool IsWhitespace(byte value) => value is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n';

    private void RestartOnce()
    {
        if (_onRestartRequested is null) return;
        if (Interlocked.Exchange(ref _restartRequested, 1) == 0) _onRestartRequested();
    }
}

/// <summary>
/// Host-side trial handling for serve: recovery before serving starts, health evaluation and Keep after the
/// server is listening, rollback on start failure, and logging that never contains the confirmation token.
/// </summary>
internal sealed class SelfUpdateServeHost : IDisposable
{
    private readonly SelfUpdateService _service;
    private readonly Action<string> _log;
    private SelfUpdateTrialTicket? _startupTrial;
    private bool _startupResolved = true;
    private bool _prepared;

    public SelfUpdateServeHost(SelfUpdateService service, Action<string>? log = null)
    {
        ArgumentNullException.ThrowIfNull(service);
        _service = service;
        _log = log ?? (message => CliLog.Info("self-update", message));
    }

    public static SelfUpdateServeHost Create(SelfUpdateHostConfig config, Func<DateTimeOffset>? utcNow = null,
        Action<string>? log = null, Func<Uri, CancellationToken, Task<byte[]>>? feedFetch = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        return new SelfUpdateServeHost(new SelfUpdateService(config.Layout, config.ToOptions(utcNow, feedFetch)), log);
    }

    public SelfUpdateService Service => _service;
    public SelfUpdateLayout Layout => _service.Layout;

    /// <summary>True when a pending trial was found at startup and has not yet been kept, rolled back or failed.</summary>
    public bool HasUnresolvedStartupTrial => _startupTrial is not null && !_startupResolved;

    /// <summary>
    /// Runs recovery before the server binds any socket. Throws CliOperationException when recovery fails or when
    /// recovery restored another binary (a restart is then required so the restored binary actually runs).
    /// </summary>
    public async Task PrepareAsync(CancellationToken cancellationToken = default)
    {
        if (_prepared) throw new InvalidOperationException("The self-update host has already been prepared.");
        SelfUpdateResult recovery = await _service.RecoverAsync(cancellationToken).ConfigureAwait(false);
        if (!recovery.IsSuccess)
        {
            throw new CliOperationException("E_SELF_UPDATE_RECOVERY_FAILED",
                "self-update recovery failed before serving: " + SelfUpdateView.Camel(recovery.FailureCode) + ": " + OneLine(recovery.Detail ?? "recovery did not complete"));
        }
        if (recovery.Recovery?.Outcome is SelfUpdateRecoveryOutcome.RolledBack or SelfUpdateRecoveryOutcome.RollbackCompleted)
        {
            throw new CliOperationException("E_SELF_UPDATE_RESTART_REQUIRED",
                "self-update recovery restored the previous binary; restart the service before serving so the restored binary is started.");
        }
        SelfUpdateState state;
        try
        {
            state = recovery.State ?? await _service.GetStateAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (InvalidDataException)
        {
            throw new CliOperationException("E_SELF_UPDATE_RECOVERY_FAILED",
                "the durable self-update state is unreadable or corrupt; refusing to serve with an unknown trial state.");
        }
        _prepared = true;
        if (state.Trial is { } trial)
        {
            _startupTrial = SelfUpdateTrialTicket.FromTrial(trial);
            _startupResolved = false;
            _log("pending trial generation=" + trial.Generation.ToString(CultureInfo.InvariantCulture) + " target=" + trial.TargetVersion +
                " deadline=" + CliJson.UtcTimestamp(trial.Deadline));
        }
        else if (recovery.Recovery is { Outcome: SelfUpdateRecoveryOutcome.Committed })
        {
            _log("recovered a committed activation; no trial is pending");
        }
    }

    /// <summary>
    /// Called after the server is listening and healthy. Evaluates the pending trial with a healthy verdict and,
    /// when the deadline has not passed, calls Keep with the persisted ticket. Returns null when no trial was pending;
    /// otherwise the Keep/Evaluate result (successful only when the new binary was kept).
    /// </summary>
    public async Task<SelfUpdateResult?> ConfirmServingAsync(CancellationToken cancellationToken = default)
    {
        if (_startupTrial is null || _startupResolved) return null;
        SelfUpdateTrialTicket ticket = _startupTrial;
        SelfUpdateResult evaluated = await _service.EvaluateTrialAsync(SelfUpdateTrialHealth.Healthy, cancellationToken).ConfigureAwait(false);
        SelfUpdateResult result;
        if (evaluated.Status == SelfUpdateStatus.TrialPending)
        {
            result = await _service.KeepAsync(ticket.Generation, ticket.ConfirmationToken, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            result = evaluated;
        }
        bool succeeded = SelfUpdateCommand.ResultSucceeded(result);
        if (succeeded || result.Status == SelfUpdateStatus.RolledBack) _startupResolved = true;
        if (succeeded && result.Status is SelfUpdateStatus.Kept or SelfUpdateStatus.AlreadyKept)
        {
            _log("trial confirmed generation=" + ticket.Generation.ToString(CultureInfo.InvariantCulture) + " target=" + ticket.TargetVersion +
                " deadline=" + CliJson.UtcTimestamp(ticket.Deadline));
        }
        else if (succeeded)
        {
            _log("trial already resolved status=" + SelfUpdateView.Camel(result.Status));
        }
        else
        {
            _log("trial not confirmed status=" + SelfUpdateView.Camel(result.Status) + " failureCode=" + SelfUpdateView.Camel(result.FailureCode) +
                " rollback=" + (result.Status == SelfUpdateStatus.RolledBack ? "complete" : "pending"));
        }
        return result;
    }

    /// <summary>
    /// Best-effort rollback when the process fails before a pending trial was confirmed. Never throws and never
    /// uses the caller's cancellation token, because this also runs while the host is shutting down.
    /// </summary>
    public async Task EvaluateStartFailureBestEffortAsync()
    {
        if (_startupTrial is null || _startupResolved) return;
        SelfUpdateTrialTicket ticket = _startupTrial;
        try
        {
            SelfUpdateResult result = await _service.EvaluateTrialAsync(SelfUpdateTrialHealth.StartFailed, CancellationToken.None).ConfigureAwait(false);
            if (result.Status == SelfUpdateStatus.RolledBack)
                _log("start failed before confirmation; previous binary restored (failureCode=" + SelfUpdateView.Camel(result.FailureCode) + ")");
            else if (!result.IsSuccess)
                _log("start failure rollback failed: failureCode=" + SelfUpdateView.Camel(result.FailureCode) + ": " + OneLine(result.Detail ?? "rollback did not complete"));
            else
                _log("start failure evaluation left the trial untouched: status=" + SelfUpdateView.Camel(result.Status));
        }
        catch (Exception ex)
        {
            _log("start failure evaluation failed: " + ex.GetType().Name);
        }
        finally
        {
            _startupResolved = true;
        }
    }

    public void Dispose() => _service.Dispose();

    private static string OneLine(string value) => value.Replace('\r', ' ').Replace('\n', ' ').Trim();
}
