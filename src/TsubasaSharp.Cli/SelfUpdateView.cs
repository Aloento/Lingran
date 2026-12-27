using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using TsubasaSharp.SelfUpdate;
using TsubasaSharp.Update;

namespace TsubasaSharp.Cli;

/// <summary>
/// Stable human and JSON views of self-update state. The confirmation token is only ever written in the ticket of
/// the trigger result that created it; status, evaluation, keep, rollback, recovery and check views never contain it.
/// </summary>
internal static class SelfUpdateView
{
    internal const string Schema = "tsubasa-sharp.self-update";
    internal const int SchemaVersion = 1;

    internal static string Camel<T>(T value) where T : struct, Enum
        => JsonNamingPolicy.CamelCase.ConvertName(value.ToString());

    internal static string ResultJson(SelfUpdateResult result, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(result);
        return CliJson.Write(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("schema", Schema);
            writer.WriteNumber("v", SchemaVersion);
            writer.WriteString("operation", Camel(result.Operation));
            writer.WriteBoolean("ok", SelfUpdateCommand.ResultSucceeded(result));
            writer.WriteString("status", Camel(result.Status));
            WriteNullableString(writer, "failureCode", result.FailureCode == SelfUpdateFailureCode.None ? null : Camel(result.FailureCode));
            WriteNullableString(writer, "detail", result.Detail);
            WriteState(writer, result.State);
            WriteTrial(writer, result.State?.Trial, now);
            if (result.Operation == SelfUpdateOperation.Trigger && result.Status == SelfUpdateStatus.TrialStarted && result.Trial is not null)
                WriteTicket(writer, result.Trial);
            else
                writer.WriteNull("ticket");
            WriteRecovery(writer, result.Recovery);
            WriteCheck(writer, result.Check);
            WriteNullableString(writer, "downloadError", result.DownloadError is { } downloadError ? Camel(downloadError) : null);
            WriteWarnings(writer, result.Warnings);
            writer.WriteEndObject();
        });
    }

    internal static string StatusJson(SelfUpdateState state, DateTimeOffset now, SelfUpdateHostConfig? config)
    {
        ArgumentNullException.ThrowIfNull(state);
        return CliJson.Write(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("schema", Schema);
            writer.WriteNumber("v", SchemaVersion);
            writer.WriteString("operation", "status");
            writer.WriteBoolean("ok", true);
            writer.WriteString("status", state.Trial is null ? "idle" : now >= state.Trial.Deadline ? "trialExpired" : "trialPending");
            writer.WriteNull("failureCode");
            writer.WriteNull("detail");
            WriteState(writer, state);
            WriteTrial(writer, state.Trial, now);
            writer.WriteNull("ticket");
            writer.WriteNull("recovery");
            writer.WriteNull("check");
            writer.WriteNull("downloadError");
            writer.WriteStartArray("warnings"); writer.WriteEndArray();
            WriteContext(writer, config);
            writer.WriteEndObject();
        });
    }

    internal static string CheckJson(SelfUpdateHostConfig config, UpdateCheckResult check, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(check);
        return CliJson.Write(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("schema", Schema);
            writer.WriteNumber("v", SchemaVersion);
            writer.WriteString("operation", "check");
            writer.WriteBoolean("ok", check.Error == UpdateCheckError.None);
            writer.WriteString("status", Camel(check.Status));
            string? failureCode = check.Error switch
            {
                UpdateCheckError.None => null,
                UpdateCheckError.MinimumVersionNotMet => "minimumVersionNotMet",
                _ => "feedRejected",
            };
            WriteNullableString(writer, "failureCode", failureCode);
            WriteNullableString(writer, "detail", check.Message);
            writer.WriteNull("state");
            writer.WriteNull("trial");
            writer.WriteNull("ticket");
            writer.WriteNull("recovery");
            WriteCheck(writer, check);
            writer.WriteNull("downloadError");
            writer.WriteStartArray("warnings"); writer.WriteEndArray();
            WriteContext(writer, config);
            writer.WriteEndObject();
        });
    }

    /// <summary>Envelope for a request or state error that has no SelfUpdateResult (status/corrupt state/usage).</summary>
    internal static string ErrorJson(string operation, string status, string failureCode, string detail)
    {
        return CliJson.Write(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("schema", Schema);
            writer.WriteNumber("v", SchemaVersion);
            writer.WriteString("operation", operation);
            writer.WriteBoolean("ok", false);
            writer.WriteString("status", status);
            writer.WriteString("failureCode", failureCode);
            WriteNullableString(writer, "detail", detail);
            writer.WriteNull("state");
            writer.WriteNull("trial");
            writer.WriteNull("ticket");
            writer.WriteNull("recovery");
            writer.WriteNull("check");
            writer.WriteNull("downloadError");
            writer.WriteStartArray("warnings"); writer.WriteEndArray();
            writer.WriteEndObject();
        });
    }

    private static void WriteState(Utf8JsonWriter writer, SelfUpdateState? state)
    {
        if (state is null)
        {
            writer.WriteNull("state");
            return;
        }
        writer.WriteStartObject("state");
        writer.WriteNumber("generation", state.Generation);
        writer.WriteString("installedVersion", state.InstalledVersion);
        WriteNullableString(writer, "installedReleaseId", state.InstalledReleaseId);
        WriteNullableString(writer, "installedArtifactSha256", state.InstalledArtifactSha256);
        WriteNullableString(writer, "installedBinarySha256", state.InstalledBinarySha256);
        WriteNullableString(writer, "previousVersion", state.PreviousVersion);
        WriteNullableString(writer, "previousReleaseId", state.PreviousReleaseId);
        WriteNullableString(writer, "previousArtifactSha256", state.PreviousArtifactSha256);
        WriteNullableString(writer, "previousBinarySha256", state.PreviousBinarySha256);
        writer.WriteString("updatedAt", CliJson.UtcTimestamp(state.UpdatedAt));
        writer.WriteBoolean("trialActive", state.Trial is not null);
        writer.WriteBoolean("canRollback", state.CanRollback);
        if (state.LastConfirmation is { } confirmation)
        {
            writer.WriteStartObject("lastConfirmation");
            writer.WriteNumber("generation", confirmation.Generation);
            writer.WriteString("targetVersion", confirmation.TargetVersion);
            writer.WriteString("confirmedAt", CliJson.UtcTimestamp(confirmation.ConfirmedAt));
            writer.WriteEndObject();
        }
        else
        {
            writer.WriteNull("lastConfirmation");
        }
        writer.WriteEndObject();
    }

    private static void WriteTrial(Utf8JsonWriter writer, SelfUpdateTrialState? trial, DateTimeOffset now)
    {
        if (trial is null)
        {
            writer.WriteNull("trial");
            return;
        }
        writer.WriteStartObject("trial");
        writer.WriteNumber("generation", trial.Generation);
        writer.WriteString("targetVersion", trial.TargetVersion);
        writer.WriteString("startedAt", CliJson.UtcTimestamp(trial.StartedAt));
        writer.WriteString("deadline", CliJson.UtcTimestamp(trial.Deadline));
        writer.WriteBoolean("expired", now >= trial.Deadline);
        writer.WriteString("previousVersion", trial.StateBefore.InstalledVersion);
        writer.WriteEndObject();
    }

    private static void WriteTicket(Utf8JsonWriter writer, SelfUpdateTrialTicket ticket)
    {
        writer.WriteStartObject("ticket");
        writer.WriteNumber("generation", ticket.Generation);
        writer.WriteString("confirmationToken", ticket.ConfirmationToken);
        writer.WriteString("startedAt", CliJson.UtcTimestamp(ticket.StartedAt));
        writer.WriteString("deadline", CliJson.UtcTimestamp(ticket.Deadline));
        writer.WriteString("targetVersion", ticket.TargetVersion);
        WriteNullableString(writer, "previousVersion", ticket.PreviousVersion);
        writer.WriteEndObject();
    }

    private static void WriteRecovery(Utf8JsonWriter writer, SelfUpdateRecoveryReport? recovery)
    {
        if (recovery is null)
        {
            writer.WriteNull("recovery");
            return;
        }
        writer.WriteStartObject("recovery");
        writer.WriteString("outcome", Camel(recovery.Outcome));
        writer.WriteString("transactionKind", recovery.TransactionKind);
        writer.WriteString("transactionId", recovery.TransactionId);
        writer.WriteBoolean("binaryRestored", recovery.BinaryRestored);
        writer.WriteBoolean("stateWritten", recovery.StateWritten);
        writer.WriteEndObject();
    }

    private static void WriteCheck(Utf8JsonWriter writer, UpdateCheckResult? check)
    {
        if (check is null)
        {
            writer.WriteNull("check");
            return;
        }
        writer.WriteStartObject("check");
        writer.WriteString("status", Camel(check.Status));
        writer.WriteString("currentVersion", check.CurrentVersion);
        if (check.Platform is { } platform) writer.WriteString("platform", UpdatePlatforms.ToFeedValue(platform)); else writer.WriteNull("platform");
        if (check.LatestVersion is { } latestVersion) writer.WriteString("latestVersion", latestVersion.ToString()); else writer.WriteNull("latestVersion");
        if (check.Feed is { } feed)
        {
            writer.WriteStartObject("feed");
            writer.WriteString("channel", feed.Channel);
            writer.WriteString("version", feed.Version.ToString());
            writer.WriteString("keyId", feed.KeyId);
            writer.WriteString("commit", feed.Commit);
            writer.WriteEndObject();
        }
        else
        {
            writer.WriteNull("feed");
        }
        if (check.Asset is { } asset)
        {
            writer.WriteStartObject("asset");
            writer.WriteString("platform", UpdatePlatforms.ToFeedValue(asset.Platform));
            writer.WriteString("kind", UpdatePlatforms.ToFeedValue(asset.Kind));
            writer.WriteString("file", asset.File);
            writer.WriteString("sha256", asset.Sha256);
            writer.WriteNumber("sizeBytes", asset.SizeBytes);
            WriteNullableString(writer, "rid", asset.Rid);
            if (asset.Abis is { Count: > 0 } abis)
            {
                writer.WriteStartArray("abis");
                foreach (string abi in abis) writer.WriteStringValue(abi);
                writer.WriteEndArray();
            }
            else
            {
                writer.WriteNull("abis");
            }
            writer.WriteEndObject();
        }
        else
        {
            writer.WriteNull("asset");
        }
        writer.WriteString("error", Camel(check.Error));
        WriteNullableString(writer, "message", check.Message);
        writer.WriteEndObject();
    }

    private static void WriteContext(Utf8JsonWriter writer, SelfUpdateHostConfig? config)
    {
        if (config is null)
        {
            writer.WriteNull("context");
            return;
        }
        writer.WriteStartObject("context");
        WriteNullableString(writer, "feedUrl", config.FeedUrl);
        writer.WriteString("channel", config.Channel);
        writer.WriteString("platform", UpdatePlatforms.ToFeedValue(config.Platform));
        writer.WriteString("runtimeIdentifier", config.RuntimeIdentifier);
        writer.WriteString("assetKind", UpdatePlatforms.ToFeedValue(config.AssetKind));
        if (config.TrustStore is { } trust)
        {
            writer.WriteStartArray("trustedKeyIds");
            foreach (UpdateVerificationKey key in trust.Keys) writer.WriteStringValue(key.KeyId);
            writer.WriteEndArray();
        }
        else
        {
            writer.WriteNull("trustedKeyIds");
        }
        writer.WriteString("installDirectory", config.Layout.InstallDirectory);
        writer.WriteString("binaryFileName", config.Layout.BinaryFileName);
        writer.WriteString("stateDirectory", config.Layout.StateDirectory);
        writer.WriteString("payloadEntryPath", config.PayloadEntryPath);
        writer.WriteNumber("trialDurationMs", (long)config.TrialDuration.TotalMilliseconds);
        writer.WriteBoolean("allowInsecureLoopbackForTests", config.AllowInsecureLoopbackForTests);
        writer.WriteEndObject();
    }

    private static void WriteWarnings(Utf8JsonWriter writer, IReadOnlyList<string> warnings)
    {
        writer.WriteStartArray("warnings");
        if (warnings is not null)
        {
            foreach (string warning in warnings) writer.WriteStringValue(warning);
        }
        writer.WriteEndArray();
    }

    private static void WriteNullableString(Utf8JsonWriter writer, string name, string? value)
    {
        if (value is null) writer.WriteNull(name); else writer.WriteString(name, value);
    }

    // Human-readable views.

    internal static void WriteStatusHuman(TextWriter output, SelfUpdateState state, DateTimeOffset now, SelfUpdateHostConfig config)
    {
        ArgumentNullException.ThrowIfNull(output);
        output.WriteLine("operation: status");
        output.WriteLine("status: " + (state.Trial is null ? "idle" : now >= state.Trial.Deadline ? "trialExpired" : "trialPending"));
        WriteStateLines(output, state, now);
        output.WriteLine("installDirectory: " + config.Layout.InstallDirectory);
        output.WriteLine("binaryPath: " + config.Layout.BinaryPath);
        output.WriteLine("stateDirectory: " + config.Layout.StateDirectory);
    }

    internal static void WriteResultHuman(TextWriter output, SelfUpdateResult result, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(output);
        output.WriteLine("operation: " + Camel(result.Operation));
        output.WriteLine("status: " + Camel(result.Status));
        output.WriteLine("ok: " + (SelfUpdateCommand.ResultSucceeded(result) ? "true" : "false"));
        if (result.FailureCode != SelfUpdateFailureCode.None) output.WriteLine("failureCode: " + Camel(result.FailureCode));
        if (result.Detail is not null) output.WriteLine("detail: " + SingleLine(result.Detail));
        if (result.State is not null) WriteStateLines(output, result.State, now);
        if (result.Operation == SelfUpdateOperation.Trigger && result.Status == SelfUpdateStatus.TrialStarted && result.Trial is { } ticket)
        {
            output.WriteLine("confirmationToken: " + ticket.ConfirmationToken);
            output.WriteLine("confirmBefore: " + CliJson.UtcTimestamp(ticket.Deadline) + " (run 'tsubasa-sharp self-update keep --generation " + ticket.Generation.ToString(CultureInfo.InvariantCulture) + " --token <confirmationToken>' before this deadline)");
        }
        if (result.Recovery is { } recovery)
        {
            output.WriteLine("recovery: outcome=" + Camel(recovery.Outcome) + " transactionKind=" + recovery.TransactionKind +
                " transactionId=" + recovery.TransactionId + " binaryRestored=" + Bool(recovery.BinaryRestored) + " stateWritten=" + Bool(recovery.StateWritten));
        }
        if (result.Check is { } check) WriteCheckLines(output, check);
        if (result.DownloadError is { } downloadError) output.WriteLine("downloadError: " + Camel(downloadError));
        if (result.Warnings is not null)
        {
            foreach (string warning in result.Warnings) output.WriteLine("warning: " + SingleLine(warning));
        }
    }

    internal static void WriteCheckHuman(TextWriter output, SelfUpdateHostConfig config, UpdateCheckResult check)
    {
        ArgumentNullException.ThrowIfNull(output);
        output.WriteLine("operation: check");
        output.WriteLine("ok: " + (check.Error == UpdateCheckError.None ? "true" : "false"));
        output.WriteLine("status: " + Camel(check.Status));
        if (check.Error != UpdateCheckError.None)
            output.WriteLine("failureCode: " + (check.Error == UpdateCheckError.MinimumVersionNotMet ? "minimumVersionNotMet" : "feedRejected"));
        if (check.Message is not null) output.WriteLine("detail: " + SingleLine(check.Message));
        WriteCheckLines(output, check);
        output.WriteLine("channel: " + config.Channel);
        output.WriteLine("platform: " + UpdatePlatforms.ToFeedValue(config.Platform) + " rid=" + config.RuntimeIdentifier + " assetKind=" + UpdatePlatforms.ToFeedValue(config.AssetKind));
        if (config.FeedUrl is not null) output.WriteLine("feedUrl: " + config.FeedUrl);
        if (config.TrustStore is { } trust) output.WriteLine("trustedKeyIds: " + string.Join(", ", trust.Keys.Select(key => key.KeyId)));
        output.WriteLine("installDirectory: " + config.Layout.InstallDirectory);
        output.WriteLine("binaryPath: " + config.Layout.BinaryPath);
        output.WriteLine("stateDirectory: " + config.Layout.StateDirectory);
    }

    private static void WriteStateLines(TextWriter output, SelfUpdateState state, DateTimeOffset now)
    {
        output.WriteLine("installed: " + state.InstalledVersion + " (generation " + state.Generation.ToString(CultureInfo.InvariantCulture) + ")");
        if (state.InstalledReleaseId is not null) output.WriteLine("release: " + state.InstalledReleaseId);
        if (state.InstalledBinarySha256 is not null) output.WriteLine("installedBinarySha256: " + state.InstalledBinarySha256);
        if (state.PreviousVersion is not null)
            output.WriteLine("previous: " + state.PreviousVersion + " (rollback available)");
        if (state.Trial is { } trial)
            output.WriteLine("trial: generation " + trial.Generation.ToString(CultureInfo.InvariantCulture) + " target=" + trial.TargetVersion +
                " deadline=" + CliJson.UtcTimestamp(trial.Deadline) + " expired=" + Bool(now >= trial.Deadline));
        else if (state.LastConfirmation is { } confirmation)
            output.WriteLine("lastConfirmation: generation " + confirmation.Generation.ToString(CultureInfo.InvariantCulture) + " target=" + confirmation.TargetVersion +
                " confirmedAt=" + CliJson.UtcTimestamp(confirmation.ConfirmedAt));
        output.WriteLine("updatedAt: " + CliJson.UtcTimestamp(state.UpdatedAt));
    }

    private static void WriteCheckLines(TextWriter output, UpdateCheckResult check)
    {
        output.WriteLine("check: status=" + Camel(check.Status) + " currentVersion=" + check.CurrentVersion +
            " latestVersion=" + (check.LatestVersion?.ToString() ?? "none") + " error=" + Camel(check.Error));
        if (check.Feed is { } feed) output.WriteLine("signedFeed: channel=" + feed.Channel + " version=" + feed.Version + " keyId=" + feed.KeyId + " commit=" + feed.Commit);
        if (check.Asset is { } asset)
            output.WriteLine("asset: file=" + asset.File + " sha256=" + asset.Sha256 + " sizeBytes=" + asset.SizeBytes.ToString(CultureInfo.InvariantCulture) + " rid=" + (asset.Rid ?? "none"));
    }

    private static string Bool(bool value) => value ? "true" : "false";

    private static string SingleLine(string value) => value.Replace('\r', ' ').Replace('\n', ' ').Trim();
}
