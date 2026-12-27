using System.Globalization;
using System.Text.Json;
using TsubasaSharp.SelfUpdate;
using TsubasaSharp.Update;

namespace TsubasaSharp.Cli;

/// <summary>
/// Explicit self-update CLI surface. Nothing is checked, fetched or triggered unless the operator runs
/// <c>check</c> or <c>trigger</c>; there is no polling loop and no built-in trust anchor.
/// </summary>
internal static class SelfUpdateCommand
{
    internal const string Schema = SelfUpdateView.Schema;

    /// <summary>
    /// A self-update result counts as success unless the core failed/cancelled, and a RolledBack result with a
    /// failure code (Keep/Evaluate when the trial expired or was unhealthy) is a deliberate non-zero outcome.
    /// </summary>
    internal static bool ResultSucceeded(SelfUpdateResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        return result.IsSuccess && !(result.Status == SelfUpdateStatus.RolledBack && result.FailureCode != SelfUpdateFailureCode.None);
    }

    internal static void WriteHelp(TextWriter output)
    {
        ArgumentNullException.ThrowIfNull(output);
        output.WriteLine("Usage:");
        output.WriteLine("  tsubasa-sharp self-update <status|check|trigger|keep|rollback|recover|evaluate> [options]");
        output.WriteLine();
        output.WriteLine("Explicit signed update commands. No background polling; nothing is fetched unless check or trigger runs:");
        output.WriteLine("  status     Show durable self-update state, any pending trial, and rollback availability.");
        output.WriteLine("  check      Fetch and verify the configured signed feed and report whether an update is available. Stages nothing.");
        output.WriteLine("  trigger    Explicitly check, download, verify, stage and activate the configured signed release on trial.");
        output.WriteLine("             Prints a one-time confirmation ticket and its deadline.");
        output.WriteLine("  keep       Confirm a running trial: self-update keep --ticket FILE  or  --generation N --token TOKEN");
        output.WriteLine("  rollback   Restore the previous binary and state explicitly (also valid while a trial is pending).");
        output.WriteLine("  recover    Finish an interrupted switch or rollback from the durable transaction journal.");
        output.WriteLine("  evaluate   Apply a health verdict to a pending trial (--health healthy|start-failed|unhealthy|unreachable):");
        output.WriteLine("             healthy before the deadline keeps the trial; anything else or an expired deadline rolls back.");
        output.WriteLine();
        output.WriteLine("Feed and trust options (check and trigger only):");
        output.WriteLine("  --feed URL             Signed update feed URL (env TSUBASA_SELF_UPDATE_FEED). HTTPS is required.");
        output.WriteLine("  --trust FILE           Trust anchor (env TSUBASA_SELF_UPDATE_TRUST): one ECDSA P-256 SubjectPublicKeyInfo");
        output.WriteLine("                         PUBLIC KEY PEM block, or a JSON store with schema tsubasa.self-update-trust, version 1");
        output.WriteLine("                         and keys [{keyId, publicKeyPem}]. There is no built-in or demo key.");
        output.WriteLine("  --key-id ID            Key id for a PEM trust anchor (env TSUBASA_SELF_UPDATE_KEY_ID); not valid with a JSON store.");
        output.WriteLine("  --channel NAME         Feed channel, default stable (env TSUBASA_SELF_UPDATE_CHANNEL).");
        output.WriteLine("  --asset-kind KIND      cli (default) or desktop (env TSUBASA_SELF_UPDATE_ASSET_KIND).");
        output.WriteLine("  --allow-insecure-loopback  Test only: allow plain HTTP loopback feeds/assets (never an HTTPS downgrade).");
        output.WriteLine();
        output.WriteLine("Layout and policy options (all commands; an option always wins over its environment default):");
        output.WriteLine("  --platform P           windows, linux or macos; default is the current OS (env TSUBASA_SELF_UPDATE_PLATFORM).");
        output.WriteLine("  --rid RID              Runtime identifier such as linux-x64 (env TSUBASA_SELF_UPDATE_RID).");
        output.WriteLine("  --install-dir DIR      Directory holding the installed binary (env TSUBASA_SELF_UPDATE_INSTALL_DIR; default: directory of this CLI).");
        output.WriteLine("  --binary NAME          Installed executable name (env TSUBASA_SELF_UPDATE_BINARY; default tsubasa-sharp[.exe]).");
        output.WriteLine("  --state-dir DIR        Durable state, lock and journal directory (env TSUBASA_SELF_UPDATE_STATE_DIR).");
        output.WriteLine("  --payload-entry PATH   Forward-slash executable path inside the archive (env TSUBASA_SELF_UPDATE_PAYLOAD_ENTRY; default tsubasa-sharp).");
        output.WriteLine("  --trial-duration N     Trial window before an unconfirmed update rolls back, e.g. 60s or 2m (1000ms..1h)");
        output.WriteLine("                         (env TSUBASA_SELF_UPDATE_TRIAL_DURATION; default 60s).");
        output.WriteLine("  --installed-version V  Version assumed only when no durable state exists yet (env TSUBASA_SELF_UPDATE_INSTALLED_VERSION;");
        output.WriteLine("                         default: this CLI's version).");
        output.WriteLine();
        output.WriteLine("Other options:");
        output.WriteLine("  --json                 Print one compact JSON document on stdout (schema tsubasa-sharp.self-update, v 1).");
        output.WriteLine("  --generation N         Trial generation for keep.");
        output.WriteLine("  --token TOKEN          Confirmation token for keep.");
        output.WriteLine("  --ticket FILE          JSON ticket file for keep: either the trigger output or its 'ticket' object.");
        output.WriteLine("  --health VALUE         Health verdict for evaluate: healthy, start-failed, unhealthy or unreachable.");
        output.WriteLine("  -h, --help             Show this help.");
        output.WriteLine();
        output.WriteLine("status, keep, rollback, recover and evaluate use the layout only and never load a feed URL or trust file.");
        output.WriteLine("Exit codes: 0 success; 1 failure, corrupt state or a failed rollback request; 2 usage or configuration error;");
        output.WriteLine("            3 a Keep/Evaluate request ended in a rollback (expired, unhealthy, start failure or unreachable).");
        output.WriteLine();
        output.WriteLine("Trial lifecycle: trigger verifies and stages the signed asset in <install-dir>/releases/<version>-<sha12>/,");
        output.WriteLine("preserves the current binary as <binary>.before, atomically replaces the installed binary, and records");
        output.WriteLine("previous version plus a durable trial (generation, deadline, confirmation token) in <state-dir>/state.json.");
        output.WriteLine("A healthy restarted server keeps the trial before the deadline; otherwise rollback, expiry, an unhealthy");
        output.WriteLine("evaluation or a failed start restores <binary>.before and the previous state. Confirmation tokens appear only");
        output.WriteLine("in the trigger output (or once in POST /v1/update/trigger), never in status, check, evaluate, Keep or logs.");
    }

    internal static async Task<int> RunAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken = default,
        Func<SelfUpdateHostConfig, SelfUpdateService>? serviceFactory = null,
        Func<UpdateWorkflowOptions, UpdateWorkflow>? workflowFactory = null,
        Func<string, string?>? getEnvironmentVariable = null,
        Func<DateTimeOffset>? utcNow = null)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);
        try
        {
            return await RunCoreAsync(args, stdout, stderr, cancellationToken, serviceFactory, workflowFactory, getEnvironmentVariable, utcNow).ConfigureAwait(false);
        }
        catch (CommandLineException ex)
        {
            stderr.WriteLine("tsubasa-sharp: " + ex.Message);
            stderr.WriteLine("Try 'tsubasa-sharp self-update --help'.");
            return 2;
        }
    }

    private static async Task<int> RunCoreAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken,
        Func<SelfUpdateHostConfig, SelfUpdateService>? serviceFactory,
        Func<UpdateWorkflowOptions, UpdateWorkflow>? workflowFactory,
        Func<string, string?>? getEnvironmentVariable,
        Func<DateTimeOffset>? utcNow)
    {
        if (args.Length == 0)
            throw new CommandLineException("missing self-update command: expected status, check, trigger, keep, rollback, recover or evaluate.");
        if (CommandLine.HasHelpFlag(args.AsSpan()))
        {
            WriteHelp(stdout);
            return 0;
        }

        string command = args[0].ToLowerInvariant();
        if (command is not ("status" or "check" or "trigger" or "keep" or "rollback" or "recover" or "evaluate"))
            throw new CommandLineException("unknown self-update command '" + args[0] + "': expected status, check, trigger, keep, rollback, recover or evaluate.");

        var inputs = new SelfUpdateCliInputBuilder();
        bool json = false;
        string? token = null;
        string? ticketFile = null;
        string? healthValue = null;
        long? generation = null;

        for (int index = 1; index < args.Length; index++)
        {
            string raw = args[index];
            if (!raw.StartsWith("--", StringComparison.Ordinal) || raw.Length == 2)
                throw new CommandLineException("unexpected argument for self-update " + command + ".");
            int equals = raw.IndexOf('=');
            string name = equals >= 0 ? raw[..equals] : raw;
            string? inline = equals >= 0 ? raw[(equals + 1)..] : null;
            string canonical = name[2..];
            if (canonical == "json")
            {
                if (inline is not null) throw new CommandLineException("option --json takes no value.");
                if (json) throw new CommandLineException("option --json may be specified only once.");
                json = true;
                continue;
            }
            if (SelfUpdateCliInputBuilder.IsKnownOption(canonical))
            {
                if (canonical == "allow-insecure-loopback")
                {
                    if (inline is not null) throw new CommandLineException("option --allow-insecure-loopback takes no value.");
                    inputs.Set(canonical, null, "--" + canonical);
                }
                else
                {
                    string value = inline ?? TakeValue(args, ref index, name);
                    inputs.Set(canonical, value, "--" + canonical);
                }
                continue;
            }
            switch (canonical)
            {
                case "token" when command == "keep":
                    if (token is not null) throw new CommandLineException("option --token may be specified only once.");
                    token = inline ?? TakeValue(args, ref index, name);
                    ValidateToken(token, "option --token");
                    break;
                case "ticket" when command == "keep":
                    if (ticketFile is not null) throw new CommandLineException("option --ticket may be specified only once.");
                    ticketFile = inline ?? TakeValue(args, ref index, name);
                    break;
                case "generation" when command == "keep":
                    if (generation is not null) throw new CommandLineException("option --generation may be specified only once.");
                    string generationText = inline ?? TakeValue(args, ref index, name);
                    if (!long.TryParse(generationText, NumberStyles.None, CultureInfo.InvariantCulture, out long parsedGeneration) || parsedGeneration <= 0)
                        throw new CommandLineException("option --generation must be a positive integer.");
                    generation = parsedGeneration;
                    break;
                case "health" when command == "evaluate":
                    if (healthValue is not null) throw new CommandLineException("option --health may be specified only once.");
                    healthValue = inline ?? TakeValue(args, ref index, name);
                    break;
                default:
                    throw new CommandLineException("unknown option for self-update " + command + ": " + name);
            }
        }

        if (command == "keep")
        {
            bool anyCredential = token is not null || generation is not null;
            if (ticketFile is not null && anyCredential)
                throw new CommandLineException("options --token/--generation cannot be combined with --ticket.");
            if (ticketFile is null && (token is null || generation is null))
                throw new CommandLineException("keep requires either --ticket FILE or both --generation N and --token TOKEN.");
        }

        SelfUpdateTrialHealth health = default;
        if (command == "evaluate")
        {
            if (healthValue is null)
                throw new CommandLineException("evaluate requires --health healthy|start-failed|unhealthy|unreachable.");
            health = healthValue switch
            {
                "healthy" => SelfUpdateTrialHealth.Healthy,
                "start-failed" => SelfUpdateTrialHealth.StartFailed,
                "unhealthy" => SelfUpdateTrialHealth.Unhealthy,
                "unreachable" => SelfUpdateTrialHealth.Unreachable,
                _ => throw new CommandLineException("option --health must be one of: healthy, start-failed, unhealthy, unreachable."),
            };
        }

        Func<string, string?> read = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        SelfUpdateHostConfig config = command is "check" or "trigger"
            ? SelfUpdateOptionsBuilder.Resolve(inputs.ToInputs(), read)
            : SelfUpdateOptionsBuilder.ResolveLayout(inputs.ToInputs(), read);

        switch (command)
        {
            case "status":
                return await StatusAsync(config, json, stdout, stderr, cancellationToken, serviceFactory, utcNow).ConfigureAwait(false);
            case "check":
                return await CheckAsync(config, json, stdout, stderr, cancellationToken, serviceFactory, workflowFactory, utcNow).ConfigureAwait(false);
            case "trigger":
            {
                using SelfUpdateService service = CreateService(config, serviceFactory, utcNow);
                return await ExecuteOperationAsync(SelfUpdateOperation.Trigger, operationToken => service.TriggerAsync(operationToken), json, stdout, stderr, utcNow, cancellationToken).ConfigureAwait(false);
            }
            case "keep":
            {
                long ticketGeneration;
                string ticketToken;
                if (ticketFile is not null)
                {
                    (ticketGeneration, ticketToken) = ReadTicketFile(ticketFile);
                }
                else
                {
                    ticketGeneration = generation!.Value;
                    ticketToken = token!;
                }
                using SelfUpdateService service = CreateService(config, serviceFactory, utcNow);
                return await ExecuteOperationAsync(SelfUpdateOperation.Keep, operationToken => service.KeepAsync(ticketGeneration, ticketToken, operationToken), json, stdout, stderr, utcNow, cancellationToken).ConfigureAwait(false);
            }
            case "rollback":
            {
                using SelfUpdateService service = CreateService(config, serviceFactory, utcNow);
                return await ExecuteOperationAsync(SelfUpdateOperation.Rollback, operationToken => service.RollbackAsync(operationToken), json, stdout, stderr, utcNow, cancellationToken).ConfigureAwait(false);
            }
            case "recover":
            {
                using SelfUpdateService service = CreateService(config, serviceFactory, utcNow);
                return await ExecuteOperationAsync(SelfUpdateOperation.Recover, operationToken => service.RecoverAsync(operationToken), json, stdout, stderr, utcNow, cancellationToken).ConfigureAwait(false);
            }
            case "evaluate":
            {
                SelfUpdateTrialHealth parsedHealth = health;
                using SelfUpdateService service = CreateService(config, serviceFactory, utcNow);
                return await ExecuteOperationAsync(SelfUpdateOperation.Evaluate, operationToken => service.EvaluateTrialAsync(parsedHealth, operationToken), json, stdout, stderr, utcNow, cancellationToken).ConfigureAwait(false);
            }
            default:
                throw new CommandLineException("unknown self-update command.");
        }
    }

    private static SelfUpdateService CreateService(SelfUpdateHostConfig config,
        Func<SelfUpdateHostConfig, SelfUpdateService>? serviceFactory, Func<DateTimeOffset>? utcNow)
    {
        if (serviceFactory is not null) return serviceFactory(config);
        if (config.HasFeed) return new SelfUpdateService(config.Layout, config.ToOptions(utcNow));
        return SelfUpdateService.CreateLocal(config.Layout, config.InstalledVersion, config.TrialDuration, utcNow);
    }

    private static async Task<int> StatusAsync(SelfUpdateHostConfig config, bool json, TextWriter stdout, TextWriter stderr,
        CancellationToken cancellationToken, Func<SelfUpdateHostConfig, SelfUpdateService>? serviceFactory, Func<DateTimeOffset>? utcNow)
    {
        DateTimeOffset now = Now(utcNow);
        using SelfUpdateService service = CreateService(config, serviceFactory, utcNow);
        try
        {
            SelfUpdateState state = await service.GetStateAsync(cancellationToken).ConfigureAwait(false);
            if (json) stdout.WriteLine(SelfUpdateView.StatusJson(state, now, config));
            else SelfUpdateView.WriteStatusHuman(stdout, state, now, config);
            return 0;
        }
        catch (OperationCanceledException)
        {
            return EmitError(stdout, stderr, json, "status", "cancelled", "cancelled", "the self-update status was cancelled.");
        }
        catch (InvalidDataException)
        {
            return EmitError(stdout, stderr, json, "status", "failed", "stateCorrupt", "The durable self-update state is unreadable or corrupt; refusing to guess whether a trial is pending.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return EmitError(stdout, stderr, json, "status", "failed", "unexpectedError", "the durable self-update state could not be read (" + ex.GetType().Name + ").");
        }
    }

    private static async Task<int> CheckAsync(SelfUpdateHostConfig config, bool json, TextWriter stdout, TextWriter stderr,
        CancellationToken cancellationToken, Func<SelfUpdateHostConfig, SelfUpdateService>? serviceFactory,
        Func<UpdateWorkflowOptions, UpdateWorkflow>? workflowFactory, Func<DateTimeOffset>? utcNow)
    {
        using SelfUpdateService service = CreateService(config, serviceFactory, utcNow);
        SelfUpdateState state;
        try
        {
            state = await service.GetStateAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return EmitError(stdout, stderr, json, "check", "cancelled", "cancelled", "the self-update check was cancelled.");
        }
        catch (InvalidDataException)
        {
            return EmitError(stdout, stderr, json, "check", "failed", "stateCorrupt", "The durable self-update state is unreadable or corrupt; refusing to check for updates.");
        }

        UpdateCheckResult check;
        try
        {
            var workflowOptions = new UpdateWorkflowOptions
            {
                FeedUrl = config.FeedUrl,
                Channel = config.Channel,
                AssetKind = config.AssetKind,
                CurrentVersion = state.InstalledVersion,
                Platform = config.Platform,
                RuntimeIdentifier = config.RuntimeIdentifier,
                TrustStore = config.TrustStore!,
                AllowInsecureLoopbackForTests = config.AllowInsecureLoopbackForTests,
                UpdatesRoot = config.Layout.DownloadsDirectory,
                UtcNow = utcNow,
            };
            using UpdateWorkflow workflow = workflowFactory is null ? new UpdateWorkflow(workflowOptions) : workflowFactory(workflowOptions);
            check = await workflow.CheckAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return EmitError(stdout, stderr, json, "check", "cancelled", "cancelled", "the self-update check was cancelled.");
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return EmitError(stdout, stderr, json, "check", "failed", "feedRejected", "the self-update check failed (" + ex.GetType().Name + ").");
        }

        DateTimeOffset now = Now(utcNow);
        if (json) stdout.WriteLine(SelfUpdateView.CheckJson(config, check, now));
        else SelfUpdateView.WriteCheckHuman(stdout, config, check);
        return check.Error == UpdateCheckError.None ? 0 : 1;
    }

    private static async Task<int> ExecuteOperationAsync(SelfUpdateOperation operation, Func<CancellationToken, Task<SelfUpdateResult>> run,
        bool json, TextWriter stdout, TextWriter stderr, Func<DateTimeOffset>? utcNow, CancellationToken cancellationToken)
    {
        string operationName = SelfUpdateView.Camel(operation);
        SelfUpdateResult result;
        try
        {
            result = await run(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return EmitError(stdout, stderr, json, operationName, "cancelled", "cancelled", "the self-update " + operationName + " operation was cancelled.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or InvalidOperationException or NotSupportedException or ArgumentException)
        {
            return EmitError(stdout, stderr, json, operationName, "failed", "unexpectedError", "the self-update " + operationName + " operation failed (" + ex.GetType().Name + ").");
        }
        return Emit(result, json, stdout, stderr, Now(utcNow));
    }

    private static int Emit(SelfUpdateResult result, bool json, TextWriter stdout, TextWriter stderr, DateTimeOffset now)
    {
        bool ok = ResultSucceeded(result);
        if (json)
        {
            stdout.WriteLine(SelfUpdateView.ResultJson(result, now));
        }
        else if (ok)
        {
            SelfUpdateView.WriteResultHuman(stdout, result, now);
        }
        else
        {
            string reason = result.FailureCode == SelfUpdateFailureCode.None ? SelfUpdateView.Camel(result.Status) : SelfUpdateView.Camel(result.FailureCode);
            string detail = result.Detail ?? (result.Status == SelfUpdateStatus.Cancelled ? "operation was cancelled" : "operation did not complete");
            stderr.WriteLine("tsubasa-sharp: self-update " + SelfUpdateView.Camel(result.Operation) + ": " + reason + ": " + OneLine(detail));
        }
        if (ok) return 0;
        if (result.Operation is SelfUpdateOperation.Keep or SelfUpdateOperation.Evaluate &&
            result.Status == SelfUpdateStatus.RolledBack && result.FailureCode != SelfUpdateFailureCode.None)
            return 3;
        return 1;
    }

    private static int EmitError(TextWriter stdout, TextWriter stderr, bool json, string operation, string status, string failureCode, string detail)
    {
        if (json) stdout.WriteLine(SelfUpdateView.ErrorJson(operation, status, failureCode, detail));
        else stderr.WriteLine("tsubasa-sharp: self-update " + operation + ": " + failureCode + ": " + OneLine(detail));
        return 1;
    }

    private static (long Generation, string Token) ReadTicketFile(string path)
    {
        byte[] bytes;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) throw new CommandLineException("ticket file not found: " + path);
            if (info.Length > 64 * 1024) throw new CommandLineException("ticket file is too large.");
            bytes = File.ReadAllBytes(path);
        }
        catch (CommandLineException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new CommandLineException("ticket file could not be read (" + ex.GetType().Name + ").");
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(bytes, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 16,
            });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw new CommandLineException("ticket file must contain a JSON object.");
            JsonElement ticket = root;
            if (root.TryGetProperty("ticket", out JsonElement nested))
            {
                if (nested.ValueKind != JsonValueKind.Object) throw new CommandLineException("ticket file 'ticket' field must be a JSON object.");
                ticket = nested;
            }
            long? generation = null;
            string? token = null;
            foreach (JsonProperty property in ticket.EnumerateObject())
            {
                switch (property.Name)
                {
                    case "generation":
                        if (generation is not null) throw new CommandLineException("ticket file repeats generation.");
                        if (property.Value.ValueKind != JsonValueKind.Number || !property.Value.TryGetInt64(out long parsed) || parsed <= 0)
                            throw new CommandLineException("ticket file generation must be a positive integer.");
                        generation = parsed;
                        break;
                    case "confirmationToken":
                        if (token is not null) throw new CommandLineException("ticket file repeats confirmationToken.");
                        if (property.Value.ValueKind != JsonValueKind.String) throw new CommandLineException("ticket file confirmationToken must be a string.");
                        token = property.Value.GetString() ?? string.Empty;
                        ValidateToken(token, "ticket file confirmationToken");
                        break;
                    case "startedAt":
                    case "deadline":
                        if (property.Value.ValueKind != JsonValueKind.String ||
                            !DateTimeOffset.TryParse(property.Value.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out _))
                            throw new CommandLineException("ticket file " + property.Name + " must be an ISO 8601 timestamp.");
                        break;
                    case "targetVersion":
                        if (property.Value.ValueKind != JsonValueKind.String || !UpdateSemanticVersion.TryParse(property.Value.GetString(), out _))
                            throw new CommandLineException("ticket file targetVersion must be a semantic version.");
                        break;
                    case "previousVersion":
                        if (property.Value.ValueKind == JsonValueKind.Null) break;
                        if (property.Value.ValueKind != JsonValueKind.String || !UpdateSemanticVersion.TryParse(property.Value.GetString(), out _))
                            throw new CommandLineException("ticket file previousVersion must be a semantic version or null.");
                        break;
                    default:
                        throw new CommandLineException("ticket file has an unknown field: " + property.Name);
                }
            }
            if (generation is null || token is null)
                throw new CommandLineException("ticket file must contain generation and confirmationToken (for example the JSON 'ticket' object printed by trigger).");
            return (generation.Value, token);
        }
        catch (CommandLineException) { throw; }
        catch (JsonException) { throw new CommandLineException("ticket file is not valid JSON."); }
    }

    private static void ValidateToken(string token, string label)
    {
        if (token.Length is 0 or > 256 || token.Any(character => character <= 0x20 || character >= 0x7F))
            throw new CommandLineException(label + " must be a non-empty printable ASCII string of at most 256 characters.");
    }

    private static string TakeValue(string[] args, ref int index, string option)
    {
        if (index + 1 >= args.Length) throw new CommandLineException("option " + option + " requires a value.");
        string value = args[++index];
        if (value.Length == 0) throw new CommandLineException("option " + option + " requires a non-empty value.");
        return value;
    }

    private static DateTimeOffset Now(Func<DateTimeOffset>? utcNow) => (utcNow ?? (() => DateTimeOffset.UtcNow))();

    private static string OneLine(string value) => value.Replace('\r', ' ').Replace('\n', ' ').Trim();
}
