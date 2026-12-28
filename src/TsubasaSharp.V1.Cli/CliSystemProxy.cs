using System.Net;
using System.Security;
using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.Entry.SystemProxy;
using TsubasaSharp.V1.SystemProxy.Host;

namespace TsubasaSharp.V1.Cli;

internal enum CliSystemProxyConsent
{
    Windows,
    LinuxGnome,
    MacOs,
}

internal sealed record CliSystemProxyBackendSelection(ISystemProxyBackend? Backend, CliDiagnostic? Diagnostic);

/// <summary>
/// Explicitly constructs the platform backend selected by the operator. Tests may replace this
/// seam with an in-memory backend; the shipped CLI has no environment or configuration switch.
/// </summary>
internal sealed class CliSystemProxyRuntime
{
    private readonly Func<CliSystemProxyConsent, string?, CliSystemProxyBackendSelection> _createBackend;

    internal CliSystemProxyRuntime(Func<CliSystemProxyConsent, string?, CliSystemProxyBackendSelection> createBackend)
    {
        _createBackend = createBackend ?? throw new ArgumentNullException(nameof(createBackend));
    }

    internal static CliSystemProxyRuntime Live { get; } = new(CreateLiveBackend);

    internal CliSystemProxyBackendSelection CreateBackend(CliSystemProxyConsent consent, string? service) =>
        _createBackend(consent, service);

    private static CliSystemProxyBackendSelection CreateLiveBackend(CliSystemProxyConsent consent, string? service)
    {
        switch (consent)
        {
            case CliSystemProxyConsent.Windows when OperatingSystem.IsWindows():
                return new(new WindowsProxyBackend(new WindowsRegistryRxSnapshotStore()), null);
            case CliSystemProxyConsent.LinuxGnome when OperatingSystem.IsLinux():
                return new(new LinuxGnomeProxyBackend(new SystemProxyProcessExecutor()), null);
            case CliSystemProxyConsent.MacOs when OperatingSystem.IsMacOS() && service is not null:
                return new(new MacOsProxyBackend(new SystemProxyProcessExecutor(), service), null);
            default:
                return new(null, PlatformUnsupported());
        }
    }

    private static CliDiagnostic PlatformUnsupported() => new(
        "cli.system_proxy_platform_unsupported",
        "$.systemProxy",
        "Managed system-proxy settings are not supported on this operating system for the selected consent mode. No operating-system proxy setting was changed.");
}

internal sealed record CliSystemProxySession(
    SystemProxyPlan Plan,
    SystemProxyTransactionManager Manager,
    CliSystemProxyConsent Consent);

internal sealed record CliSystemProxyPreparation(
    CliSystemProxySession? Session,
    IReadOnlyList<CliDiagnostic> Diagnostics);

internal sealed record CliSystemProxyMaintenancePreparation(
    SystemProxyTransactionManager? Manager,
    IReadOnlyList<CliDiagnostic> Diagnostics);

/// <summary>
/// Validates explicit system-proxy consent, the bounded app-data/journal location, and the
/// canonical loopback plan. It never applies or restores an OS setting and never recovers a
/// journal automatically.
/// </summary>
internal static class CliSystemProxy
{
    internal const string ConsentRequiredCode = "cli.system_proxy_consent_required";
    internal const string ConsentUnexpectedCode = "cli.system_proxy_consent_unexpected";
    internal const string AppDataInvalidCode = "cli.system_proxy_app_data_invalid";
    internal const string ServiceInvalidCode = "cli.system_proxy_service_invalid";
    internal const string PlanInvalidCode = "cli.system_proxy_plan_invalid";
    internal const string RecoveryRequiredCode = "cli.system_proxy_recovery_required";
    internal const string BackendUnavailableCode = "cli.system_proxy_backend_unavailable";

    private const int MaxAppDataPathLength = 1024;

    internal static string ConsentName(CliSystemProxyConsent consent) => consent switch
    {
        CliSystemProxyConsent.Windows => "windows",
        CliSystemProxyConsent.LinuxGnome => "linux-gnome",
        CliSystemProxyConsent.MacOs => "macos",
        _ => throw new ArgumentOutOfRangeException(nameof(consent)),
    };

    internal static bool TryParseConsent(string value, out CliSystemProxyConsent consent)
    {
        switch (value)
        {
            case "windows": consent = CliSystemProxyConsent.Windows; return true;
            case "linux-gnome": consent = CliSystemProxyConsent.LinuxGnome; return true;
            case "macos": consent = CliSystemProxyConsent.MacOs; return true;
            default: consent = default; return false;
        }
    }

    internal static bool IsValidMacOsService(string? service)
    {
        if (string.IsNullOrEmpty(service) || service.Length > 255) return false;
        if (service[0] == '-' || char.IsWhiteSpace(service[0]) || char.IsWhiteSpace(service[^1])) return false;
        return !service.Any(char.IsControl);
    }

    internal static string FormatOutcome(SystemProxyOperationResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        return "outcome=" + result.Outcome + " state=" + (result.ResultingState?.ToString() ?? "none");
    }

    internal static CliSystemProxyPreparation ValidateAndPrepare(
        CliOptions options,
        CliLoadedConfig loaded,
        CliSystemProxyRuntime runtime)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(loaded);
        ArgumentNullException.ThrowIfNull(runtime);
        var diagnostics = new List<CliDiagnostic>();
        CliSystemProxyConsent? consent = options.SystemProxyConsent;
        if (loaded.SystemProxyEnabled && consent is null)
        {
            diagnostics.Add(new CliDiagnostic(
                ConsentRequiredCode,
                "$.systemProxy.enabled",
                "systemProxy.enabled is true, but the CLI changes operating-system proxy settings only with explicit per-run consent. Add --system-proxy-consent <windows|linux-gnome|macos> and --system-proxy-app-data <directory>, or set systemProxy.enabled to false."));
            return new(null, diagnostics);
        }
        if (!loaded.SystemProxyEnabled && consent is not null)
        {
            diagnostics.Add(new CliDiagnostic(
                ConsentUnexpectedCode,
                "$.systemProxy.enabled",
                "System-proxy consent flags were supplied, but systemProxy.enabled is false. Enable it in the configuration or omit both flags; no operating-system proxy setting was changed."));
            return new(null, diagnostics);
        }
        if (consent is null)
            return new(null, []);

        if (!TryCreateManager(options, runtime, diagnostics, out SystemProxyTransactionManager? manager) || manager is null)
            return new(null, diagnostics);
        if (!TryBuildPlan(consent.Value, loaded.Plan, options.SystemProxyService, out SystemProxyPlan? plan, out string reason) || plan is null)
        {
            diagnostics.Add(new CliDiagnostic(
                PlanInvalidCode,
                "$.localProxy",
                "The validated localProxy endpoint did not produce a valid canonical loopback system-proxy plan (" + reason + "). No operating-system proxy setting was changed."));
            return new(null, diagnostics);
        }
        if (Path.Exists(manager.JournalFilePath))
        {
            diagnostics.Add(new CliDiagnostic(
                RecoveryRequiredCode,
                "$.systemProxy.journal",
                "An unfinished system-proxy journal already exists for this app-data directory. Start is refused; run the explicit system-proxy-recover command with the same consent and app-data arguments before trying again."));
            return new(null, diagnostics);
        }
        return new(new CliSystemProxySession(plan, manager, consent.Value), []);
    }

    internal static CliSystemProxyMaintenancePreparation PrepareMaintenance(
        CliOptions options,
        CliSystemProxyRuntime runtime)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(runtime);
        var diagnostics = new List<CliDiagnostic>();
        if (options.SystemProxyConsent is null || options.SystemProxyAppData is null)
        {
            diagnostics.Add(new CliDiagnostic(
                ConsentRequiredCode,
                "$",
                "--system-proxy-consent and --system-proxy-app-data are required for this command."));
            return new(null, diagnostics);
        }
        if (!TryCreateManager(options, runtime, diagnostics, out SystemProxyTransactionManager? manager))
            return new(null, diagnostics);
        return new(manager, []);
    }

    private static bool TryCreateManager(
        CliOptions options,
        CliSystemProxyRuntime runtime,
        List<CliDiagnostic> diagnostics,
        out SystemProxyTransactionManager? manager)
    {
        manager = null;
        if (options.SystemProxyConsent is not { } consent || options.SystemProxyAppData is null)
        {
            diagnostics.Add(new CliDiagnostic(
                ConsentRequiredCode, "$", "--system-proxy-consent and --system-proxy-app-data must be specified together."));
            return false;
        }
        if (consent == CliSystemProxyConsent.MacOs && !IsValidMacOsService(options.SystemProxyService))
        {
            diagnostics.Add(new CliDiagnostic(
                ServiceInvalidCode,
                "$.systemProxy.service",
                "macOS consent requires --system-proxy-service with a valid non-empty networksetup service name, without control characters, surrounding whitespace, or a leading dash."));
            return false;
        }
        if (consent != CliSystemProxyConsent.MacOs && options.SystemProxyService is not null)
        {
            diagnostics.Add(new CliDiagnostic(
                ServiceInvalidCode, "$.systemProxy.service", "--system-proxy-service is valid only with macOS consent."));
            return false;
        }
        if (!TryValidateAppDataDirectory(options.SystemProxyAppData, diagnostics, out string fullAppData))
            return false;

        CliSystemProxyBackendSelection selection = runtime.CreateBackend(consent, options.SystemProxyService);
        if (selection.Diagnostic is not null)
        {
            diagnostics.Add(selection.Diagnostic);
            return false;
        }
        if (selection.Backend is null || selection.Backend.Platform != PlatformFor(consent))
        {
            diagnostics.Add(new CliDiagnostic(
                BackendUnavailableCode,
                "$.systemProxy",
                "The selected system-proxy backend is unavailable or does not implement the chosen explicit consent mode. No operating-system proxy setting was changed."));
            return false;
        }
        manager = new SystemProxyTransactionManager(selection.Backend, fullAppData);
        return true;
    }

    private static SystemProxyPlatform PlatformFor(CliSystemProxyConsent consent) => consent switch
    {
        CliSystemProxyConsent.Windows => SystemProxyPlatform.Windows,
        CliSystemProxyConsent.LinuxGnome => SystemProxyPlatform.LinuxGnome,
        CliSystemProxyConsent.MacOs => SystemProxyPlatform.MacOs,
        _ => throw new ArgumentOutOfRangeException(nameof(consent)),
    };

    private static bool TryBuildPlan(
        CliSystemProxyConsent consent,
        ClientHostPlan hostPlan,
        string? service,
        out SystemProxyPlan? plan,
        out string reason)
    {
        plan = null;
        reason = "invalid plan";
        try
        {
            var endpoint = new SystemProxyEndpoint(hostPlan.LocalProxyEndPoint.Address, hostPlan.LocalProxyEndPoint.Port);
            SystemProxyPlan candidate = consent switch
            {
                CliSystemProxyConsent.Windows => SystemProxyPlanner.Windows(endpoint),
                CliSystemProxyConsent.LinuxGnome => SystemProxyPlanner.LinuxGnome(endpoint),
                CliSystemProxyConsent.MacOs when service is not null => SystemProxyPlanner.MacOs(endpoint, service),
                _ => throw new ArgumentException("The selected consent mode has no planner."),
            };
            SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(candidate);
            if (!validation.IsValid || candidate.Platform != PlatformFor(consent))
            {
                reason = validation.Issues.Count == 0
                    ? "platform mismatch"
                    : string.Join(",", validation.Issues.Select(static issue => issue.Code.ToString()));
                return false;
            }
            plan = candidate;
            return true;
        }
        catch (ArgumentException)
        {
            reason = "planner rejected the endpoint or service";
            return false;
        }
    }

    private static bool TryValidateAppDataDirectory(string? value, List<CliDiagnostic> diagnostics, out string fullPath)
    {
        fullPath = string.Empty;
        static CliDiagnostic Invalid(string message) => new(AppDataInvalidCode, "$.systemProxy.appData", message);
        if (string.IsNullOrWhiteSpace(value) || value.Length > MaxAppDataPathLength || value.Any(char.IsControl))
        {
            diagnostics.Add(Invalid("The system-proxy app-data directory path must be a bounded, non-empty absolute path without control characters."));
            return false;
        }
        string full;
        try
        {
            if (!Path.IsPathFullyQualified(value))
            {
                diagnostics.Add(Invalid("The system-proxy app-data directory must be an absolute path."));
                return false;
            }
            full = Path.GetFullPath(value);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            diagnostics.Add(Invalid("The system-proxy app-data directory path is not valid."));
            return false;
        }
        string trimmed = Path.TrimEndingDirectorySeparator(full);
        string? root = Path.GetPathRoot(trimmed);
        if (root is null || string.Equals(trimmed, Path.TrimEndingDirectorySeparator(root), PathComparison()))
        {
            diagnostics.Add(Invalid("The system-proxy app-data directory must not be a filesystem root."));
            return false;
        }
        if (!TryReadAttributes(full, out FileAttributes attributes, out bool exists))
        {
            diagnostics.Add(Invalid("The system-proxy app-data directory could not be inspected."));
            return false;
        }
        if (!exists || (attributes & FileAttributes.Directory) == 0)
        {
            diagnostics.Add(Invalid("The system-proxy app-data directory must already exist and be a directory."));
            return false;
        }
        if ((attributes & FileAttributes.ReparsePoint) != 0)
        {
            diagnostics.Add(Invalid("The system-proxy app-data directory must not be a reparse point or symbolic link."));
            return false;
        }

        string journalDirectory = Path.Combine(full, "system-proxy");
        if (!ValidateExistingChild(journalDirectory, expectDirectory: true, "The journal directory is not a plain directory.", diagnostics))
            return false;
        string journalPath = Path.Combine(journalDirectory, "journal.json");
        if (!ValidateExistingChild(journalPath, expectDirectory: false, "The journal path is not a plain file.", diagnostics))
            return false;
        string lockPath = Path.Combine(journalDirectory, "writer.lock");
        if (!ValidateExistingChild(lockPath, expectDirectory: false, "The writer-lock path is not a plain file.", diagnostics))
            return false;
        fullPath = full;
        return true;
    }

    private static StringComparison PathComparison() => OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    private static bool ValidateExistingChild(string path, bool expectDirectory, string message, List<CliDiagnostic> diagnostics)
    {
        if (!TryReadAttributes(path, out FileAttributes attributes, out bool exists))
        {
            diagnostics.Add(new CliDiagnostic(AppDataInvalidCode, "$.systemProxy.appData", "A system-proxy journal or lock path could not be inspected."));
            return false;
        }
        if (!exists)
            return true;
        bool isDirectory = (attributes & FileAttributes.Directory) != 0;
        if ((attributes & FileAttributes.ReparsePoint) != 0 || isDirectory != expectDirectory)
        {
            diagnostics.Add(new CliDiagnostic(AppDataInvalidCode, "$.systemProxy.appData", message));
            return false;
        }
        return true;
    }

    private static bool TryReadAttributes(string path, out FileAttributes attributes, out bool exists)
    {
        try
        {
            attributes = File.GetAttributes(path);
            exists = true;
            return true;
        }
        catch (FileNotFoundException)
        {
            attributes = default;
            exists = false;
            return true;
        }
        catch (DirectoryNotFoundException)
        {
            attributes = default;
            exists = false;
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or SecurityException)
        {
            attributes = default;
            exists = false;
            return false;
        }
    }
}
