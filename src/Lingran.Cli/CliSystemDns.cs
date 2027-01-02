using System.Security;
using System.Security.Cryptography.X509Certificates;
using Lingran.SystemDns.Host;

namespace Lingran.Cli;

/// <summary>
/// Constructs the platform backend used by the explicit CLI system DNS takeover. Tests replace
/// this seam with an in-memory backend; the shipped CLI has no environment switch.
/// </summary>
internal sealed class CliSystemDnsRuntime
{
    private readonly Func<CliOptions, SystemDnsBackendSelection> _createBackend;

    internal CliSystemDnsRuntime(Func<CliOptions, SystemDnsBackendSelection> createBackend, int sessionPort = 53)
    {
        _createBackend = createBackend ?? throw new ArgumentNullException(nameof(createBackend));
        SessionPort = sessionPort;
    }

    internal static CliSystemDnsRuntime Live { get; } = new(static options =>
        SystemDnsBackendFactory.CreateForCurrentPlatform(
            new SystemDnsProcessExecutor(), options.SystemDnsInterface, options.SystemDnsService));

    /// <summary>Port used for the loopback listeners; production uses the DNS port 53, tests may inject 0.</summary>
    internal int SessionPort { get; }

    internal SystemDnsBackendSelection CreateBackend(CliOptions options) => _createBackend(options);
}

internal sealed record CliSystemDnsPreparation(
    SystemDnsSession? Session,
    SystemDnsTransactionManager? Manager,
    string? TargetDescription,
    IReadOnlyList<CliDiagnostic> Diagnostics);

/// <summary>
/// Validates the explicit system DNS takeover flags, custom-DNS policy, target options, and
/// state directory. It never reads or writes live operating-system DNS settings.
/// </summary>
internal static class CliSystemDns
{
    internal const string StateDirectoryRequiredCode = "cli.system_dns_state_dir_required";
    internal const string StateDirectoryInvalidCode = "cli.system_dns_state_dir_invalid";
    internal const string BackendUnavailableCode = "cli.system_dns_backend_unavailable";
    internal const string RecoveryRequiredCode = "cli.system_dns_recovery_required";
    internal const string ConflictCode = "cli.system_dns_conflict";

    private const int MaxStateDirectoryPathLength = 1024;

    internal static string FormatOutcome(SystemDnsOperationResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        return "outcome=" + result.Outcome;
    }

    internal static CliSystemDnsPreparation ValidateAndPrepare(
        CliOptions options,
        CliLoadedConfig loaded,
        CliSystemDnsRuntime runtime,
        IReadOnlyList<X509Certificate2>? trustRoots,
        bool createSession)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(loaded);
        ArgumentNullException.ThrowIfNull(runtime);
        if (!options.SystemDns)
            return new CliSystemDnsPreparation(null, null, null, []);

        var diagnostics = new List<CliDiagnostic>();
        if (string.IsNullOrEmpty(options.SystemDnsStateDirectory))
        {
            diagnostics.Add(new CliDiagnostic(StateDirectoryRequiredCode, "$.systemDns.stateDirectory",
                "--system-dns requires --system-dns-state-dir <directory> for the single-writer lock and recovery journal; no operating-system DNS setting was changed."));
            return new CliSystemDnsPreparation(null, null, null, diagnostics);
        }
        if (!TryValidateStateDirectory(options.SystemDnsStateDirectory, diagnostics, out string fullStateDirectory))
            return new CliSystemDnsPreparation(null, null, null, diagnostics);

        IReadOnlyList<SystemDnsPolicyIssue> issues = SystemDnsPolicy.Validate(loaded.Dns, trustRoots is { Count: > 0 });
        if (issues.Count != 0)
        {
            foreach (SystemDnsPolicyIssue issue in issues)
                diagnostics.Add(new CliDiagnostic(issue.Code, issue.Path, issue.Message));
            return new CliSystemDnsPreparation(null, null, null, diagnostics);
        }

        SystemDnsBackendSelection selection = runtime.CreateBackend(options);
        if (selection.Backend is null)
        {
            diagnostics.Add(new CliDiagnostic(BackendUnavailableCode, "$.systemDns",
                (selection.Error ?? "The system DNS backend is unavailable.") + " No operating-system DNS setting was changed."));
            return new CliSystemDnsPreparation(null, null, null, diagnostics);
        }
        SystemDnsTransactionManager? manager = TryCreateManager(selection.Backend, fullStateDirectory, diagnostics);
        if (manager is null)
            return new CliSystemDnsPreparation(null, null, null, diagnostics);
        if (Path.Exists(manager.JournalFilePath))
        {
            diagnostics.Add(new CliDiagnostic(RecoveryRequiredCode, "$.systemDns.journal",
                "An unfinished system DNS journal already exists for this state directory. Start is refused; run system-dns-recover with the same --system-dns-state-dir and target options before trying again."));
            return new CliSystemDnsPreparation(null, manager, selection.Backend.TargetDescription, diagnostics);
        }
        SystemDnsSession? session = createSession ? new SystemDnsSession(loaded.Dns, manager, trustRoots, port: runtime.SessionPort) : null;
        return new CliSystemDnsPreparation(session, manager, selection.Backend.TargetDescription, []);
    }

    internal static (SystemDnsTransactionManager? Manager, IReadOnlyList<CliDiagnostic> Diagnostics) PrepareMaintenance(
        CliOptions options,
        CliSystemDnsRuntime runtime)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(runtime);
        var diagnostics = new List<CliDiagnostic>();
        if (string.IsNullOrEmpty(options.SystemDnsStateDirectory))
        {
            diagnostics.Add(new CliDiagnostic(StateDirectoryRequiredCode, "$.systemDns.stateDirectory",
                "--system-dns-state-dir <directory> is required for system-dns-restore and system-dns-recover."));
            return (null, diagnostics);
        }
        if (!TryValidateStateDirectory(options.SystemDnsStateDirectory, diagnostics, out string fullStateDirectory))
            return (null, diagnostics);
        SystemDnsBackendSelection selection = runtime.CreateBackend(options);
        if (selection.Backend is null)
        {
            diagnostics.Add(new CliDiagnostic(BackendUnavailableCode, "$.systemDns",
                (selection.Error ?? "The system DNS backend is unavailable.") + " No operating-system DNS setting was changed."));
            return (null, diagnostics);
        }
        SystemDnsTransactionManager? manager = TryCreateManager(selection.Backend, fullStateDirectory, diagnostics);
        return (manager, diagnostics);
    }

    private static SystemDnsTransactionManager? TryCreateManager(
        ISystemDnsBackend backend, string stateDirectory, List<CliDiagnostic> diagnostics)
    {
        try
        {
            return new SystemDnsTransactionManager(backend, stateDirectory);
        }
        catch (ArgumentException)
        {
            diagnostics.Add(new CliDiagnostic(StateDirectoryInvalidCode, "$.systemDns.stateDirectory",
                "The system DNS state directory is not valid."));
            return null;
        }
    }

    private static bool TryValidateStateDirectory(string value, List<CliDiagnostic> diagnostics, out string fullPath)
    {
        fullPath = string.Empty;
        static CliDiagnostic Invalid(string message) =>
            new(StateDirectoryInvalidCode, "$.systemDns.stateDirectory", message);
        if (string.IsNullOrWhiteSpace(value) || value.Length > MaxStateDirectoryPathLength || value.Any(char.IsControl))
        {
            diagnostics.Add(Invalid("The system DNS state directory path must be a bounded, non-empty absolute path without control characters."));
            return false;
        }
        string full;
        try
        {
            if (!Path.IsPathFullyQualified(value))
            {
                diagnostics.Add(Invalid("The system DNS state directory must be an absolute path."));
                return false;
            }
            full = Path.GetFullPath(value);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            diagnostics.Add(Invalid("The system DNS state directory path is not valid."));
            return false;
        }
        string trimmed = Path.TrimEndingDirectorySeparator(full);
        string? root = Path.GetPathRoot(trimmed);
        if (root is null || string.Equals(trimmed, Path.TrimEndingDirectorySeparator(root), PathComparison()))
        {
            diagnostics.Add(Invalid("The system DNS state directory must not be a filesystem root."));
            return false;
        }
        if (!TryReadAttributes(full, out FileAttributes attributes, out bool exists))
        {
            diagnostics.Add(Invalid("The system DNS state directory could not be inspected."));
            return false;
        }
        if (!exists || (attributes & FileAttributes.Directory) == 0)
        {
            diagnostics.Add(Invalid("The system DNS state directory must already exist and be a directory."));
            return false;
        }
        if ((attributes & FileAttributes.ReparsePoint) != 0)
        {
            diagnostics.Add(Invalid("The system DNS state directory must not be a reparse point or symbolic link."));
            return false;
        }
        if (!ValidateExistingChild(Path.Combine(full, "journal.json"), expectDirectory: false,
                "The system DNS journal path is not a plain file.", diagnostics))
            return false;
        if (!ValidateExistingChild(Path.Combine(full, "writer.lock"), expectDirectory: false,
                "The system DNS writer-lock path is not a plain file.", diagnostics))
            return false;
        fullPath = full;
        return true;
    }

    private static StringComparison PathComparison() =>
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    private static bool ValidateExistingChild(string path, bool expectDirectory, string message, List<CliDiagnostic> diagnostics)
    {
        if (!TryReadAttributes(path, out FileAttributes attributes, out bool exists))
        {
            diagnostics.Add(new CliDiagnostic(StateDirectoryInvalidCode, "$.systemDns.stateDirectory",
                "A system DNS journal or lock path could not be inspected."));
            return false;
        }
        if (!exists)
            return true;
        bool isDirectory = (attributes & FileAttributes.Directory) != 0;
        if ((attributes & FileAttributes.ReparsePoint) != 0 || isDirectory != expectDirectory)
        {
            diagnostics.Add(new CliDiagnostic(StateDirectoryInvalidCode, "$.systemDns.stateDirectory", message));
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
