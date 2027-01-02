using System.Security.Cryptography.X509Certificates;
using Lingran.Config;
using Lingran.SystemDns.Host;

namespace Lingran.Desktop.Runtime;

internal sealed record DesktopSystemDnsPlan(
    SystemDnsSession Session, SystemDnsTransactionManager Manager, string TargetDescription, string StateDirectory);

internal sealed record DesktopSystemDnsPreparation(
    DesktopSystemDnsPlan? Plan, string? WarningCode, string? WarningMessage);

internal sealed record DesktopSystemDnsStart(
    bool Active, DesktopRuntimeSystemDns Status, DesktopRuntimeDiagnostic? Warning);

/// <summary>
/// Desktop-side validation and preparation of the explicit system DNS takeover. It is off by default.
/// Every problem is reported as a non-fatal warning so a connection can continue without changing
/// system DNS. Live DNS settings are changed only when a prepared session is started after the
/// proxy connection is verified, and are restored when the composition is disposed.
/// </summary>
internal static class DesktopSystemDns
{
    internal const string UnavailableCode = "desktop_runtime.system_dns_unavailable";
    internal const string RecoveryRequiredCode = "desktop_runtime.system_dns_recovery_required";
    private const int MaxPathLength = 1024;

    internal static IReadOnlyList<DesktopRuntimeDiagnostic> ValidateForLoad(DnsConfig dns, DesktopRuntimeLoadOptions options)
    {
        ArgumentNullException.ThrowIfNull(dns);
        ArgumentNullException.ThrowIfNull(options);
        if (!options.EnableSystemDns)
            return [];
        DesktopSystemDnsPreparation preparation = PrepareCore(dns, options, trustRoots: null, allowCreateStateDirectory: false, createSession: false);
        if (preparation.WarningCode is null || preparation.WarningMessage is null)
            return [];
        return [new DesktopRuntimeDiagnostic(preparation.WarningCode, "$.systemDns", preparation.WarningMessage,
            DesktopRuntimeDiagnosticSeverity.Warning)];
    }

    internal static DesktopSystemDnsPreparation Prepare(DnsConfig dns, DesktopRuntimeLoadOptions options,
        IReadOnlyList<X509Certificate2>? trustRoots)
    {
        ArgumentNullException.ThrowIfNull(dns);
        ArgumentNullException.ThrowIfNull(options);
        if (!options.EnableSystemDns)
            return new DesktopSystemDnsPreparation(null, null, null);
        return PrepareCore(dns, options, trustRoots, allowCreateStateDirectory: true, createSession: true);
    }

    private static DesktopSystemDnsPreparation PrepareCore(DnsConfig dns, DesktopRuntimeLoadOptions options,
        IReadOnlyList<X509Certificate2>? trustRoots, bool allowCreateStateDirectory, bool createSession)
    {
        IReadOnlyList<SystemDnsPolicyIssue> issues = SystemDnsPolicy.Validate(dns, options.DnsTrustRootPath is not null);
        if (issues.Count != 0)
        {
            SystemDnsPolicyIssue first = issues[0];
            return Warning(UnavailableCode,
                "System DNS takeover is enabled but cannot start: " + first.Message + " (" + first.Code + "). No system DNS setting will be changed.");
        }
        if (!TryResolveStateDirectory(options, out string fullStateDirectory, out string? directoryError))
            return Warning(UnavailableCode, "System DNS takeover is enabled but its state directory is invalid: " + directoryError + " No system DNS setting will be changed.");

        bool directoryExists = Directory.Exists(fullStateDirectory);
        if (!directoryExists && File.Exists(fullStateDirectory))
            return Warning(UnavailableCode, "System DNS takeover is enabled but its state directory path is a file. No system DNS setting will be changed.");
        if (directoryExists)
        {
            if (!ValidateExistingStateDirectory(fullStateDirectory, out string? stateError))
                return Warning(UnavailableCode, "System DNS takeover is enabled but its state directory is not usable: " + stateError + " No system DNS setting will be changed.");
        }
        else if (allowCreateStateDirectory)
        {
            try
            {
                Directory.CreateDirectory(fullStateDirectory);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException)
            {
                return Warning(UnavailableCode, "System DNS takeover is enabled but its state directory could not be created. No system DNS setting was changed.");
            }
            if (!ValidateExistingStateDirectory(fullStateDirectory, out string? createdError))
                return Warning(UnavailableCode, "System DNS takeover is enabled but its state directory is not usable: " + createdError + " No system DNS setting was changed.");
        }

        SystemDnsBackendSelection selection = SystemDnsBackendFactory.CreateForCurrentPlatform(
            new SystemDnsProcessExecutor(), options.SystemDnsInterface, options.SystemDnsService);
        if (selection.Backend is null)
            return Warning(UnavailableCode,
                "System DNS takeover is enabled but is unavailable on this platform or for these target options: " + (selection.Error ?? "The backend is unavailable.") + " No system DNS setting will be changed.");

        SystemDnsTransactionManager manager;
        try
        {
            manager = new SystemDnsTransactionManager(selection.Backend, fullStateDirectory);
        }
        catch (ArgumentException)
        {
            return Warning(UnavailableCode, "System DNS takeover is enabled but its manager could not be initialized. No system DNS setting was changed.");
        }
        if (Path.Exists(manager.JournalFilePath))
        {
            return Warning(RecoveryRequiredCode,
                "An unfinished system DNS journal already exists in the state directory. System DNS takeover will not start and the journal will not be overwritten; the connection continues without changing system DNS. Use system-dns-recover with the same target options before trying again.");
        }
        if (!createSession)
            return new DesktopSystemDnsPreparation(new DesktopSystemDnsPlan(null!, manager, selection.Backend.TargetDescription, fullStateDirectory), null, null);
        var session = new SystemDnsSession(dns, manager, trustRoots);
        return new DesktopSystemDnsPreparation(new DesktopSystemDnsPlan(session, manager, selection.Backend.TargetDescription, fullStateDirectory), null, null);
    }

    private static DesktopSystemDnsPreparation Warning(string code, string message) =>
        new(null, code, message);

    private static bool TryResolveStateDirectory(DesktopRuntimeLoadOptions options, out string fullPath, out string? error)
    {
        fullPath = string.Empty;
        error = null;
        string? configured = options.SystemDnsStateDirectory;
        string candidate;
        if (configured is null)
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(local))
            {
                error = "the default application-data directory is unavailable.";
                return false;
            }
            candidate = Path.Combine(local, "Lingran");
        }
        else
        {
            if (string.IsNullOrWhiteSpace(configured) || configured.Length > MaxPathLength || configured.Any(char.IsControl))
            {
                error = "the path must be a non-empty absolute path without control characters.";
                return false;
            }
            candidate = configured;
        }
        try
        {
            if (!Path.IsPathFullyQualified(candidate))
            {
                error = "the path must be absolute.";
                return false;
            }
            fullPath = Path.GetFullPath(candidate);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            error = "the path is not valid.";
            return false;
        }
        string trimmed = Path.TrimEndingDirectorySeparator(fullPath);
        string? root = Path.GetPathRoot(trimmed);
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (root is null || string.Equals(trimmed, Path.TrimEndingDirectorySeparator(root), comparison))
        {
            error = "the path must not be a filesystem root.";
            return false;
        }
        if (fullPath.Length > MaxPathLength)
        {
            error = "the path is too long.";
            return false;
        }
        return true;
    }

    private static bool ValidateExistingStateDirectory(string fullPath, out string? error)
    {
        error = null;
        if (!TryReadAttributes(fullPath, out FileAttributes attributes, out bool exists) || !exists)
        {
            error = "the directory could not be inspected.";
            return false;
        }
        if ((attributes & FileAttributes.Directory) == 0)
        {
            error = "the path is not a directory.";
            return false;
        }
        if ((attributes & FileAttributes.ReparsePoint) != 0)
        {
            error = "the directory must not be a reparse point or symbolic link.";
            return false;
        }
        if (!ValidateChild(Path.Combine(fullPath, "journal.json"), "the journal path is not a plain file.", out error))
            return false;
        if (!ValidateChild(Path.Combine(fullPath, "writer.lock"), "the writer-lock path is not a plain file.", out error))
            return false;
        return true;
    }

    private static bool ValidateChild(string path, string message, out string? error)
    {
        error = null;
        if (!TryReadAttributes(path, out FileAttributes attributes, out bool exists))
        {
            error = "a journal or lock path could not be inspected.";
            return false;
        }
        if (!exists)
            return true;
        if ((attributes & FileAttributes.Directory) != 0 || (attributes & FileAttributes.ReparsePoint) != 0)
        {
            error = message;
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
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            attributes = default;
            exists = false;
            return false;
        }
    }
}
