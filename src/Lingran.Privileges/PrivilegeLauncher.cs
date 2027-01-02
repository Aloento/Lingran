using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Text;

namespace Lingran.Privileges;

/// <summary>The executable and arguments for the current process, suitable for an elevated relaunch.</summary>
public sealed record PrivilegeInvocation(string FileName, IReadOnlyList<string> Arguments);

/// <summary>How a relaunch should be performed. Manual means the caller only prints the command.</summary>
public enum PrivilegeLaunchKind
{
    RunAs,
    Sudo,
    Manual,
}

/// <summary>A process-starting plan that can be inspected and tested without launching anything.</summary>
public sealed record PrivilegeLaunchPlan(
    PrivilegeLaunchKind Kind,
    string FileName,
    IReadOnlyList<string> Arguments,
    bool UseShellExecute,
    string? Verb = null,
    string? ManualCommand = null);

/// <summary>Outcome of starting an elevated process. Cancelled is specifically a declined UAC prompt.</summary>
public enum PrivilegeLaunchStatus
{
    Started,
    Cancelled,
    Failed,
    ManualRequired,
}

/// <summary>The started process (when any) and a sanitized failure detail.</summary>
public sealed record PrivilegeLaunchResult(PrivilegeLaunchStatus Status, Process? Process, string? ErrorMessage, int? ExitCode = null)
{
    public bool Started => Status == PrivilegeLaunchStatus.Started;
}

/// <summary>Builds and starts UAC or sudo relaunches. It never handles passwords and never invokes a shell on Unix.</summary>
public static class PrivilegeLauncher
{
    private const int ErrorCancelled = 1223;

    /// <summary>Builds the invocation for an apphost or a framework-dependent <c>dotnet app.dll</c> process.</summary>
    public static PrivilegeInvocation BuildSelfInvocation(IReadOnlyList<string> arguments)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        string processPath = Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule?.FileName
            ?? throw new InvalidOperationException("The current executable path is unavailable for elevation.");
        string? entryAssembly = Assembly.GetEntryAssembly()?.Location;
        return BuildInvocation(processPath, entryAssembly, arguments);
    }

    /// <summary>Pure invocation builder used by tests and <see cref="BuildSelfInvocation"/>.</summary>
    public static PrivilegeInvocation BuildInvocation(string processPath, string? entryAssemblyLocation, IReadOnlyList<string> arguments)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(processPath);
        ArgumentNullException.ThrowIfNull(arguments);
        string name = Path.GetFileNameWithoutExtension(processPath);
        if (string.Equals(name, "dotnet", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(entryAssemblyLocation)
            && entryAssemblyLocation.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
        {
            var withAssembly = new List<string>(arguments.Count + 1) { entryAssemblyLocation };
            withAssembly.AddRange(arguments);
            return new PrivilegeInvocation(processPath, withAssembly);
        }
        return new PrivilegeInvocation(processPath, arguments.ToArray());
    }

    /// <summary>Builds the UAC, sudo or manual plan for one invocation without starting a process.</summary>
    public static PrivilegeLaunchPlan BuildPlan(
        PrivilegeInvocation invocation,
        bool interactive,
        IEnumerable<string>? preserveEnvironmentNames = null,
        bool? isWindows = null,
        bool? elevationDisabled = null,
        bool? elevationAttempted = null)
    {
        ArgumentNullException.ThrowIfNull(invocation);
        bool windows = isWindows ?? OperatingSystem.IsWindows();
        bool disabled = elevationDisabled ?? PrivilegeEnvironment.IsElevationDisabled;
        bool attempted = elevationAttempted ?? PrivilegeEnvironment.IsElevationAttempt;
        if (disabled || attempted || !interactive)
        {
            string manual = windows
                ? FormatWindowsInvocation(invocation)
                : FormatSudoInvocation(invocation, preserveEnvironmentNames ?? Enumerable.Empty<string>());
            return new PrivilegeLaunchPlan(PrivilegeLaunchKind.Manual, invocation.FileName, invocation.Arguments, false, null, manual);
        }
        if (windows)
        {
            return new PrivilegeLaunchPlan(PrivilegeLaunchKind.RunAs, invocation.FileName, invocation.Arguments.ToArray(), true, "runas");
        }
        List<string> preserved = CollectPreservedEnvironmentNames(preserveEnvironmentNames ?? Enumerable.Empty<string>());
        var arguments = new List<string>(invocation.Arguments.Count + 4);
        arguments.Add("--preserve-env=" + string.Join(',', preserved));
        arguments.Add("--");
        arguments.Add(invocation.FileName);
        arguments.AddRange(invocation.Arguments);
        return new PrivilegeLaunchPlan(PrivilegeLaunchKind.Sudo, "sudo", arguments, false, null);
    }

    /// <summary>Starts the planned elevated process. The caller owns the returned process and should wait for it.</summary>
    public static PrivilegeLaunchResult Start(
        PrivilegeLaunchPlan plan,
        bool waitForExit = false,
        IDictionary<string, string?>? additionalEnvironment = null)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (plan.Kind == PrivilegeLaunchKind.Manual)
        {
            return new PrivilegeLaunchResult(PrivilegeLaunchStatus.ManualRequired, null, null);
        }
        var startInfo = new ProcessStartInfo
        {
            FileName = plan.FileName,
            UseShellExecute = plan.UseShellExecute,
            WorkingDirectory = Environment.CurrentDirectory,
        };
        foreach (string argument in plan.Arguments)
            startInfo.ArgumentList.Add(argument);
        if (plan.Kind == PrivilegeLaunchKind.RunAs)
        {
            startInfo.Verb = plan.Verb ?? "runas";
            startInfo.WindowStyle = ProcessWindowStyle.Normal;
        }
        else
        {
            startInfo.Environment[PrivilegeEnvironment.AttemptEnvironmentVariable] = "1";
            if (additionalEnvironment is not null)
            {
                foreach (KeyValuePair<string, string?> pair in additionalEnvironment)
                {
                    if (pair.Value is null)
                        startInfo.Environment.Remove(pair.Key);
                    else
                        startInfo.Environment[pair.Key] = pair.Value;
                }
            }
        }
        try
        {
            Process? process = Process.Start(startInfo);
            if (process is null)
                return new PrivilegeLaunchResult(PrivilegeLaunchStatus.Failed, null, "The elevated process could not be started.");
            if (waitForExit)
            {
                process.WaitForExit();
                int exitCode = process.ExitCode;
                process.Dispose();
                return new PrivilegeLaunchResult(PrivilegeLaunchStatus.Started, null, null, exitCode);
            }
            return new PrivilegeLaunchResult(PrivilegeLaunchStatus.Started, process, null);
        }
        catch (Win32Exception exception)
        {
            PrivilegeLaunchStatus status = exception.NativeErrorCode == ErrorCancelled
                ? PrivilegeLaunchStatus.Cancelled
                : PrivilegeLaunchStatus.Failed;
            string detail = exception.NativeErrorCode == ErrorCancelled
                ? "The administrator request was cancelled."
                : "The elevated process could not be started (Win32 error " + exception.NativeErrorCode.ToString(System.Globalization.CultureInfo.InvariantCulture) + ": " + exception.Message + ").";
            return new PrivilegeLaunchResult(status, null, detail);
        }
        catch (InvalidOperationException exception)
        {
            return new PrivilegeLaunchResult(PrivilegeLaunchStatus.Failed, null, "The elevated process could not be started: " + exception.Message);
        }
    }

    /// <summary>Formats a copy-pasteable shell command; Unix uses single-quote escaping, Windows uses CommandLineToArgvW quoting.</summary>
    public static string FormatManualCommand(PrivilegeInvocation invocation, bool isWindows, IEnumerable<string>? preserveEnvironmentNames = null)
    {
        ArgumentNullException.ThrowIfNull(invocation);
        return isWindows
            ? FormatWindowsInvocation(invocation)
            : FormatSudoInvocation(invocation, preserveEnvironmentNames ?? Enumerable.Empty<string>());
    }

    /// <summary>Formats a copy-pasteable Unix sudo command with an explicit environment-preservation list.</summary>
    public static string FormatSudoInvocation(PrivilegeInvocation invocation, IEnumerable<string> preserveEnvironmentNames)
    {
        ArgumentNullException.ThrowIfNull(invocation);
        ArgumentNullException.ThrowIfNull(preserveEnvironmentNames);
        var builder = new StringBuilder("sudo");
        List<string> preserved = CollectPreservedEnvironmentNames(preserveEnvironmentNames);
        builder.Append(" --preserve-env=").Append(string.Join(',', preserved));
        builder.Append(" -- ").Append(QuoteUnixShellArgument(invocation.FileName));
        foreach (string argument in invocation.Arguments)
            builder.Append(' ').Append(QuoteUnixShellArgument(argument));
        return builder.ToString();
    }

    /// <summary>Formats a copy-pasteable Windows command line with standard argument quoting.</summary>
    public static string FormatWindowsInvocation(PrivilegeInvocation invocation)
    {
        ArgumentNullException.ThrowIfNull(invocation);
        var builder = new StringBuilder(QuoteWindowsCommandLineArgument(invocation.FileName));
        foreach (string argument in invocation.Arguments)
            builder.Append(' ').Append(QuoteWindowsCommandLineArgument(argument));
        return builder.ToString();
    }

    /// <summary>Quotes one argument for a POSIX shell display command.</summary>
    public static string QuoteUnixShellArgument(string argument)
    {
        ArgumentNullException.ThrowIfNull(argument);
        if (argument.Length == 0)
            return "''";
        bool safe = true;
        foreach (char character in argument)
        {
            if (!(char.IsAsciiLetterOrDigit(character) || character is '_' or '@' or '%' or '+' or '=' or ':' or ',' or '.' or '/' or '-'))
            {
                safe = false;
                break;
            }
        }
        if (safe)
            return argument;
        return "'" + argument.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
    }

    /// <summary>Quotes one argument according to the Windows CommandLineToArgvW rules.</summary>
    public static string QuoteWindowsCommandLineArgument(string argument)
    {
        ArgumentNullException.ThrowIfNull(argument);
        if (argument.Length != 0 && argument.IndexOfAny([' ', '\t', '\n', '\v', '"']) < 0)
            return argument;
        var builder = new StringBuilder();
        builder.Append('"');
        int backslashes = 0;
        foreach (char character in argument)
        {
            if (character == '\\')
            {
                backslashes++;
                continue;
            }
            if (character == '"')
            {
                builder.Append('\\', backslashes * 2 + 1);
                builder.Append('"');
                backslashes = 0;
                continue;
            }
            builder.Append('\\', backslashes);
            backslashes = 0;
            builder.Append(character);
        }
        builder.Append('\\', backslashes * 2);
        builder.Append('"');
        return builder.ToString();
    }

    private static List<string> CollectPreservedEnvironmentNames(IEnumerable<string> explicitNames)
    {
        var names = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        void Add(string? name)
        {
            if (string.IsNullOrWhiteSpace(name) || name.Contains('=', StringComparison.Ordinal) || name.Contains(',', StringComparison.Ordinal))
                return;
            if (seen.Add(name))
                names.Add(name);
        }
        Add(PrivilegeEnvironment.AttemptEnvironmentVariable);
        Add(PrivilegeEnvironment.DisableEnvironmentVariable);
        foreach (string name in explicitNames)
            Add(name);
        foreach (string name in Environment.GetEnvironmentVariables().Keys)
        {
            if (name.StartsWith("LINGRAN_", StringComparison.Ordinal))
                Add(name);
        }
        names.Sort(StringComparer.Ordinal);
        return names;
    }
}
