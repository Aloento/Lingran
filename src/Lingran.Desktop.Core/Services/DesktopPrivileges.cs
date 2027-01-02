using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Lingran.Desktop.Runtime;
using Lingran.Privileges;

namespace Lingran.Desktop.Core.Services;

/// <summary>Outcome of asking the OS to launch an elevated Lingran Desktop instance.</summary>
public sealed record DesktopPrivilegeRelaunchResult(bool Started, bool Cancelled, string? Error);

/// <summary>Platform elevation port used by the runtime session when Connect needs privileges.</summary>
public interface IDesktopPrivilegeService
{
    /// <summary>True when this platform can request elevation automatically (Windows UAC).</summary>
    bool CanAutoElevate { get; }

    /// <summary>A copy-pasteable command or executable display for manual elevated startup.</summary>
    string ManualLaunchCommand { get; }

    /// <summary>Starts an elevated instance that will load and connect the handed-off configuration.</summary>
    Task<DesktopPrivilegeRelaunchResult> RelaunchElevatedAsync(
        string configurationJson, DesktopRuntimeLoadOptions? options, CancellationToken cancellationToken = default);
}

/// <summary>Test and non-interactive default: never elevates and offers no manual command.</summary>
public sealed class NoDesktopPrivilegeService : IDesktopPrivilegeService
{
    public static NoDesktopPrivilegeService Instance { get; } = new();
    public bool CanAutoElevate => false;
    public string ManualLaunchCommand => string.Empty;
    public Task<DesktopPrivilegeRelaunchResult> RelaunchElevatedAsync(
        string configurationJson, DesktopRuntimeLoadOptions? options, CancellationToken cancellationToken = default) =>
        Task.FromResult(new DesktopPrivilegeRelaunchResult(false, false, "Automatic elevation is not available."));
}

/// <summary>The validated configuration and non-secret load options passed to an elevated Windows instance.</summary>
public sealed record DesktopElevationHandoff(string ConfigurationJson, DesktopRuntimeLoadOptions Options)
{
    public const string CommandLineSwitch = "--elevation-handoff";
    private const int CurrentVersion = 1;
    private const int MaxHandoffBytes = 4 * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = false,
    };

    /// <summary>Returns the per-user handoff directory under LocalApplicationData.</summary>
    public static string DefaultDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Lingran", "elevation");

    /// <summary>Writes a one-time handoff file and returns its absolute path.</summary>
    public static string Write(string configurationJson, DesktopRuntimeLoadOptions? options = null, string? directory = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(configurationJson);
        string root = ResolveDirectory(directory);
        Directory.CreateDirectory(root);
        string path = Path.Combine(root, "handoff-" + Guid.NewGuid().ToString("N") + ".json");
        var document = new StoredHandoff
        {
            Version = CurrentVersion,
            ConfigurationJson = configurationJson,
            Options = StoredOptions.From(options ?? new DesktopRuntimeLoadOptions()),
        };
        string json = JsonSerializer.Serialize(document, JsonOptions);
        if (Encoding.UTF8.GetByteCount(json) > MaxHandoffBytes)
            throw new ArgumentException("The configuration is too large for an elevation handoff.", nameof(configurationJson));
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096,
            FileOptions.WriteThrough | FileOptions.Asynchronous);
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        stream.Write(bytes);
        stream.Flush(flushToDisk: true);
        return path;
    }

    /// <summary>
    /// Reads and deletes the handoff named by the dedicated startup switch. Only files directly under the
    /// per-user elevation directory with the expected name are accepted; unknown arguments or paths are ignored.
    /// </summary>
    public static DesktopElevationHandoff? Take(string[] arguments, string? directory = null)
    {
        if (arguments is null)
            return null;
        int index = Array.IndexOf(arguments, CommandLineSwitch);
        if (index < 0 || index != arguments.Length - 2)
            return null;
        string candidate = arguments[index + 1];
        string fullPath;
        string root;
        try
        {
            root = ResolveDirectory(directory);
            fullPath = Path.GetFullPath(candidate);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            return null;
        }
        string prefix = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!fullPath.StartsWith(prefix, comparison))
            return null;
        string name = Path.GetFileName(fullPath);
        if (!name.StartsWith("handoff-", StringComparison.Ordinal) || !name.EndsWith(".json", StringComparison.Ordinal))
            return null;
        if (!File.Exists(fullPath))
            return null;
        try
        {
            FileAttributes attributes = File.GetAttributes(fullPath);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                return null;
            if (new FileInfo(fullPath).Length > MaxHandoffBytes)
                return null;
            byte[] bytes = File.ReadAllBytes(fullPath);
            StoredHandoff? document = JsonSerializer.Deserialize<StoredHandoff>(bytes, JsonOptions);
            if (document is null || document.Version != CurrentVersion
                || string.IsNullOrEmpty(document.ConfigurationJson) || document.Options is null)
                return null;
            return new DesktopElevationHandoff(document.ConfigurationJson, document.Options.ToOptions());
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException
            or NotSupportedException or ArgumentException or System.Security.SecurityException)
        {
            return null;
        }
        finally
        {
            TryDelete(fullPath);
        }
    }

    private static string ResolveDirectory(string? directory) =>
        Path.GetFullPath(string.IsNullOrWhiteSpace(directory) ? DefaultDirectory : directory);

    private static void TryDelete(string path)
    {
        try { File.Delete(path); }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private sealed class StoredHandoff
    {
        public int Version { get; set; }
        public string ConfigurationJson { get; set; } = string.Empty;
        public StoredOptions Options { get; set; } = new();
    }

    private sealed class StoredOptions
    {
        public string? TrustRootPath { get; set; }
        public string? DnsTrustRootPath { get; set; }
        public string? SecretFileRoot { get; set; }
        public string? RuleSetStorePath { get; set; }
        public bool EnableSystemDns { get; set; }
        public string? SystemDnsStateDirectory { get; set; }
        public string? SystemDnsInterface { get; set; }
        public string? SystemDnsService { get; set; }
        public string? TunInterface { get; set; }
        public string? TunStateDirectory { get; set; }

        public static StoredOptions From(DesktopRuntimeLoadOptions options) => new()
        {
            TrustRootPath = options.TrustRootPath,
            DnsTrustRootPath = options.DnsTrustRootPath,
            SecretFileRoot = options.SecretFileRoot,
            RuleSetStorePath = options.RuleSetStorePath,
            EnableSystemDns = options.EnableSystemDns,
            SystemDnsStateDirectory = options.SystemDnsStateDirectory,
            SystemDnsInterface = options.SystemDnsInterface,
            SystemDnsService = options.SystemDnsService,
            TunInterface = options.TunInterface,
            TunStateDirectory = options.TunStateDirectory,
        };

        public DesktopRuntimeLoadOptions ToOptions() => new()
        {
            TrustRootPath = TrustRootPath,
            DnsTrustRootPath = DnsTrustRootPath,
            SecretFileRoot = SecretFileRoot,
            RuleSetStorePath = RuleSetStorePath,
            EnableSystemDns = EnableSystemDns,
            SystemDnsStateDirectory = SystemDnsStateDirectory,
            SystemDnsInterface = SystemDnsInterface,
            SystemDnsService = SystemDnsService,
            TunInterface = TunInterface,
            TunStateDirectory = TunStateDirectory,
        };
    }
}

/// <summary>Production Windows UAC launcher for Lingran Desktop. Unix desktops use the explicit sudo hint.</summary>
public sealed class DesktopPrivilegeService : IDesktopPrivilegeService
{
    /// <inheritdoc />
    public bool CanAutoElevate => OperatingSystem.IsWindows() && !PrivilegeEnvironment.IsElevationDisabled;

    /// <inheritdoc />
    public string ManualLaunchCommand
    {
        get
        {
            PrivilegeInvocation invocation = PrivilegeLauncher.BuildSelfInvocation([]);
            return OperatingSystem.IsWindows()
                ? PrivilegeLauncher.FormatWindowsInvocation(invocation)
                : PrivilegeLauncher.FormatSudoInvocation(invocation, []);
        }
    }

    /// <inheritdoc />
    public Task<DesktopPrivilegeRelaunchResult> RelaunchElevatedAsync(
        string configurationJson, DesktopRuntimeLoadOptions? options, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!CanAutoElevate)
            return Task.FromResult(new DesktopPrivilegeRelaunchResult(false, false, "Automatic elevation is only supported on Windows; use the sudo command hint."));
        if (options?.SecretEnvironment is not null)
            return Task.FromResult(new DesktopPrivilegeRelaunchResult(false, false,
                "Explicit in-memory secret environments cannot be handed to an elevated process; use environment credentials in the elevated instance."));
        string? handoffPath = null;
        try
        {
            handoffPath = DesktopElevationHandoff.Write(configurationJson, options);
            PrivilegeInvocation invocation = PrivilegeLauncher.BuildSelfInvocation([DesktopElevationHandoff.CommandLineSwitch, handoffPath]);
            PrivilegeLaunchPlan plan = PrivilegeLauncher.BuildPlan(invocation, interactive: true, isWindows: true);
            if (plan.Kind == PrivilegeLaunchKind.Manual)
            {
                TryDelete(handoffPath);
                return Task.FromResult(new DesktopPrivilegeRelaunchResult(false, false, null));
            }
            PrivilegeLaunchResult started = PrivilegeLauncher.Start(plan);
            if (started.Started)
                return Task.FromResult(new DesktopPrivilegeRelaunchResult(true, false, null));
            TryDelete(handoffPath);
            return Task.FromResult(new DesktopPrivilegeRelaunchResult(false,
                started.Status == PrivilegeLaunchStatus.Cancelled, started.ErrorMessage ?? "The elevated desktop instance could not be started."));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidOperationException
            or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            if (handoffPath is not null)
                TryDelete(handoffPath);
            return Task.FromResult(new DesktopPrivilegeRelaunchResult(false, false, "The elevated desktop instance could not be prepared: " + exception.Message));
        }
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }
}
