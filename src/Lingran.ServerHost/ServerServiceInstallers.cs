using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;


namespace Lingran.ServerHost;

/// <summary>Minimal filesystem seam for deterministic service-manager tests (POSIX or Windows path strings).</summary>
internal interface IServerServiceFileSystem
{
    bool FileExists(string path);
    bool DirectoryExists(string path);
    bool IsExecutableFile(string path);
    byte[] ReadAllBytes(string path);
    void WriteAtomic(string path, ReadOnlyMemory<byte> content, UnixFileMode mode);
    void DeleteFile(string path);
    void EnsureDirectory(string path);
}

/// <summary>Real filesystem implementation. Writes use a same-directory temp file, fsync and atomic rename.</summary>
internal sealed class ServerServiceFileSystem : IServerServiceFileSystem
{
    public bool FileExists(string path) => File.Exists(path);
    public bool DirectoryExists(string path) => Directory.Exists(path);

    public bool IsExecutableFile(string path)
    {
        if (!File.Exists(path)) return false;
        if (OperatingSystem.IsWindows()) return true;
        UnixFileMode mode = File.GetUnixFileMode(path);
        return (mode & (UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute)) != 0;
    }

    public byte[] ReadAllBytes(string path) => File.ReadAllBytes(path);

    public void WriteAtomic(string path, ReadOnlyMemory<byte> content, UnixFileMode mode)
    {
        string directory = Path.GetDirectoryName(path) ?? throw new IOException("The target path has no parent directory.");
        string temp = Path.Combine(directory, "." + Path.GetFileName(path) + ".tmp-" + Guid.NewGuid().ToString("N"));
        try
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                BufferSize = 4096,
            };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = mode;
            using (var stream = new FileStream(temp, options))
            {
                stream.Write(content.Span);
                stream.Flush(flushToDisk: true);
            }
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(temp, mode);
            File.Move(temp, path, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(temp)) File.Delete(temp); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            throw;
        }
    }

    public void DeleteFile(string path)
    {
        if (File.Exists(path)) File.Delete(path);
    }

    public void EnsureDirectory(string path)
    {
        if (File.Exists(path)) throw new IOException("A file exists where a directory is required.");
        Directory.CreateDirectory(path);
    }
}

internal static class ServerServiceFileOperations
{
    internal static void Write(IServerServiceFileSystem files, string path, ReadOnlyMemory<byte> content, UnixFileMode mode, string label)
    {
        try
        {
            files.WriteAtomic(path, content, mode);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new ServerServiceException(ServerServiceErrorCodes.IoFailed, "Could not write " + label + " at " + path + ".", exception);
        }
    }

    internal static byte[] Read(IServerServiceFileSystem files, string path, string label)
    {
        try
        {
            return files.ReadAllBytes(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new ServerServiceException(ServerServiceErrorCodes.IoFailed, "Could not read back " + label + " at " + path + ".", exception);
        }
    }

    internal static void VerifyWritten(IServerServiceFileSystem files, string path, byte[] expected, string label)
    {
        byte[] actual = Read(files, path, label);
        if (!actual.AsSpan().SequenceEqual(expected))
            throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed, label + " did not read back intact at " + path + ".");
    }

    internal static void Delete(IServerServiceFileSystem files, string path, string label)
    {
        try
        {
            files.DeleteFile(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new ServerServiceException(ServerServiceErrorCodes.IoFailed, "Could not delete " + label + " at " + path + ".", exception);
        }
    }

    internal static void EnsureDirectory(IServerServiceFileSystem files, string path, string label)
    {
        try
        {
            files.EnsureDirectory(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new ServerServiceException(ServerServiceErrorCodes.IoFailed, "Could not create " + label + " at " + path + ".", exception);
        }
    }

    internal static bool IsExecutable(IServerServiceFileSystem files, string path)
    {
        try
        {
            return files.IsExecutableFile(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new ServerServiceException(ServerServiceErrorCodes.IoFailed, "Could not inspect the server executable at " + path + ".", exception);
        }
    }
}

internal static class ServerServiceProcess
{
    internal static async Task<ServiceCommandResult> RunAsync(
        IServiceCommandRunner runner, string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        try
        {
            return await runner.RunAsync(executable, arguments, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            throw new ServerServiceException(ServerServiceErrorCodes.CommandFailed, "A required service-manager command could not be executed.", exception);
        }
    }

    internal static string FormatExit(int exitCode) => exitCode.ToString(CultureInfo.InvariantCulture);
}

/// <summary>
/// Linux systemd service lifecycle through the systemctl executable. It detects an already-active unit before replacing
/// the unit file and explicitly restarts it so the new definition takes effect. Uninstall stops/disables first and
/// fails closed without deleting the unit file when that fails or the unit remains active.
/// </summary>
internal sealed class LinuxSystemdServiceInstaller
{
    private enum SystemdUnitActivity { Active, Inactive, Unknown }
    private readonly record struct SystemdUnitActivityResult(SystemdUnitActivity Activity, int ExitCode);
    private readonly IServiceCommandRunner _runner;
    private readonly IServerServiceFileSystem _files;
    private readonly LinuxSystemdLayout _layout;
    private readonly bool _enforceHost;

    internal LinuxSystemdServiceInstaller(
        IServiceCommandRunner runner, IServerServiceFileSystem files, LinuxSystemdLayout layout, bool enforceHost = true)
    {
        ArgumentNullException.ThrowIfNull(runner);
        ArgumentNullException.ThrowIfNull(files);
        ArgumentNullException.ThrowIfNull(layout);
        layout.Validate();
        _runner = runner;
        _files = files;
        _layout = layout;
        _enforceHost = enforceHost;
    }

    internal async Task<ServerServiceInstallOutcome> InstallAsync(
        ServerServiceDefinition definition, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        if (definition.Platform != ServerServicePlatform.Linux)
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "A Linux systemd installer requires a Linux service definition.");
        definition.Validate();
        string systemctl = EnsureHost(requireRoot: true);
        EnsureProgram(definition);
        string unitName = definition.ServiceName + ".service";
        string unitPath = _layout.UnitPath(definition.ServiceName);
        SystemdUnitActivityResult beforeInstall = await GetUnitActivityAsync(systemctl, unitName, cancellationToken).ConfigureAwait(false);
        if (beforeInstall.Activity == SystemdUnitActivity.Unknown)
            throw new ServerServiceException(ServerServiceErrorCodes.CommandFailed,
                "systemctl is-active failed to report a stable state for systemd unit " + unitName + " before install (exit " + ServerServiceProcess.FormatExit(beforeInstall.ExitCode) + "); unit file was not changed.");
        bool wasActive = beforeInstall.Activity == SystemdUnitActivity.Active;
        byte[] content = Encoding.UTF8.GetBytes(definition.RenderSystemdUnit());
        const UnixFileMode unitMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
        ServerServiceFileOperations.Write(_files, unitPath, content, unitMode, "systemd unit");
        ServerServiceFileOperations.VerifyWritten(_files, unitPath, content, "systemd unit");
        await RequireSystemctlAsync(systemctl, ["daemon-reload"], "systemctl daemon-reload failed; unit file is at " + unitPath, cancellationToken).ConfigureAwait(false);
        ServerServiceInstallOutcome outcome;
        if (wasActive)
        {
            await RequireSystemctlAsync(systemctl, ["restart", unitName],
                "failed to restart active systemd unit " + unitName + "; " + unitPath + " was updated but the running service may still use the previous definition",
                cancellationToken).ConfigureAwait(false);
            outcome = ServerServiceInstallOutcome.Restarted;
        }
        else
        {
            await RequireSystemctlAsync(systemctl, ["enable", "--now", unitName],
                "failed to enable and start systemd unit " + unitName + "; unit file is at " + unitPath,
                cancellationToken).ConfigureAwait(false);
            outcome = ServerServiceInstallOutcome.Started;
        }
        SystemdUnitActivityResult active = await GetUnitActivityAsync(systemctl, unitName, cancellationToken).ConfigureAwait(false);
        if (active.Activity != SystemdUnitActivity.Active)
            throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed,
                "systemctl did not report systemd unit " + unitName + " active after install (exit " + ServerServiceProcess.FormatExit(active.ExitCode) + ").");
        return outcome;
    }

    internal async Task<ServerServiceUninstallOutcome> UninstallAsync(
        string serviceName, CancellationToken cancellationToken = default)
    {
        ServerServiceNames.ValidateServiceName(serviceName);
        string systemctl = EnsureHost(requireRoot: true);
        string unitName = serviceName + ".service";
        string unitPath = _layout.UnitPath(serviceName);
        if (!_files.FileExists(unitPath)) return ServerServiceUninstallOutcome.NotInstalled;
        await RequireSystemctlAsync(systemctl, ["disable", "--now", unitName],
            "failed to stop and disable systemd unit " + unitName + "; unit file was kept at " + unitPath,
            cancellationToken).ConfigureAwait(false);
        SystemdUnitActivityResult active = await GetUnitActivityAsync(systemctl, unitName, cancellationToken).ConfigureAwait(false);
        if (active.Activity == SystemdUnitActivity.Active)
            throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed,
                "systemd unit " + unitName + " is still active after disable --now; unit file was kept at " + unitPath + ".");
        if (active.Activity == SystemdUnitActivity.Unknown)
            throw new ServerServiceException(ServerServiceErrorCodes.CommandFailed,
                "could not verify that systemd unit " + unitName + " is inactive after disable --now (exit " + ServerServiceProcess.FormatExit(active.ExitCode) + "); unit file was kept at " + unitPath + ".");
        ServerServiceFileOperations.Delete(_files, unitPath, "systemd unit");
        if (_files.FileExists(unitPath))
            throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed, "systemd unit file still exists after removal: " + unitPath + ".");
        await RequireSystemctlAsync(systemctl, ["daemon-reload"], "systemctl daemon-reload failed after removing " + unitPath, cancellationToken).ConfigureAwait(false);
        return ServerServiceUninstallOutcome.Uninstalled;
    }

    internal async Task<ServiceCommandResult> StatusAsync(string serviceName, CancellationToken cancellationToken = default)
    {
        ServerServiceNames.ValidateServiceName(serviceName);
        string systemctl = EnsureHost(requireRoot: false);
        return await RunSystemctlAsync(systemctl, ["--no-pager", "--full", "status", serviceName + ".service"], cancellationToken).ConfigureAwait(false);
    }

    private string EnsureHost(bool requireRoot)
    {
        if (_enforceHost)
        {
            if (!OperatingSystem.IsLinux())
                throw new ServerServiceException(ServerServiceErrorCodes.UnsupportedPlatform, "systemd service management is supported only on Linux.");
            if (requireRoot && !Environment.IsPrivilegedProcess)
                throw new ServerServiceException(ServerServiceErrorCodes.PrivilegeRequired, "Managing the systemd service requires root privileges (effective uid 0).");
        }
        if (!_files.DirectoryExists(_layout.RunDirectory))
            throw new ServerServiceException(ServerServiceErrorCodes.ServiceManagerUnavailable,
                "systemd is not the active service manager on this host (missing " + _layout.RunDirectory + ").");
        if (_files.FileExists(_layout.SystemctlPath)) return _layout.SystemctlPath;
        if (_layout.AlternateSystemctlPath is not null && _files.FileExists(_layout.AlternateSystemctlPath)) return _layout.AlternateSystemctlPath;
        throw new ServerServiceException(ServerServiceErrorCodes.MissingTool, "systemctl was not found; systemd is required on Linux.");
    }

    private void EnsureProgram(ServerServiceDefinition definition)
    {
        if (!_files.FileExists(definition.ServerExecutablePath) || !ServerServiceFileOperations.IsExecutable(_files, definition.ServerExecutablePath))
            throw new ServerServiceException(ServerServiceErrorCodes.MissingProgram,
                "Server executable was not found or is not executable: " + definition.ServerExecutablePath);
        if (!_files.FileExists(definition.ConfigPath))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "Configuration file not found: " + definition.ConfigPath);
    }

    private async Task<SystemdUnitActivityResult> GetUnitActivityAsync(string systemctl, string unitName, CancellationToken cancellationToken)
    {
        ServiceCommandResult result = await RunSystemctlAsync(systemctl, ["is-active", unitName], cancellationToken).ConfigureAwait(false);
        string state = result.StandardOutput.Trim().ToLowerInvariant();
        if (result.Succeeded)
        {
            SystemdUnitActivity activity = state is "active" or "reloading" ? SystemdUnitActivity.Active : SystemdUnitActivity.Unknown;
            return new SystemdUnitActivityResult(activity, result.ExitCode);
        }
        if (state is "inactive" or "failed" or "unknown")
            return new SystemdUnitActivityResult(SystemdUnitActivity.Inactive, result.ExitCode);
        return new SystemdUnitActivityResult(SystemdUnitActivity.Unknown, result.ExitCode);
    }

    private async Task RequireSystemctlAsync(string systemctl, IReadOnlyList<string> arguments, string message, CancellationToken cancellationToken)
    {
        ServiceCommandResult result = await RunSystemctlAsync(systemctl, arguments, cancellationToken).ConfigureAwait(false);
        if (!result.Succeeded)
            throw new ServerServiceException(ServerServiceErrorCodes.CommandFailed,
                message + " (exit " + ServerServiceProcess.FormatExit(result.ExitCode) + ").");
    }

    private Task<ServiceCommandResult> RunSystemctlAsync(string systemctl, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
        => ServerServiceProcess.RunAsync(_runner, systemctl, arguments, cancellationToken);
}

/// <summary>
/// macOS launchd LaunchDaemon lifecycle through launchctl/plutil/chown. A loaded job is unloaded and verified before
/// the new plist is written, then bootstrapped/enabled and verified loaded. Uninstall unloads a loaded job and verifies
/// it is gone before deleting the plist; any unload or readback failure keeps the plist and fails closed.
/// </summary>
internal sealed class MacOsLaunchdServiceInstaller
{
    private const int LoadedStateExit = 0;
    private readonly IServiceCommandRunner _runner;
    private readonly IServerServiceFileSystem _files;
    private readonly MacOsLaunchdLayout _layout;
    private readonly bool _enforceHost;

    internal MacOsLaunchdServiceInstaller(
        IServiceCommandRunner runner, IServerServiceFileSystem files, MacOsLaunchdLayout layout, bool enforceHost = true)
    {
        ArgumentNullException.ThrowIfNull(runner);
        ArgumentNullException.ThrowIfNull(files);
        ArgumentNullException.ThrowIfNull(layout);
        layout.Validate();
        _runner = runner;
        _files = files;
        _layout = layout;
        _enforceHost = enforceHost;
    }

    internal async Task<ServerServiceInstallOutcome> InstallAsync(
        ServerServiceDefinition definition, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        if (definition.Platform != ServerServicePlatform.MacOs)
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "A macOS launchd installer requires a macOS service definition.");
        definition.Validate();
        EnsureHost(requireRoot: true, requireInstallTools: true);
        EnsureProgram(definition);
        string label = definition.ServiceName;
        string domainTarget = "system/" + label;
        string plistPath = _layout.PlistPath(label);
        bool wasLoaded = await IsLoadedAsync(domainTarget, cancellationToken).ConfigureAwait(false);
        if (wasLoaded)
        {
            await RequireLaunchctlAsync(["bootout", domainTarget],
                "failed to unload existing launchd job " + label + "; plist was left unchanged", cancellationToken).ConfigureAwait(false);
            if (await IsLoadedAsync(domainTarget, cancellationToken).ConfigureAwait(false))
                throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed,
                    "launchd still reports job " + label + " loaded after bootout; plist was left unchanged.");
        }
        byte[] content = definition.RenderLaunchdPlistBytes();
        const UnixFileMode plistMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
        ServerServiceFileOperations.Write(_files, plistPath, content, plistMode, "launchd plist");
        ServerServiceFileOperations.VerifyWritten(_files, plistPath, content, "launchd plist");
        await RequireProcessAsync(_layout.ChownPath, ["root:wheel", plistPath], "chown root:wheel failed for launchd plist " + plistPath, cancellationToken).ConfigureAwait(false);
        await RequireProcessAsync(_layout.PlutilPath, ["-lint", plistPath], "plutil -lint rejected launchd plist " + plistPath, cancellationToken).ConfigureAwait(false);
        await RequireLaunchctlAsync(["bootstrap", "system", plistPath], "launchctl bootstrap failed for " + plistPath, cancellationToken).ConfigureAwait(false);
        await RequireLaunchctlAsync(["enable", domainTarget], "launchctl enable failed for launchd job " + label, cancellationToken).ConfigureAwait(false);
        if (!await IsLoadedAsync(domainTarget, cancellationToken).ConfigureAwait(false))
            throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed,
                "launchctl did not report launchd job " + label + " loaded after bootstrap.");
        return wasLoaded ? ServerServiceInstallOutcome.Restarted : ServerServiceInstallOutcome.Started;
    }

    internal async Task<ServerServiceUninstallOutcome> UninstallAsync(
        string serviceName, CancellationToken cancellationToken = default)
    {
        ServerServiceNames.ValidateServiceName(serviceName);
        EnsureHost(requireRoot: true, requireInstallTools: false);
        string plistPath = _layout.PlistPath(serviceName);
        bool plistExists = _files.FileExists(plistPath);
        string domainTarget = "system/" + serviceName;
        bool loaded = await IsLoadedAsync(domainTarget, cancellationToken).ConfigureAwait(false);
        if (!plistExists && !loaded) return ServerServiceUninstallOutcome.NotInstalled;
        if (loaded)
        {
            await RequireLaunchctlAsync(["bootout", domainTarget],
                "failed to unload launchd job " + serviceName + "; plist was kept at " + plistPath, cancellationToken).ConfigureAwait(false);
            if (await IsLoadedAsync(domainTarget, cancellationToken).ConfigureAwait(false))
                throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed,
                    "launchd still reports job " + serviceName + " loaded after bootout; plist was kept at " + plistPath + ".");
        }
        if (plistExists)
        {
            ServerServiceFileOperations.Delete(_files, plistPath, "launchd plist");
            if (_files.FileExists(plistPath))
                throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed, "launchd plist still exists after removal: " + plistPath + ".");
        }
        return ServerServiceUninstallOutcome.Uninstalled;
    }

    internal async Task<ServiceCommandResult> StatusAsync(string serviceName, CancellationToken cancellationToken = default)
    {
        ServerServiceNames.ValidateServiceName(serviceName);
        EnsureHost(requireRoot: false, requireInstallTools: false);
        return await RunLaunchctlAsync(["print", "system/" + serviceName], cancellationToken).ConfigureAwait(false);
    }

    private void EnsureHost(bool requireRoot, bool requireInstallTools)
    {
        if (_enforceHost)
        {
            if (!OperatingSystem.IsMacOS())
                throw new ServerServiceException(ServerServiceErrorCodes.UnsupportedPlatform, "macOS launchd service management is supported only on macOS.");
            if (requireRoot && !Environment.IsPrivilegedProcess)
                throw new ServerServiceException(ServerServiceErrorCodes.PrivilegeRequired, "Managing the launchd service requires root privileges (effective uid 0).");
        }
        if (!_files.FileExists(_layout.LaunchctlPath))
            throw new ServerServiceException(ServerServiceErrorCodes.MissingTool, "launchctl was not found at " + _layout.LaunchctlPath + ".");
        if (!requireInstallTools) return;
        if (!_files.FileExists(_layout.PlutilPath))
            throw new ServerServiceException(ServerServiceErrorCodes.MissingTool, "plutil was not found at " + _layout.PlutilPath + ".");
        if (!_files.FileExists(_layout.ChownPath))
            throw new ServerServiceException(ServerServiceErrorCodes.MissingTool, "chown was not found at " + _layout.ChownPath + ".");
    }

    private void EnsureProgram(ServerServiceDefinition definition)
    {
        if (!_files.FileExists(definition.ServerExecutablePath) || !ServerServiceFileOperations.IsExecutable(_files, definition.ServerExecutablePath))
            throw new ServerServiceException(ServerServiceErrorCodes.MissingProgram,
                "Server executable was not found or is not executable: " + definition.ServerExecutablePath);
        if (!_files.FileExists(definition.ConfigPath))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "Configuration file not found: " + definition.ConfigPath);
    }

    private async Task<bool> IsLoadedAsync(string domainTarget, CancellationToken cancellationToken)
    {
        ServiceCommandResult result = await RunLaunchctlAsync(["print", domainTarget], cancellationToken).ConfigureAwait(false);
        if (result.ExitCode == LoadedStateExit) return true;
        if (IsNotLoaded(result)) return false;
        throw new ServerServiceException(ServerServiceErrorCodes.CommandFailed,
            "launchctl print failed (exit " + ServerServiceProcess.FormatExit(result.ExitCode) + ").");
    }

    private static bool IsNotLoaded(ServiceCommandResult result)
    {
        string text = (result.StandardError + "\n" + result.StandardOutput).ToLowerInvariant();
        return text.Contains("could not find service", StringComparison.Ordinal)
            || text.Contains("no such process", StringComparison.Ordinal)
            || text.Contains("not loaded", StringComparison.Ordinal)
            || text.Contains("unknown service", StringComparison.Ordinal)
            || text.Contains("does not exist", StringComparison.Ordinal);
    }

    private async Task RequireLaunchctlAsync(IReadOnlyList<string> arguments, string message, CancellationToken cancellationToken)
        => await RequireProcessAsync(_layout.LaunchctlPath, arguments, message, cancellationToken).ConfigureAwait(false);

    private async Task RequireProcessAsync(string executable, IReadOnlyList<string> arguments, string message, CancellationToken cancellationToken)
    {
        ServiceCommandResult result = await ServerServiceProcess.RunAsync(_runner, executable, arguments, cancellationToken).ConfigureAwait(false);
        if (!result.Succeeded)
            throw new ServerServiceException(ServerServiceErrorCodes.CommandFailed,
                message + " (exit " + ServerServiceProcess.FormatExit(result.ExitCode) + ").");
    }

    private Task<ServiceCommandResult> RunLaunchctlAsync(IReadOnlyList<string> arguments, CancellationToken cancellationToken)
        => ServerServiceProcess.RunAsync(_runner, _layout.LaunchctlPath, arguments, cancellationToken);
}

/// <summary>
/// Windows Service Control Manager registration through sc.exe. Install refuses an existing service, configures failure
/// recovery, optionally starts it and verifies RUNNING with sc.exe query. Uninstall stops and verifies STOPPED before
/// deleting, then verifies sc.exe query reports the service absent. Any failed stop/delete/readback keeps the service.
/// </summary>
internal sealed class WindowsScmServiceInstaller
{
    private const int ServiceDoesNotExistExit = 1060;
    private const int StoppedState = 1;
    private const int RunningState = 4;
    private static readonly Regex StatePattern = new(@"(?im)^\s*STATE\s*:\s*(\d+)\b", RegexOptions.CultureInvariant);

    private readonly IServiceCommandRunner _runner;
    private readonly IServerServiceFileSystem _files;
    private readonly WindowsScmLayout _layout;
    private readonly bool _enforceHost;
    private readonly Func<bool> _isAdministrator;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private readonly int _maxPollAttempts;
    private readonly TimeSpan _pollInterval;

    internal WindowsScmServiceInstaller(
        IServiceCommandRunner runner,
        IServerServiceFileSystem files,
        WindowsScmLayout layout,
        bool enforceHost = true,
        Func<bool>? isAdministrator = null,
        Func<TimeSpan, CancellationToken, Task>? delay = null,
        int maxPollAttempts = 40,
        TimeSpan? pollInterval = null)
    {
        ArgumentNullException.ThrowIfNull(runner);
        ArgumentNullException.ThrowIfNull(files);
        ArgumentNullException.ThrowIfNull(layout);
        layout.Validate();
        if (maxPollAttempts <= 0) throw new ArgumentOutOfRangeException(nameof(maxPollAttempts));
        TimeSpan interval = pollInterval ?? TimeSpan.FromMilliseconds(250);
        if (interval < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(pollInterval));
        _runner = runner;
        _files = files;
        _layout = layout;
        _enforceHost = enforceHost;
        _isAdministrator = isAdministrator ?? IsAdministrator;
        _delay = delay ?? ((span, token) => Task.Delay(span, token));
        _maxPollAttempts = maxPollAttempts;
        _pollInterval = interval;
    }

    internal async Task<ServerServiceInstallOutcome> InstallAsync(
        ServerServiceDefinition definition, bool startService = true, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        if (definition.Platform != ServerServicePlatform.Windows)
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "A Windows SCM installer requires a Windows service definition.");
        definition.Validate();
        EnsureHost(requireAdministrator: true);
        EnsureProgram(definition);
        string name = definition.ServiceName;
        ServiceCommandResult existing = await RunScAsync(["query", name], cancellationToken).ConfigureAwait(false);
        if (existing.Succeeded)
            throw new ServerServiceException(ServerServiceErrorCodes.AlreadyInstalled,
                "Windows service '" + name + "' already exists; remove it with 'ServerHost service uninstall --name " + name + "' before reinstalling.");
        if (existing.ExitCode != ServiceDoesNotExistExit)
            throw CommandFailed("sc.exe query failed before install", existing.ExitCode);
        ServiceCommandResult create = await RunScAsync(definition.BuildScCreateArguments(), cancellationToken).ConfigureAwait(false);
        if (!create.Succeeded)
            throw CommandFailed("sc.exe create failed; no service start was attempted", create.ExitCode);
        ServiceCommandResult failure = await RunScAsync(definition.BuildScFailureArguments(), cancellationToken).ConfigureAwait(false);
        if (!failure.Succeeded)
            throw CommandFailed("sc.exe failure failed; service '" + name + "' was created but failure recovery was not configured; remove it with 'ServerHost service uninstall --name " + name + "'", failure.ExitCode);
        if (startService)
        {
            ServiceCommandResult start = await RunScAsync(["start", name], cancellationToken).ConfigureAwait(false);
            if (!start.Succeeded)
                throw CommandFailed("sc.exe start failed; service '" + name + "' was created but did not start; inspect " + definition.WindowsLogPath + " and remove it with 'ServerHost service uninstall --name " + name + "'", start.ExitCode);
            bool running = await WaitForStateAsync(name, RunningState, cancellationToken).ConfigureAwait(false);
            if (!running)
                throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed,
                    "sc.exe query did not report Windows service '" + name + "' RUNNING after start; inspect " + definition.WindowsLogPath + ".");
            return ServerServiceInstallOutcome.Started;
        }
        ServiceCommandResult readback = await RunScAsync(["query", name], cancellationToken).ConfigureAwait(false);
        if (!readback.Succeeded)
            throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed,
                "sc.exe query could not confirm installed Windows service '" + name + "' after create (exit " + ServerServiceProcess.FormatExit(readback.ExitCode) + ").");
        return ServerServiceInstallOutcome.InstalledNotStarted;
    }

    internal async Task<ServerServiceUninstallOutcome> UninstallAsync(
        string serviceName, CancellationToken cancellationToken = default)
    {
        ServerServiceNames.ValidateServiceName(serviceName);
        EnsureHost(requireAdministrator: true);
        ServiceCommandResult query = await RunScAsync(["query", serviceName], cancellationToken).ConfigureAwait(false);
        if (!query.Succeeded)
        {
            if (query.ExitCode == ServiceDoesNotExistExit) return ServerServiceUninstallOutcome.NotInstalled;
            throw CommandFailed("sc.exe query failed", query.ExitCode);
        }
        int? state = ParseServiceState(query.StandardOutput);
        if (state is null)
            throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed,
                "sc.exe query output did not report a Windows service state for '" + serviceName + "'; service was not removed.");
        if (state != StoppedState)
        {
            ServiceCommandResult stop = await RunScAsync(["stop", serviceName], cancellationToken).ConfigureAwait(false);
            if (!stop.Succeeded)
                throw CommandFailed("sc.exe stop failed; Windows service '" + serviceName + "' was not removed", stop.ExitCode);
            bool stopped = await WaitForStateAsync(serviceName, StoppedState, cancellationToken).ConfigureAwait(false);
            if (!stopped)
                throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed,
                    "Windows service '" + serviceName + "' did not report STOPPED after stop; service was not removed.");
        }
        ServiceCommandResult delete = await RunScAsync(["delete", serviceName], cancellationToken).ConfigureAwait(false);
        if (!delete.Succeeded)
            throw CommandFailed("sc.exe delete failed for Windows service '" + serviceName + "'", delete.ExitCode);
        for (int attempt = 0; attempt < _maxPollAttempts; attempt++)
        {
            ServiceCommandResult verify = await RunScAsync(["query", serviceName], cancellationToken).ConfigureAwait(false);
            if (!verify.Succeeded)
            {
                if (verify.ExitCode == ServiceDoesNotExistExit) return ServerServiceUninstallOutcome.Uninstalled;
                throw CommandFailed("sc.exe query failed while verifying removal of Windows service '" + serviceName + "'", verify.ExitCode);
            }
            if (attempt + 1 < _maxPollAttempts) await _delay(_pollInterval, cancellationToken).ConfigureAwait(false);
        }
        throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed,
            "Windows service '" + serviceName + "' still exists after sc.exe delete.");
    }

    internal async Task<ServiceCommandResult> StatusAsync(string serviceName, CancellationToken cancellationToken = default)
    {
        ServerServiceNames.ValidateServiceName(serviceName);
        EnsureHost(requireAdministrator: false);
        return await RunScAsync(["query", serviceName], cancellationToken).ConfigureAwait(false);
    }

    private void EnsureHost(bool requireAdministrator)
    {
        if (_enforceHost)
        {
            if (!OperatingSystem.IsWindows())
                throw new ServerServiceException(ServerServiceErrorCodes.UnsupportedPlatform, "Windows SCM service management is supported only on Windows.");
            if (requireAdministrator && !_isAdministrator())
                throw new ServerServiceException(ServerServiceErrorCodes.PrivilegeRequired, "Managing the Windows service requires administrator rights.");
        }
        if (!_files.FileExists(_layout.ScExePath))
            throw new ServerServiceException(ServerServiceErrorCodes.MissingTool, "sc.exe was not found at " + _layout.ScExePath + ".");
    }

    private void EnsureProgram(ServerServiceDefinition definition)
    {
        if (!_files.FileExists(definition.ServerExecutablePath))
            throw new ServerServiceException(ServerServiceErrorCodes.MissingProgram, "Server executable was not found: " + definition.ServerExecutablePath);
        if (!_files.FileExists(definition.ConfigPath))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "Configuration file not found: " + definition.ConfigPath);
        string directory = ServerServiceNames.GetWindowsDirectoryName(definition.WindowsLogPath!);
        if (!string.IsNullOrEmpty(directory))
            ServerServiceFileOperations.EnsureDirectory(_files, directory, "Windows service log directory");
    }

    private async Task<bool> WaitForStateAsync(string serviceName, int desiredState, CancellationToken cancellationToken)
    {
        for (int attempt = 0; attempt < _maxPollAttempts; attempt++)
        {
            ServiceCommandResult query = await RunScAsync(["query", serviceName], cancellationToken).ConfigureAwait(false);
            if (!query.Succeeded)
                throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed,
                    "sc.exe query failed while waiting for Windows service '" + serviceName + "' state (exit " + ServerServiceProcess.FormatExit(query.ExitCode) + ").");
            int? state = ParseServiceState(query.StandardOutput);
            if (state is null)
                throw new ServerServiceException(ServerServiceErrorCodes.ReadbackFailed,
                    "sc.exe query output did not report a Windows service state for '" + serviceName + "'.");
            if (state == desiredState) return true;
            if (desiredState == RunningState && state == StoppedState) return false;
            if (attempt + 1 < _maxPollAttempts) await _delay(_pollInterval, cancellationToken).ConfigureAwait(false);
        }
        return false;
    }

    private static int? ParseServiceState(string output)
    {
        Match match = StatePattern.Match(output);
        if (!match.Success) return null;
        return int.TryParse(match.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int state) ? state : null;
    }

    private static ServerServiceException CommandFailed(string message, int exitCode)
        => new(ServerServiceErrorCodes.CommandFailed, message + " (exit " + ServerServiceProcess.FormatExit(exitCode) + ").");

    private Task<ServiceCommandResult> RunScAsync(IReadOnlyList<string> arguments, CancellationToken cancellationToken)
        => ServerServiceProcess.RunAsync(_runner, _layout.ScExePath, arguments, cancellationToken);

    private static bool IsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        return IsAdministratorWindows();
    }

    [SupportedOSPlatform("windows")]
    private static bool IsAdministratorWindows()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
