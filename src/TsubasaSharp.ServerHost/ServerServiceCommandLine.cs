using System.Globalization;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.ServerHost;

/// <summary>
/// Operator service-management command for ServerHost. All platform logic is C#: systemd on Linux, launchd on macOS
/// and the Windows Service Control Manager on Windows; the archive contains no shell or PowerShell service helper.
/// </summary>
internal static class ServerServiceCommandLine
{
    internal const int ServiceCommandTimeoutSeconds = 45;
    private static IL3CommandRunner CreateRunner() => new L3ProcessCommandRunner(TimeSpan.FromSeconds(ServiceCommandTimeoutSeconds));

    internal const string Usage =
        "Usage:\n" +
        "  TsubasaSharp.ServerHost service install --config <file> [--name <name>] [--user <user>] [--group <group>] [--dry-run]\n" +
        "  TsubasaSharp.ServerHost service install --config <file> [--name <name>] [--log <file>] [--no-start] [--dry-run]   (Windows)\n" +
        "  TsubasaSharp.ServerHost service uninstall [--name <name>]\n" +
        "  TsubasaSharp.ServerHost service status [--name <name>]\n" +
        "\n" +
        "Options:\n" +
        "  --config <file>   Absolute path to the ServerHost JSON configuration (install only)\n" +
        "  --name <name>     Service name/unit/launchd label (default: tsubasa-sharp-server)\n" +
        "  --user <user>     Unix service account (default: root)\n" +
        "  --group <group>   Unix service group (Linux default: root; macOS optional)\n" +
        "  --log <file>      Windows service log file (default: %ProgramData%\\TsubasaSharp\\logs\\server-service.log)\n" +
        "  --no-start        Install the Windows service without starting it\n" +
        "  --dry-run         Print the systemd unit, launchd plist or Windows registration and exit (install only)\n" +
        "  --help, -h        Show this help\n" +
        "\n" +
        "Linux uses systemd (systemctl), macOS uses launchd (launchctl/plutil/chown) and Windows uses the Service Control Manager (sc.exe).\n" +
        "The archive and explicit configuration paths are referenced in place; no users, groups, configuration, certificates, tokens or firewall rules are created.\n" +
        "Installing over an active systemd unit or loaded launchd job restarts/reloads it; uninstall fails closed and keeps the unit/plist/service if stopping or unloading fails.\n";

    internal static async Task<int> RunAsync(
        string[] args, TextWriter output, TextWriter error, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        if (args.Length < 2 || args.Skip(1).Any(static argument => argument is "--help" or "-h"))
        {
            if (args.Length >= 2) { output.Write(Usage); output.Flush(); return 0; }
            error.WriteLine("error: a service command is required.");
            error.Write(Usage);
            error.Flush();
            return 2;
        }
        string operation = args[1];
        if (operation is not ("install" or "uninstall" or "status"))
        {
            error.WriteLine("error: unknown service command.");
            error.Write(Usage);
            error.Flush();
            return 2;
        }
        var parsed = new ParsedServiceCommandLine();
        if (!TryParseOptions(args.AsSpan(2), parsed, out string parseError))
        {
            error.WriteLine("error: " + parseError);
            return 2;
        }
        if (!ValidateForOperation(operation, parsed, out string usageError))
        {
            error.WriteLine("error: " + usageError);
            return 2;
        }
        try
        {
            return await RunCoreAsync(operation, parsed, output, error, cancellationToken).ConfigureAwait(false);
        }
        catch (ServerServiceException exception)
        {
            error.WriteLine("error: " + exception.Code + ": " + exception.Message);
            error.Flush();
            return 1;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            error.WriteLine("error: service operation was cancelled.");
            error.Flush();
            return 1;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            error.WriteLine("error: service operation failed (" + exception.GetType().Name + ").");
            error.Flush();
            return 1;
        }
    }

    private static async Task<int> RunCoreAsync(
        string operation, ParsedServiceCommandLine parsed, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        ServerServicePlatform platform = CurrentPlatform();
        string name = parsed.Name ?? ServerServiceNames.DefaultServiceName;
        if (operation == "install")
        {
            if (platform == ServerServicePlatform.Windows && (parsed.User is not null || parsed.Group is not null))
            {
                error.WriteLine("error: --user and --group are supported only on Linux and macOS; the Windows service runs as LocalSystem.");
                return 2;
            }
            if (platform != ServerServicePlatform.Windows && (parsed.LogPath is not null || parsed.NoStart))
            {
                error.WriteLine("error: --log and --no-start are supported only on Windows.");
                return 2;
            }
        }
        return operation switch
        {
            "install" => await InstallAsync(platform, parsed, name, output, cancellationToken).ConfigureAwait(false),
            "uninstall" => await UninstallAsync(platform, name, output, cancellationToken).ConfigureAwait(false),
            _ => await StatusAsync(platform, name, output, error, cancellationToken).ConfigureAwait(false),
        };
    }

    private static async Task<int> InstallAsync(
        ServerServicePlatform platform, ParsedServiceCommandLine parsed, string name, TextWriter output, CancellationToken cancellationToken)
    {
        string configPath = parsed.ConfigPath!;
        string serverPath = ResolveServerExecutablePath();
        if (platform == ServerServicePlatform.Windows)
        {
            if (!Path.IsPathFullyQualified(configPath))
            {
                throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "Configuration path must be an absolute path.");
            }
            configPath = Path.GetFullPath(configPath);
            string logPath = parsed.LogPath ?? DefaultWindowsLogPath();
            if (!Path.IsPathFullyQualified(logPath))
            {
                throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "Windows service log path must be an absolute path.");
            }
            logPath = Path.GetFullPath(logPath);
            var windowsDefinition = new ServerServiceDefinition
            {
                Platform = ServerServicePlatform.Windows,
                ServiceName = name,
                ServerExecutablePath = serverPath,
                ConfigPath = configPath,
                WindowsLogPath = logPath,
                AllowExternalCertificateFiles = true,
            };
            windowsDefinition.Validate();
            if (!File.Exists(configPath))
                throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "Configuration file not found: " + configPath);
            if (!File.Exists(serverPath))
                throw new ServerServiceException(ServerServiceErrorCodes.MissingProgram, "Server executable was not found: " + serverPath);
            if (parsed.DryRun)
            {
                output.Write(windowsDefinition.RenderWindowsInstallPreview(!parsed.NoStart));
                output.Flush();
                return 0;
            }
            var windowsLayout = new WindowsScmLayout();
            var windowsInstaller = new WindowsScmServiceInstaller(
                CreateRunner(), new ServerServiceFileSystem(), windowsLayout);
            ServerServiceInstallOutcome outcome = await windowsInstaller.InstallAsync(windowsDefinition, !parsed.NoStart, cancellationToken).ConfigureAwait(false);
            if (outcome == ServerServiceInstallOutcome.Started)
                output.WriteLine("Installed and started Windows service '" + name + "'. Log file: " + logPath);
            else
                output.WriteLine("Installed Windows service '" + name + "' (not started). Log file: " + logPath);
            output.Flush();
            return 0;
        }

        bool systemd = platform == ServerServicePlatform.Linux;
        configPath = ServerServiceNames.ValidatePosixPath(configPath, "Configuration path", allowRoot: false, systemdPath: systemd);
        if (!File.Exists(configPath))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "Configuration file not found: " + configPath);
        ServerServiceNames.ValidatePosixPath(serverPath, "Server executable path", allowRoot: false, systemdPath: systemd);
        if (!File.Exists(serverPath))
            throw new ServerServiceException(ServerServiceErrorCodes.MissingProgram, "Server executable was not found: " + serverPath);
        string workingDirectory = InferUnixWorkingDirectory(serverPath);
        string userName = parsed.User ?? "root";
        string? groupName = systemd ? parsed.Group ?? "root" : parsed.Group;
        var definition = new ServerServiceDefinition
        {
            Platform = platform,
            ServiceName = name,
            ServerExecutablePath = serverPath,
            ConfigPath = configPath,
            WorkingDirectory = workingDirectory,
            UserName = userName,
            GroupName = groupName,
            AllowExternalCertificateFiles = true,
        };
        definition.Validate();
        if (parsed.DryRun)
        {
            if (systemd) output.Write(definition.RenderSystemdUnit());
            else output.Write(definition.RenderLaunchdPlist());
            output.Flush();
            return 0;
        }
        if (systemd)
        {
            var layout = new LinuxSystemdLayout();
            var installer = new LinuxSystemdServiceInstaller(CreateRunner(), new ServerServiceFileSystem(), layout);
            ServerServiceInstallOutcome outcome = await installer.InstallAsync(definition, cancellationToken).ConfigureAwait(false);
            string unitPath = layout.UnitPath(name);
            output.WriteLine(outcome == ServerServiceInstallOutcome.Restarted
                ? "Installed and restarted systemd unit " + unitPath + "."
                : "Installed and started systemd unit " + unitPath + ".");
            output.Flush();
            return 0;
        }
        else
        {
            var layout = new MacOsLaunchdLayout();
            var installer = new MacOsLaunchdServiceInstaller(CreateRunner(), new ServerServiceFileSystem(), layout);
            ServerServiceInstallOutcome outcome = await installer.InstallAsync(definition, cancellationToken).ConfigureAwait(false);
            string plistPath = layout.PlistPath(name);
            output.WriteLine(outcome == ServerServiceInstallOutcome.Restarted
                ? "Installed and reloaded launchd job " + plistPath + "."
                : "Installed and loaded launchd job " + plistPath + ".");
            output.Flush();
            return 0;
        }
    }

    private static async Task<int> UninstallAsync(
        ServerServicePlatform platform, string name, TextWriter output, CancellationToken cancellationToken)
    {
        if (platform == ServerServicePlatform.Linux)
        {
            var layout = new LinuxSystemdLayout();
            var installer = new LinuxSystemdServiceInstaller(CreateRunner(), new ServerServiceFileSystem(), layout);
            ServerServiceUninstallOutcome outcome = await installer.UninstallAsync(name, cancellationToken).ConfigureAwait(false);
            output.WriteLine(outcome == ServerServiceUninstallOutcome.Uninstalled
                ? "Removed systemd unit " + layout.UnitPath(name) + "."
                : "systemd unit " + layout.UnitPath(name) + " is not installed.");
        }
        else if (platform == ServerServicePlatform.MacOs)
        {
            var layout = new MacOsLaunchdLayout();
            var installer = new MacOsLaunchdServiceInstaller(CreateRunner(), new ServerServiceFileSystem(), layout);
            ServerServiceUninstallOutcome outcome = await installer.UninstallAsync(name, cancellationToken).ConfigureAwait(false);
            output.WriteLine(outcome == ServerServiceUninstallOutcome.Uninstalled
                ? "Removed launchd job " + layout.PlistPath(name) + "."
                : "launchd job " + layout.PlistPath(name) + " is not installed.");
        }
        else
        {
            var layout = new WindowsScmLayout();
            var installer = new WindowsScmServiceInstaller(CreateRunner(), new ServerServiceFileSystem(), layout);
            ServerServiceUninstallOutcome outcome = await installer.UninstallAsync(name, cancellationToken).ConfigureAwait(false);
            output.WriteLine(outcome == ServerServiceUninstallOutcome.Uninstalled
                ? "Removed Windows service '" + name + "'."
                : "Windows service '" + name + "' is not installed.");
        }
        output.Flush();
        return 0;
    }

    private static async Task<int> StatusAsync(
        ServerServicePlatform platform, string name, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        L3CommandResult result;
        if (platform == ServerServicePlatform.Linux)
        {
            var layout = new LinuxSystemdLayout();
            var installer = new LinuxSystemdServiceInstaller(CreateRunner(), new ServerServiceFileSystem(), layout);
            result = await installer.StatusAsync(name, cancellationToken).ConfigureAwait(false);
        }
        else if (platform == ServerServicePlatform.MacOs)
        {
            var layout = new MacOsLaunchdLayout();
            var installer = new MacOsLaunchdServiceInstaller(CreateRunner(), new ServerServiceFileSystem(), layout);
            result = await installer.StatusAsync(name, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            var layout = new WindowsScmLayout();
            var installer = new WindowsScmServiceInstaller(CreateRunner(), new ServerServiceFileSystem(), layout);
            result = await installer.StatusAsync(name, cancellationToken).ConfigureAwait(false);
        }
        if (!string.IsNullOrEmpty(result.StandardOutput)) output.Write(result.StandardOutput);
        if (!string.IsNullOrEmpty(result.StandardError)) error.Write(result.StandardError);
        output.Flush();
        error.Flush();
        return result.ExitCode;
    }

    private static ServerServicePlatform CurrentPlatform()
    {
        if (OperatingSystem.IsLinux()) return ServerServicePlatform.Linux;
        if (OperatingSystem.IsMacOS()) return ServerServicePlatform.MacOs;
        if (OperatingSystem.IsWindows()) return ServerServicePlatform.Windows;
        throw new ServerServiceException(ServerServiceErrorCodes.UnsupportedPlatform,
            "Service management is supported only on Linux (systemd), macOS (launchd) and Windows (SCM).");
    }

    private static string ResolveServerExecutablePath()
    {
        string? processPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(processPath)) return Path.GetFullPath(processPath);
        string fileName = OperatingSystem.IsWindows() ? "TsubasaSharp.ServerHost.exe" : "TsubasaSharp.ServerHost";
        return Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, fileName));
    }

    private static string InferUnixWorkingDirectory(string serverExecutablePath)
    {
        int slash = serverExecutablePath.LastIndexOf('/');
        string serverDirectory = slash <= 0 ? "/" : serverExecutablePath[..slash];
        int parentSlash = serverDirectory.LastIndexOf('/');
        string leaf = parentSlash < 0 ? serverDirectory : serverDirectory[(parentSlash + 1)..];
        if (string.Equals(leaf, "server", StringComparison.Ordinal))
        {
            string parent = parentSlash <= 0 ? "/" : serverDirectory[..parentSlash];
            if (parent != "/") return parent;
        }
        return serverDirectory;
    }

    private static string DefaultWindowsLogPath()
    {
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(programData))
            programData = Environment.GetEnvironmentVariable("ProgramData") ?? @"C:\ProgramData";
        return programData.TrimEnd('\\', '/') + @"\TsubasaSharp\logs\server-service.log";
    }

    private static bool TryParseOptions(ReadOnlySpan<string> args, ParsedServiceCommandLine parsed, out string error)
    {
        error = string.Empty;
        for (int index = 0; index < args.Length; index++)
        {
            string argument = args[index];
            switch (argument)
            {
                case "--config":
                    if (!TryTakeValue(args, ref index, out string? config)) { error = "--config requires a non-empty file path."; return false; }
                    if (parsed.ConfigPath is not null) { error = "--config may be specified only once."; return false; }
                    parsed.ConfigPath = config;
                    break;
                case "--name":
                    if (!TryTakeValue(args, ref index, out string? name)) { error = "--name requires a non-empty value."; return false; }
                    if (parsed.Name is not null) { error = "--name may be specified only once."; return false; }
                    parsed.Name = name;
                    break;
                case "--user":
                    if (!TryTakeValue(args, ref index, out string? user)) { error = "--user requires a non-empty value."; return false; }
                    if (parsed.User is not null) { error = "--user may be specified only once."; return false; }
                    parsed.User = user;
                    break;
                case "--group":
                    if (!TryTakeValue(args, ref index, out string? group)) { error = "--group requires a non-empty value."; return false; }
                    if (parsed.Group is not null) { error = "--group may be specified only once."; return false; }
                    parsed.Group = group;
                    break;
                case "--log":
                    if (!TryTakeValue(args, ref index, out string? log)) { error = "--log requires a non-empty file path."; return false; }
                    if (parsed.LogPath is not null) { error = "--log may be specified only once."; return false; }
                    parsed.LogPath = log;
                    break;
                case "--no-start":
                    parsed.NoStart = true;
                    break;
                case "--dry-run":
                    parsed.DryRun = true;
                    break;
                default:
                    error = "unknown service option: " + argument;
                    return false;
            }
        }
        return true;
    }

    private static bool TryTakeValue(ReadOnlySpan<string> args, ref int index, out string value)
    {
        if (index + 1 >= args.Length || string.IsNullOrEmpty(args[index + 1]) || args[index + 1].StartsWith("--", StringComparison.Ordinal))
        {
            value = string.Empty;
            return false;
        }
        value = args[++index];
        return true;
    }

    private static bool ValidateForOperation(string operation, ParsedServiceCommandLine parsed, out string error)
    {
        error = string.Empty;
        if (operation != "install")
        {
            if (parsed.ConfigPath is not null) { error = "--config is valid only with install."; return false; }
            if (parsed.User is not null) { error = "--user is valid only with install."; return false; }
            if (parsed.Group is not null) { error = "--group is valid only with install."; return false; }
            if (parsed.LogPath is not null) { error = "--log is valid only with install."; return false; }
            if (parsed.NoStart) { error = "--no-start is valid only with install."; return false; }
            if (parsed.DryRun) { error = "--dry-run is valid only with install."; return false; }
            return true;
        }
        if (parsed.ConfigPath is null)
        {
            error = "service install requires --config <file>.";
            return false;
        }
        return true;
    }

    private sealed class ParsedServiceCommandLine
    {
        internal string? ConfigPath { get; set; }
        internal string? Name { get; set; }
        internal string? User { get; set; }
        internal string? Group { get; set; }
        internal string? LogPath { get; set; }
        internal bool NoStart { get; set; }
        internal bool DryRun { get; set; }
    }
}
