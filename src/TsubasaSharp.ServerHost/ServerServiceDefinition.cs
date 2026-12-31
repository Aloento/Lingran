using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace TsubasaSharp.ServerHost;

internal enum ServerServicePlatform
{
    Linux,
    MacOs,
    Windows,
}

internal enum ServerServiceInstallOutcome
{
    Started,
    Restarted,
    InstalledNotStarted,
}

internal enum ServerServiceUninstallOutcome
{
    Uninstalled,
    NotInstalled,
}

internal static class ServerServiceErrorCodes
{
    public const string InvalidArgument = "service.invalid_argument";
    public const string UnsupportedPlatform = "service.unsupported_platform";
    public const string PrivilegeRequired = "service.privilege_required";
    public const string MissingProgram = "service.missing_program";
    public const string MissingTool = "service.missing_tool";
    public const string ServiceManagerUnavailable = "service.service_manager_unavailable";
    public const string CommandFailed = "service.command_failed";
    public const string ReadbackFailed = "service.readback_failed";
    public const string IoFailed = "service.io_failed";
    public const string AlreadyInstalled = "service.already_installed";
}

/// <summary>Fail-closed service-management error; messages never include raw command output or secrets.</summary>
internal sealed class ServerServiceException : Exception
{
    internal ServerServiceException(string code, string message) : base(message) => Code = code;
    internal ServerServiceException(string code, string message, Exception innerException) : base(message, innerException) => Code = code;
    internal string Code { get; }
}

internal static class ServerServiceNames
{
    internal const string DefaultServiceName = "tsubasa-sharp-server";
    private static readonly Regex NamePattern = new("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", RegexOptions.CultureInvariant);
    private static readonly Regex AccountPattern = new("^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$", RegexOptions.CultureInvariant);
    private static readonly Regex WindowsRootedPattern = new(@"^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)", RegexOptions.CultureInvariant);

    internal static string ValidateServiceName(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 128 || !NamePattern.IsMatch(value))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument,
                "Service name must be 1-128 characters of letters, digits, '.', '_' or '-' and start with a letter or digit.");
        return value;
    }

    internal static string ValidateAccount(string? value, string label)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 64 || !AccountPattern.IsMatch(value))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument,
                "Invalid " + label + ": names must be 1-64 characters of letters, digits, '.', '_' or '-' and start with a letter, digit or underscore.");
        return value;
    }

    internal static string ValidatePosixPath(string? value, string label, bool allowRoot, bool systemdPath = false)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, label + " must be a non-empty absolute path.");
        if (value.Length > 1024 || value[0] != '/' || value.Any(char.IsControl) || value.Contains('\\'))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument,
                label + " must be an absolute POSIX path without control characters or backslashes.");
        if (systemdPath && (value.Contains('%') || value.Contains('"')))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument,
                label + " contains characters not supported by the systemd unit (percent or double quote).");
        if (value == "/")
        {
            if (allowRoot) return value;
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, label + " must not be the filesystem root.");
        }
        if (value.EndsWith('/'))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, label + " must not end with '/'.");
        foreach (string segment in value.Split('/').Skip(1))
        {
            if (segment.Length == 0 || segment is "." or "..")
                throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument,
                    label + " must be canonical with no empty, '.' or '..' segments.");
        }
        return value;
    }

    internal static string ValidateWindowsPath(string? value, string label)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, label + " must be a non-empty absolute Windows path.");
        if (value.Length > 4096 || value.Any(char.IsControl) || value.Contains('"'))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument,
                label + " must be an absolute Windows path without control characters or double quotes.");
        if (!WindowsRootedPattern.IsMatch(value))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument,
                label + " must be an absolute Windows path (drive-letter or UNC).");
        if (value.EndsWith('\\') || value.EndsWith('/'))
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, label + " must not end with a path separator.");
        if (value.IndexOfAny(['*', '?', '<', '>', '|']) >= 0)
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, label + " contains characters not valid in a Windows file path.");
        return value;
    }

    internal static string GetWindowsDirectoryName(string path)
    {
        int index = path.LastIndexOfAny(['\\', '/']);
        if (index < 0) return string.Empty;
        if (index == 2 && path.Length > 2 && path[1] == ':') return path[..3];
        return path[..index];
    }
}

/// <summary>
/// Validated, immutable service description and deterministic renderers for systemd units, launchd plists and
/// Windows SCM registration. All service-manager operations live in C# in <see cref="LinuxSystemdServiceInstaller"/>,
/// <see cref="MacOsLaunchdServiceInstaller"/> and <see cref="WindowsScmServiceInstaller"/>; no shell or PowerShell
/// helper script is shipped or generated.
/// </summary>
internal sealed record ServerServiceDefinition
{
    public required ServerServicePlatform Platform { get; init; }
    public required string ServiceName { get; init; }
    public required string ServerExecutablePath { get; init; }
    public required string ConfigPath { get; init; }
    public string? WorkingDirectory { get; init; }
    public string? UserName { get; init; }
    public string? GroupName { get; init; }
    public bool AllowExternalCertificateFiles { get; init; } = true;
    public string? WindowsLogPath { get; init; }

    public string SystemdUnitPath(LinuxSystemdLayout layout)
    {
        ArgumentNullException.ThrowIfNull(layout);
        Validate();
        return layout.UnitPath(ServiceName);
    }

    public string LaunchdPlistPath(MacOsLaunchdLayout layout)
    {
        ArgumentNullException.ThrowIfNull(layout);
        Validate();
        return layout.PlistPath(ServiceName);
    }

    public void Validate()
    {
        ServerServiceNames.ValidateServiceName(ServiceName);
        switch (Platform)
        {
            case ServerServicePlatform.Linux:
                ServerServiceNames.ValidatePosixPath(ServerExecutablePath, "Server executable path", allowRoot: false, systemdPath: true);
                ServerServiceNames.ValidatePosixPath(ConfigPath, "Configuration path", allowRoot: false, systemdPath: true);
                if (WorkingDirectory is null)
                    throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "A Linux service definition requires a working directory.");
                ServerServiceNames.ValidatePosixPath(WorkingDirectory, "Working directory", allowRoot: true, systemdPath: true);
                if (UserName is null) throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "A Linux service definition requires a user name.");
                if (GroupName is null) throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "A Linux service definition requires a group name.");
                ServerServiceNames.ValidateAccount(UserName, "user name");
                ServerServiceNames.ValidateAccount(GroupName, "group name");
                if (WindowsLogPath is not null)
                    throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "A Windows service log path is supported only on Windows.");
                break;
            case ServerServicePlatform.MacOs:
                ServerServiceNames.ValidatePosixPath(ServerExecutablePath, "Server executable path", allowRoot: false);
                ServerServiceNames.ValidatePosixPath(ConfigPath, "Configuration path", allowRoot: false);
                if (WorkingDirectory is null)
                    throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "A macOS service definition requires a working directory.");
                ServerServiceNames.ValidatePosixPath(WorkingDirectory, "Working directory", allowRoot: true);
                if (UserName is null) throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "A macOS service definition requires a user name.");
                ServerServiceNames.ValidateAccount(UserName, "user name");
                if (GroupName is not null) ServerServiceNames.ValidateAccount(GroupName, "group name");
                if (WindowsLogPath is not null)
                    throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "A Windows service log path is supported only on Windows.");
                break;
            case ServerServicePlatform.Windows:
                ServerServiceNames.ValidateWindowsPath(ServerExecutablePath, "Server executable path");
                ServerServiceNames.ValidateWindowsPath(ConfigPath, "Configuration path");
                if (WindowsLogPath is null)
                    throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "A Windows service definition requires a Windows service log path.");
                ServerServiceNames.ValidateWindowsPath(WindowsLogPath, "Windows service log path");
                if (UserName is not null || GroupName is not null)
                    throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "User and group names are supported only on Linux and macOS; the Windows service runs as LocalSystem.");
                break;
            default:
                throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "Unsupported service platform.");
        }
    }

    public string RenderSystemdUnit()
    {
        if (Platform != ServerServicePlatform.Linux)
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "Only Linux service definitions render a systemd unit.");
        Validate();
        var builder = new StringBuilder();
        builder.Append("[Unit]\n");
        builder.Append("Description=Tsubasa-Sharp ServerHost (").Append(ServiceName).Append(")\n");
        builder.Append("After=network-online.target\n");
        builder.Append("Wants=network-online.target\n");
        builder.Append('\n');
        builder.Append("[Service]\n");
        builder.Append("Type=simple\n");
        builder.Append("User=").Append(UserName).Append('\n');
        builder.Append("Group=").Append(GroupName).Append('\n');
        builder.Append("WorkingDirectory=").Append(WorkingDirectory).Append('\n');
        builder.Append("ExecStart=\"").Append(ServerExecutablePath).Append("\" serve --config \"").Append(ConfigPath).Append('"');
        if (AllowExternalCertificateFiles) builder.Append(" --allow-external-certificate-files");
        builder.Append('\n');
        builder.Append("Restart=on-failure\n");
        builder.Append("RestartSec=5\n");
        builder.Append("KillSignal=SIGINT\n");
        builder.Append("TimeoutStopSec=30\n");
        builder.Append("LimitNOFILE=65536\n");
        builder.Append("NoNewPrivileges=true\n");
        builder.Append("PrivateTmp=true\n");
        builder.Append('\n');
        builder.Append("[Install]\n");
        builder.Append("WantedBy=multi-user.target\n");
        return builder.ToString();
    }

    public byte[] RenderLaunchdPlistBytes()
    {
        if (Platform != ServerServicePlatform.MacOs)
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "Only macOS service definitions render a launchd plist.");
        Validate();
        var arguments = new List<string>(5) { ServerExecutablePath, "serve", "--config", ConfigPath };
        if (AllowExternalCertificateFiles) arguments.Add("--allow-external-certificate-files");
        var dictionary = new XElement("dict",
            new XElement("key", "Label"), new XElement("string", ServiceName),
            new XElement("key", "ProgramArguments"), new XElement("array", arguments.Select(static argument => new XElement("string", argument))),
            new XElement("key", "WorkingDirectory"), new XElement("string", WorkingDirectory!),
            new XElement("key", "UserName"), new XElement("string", UserName!));
        if (GroupName is not null)
        {
            dictionary.Add(new XElement("key", "GroupName"), new XElement("string", GroupName));
        }
        dictionary.Add(
            new XElement("key", "RunAtLoad"), new XElement("true"),
            new XElement("key", "KeepAlive"), new XElement("dict", new XElement("key", "SuccessfulExit"), new XElement("false")),
            new XElement("key", "StandardOutPath"), new XElement("string", "/var/log/" + ServiceName + ".out.log"),
            new XElement("key", "StandardErrorPath"), new XElement("string", "/var/log/" + ServiceName + ".err.log"));
        var document = new XDocument(
            new XDeclaration("1.0", "utf-8", null),
            new XDocumentType("plist", "-//Apple//DTD PLIST 1.0//EN", "http://www.apple.com/DTDs/PropertyList-1.0.dtd", null),
            new XElement("plist", new XAttribute("version", "1.0"), dictionary));
        using var stream = new MemoryStream();
        var settings = new XmlWriterSettings
        {
            Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            Indent = true,
            IndentChars = "    ",
            NewLineChars = "\n",
            NewLineHandling = NewLineHandling.Replace,
            CloseOutput = false,
        };
        using (XmlWriter writer = XmlWriter.Create(stream, settings)) document.Save(writer);
        byte[] bytes = stream.ToArray();
        Array.Resize(ref bytes, bytes.Length + 1);
        bytes[^1] = (byte)'\n';
        return bytes;
    }

    public string RenderLaunchdPlist() => Encoding.UTF8.GetString(RenderLaunchdPlistBytes());

    public string RenderWindowsServiceCommandLine()
    {
        if (Platform != ServerServicePlatform.Windows)
            throw new ServerServiceException(ServerServiceErrorCodes.InvalidArgument, "Only Windows service definitions render a Windows service command line.");
        Validate();
        var builder = new StringBuilder();
        builder.Append(QuoteWindowsArgument(ServerExecutablePath));
        builder.Append(" --windows-service ").Append(ServiceName);
        builder.Append(" --windows-service-log ").Append(QuoteWindowsArgument(WindowsLogPath!));
        builder.Append(" serve --config ").Append(QuoteWindowsArgument(ConfigPath));
        if (AllowExternalCertificateFiles) builder.Append(" --allow-external-certificate-files");
        return builder.ToString();
    }

    public IReadOnlyList<string> BuildScCreateArguments()
    {
        Validate();
        return
        [
            "create",
            ServiceName,
            "binPath=",
            RenderWindowsServiceCommandLine(),
            "start=",
            "auto",
            "DisplayName=",
            "Tsubasa-Sharp ServerHost (" + ServiceName + ")",
        ];
    }

    public IReadOnlyList<string> BuildScFailureArguments()
    {
        Validate();
        return ["failure", ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/30000"];
    }

    public string RenderWindowsInstallPreview(bool startService)
    {
        Validate();
        var builder = new StringBuilder();
        builder.Append("Service name: ").Append(ServiceName).Append('\n');
        builder.Append("Server executable: ").Append(ServerExecutablePath).Append('\n');
        builder.Append("Configuration file: ").Append(ConfigPath).Append('\n');
        builder.Append("Log file: ").Append(WindowsLogPath).Append('\n');
        builder.Append("Windows service command line: ").Append(RenderWindowsServiceCommandLine()).Append('\n');
        builder.Append("sc.exe ").Append(string.Join(" ", BuildScCreateArguments().Select(QuoteWindowsArgument))).Append('\n');
        builder.Append("sc.exe ").Append(string.Join(" ", BuildScFailureArguments().Select(QuoteWindowsArgument))).Append('\n');
        if (startService)
            builder.Append("sc.exe ").Append(QuoteWindowsArgument("start")).Append(' ').Append(QuoteWindowsArgument(ServiceName)).Append('\n');
        else
            builder.Append("# --no-start: the installed service will not be started.\n");
        return builder.ToString();
    }

    internal static string QuoteWindowsArgument(string argument)
    {
        ArgumentNullException.ThrowIfNull(argument);
        var builder = new StringBuilder(argument.Length + 2);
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
            if (backslashes > 0)
            {
                builder.Append('\\', backslashes);
                backslashes = 0;
            }
            builder.Append(character);
        }
        if (backslashes > 0) builder.Append('\\', backslashes * 2);
        builder.Append('"');
        return builder.ToString();
    }
}

internal sealed record LinuxSystemdLayout
{
    public string UnitDirectory { get; init; } = "/etc/systemd/system";
    public string RunDirectory { get; init; } = "/run/systemd/system";
    public string SystemctlPath { get; init; } = "/usr/bin/systemctl";
    public string? AlternateSystemctlPath { get; init; } = "/bin/systemctl";

    public string UnitPath(string serviceName) => UnitDirectory + "/" + serviceName + ".service";

    public void Validate()
    {
        ServerServiceNames.ValidatePosixPath(UnitDirectory, "systemd unit directory", allowRoot: false);
        ServerServiceNames.ValidatePosixPath(RunDirectory, "systemd run directory", allowRoot: false);
        ServerServiceNames.ValidatePosixPath(SystemctlPath, "systemctl path", allowRoot: false);
        if (AlternateSystemctlPath is not null)
            ServerServiceNames.ValidatePosixPath(AlternateSystemctlPath, "alternate systemctl path", allowRoot: false);
    }
}

internal sealed record MacOsLaunchdLayout
{
    public string LaunchDaemonDirectory { get; init; } = "/Library/LaunchDaemons";
    public string LaunchctlPath { get; init; } = "/bin/launchctl";
    public string PlutilPath { get; init; } = "/usr/bin/plutil";
    public string ChownPath { get; init; } = "/usr/sbin/chown";

    public string PlistPath(string label) => LaunchDaemonDirectory + "/" + label + ".plist";

    public void Validate()
    {
        ServerServiceNames.ValidatePosixPath(LaunchDaemonDirectory, "launchd LaunchDaemon directory", allowRoot: false);
        ServerServiceNames.ValidatePosixPath(LaunchctlPath, "launchctl path", allowRoot: false);
        ServerServiceNames.ValidatePosixPath(PlutilPath, "plutil path", allowRoot: false);
        ServerServiceNames.ValidatePosixPath(ChownPath, "chown path", allowRoot: false);
    }
}

internal sealed record WindowsScmLayout
{
    public string ScExePath { get; init; } = DefaultScExePath();

    public void Validate() => ServerServiceNames.ValidateWindowsPath(ScExePath, "sc.exe path");

    internal static string DefaultScExePath()
    {
        if (OperatingSystem.IsWindows())
        {
            string systemDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);
            if (!string.IsNullOrWhiteSpace(systemDirectory))
                return systemDirectory.TrimEnd('\\', '/') + "\\sc.exe";
        }
        return @"C:\Windows\System32\sc.exe";
    }
}

