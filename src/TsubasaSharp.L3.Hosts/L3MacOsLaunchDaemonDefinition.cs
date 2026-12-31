using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Filesystem layout and system-tool paths for one macOS L3 gateway LaunchDaemon. The defaults target system-wide
/// LaunchDaemon installation under /Library; tests may supply an isolated layout. Paths are strict macOS-style absolute
/// POSIX paths so a rendered plist cannot silently contain a relative or non-canonical target.
/// </summary>
public sealed record L3MacOsLaunchDaemonLayout
{
    public const string DefaultLabel = "com.tsubasasharp.l3-gateway";

    public string Label { get; init; } = DefaultLabel;
    public string LaunchDaemonDirectory { get; init; } = "/Library/LaunchDaemons";
    public string OwnershipDirectory { get; init; } = "/Library/Application Support/TsubasaSharp/launchd";
    public string LogDirectory { get; init; } = "/Library/Logs/TsubasaSharp";
    public string LaunchctlPath { get; init; } = "/bin/launchctl";
    public string PlutilPath { get; init; } = "/usr/bin/plutil";
    public string ChownPath { get; init; } = "/usr/sbin/chown";

    public string PlistPath => LaunchDaemonDirectory + "/" + Label + ".plist";
    public string OwnershipPath => OwnershipDirectory + "/" + Label + ".json";
    public string StandardOutputPath => LogDirectory + "/" + Label + ".out.log";
    public string StandardErrorPath => LogDirectory + "/" + Label + ".err.log";

    public void Validate()
    {
        L3MacOsLaunchDaemonDefinition.ValidateLabel(Label);
        L3MacOsLaunchDaemonDefinition.ValidateAbsoluteUnixPath(LaunchDaemonDirectory, nameof(LaunchDaemonDirectory), allowRoot: false);
        L3MacOsLaunchDaemonDefinition.ValidateAbsoluteUnixPath(OwnershipDirectory, nameof(OwnershipDirectory), allowRoot: false);
        L3MacOsLaunchDaemonDefinition.ValidateAbsoluteUnixPath(LogDirectory, nameof(LogDirectory), allowRoot: false);
        L3MacOsLaunchDaemonDefinition.ValidateAbsoluteUnixPath(LaunchctlPath, nameof(LaunchctlPath), allowRoot: false);
        L3MacOsLaunchDaemonDefinition.ValidateAbsoluteUnixPath(PlutilPath, nameof(PlutilPath), allowRoot: false);
        L3MacOsLaunchDaemonDefinition.ValidateAbsoluteUnixPath(ChownPath, nameof(ChownPath), allowRoot: false);
    }
}

/// <summary>
/// Immutable, validated LaunchDaemon description and deterministic plist renderer. It writes only the values needed
/// to run one root daemon: fixed root/wheel identity, RunAtLoad+KeepAlive, bounded throttle, standard logging, and
/// .NET diagnostics disabled for the process. No secrets or environment-derived paths are included.
/// </summary>
public sealed record L3MacOsLaunchDaemonDefinition
{
    private static readonly Regex LabelPattern = new("^[a-z][a-z0-9-]*(\\.[a-z0-9][a-z0-9-]*)+$", RegexOptions.CultureInvariant);

    public required IReadOnlyList<string> ProgramArguments { get; init; }
    public string? WorkingDirectory { get; init; }
    public L3MacOsLaunchDaemonLayout Layout { get; init; } = new();

    public string StandardOutputPath => Layout.StandardOutputPath;
    public string StandardErrorPath => Layout.StandardErrorPath;

    /// <summary>Builds the launchd command for the explicit L3 gateway server configuration.</summary>
    public static L3MacOsLaunchDaemonDefinition ForL3Gateway(
        string serverExecutablePath,
        string configPath,
        bool allowExternalCertificateFiles = false,
        string? secretFileRoot = null,
        L3MacOsLaunchDaemonLayout? layout = null)
    {
        ArgumentNullException.ThrowIfNull(serverExecutablePath);
        ArgumentNullException.ThrowIfNull(configPath);
        layout ??= new L3MacOsLaunchDaemonLayout();
        ValidateAbsoluteUnixPath(serverExecutablePath, nameof(serverExecutablePath), allowRoot: false);
        ValidateAbsoluteUnixPath(configPath, nameof(configPath), allowRoot: false);
        var arguments = new List<string>(7) { serverExecutablePath, "serve", "--config", configPath };
        if (allowExternalCertificateFiles) arguments.Add("--allow-external-certificate-files");
        if (secretFileRoot is not null)
        {
            ValidateAbsoluteUnixPath(secretFileRoot, nameof(secretFileRoot), allowRoot: false);
            arguments.Add("--secret-file-root");
            arguments.Add(secretFileRoot);
        }
        return new L3MacOsLaunchDaemonDefinition
        {
            ProgramArguments = arguments.ToArray(),
            WorkingDirectory = GetUnixDirectoryName(configPath),
            Layout = layout,
        };
    }

    public void Validate()
    {
        ArgumentNullException.ThrowIfNull(Layout);
        Layout.Validate();
        ArgumentNullException.ThrowIfNull(ProgramArguments);
        if (ProgramArguments.Count is < 1 or > 64)
            throw new ArgumentException("ProgramArguments must contain 1..64 entries.", nameof(ProgramArguments));
        for (int index = 0; index < ProgramArguments.Count; index++)
        {
            string argument = ProgramArguments[index];
            if (argument is null || argument.Length == 0 || argument.Length > 4096 || argument.Any(char.IsControl))
                throw new ArgumentException("Every ProgramArguments entry must be a non-empty string without control characters.", nameof(ProgramArguments));
        }
        ValidateAbsoluteUnixPath(ProgramArguments[0], nameof(ProgramArguments), allowRoot: false);
        if (WorkingDirectory is not null)
            ValidateAbsoluteUnixPath(WorkingDirectory, nameof(WorkingDirectory), allowRoot: true);
    }

    /// <summary>Returns deterministic UTF-8 plist bytes (no BOM, LF line endings, XML-escaped strings).</summary>
    public byte[] RenderPlistBytes()
    {
        Validate();
        var dictionary = new XElement("dict",
            new XElement("key", "Label"),
            new XElement("string", Layout.Label),
            new XElement("key", "ProgramArguments"),
            new XElement("array", ProgramArguments.Select(static argument => new XElement("string", argument))),
            new XElement("key", "RunAtLoad"),
            new XElement("true"),
            new XElement("key", "KeepAlive"),
            new XElement("true"),
            new XElement("key", "LimitLoadToSessionType"),
            new XElement("string", "System"),
            new XElement("key", "ProcessType"),
            new XElement("string", "Standard"),
            new XElement("key", "ThrottleInterval"),
            new XElement("integer", 10),
            new XElement("key", "UserName"),
            new XElement("string", "root"),
            new XElement("key", "GroupName"),
            new XElement("string", "wheel"),
            new XElement("key", "Umask"),
            new XElement("integer", 63),
            new XElement("key", "EnvironmentVariables"),
            new XElement("dict",
                new XElement("key", "DOTNET_EnableDiagnostics"),
                new XElement("string", "0")));
        if (WorkingDirectory is not null)
        {
            dictionary.Add(
                new XElement("key", "WorkingDirectory"),
                new XElement("string", WorkingDirectory));
        }
        dictionary.Add(
            new XElement("key", "StandardOutPath"),
            new XElement("string", StandardOutputPath),
            new XElement("key", "StandardErrorPath"),
            new XElement("string", StandardErrorPath));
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

    public string RenderPlist() => Encoding.UTF8.GetString(RenderPlistBytes());

    public static string Sha256Hex(ReadOnlySpan<byte> content) => Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();

    internal static void ValidateLabel(string? label)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(label, nameof(label));
        if (label.Length > 128 || !LabelPattern.IsMatch(label) || label.Split('.').Any(static part => part.Length > 63))
            throw new ArgumentException("Label must be a lowercase dot-separated launchd label with alphanumeric segments (3..128 characters).", nameof(label));
    }

    internal static void ValidateAbsoluteUnixPath(string? value, string name, bool allowRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value, name);
        if (value.Length > 1024 || value[0] != '/' || value.Any(char.IsControl) || value.Contains('\\'))
            throw new ArgumentException("Path must be an absolute macOS-style POSIX path without control characters or backslashes.", name);
        if (value == "/")
        {
            if (allowRoot) return;
            throw new ArgumentException("Path must not be the filesystem root.", name);
        }
        if (value.EndsWith('/'))
            throw new ArgumentException("Path must not have a trailing slash.", name);
        foreach (string segment in value.Split('/').Skip(1))
        {
            if (segment.Length == 0 || segment is "." or "..")
                throw new ArgumentException("Path must be canonical: no empty, '.' or '..' segments.", name);
        }
    }

    private static string GetUnixDirectoryName(string path)
    {
        int slash = path.LastIndexOf('/');
        return slash <= 0 ? "/" : path[..slash];
    }
}
