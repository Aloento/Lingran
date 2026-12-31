using System.Globalization;
using TsubasaSharp.Config;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.ServerHost;

/// <summary>
/// macOS LaunchDaemon packaging command for the explicit QUIC-L3/1 gateway. render/install validate the strict server
/// document and macOS gateway option mapping before producing or installing a service definition. install/uninstall/
/// status operate only on the system launchd domain and require root on macOS; foreign or modified files are never
/// touched. status and uninstall never need the configuration file.
/// </summary>
internal static class ServerHostMacOsServiceCommandLine
{
    internal const string Usage =
        "Usage:\n" +
        "  TsubasaSharp.ServerHost service render    --config <file> [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>] [--server-executable <file>]\n" +
        "  TsubasaSharp.ServerHost service install   --config <file> [--allow-external-certificate-files] [--secret-file-root <dir>] [--label <label>]\n" +
        "  TsubasaSharp.ServerHost service status    [--label <label>]\n" +
        "  TsubasaSharp.ServerHost service uninstall [--label <label>]\n" +
        "\n" +
        "Service options:\n" +
        "  --config <file>                     Explicit server JSON with an l3 section (render/install; required)\n" +
        "  --allow-external-certificate-files  Persist the matching serve flag in the LaunchDaemon\n" +
        "  --secret-file-root <dir>            Persist the matching serve flag in the LaunchDaemon\n" +
        "  --label <label>                     LaunchDaemon label (default com.tsubasasharp.l3-gateway)\n" +
        "  --server-executable <file>          Render-only override for the ServerHost executable path\n" +
        "  --help, -h                          Show this help\n" +
        "\n" +
        "render writes only the plist XML to stdout; warnings go to stderr. install uses this ServerHost executable,\n" +
        "writes an ownership record and plist under /Library, validates with plutil and bootstraps launchd. Uninstall\n" +
        "refuses foreign or modified files and leaves configuration, logs and state directories untouched.\n";

    public static async Task<int> RunAsync(
        string[] args, TextWriter output, TextWriter error, ServerHostOptions? suppliedOptions, CancellationToken cancellationToken)
    {
        if (args.Length < 2)
        {
            error.WriteLine("error: a service command is required.");
            error.Write(Usage);
            return 2;
        }
        if (args.Skip(1).Any(static arg => arg is "--help" or "-h"))
        {
            output.Write(Usage);
            output.Flush();
            return 0;
        }
        string operation = args[1];
        if (operation is not ("render" or "install" or "status" or "uninstall"))
        {
            error.WriteLine("error: unknown service command.");
            error.Write(Usage);
            return 2;
        }
        var parsed = new ParsedServiceCommandLine();
        if (!TryParseOptions(operation, args.AsSpan(2), parsed, out string parseError))
        {
            error.WriteLine("error: " + parseError);
            return 2;
        }
        string label = parsed.Label ?? L3MacOsLaunchDaemonLayout.DefaultLabel;
        L3MacOsLaunchDaemonLayout layout;
        try
        {
            layout = new L3MacOsLaunchDaemonLayout { Label = label };
            layout.Validate();
        }
        catch (ArgumentException)
        {
            error.WriteLine("error: --label is invalid.");
            return 2;
        }

        if (operation is "render" or "install")
        {
            if (parsed.ConfigPath is null)
            {
                error.WriteLine("error: --config <file> is required.");
                return 2;
            }
            ServerHostOptions options;
            try
            {
                options = BuildOptions(parsed, suppliedOptions);
            }
            catch (ArgumentException)
            {
                error.WriteLine("error: --secret-file-root is invalid.");
                return 2;
            }
            ValidatedConfig? validated = await ValidateConfigurationAsync(operation, parsed.ConfigPath, options, error, cancellationToken).ConfigureAwait(false);
            if (validated is null) return 1;
            foreach (string warning in validated.Warnings) error.WriteLine("warning: " + SingleLine(warning));
            string? executable = operation == "render"
                ? parsed.ServerExecutable ?? Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "TsubasaSharp.ServerHost")
                : Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(executable))
            {
                error.WriteLine("error: the ServerHost executable path is unavailable.");
                return 1;
            }
            L3MacOsLaunchDaemonDefinition definition;
            try
            {
                definition = L3MacOsLaunchDaemonDefinition.ForL3Gateway(
                    executable, parsed.ConfigPath, parsed.AllowExternalCertificateFiles, parsed.SecretFileRoot, layout);
            }
            catch (ArgumentException)
            {
                error.WriteLine("error: service paths must be canonical absolute macOS paths.");
                return 2;
            }
            if (operation == "render")
            {
                output.Write(definition.RenderPlist());
                output.Flush();
                return 0;
            }
            if (string.Equals(Path.GetFileName(executable), "dotnet", StringComparison.OrdinalIgnoreCase))
            {
                error.WriteLine("error: run service install from the self-contained ServerHost executable, not the dotnet host.");
                return 1;
            }
            return await RunLifecycleAsync("install", layout, definition, output, error, cancellationToken).ConfigureAwait(false);
        }
        if (operation == "status" || operation == "uninstall")
            return await RunLifecycleAsync(operation, layout, null, output, error, cancellationToken).ConfigureAwait(false);
        return 2;
    }

    private static async Task<int> RunLifecycleAsync(
        string operation, L3MacOsLaunchDaemonLayout layout, L3MacOsLaunchDaemonDefinition? definition,
        TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        try
        {
            var installer = new L3MacOsLaunchDaemonInstaller();
            if (operation == "install")
            {
                L3MacOsLaunchDaemonInstallOutcome outcome = await installer.InstallAsync(definition!, cancellationToken).ConfigureAwait(false);
                output.WriteLine("service: installed label=" + layout.Label + " outcome=" + outcome.ToString().ToLowerInvariant());
                output.Flush();
                return 0;
            }
            if (operation == "uninstall")
            {
                L3MacOsLaunchDaemonUninstallOutcome outcome = await installer.UninstallAsync(layout, cancellationToken).ConfigureAwait(false);
                output.WriteLine("service: " + (outcome == L3MacOsLaunchDaemonUninstallOutcome.Uninstalled ? "uninstalled" : "not-installed") + " label=" + layout.Label);
                output.Flush();
                return 0;
            }
            L3MacOsLaunchDaemonStatus status = await installer.GetStatusAsync(layout, cancellationToken).ConfigureAwait(false);
            output.WriteLine("service: label=" + layout.Label
                + " plist=" + (status.PlistExists ? "true" : "false")
                + " record=" + (status.OwnershipRecordExists ? "true" : "false")
                + " ownership=" + status.Ownership.ToString().ToLowerInvariant()
                + " loaded=" + (status.Loaded ? "true" : "false"));
            output.Flush();
            return 0;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            error.WriteLine("error: service operation was cancelled.");
            return 1;
        }
        catch (L3MacOsLaunchDaemonException exception)
        {
            error.WriteLine("error: " + exception.Code + ": " + SingleLine(exception.Message));
            error.Flush();
            return 1;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or PlatformNotSupportedException or ArgumentException or InvalidOperationException)
        {
            error.WriteLine("error: service operation failed (" + exception.GetType().Name + ").");
            error.Flush();
            return 1;
        }
    }

    private static ServerHostOptions BuildOptions(ParsedServiceCommandLine parsed, ServerHostOptions? supplied)
        => new()
        {
            AllowExternalCertificateFiles = parsed.AllowExternalCertificateFiles || supplied?.AllowExternalCertificateFiles == true,
            AllowTls12Compatibility = supplied?.AllowTls12Compatibility ?? false,
            FileSecretResolver = parsed.SecretFileRoot is not null ? new FileSecretResolver(parsed.SecretFileRoot) : supplied?.FileSecretResolver,
            EnvironmentSecretResolver = supplied?.EnvironmentSecretResolver ?? new EnvironmentSecretResolver(),
            CertificateMaterialProvider = supplied?.CertificateMaterialProvider,
            LoggerFactory = supplied?.LoggerFactory,
            Acme = supplied?.Acme,
            L3GatewayBackendFactory = supplied?.L3GatewayBackendFactory,
            L3MacOsGatewayBackendFactory = supplied?.L3MacOsGatewayBackendFactory,
            L3WindowsGatewayBackendFactory = supplied?.L3WindowsGatewayBackendFactory,
        };

    private static async Task<ValidatedConfig?> ValidateConfigurationAsync(
        string operation, string configPath, ServerHostOptions options, TextWriter error, CancellationToken cancellationToken)
    {
        ServerConfigurationLoadResult loaded = await ServerHostConfigurationLoader.LoadAsync(configPath, cancellationToken).ConfigureAwait(false);
        if (!loaded.IsValid)
        {
            WriteDiagnostics(error, loaded.Diagnostics);
            error.WriteLine("service: rejected");
            error.Flush();
            return null;
        }
        ServerConfig configuration = loaded.Configuration!;
        if (configuration.L3 is null)
        {
            error.WriteLine("error: host.l3_options_invalid [$.l3]: an l3 server configuration section is required.");
            error.WriteLine("service: rejected");
            error.Flush();
            return null;
        }
        ServerHostCheckResult check = await ServerHostCheck.CheckAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        if (!check.Succeeded)
        {
            WriteDiagnostics(error, check.Diagnostics);
            error.WriteLine("service: rejected");
            error.Flush();
            return null;
        }
        L3ServerConfiguredOptions l3 = await L3ServerConfiguration.CreateAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        if (!l3.Succeeded || l3.MacOsGatewayOptions is null)
        {
            IReadOnlyList<HostDiagnostic> diagnostics = l3.Diagnostics.Count > 0 ? l3.Diagnostics
                : [new HostDiagnostic(HostErrorCodes.L3PlatformUnsupported, "$.l3", "The service command requires a macOS L3 gateway configuration.")];
            WriteDiagnostics(error, diagnostics);
            error.WriteLine("service: rejected");
            error.Flush();
            return null;
        }
        return new ValidatedConfig(check.Warnings);
    }

    private static bool TryParseOptions(
        string operation, ReadOnlySpan<string> args, ParsedServiceCommandLine parsed, out string error)
    {
        error = string.Empty;
        for (int index = 0; index < args.Length; index++)
        {
            string argument = args[index];
            switch (argument)
            {
                case "--config":
                    if (operation is not ("render" or "install"))
                    {
                        error = "--config is accepted only by service render and service install.";
                        return false;
                    }
                    if (!TryTakeValue(args, ref index, out string configPath))
                    {
                        error = "--config requires a non-empty file path.";
                        return false;
                    }
                    if (parsed.ConfigPath is not null)
                    {
                        error = "--config may be specified only once.";
                        return false;
                    }
                    parsed.ConfigPath = configPath;
                    break;
                case "--secret-file-root":
                    if (operation is not ("render" or "install"))
                    {
                        error = "--secret-file-root is accepted only by service render and service install.";
                        return false;
                    }
                    if (!TryTakeValue(args, ref index, out string secretRoot))
                    {
                        error = "--secret-file-root requires a non-empty directory.";
                        return false;
                    }
                    if (parsed.SecretFileRoot is not null)
                    {
                        error = "--secret-file-root may be specified only once.";
                        return false;
                    }
                    parsed.SecretFileRoot = secretRoot;
                    break;
                case "--allow-external-certificate-files":
                    if (operation is not ("render" or "install"))
                    {
                        error = "--allow-external-certificate-files is accepted only by service render and service install.";
                        return false;
                    }
                    parsed.AllowExternalCertificateFiles = true;
                    break;
                case "--label":
                    if (!TryTakeValue(args, ref index, out string label))
                    {
                        error = "--label requires a non-empty value.";
                        return false;
                    }
                    if (parsed.Label is not null)
                    {
                        error = "--label may be specified only once.";
                        return false;
                    }
                    parsed.Label = label;
                    break;
                case "--server-executable":
                    if (operation != "render")
                    {
                        error = "--server-executable is accepted only by service render.";
                        return false;
                    }
                    if (!TryTakeValue(args, ref index, out string executable))
                    {
                        error = "--server-executable requires a non-empty file path.";
                        return false;
                    }
                    if (parsed.ServerExecutable is not null)
                    {
                        error = "--server-executable may be specified only once.";
                        return false;
                    }
                    parsed.ServerExecutable = executable;
                    break;
                default:
                    error = "unknown option.";
                    return false;
            }
        }
        return true;
    }

    private static void WriteDiagnostics(TextWriter error, IReadOnlyList<HostDiagnostic> diagnostics)
    {
        foreach (HostDiagnostic diagnostic in diagnostics)
            error.WriteLine("error: " + diagnostic.Code + " [" + SingleLine(diagnostic.Path) + "]: " + SingleLine(diagnostic.Message));
    }

    private static string SingleLine(string? value)
        => (value ?? string.Empty).Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);

    private static bool TryTakeValue(ReadOnlySpan<string> args, ref int index, out string value)
    {
        value = string.Empty;
        if (index + 1 >= args.Length) return false;
        string candidate = args[index + 1];
        if (string.IsNullOrWhiteSpace(candidate)) return false;
        value = candidate;
        index++;
        return true;
    }

    private sealed class ParsedServiceCommandLine
    {
        public string? ConfigPath { get; set; }
        public string? SecretFileRoot { get; set; }
        public bool AllowExternalCertificateFiles { get; set; }
        public string? Label { get; set; }
        public string? ServerExecutable { get; set; }
    }

    private sealed record ValidatedConfig(IReadOnlyList<string> Warnings);
}
