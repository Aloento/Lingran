using System.Globalization;
using System.Net;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Share;

namespace TsubasaSharp.Cli;

internal sealed record SetupServerOptions(
    int Port,
    string? Host,
    string? Listen,
    string? Name,
    string? ConfigPath,
    string? UriFile,
    string? QrPng,
    bool Force,
    bool Json);

/// <summary>Generates a shareable latest-only server profile and strict v2 gateway configuration.</summary>
internal static class SetupCommand
{
    public const string SuccessSchema = "tsubasa-sharp.setup.server";
    public const string ErrorSchema = "tsubasa-sharp.setup.server.error";
    public const int SchemaVersion = 1;
    public const string DefaultName = "latest-v1";
    public const int DefaultFecGeneration = 16;
    public const int DefaultFecRepairs = 2;

    public static int Run(ReadOnlySpan<string> args, TextWriter stdout)
    {
        SetupServerOptions options = Parse(args.ToArray());
        string configPath = options.ConfigPath ?? FullPath(CliPaths.DefaultServerConfigPath(), "--config");
        string listenText = options.Listen ?? SetupEndpoint.DefaultListenText(options.Port);
        string advertisedHost = SetupEndpoint.ResolveAdvertisedHost(options.Host);
        IPEndPoint listen;
        try
        {
            listen = ServerConfigFile.ParseListenEndpoint(listenText);
        }
        catch (CliOperationException ex) when (ex.Code == "E_SERVER_CONFIG_INVALID")
        {
            throw new CommandLineException("--listen: " + ex.Message);
        }

        string password = SharePassword.Generate(32);
        ServerConfigFile config;
        try
        {
            config = ServerConfigFile.Create(
                options.Name ?? DefaultName, password, advertisedHost, options.Port, listen,
                fecGeneration: DefaultFecGeneration, fecRepairs: DefaultFecRepairs, harq: true, reorder: true);
        }
        catch (CliOperationException ex) when (ex.Code == "E_SERVER_CONFIG_INVALID")
        {
            throw new CommandLineException("invalid setup server option: " + ex.Message);
        }
        ShareProfile profile = config.ToShareProfile();

        string? uriFile = options.UriFile is null ? null : FullPath(options.UriFile, "--uri-file");
        string? qrPng = options.QrPng is null ? null : FullPath(options.QrPng, "--qr-png");
        if (uriFile is not null && SamePath(configPath, uriFile))
            throw new CliOperationException("E_SETUP_PATH_CONFLICT", "--config and --uri-file must name different files.");
        if (qrPng is not null && SamePath(configPath, qrPng))
            throw new CliOperationException("E_SETUP_PATH_CONFLICT", "--config and --qr-png must name different files.");
        if (qrPng is not null && uriFile is not null && SamePath(qrPng, uriFile))
            throw new CliOperationException("E_SETUP_PATH_CONFLICT", "--uri-file and --qr-png must name different files.");

        if (Directory.Exists(configPath))
            throw new CliOperationException("E_SETUP_CONFIG_IS_DIRECTORY", $"--config target is a directory: '{configPath}'.");
        if (!options.Force && File.Exists(configPath))
            throw new CliOperationException("E_SETUP_CONFIG_EXISTS", $"server config already exists: '{configPath}'; pass --force to replace it.");
        if (uriFile is not null && Directory.Exists(uriFile))
            throw new CliOperationException("E_SETUP_URI_FILE_IS_DIRECTORY", $"--uri-file target is a directory: '{uriFile}'.");
        if (uriFile is not null && !options.Force && File.Exists(uriFile))
            throw new CliOperationException("E_SETUP_URI_FILE_EXISTS", $"share URI file already exists: '{uriFile}'; pass --force to replace it.");
        if (qrPng is not null && Directory.Exists(qrPng))
            throw new CliOperationException("E_SETUP_QR_PNG_IS_DIRECTORY", $"--qr-png target is a directory: '{qrPng}'.");
        if (qrPng is not null && !options.Force && File.Exists(qrPng))
            throw new CliOperationException("E_SETUP_QR_PNG_EXISTS", $"QR PNG file already exists: '{qrPng}'; pass --force to replace it.");

        string uri;
        try
        {
            uri = ShareUriCodec.Encode(profile);
        }
        catch (ShareUriException ex)
        {
            throw new CliOperationException("E_SETUP_URI_FAILED", $"could not encode the generated share URI ({ex.Error}).");
        }

        bool printUri = !options.Json && uriFile is null;
        bool terminalQr = printUri && qrPng is null;
        byte[]? qrPngBytes = qrPng is null ? null : CliQr.RenderPng(uri, "E_SETUP_QR_TOO_LARGE", "share URI");
        string? terminalQrText = terminalQr ? CliQr.RenderTerminal(uri, "E_SETUP_QR_TOO_LARGE", "share URI") : null;

        bool qrPngContainsSecret = qrPng is not null;
        bool hostLoopback = SetupEndpoint.IsLoopbackHost(profile.ServerHost);
        bool listenLoopback = IPAddress.IsLoopback(config.ListenAddress);
        string warning = (printUri
            ? ShareUriCodec.SecretWarning
            : "WARNING: This server configuration contains a secret connection password" +
              (qrPng is not null ? " and the QR PNG contains that secret" : string.Empty) + ". Keep secret files private; do not log or share them.")
            + (hostLoopback
                ? $" WARNING: advertised host '{profile.ServerHost}' is a loopback address, so this share URI is usable only on this machine. Pass --host <reachable-IPv4-or-DNS-name> to advertise a remote endpoint."
                : string.Empty)
            + (listenLoopback
                ? $" WARNING: listen endpoint '{config.ListenText}' is loopback-only and cannot accept remote clients; use --listen *:{options.Port.ToString(CultureInfo.InvariantCulture)} (or omit --listen) to accept remote IPv4 and IPv6 clients."
                : string.Empty)
            + (hostLoopback || listenLoopback ? " Re-running setup to fix endpoints needs --force to replace existing files." : string.Empty)
            + (qrPng is not null ? $" WARNING: The QR PNG '{qrPng}' contains the share URI and password; keep it owner-only and delete it after import." : string.Empty)
            + " The latest transport uses authenticated UDP with Argon2id-derived PSK, FEC/HARQ/reorder enabled, and always negotiates hybrid post-quantum key exchange. No firewall rules were changed.";

        var steps = new List<string>
        {
            $"Start the gateway: tsubasa-sharp serve --config \"{configPath}\"",
        };
        if (hostLoopback)
            steps.Add("For remote clients, re-run setup with --host <reachable-IPv4-or-IPv6-address-or-DNS-name> (use --force when replacing existing files); the current share URI is loopback-only.");
        if (listenLoopback)
            steps.Add($"For remote clients, use --listen *:{options.Port.ToString(CultureInfo.InvariantCulture)} or omit --listen; the current listener is loopback-only.");
        steps.Add($"If remote clients should connect, allow UDP port {options.Port.ToString(CultureInfo.InvariantCulture)} in the host firewall and any NAT/router. No firewall rules were changed.");
        if (options.Json)
            steps.Add("JSON output never includes the share URI, password, or QR code. Use --uri-file PATH to write the URI privately for automation, or omit --json to print the URI and terminal QR.");
        else if (printUri)
            steps.Add("Import the share URI or terminal QR privately; never post, screenshot, or log the secret URI/QR.");
        else
            steps.Add("Import the share URI from the written file over a private channel, then delete it once it is no longer needed.");
        if (uriFile is not null)
            steps.Add($"The share URI file at '{uriFile}' contains a secret password; keep it owner-only and delete it after import.");
        if (qrPng is not null)
            steps.Add($"The QR PNG at '{qrPng}' contains the share URI and password; keep it owner-only and delete it after import.");
        steps.Add("Serve forwards allowed IPv4/IPv6 TCP and UDP, answers gateway-local ICMP echo, and rejects IPv6 on the server when enableIpv6 is false. TUN clients use IPv6 reachability activation against the configured gateway address.");
        steps.Add("The generated gateway config declares clientNetworks, localAddresses including the TUN peer addresses, dnsUpstream and allowedNetworks; adjust them before serving if you choose non-default inner addresses.");
        steps.Add("No service was installed or started.");
        string[] nextSteps = steps.ToArray();

        bool qrExisted = qrPng is not null && File.Exists(qrPng);
        bool configExisted = File.Exists(configPath);
        if (qrPngBytes is not null)
        {
            try
            {
                CliSecureFile.WriteAtomicBytes(qrPng!, qrPngBytes, overwrite: options.Force, displayPath: qrPng);
            }
            catch (CliOperationException ex)
            {
                if (!options.Force && ex.Code == "E_FILE_EXISTS")
                    throw new CliOperationException("E_SETUP_QR_PNG_EXISTS", $"QR PNG file already exists: '{qrPng}'; pass --force to replace it.");
                throw new CliOperationException("E_SETUP_QR_PNG_WRITE_FAILED", $"could not write QR PNG '{qrPng}': {ex.Message}");
            }
        }

        try
        {
            CliSecureFile.WriteAtomic(configPath, config.Serialize() + "\n", overwrite: options.Force,
                aclPolicy: CliFileAclPolicy.ServerConfig);
        }
        catch (CliOperationException ex)
        {
            if (qrPng is not null && !qrExisted) TryDeleteNewFile(qrPng);
            if (!options.Force && ex.Code == "E_FILE_EXISTS")
                throw new CliOperationException("E_SETUP_CONFIG_EXISTS", $"server config already exists: '{configPath}'; pass --force to replace it.");
            throw new CliOperationException("E_SETUP_WRITE_FAILED", $"could not write server config '{configPath}': {ex.Message}");
        }

        if (uriFile is not null)
        {
            try
            {
                CliSecureFile.WriteAtomic(uriFile, uri + "\n", overwrite: options.Force);
            }
            catch (CliOperationException ex)
            {
                if (!configExisted) TryDeleteNewFile(configPath);
                if (qrPng is not null && !qrExisted) TryDeleteNewFile(qrPng);
                if (!options.Force && ex.Code == "E_FILE_EXISTS")
                    throw new CliOperationException("E_SETUP_URI_FILE_EXISTS", $"share URI file already exists: '{uriFile}'; pass --force to replace it.");
                throw new CliOperationException("E_SETUP_URI_WRITE_FAILED", $"could not write share URI file '{uriFile}': {ex.Message}");
            }
        }

        if (options.Json)
        {
            stdout.WriteLine(CliJson.Write(writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", SuccessSchema);
                writer.WriteNumber("v", SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteBoolean("started", false);
                writer.WriteBoolean("serviceManaged", false);
                writer.WriteBoolean("lookSiteChecked", false);
                writer.WriteBoolean("containsSecret", false);
                writer.WriteBoolean("configContainsSecret", true);
                writer.WriteString("configPath", configPath);
                writer.WriteNull("shareUri");
                if (uriFile is not null) writer.WriteString("uriFile", uriFile);
                else writer.WriteNull("uriFile");
                writer.WriteString("name", config.Name);
                writer.WriteString("advertise", config.AdvertiseText);
                writer.WriteString("listen", config.ListenText);
                writer.WriteString("transport", ServerConfigFile.TransportText);
                writer.WriteNumber("fecGeneration", config.FecGeneration);
                writer.WriteNumber("fecRepairs", config.FecRepairs);
                writer.WriteBoolean("harq", config.Harq);
                writer.WriteBoolean("reorder", config.Reorder);
                writer.WriteString("obfsPrefix", "off");
                writer.WriteBoolean("terminalQr", false);
                if (qrPng is not null) writer.WriteString("qrPng", qrPng);
                else writer.WriteNull("qrPng");
                writer.WriteBoolean("qrPngContainsSecret", qrPngContainsSecret);
                writer.WriteString("warning", warning);
                writer.WriteStartArray("nextSteps");
                foreach (string step in nextSteps) writer.WriteStringValue(step);
                writer.WriteEndArray();
                writer.WriteEndObject();
            }));
        }
        else
        {
            stdout.WriteLine("warning: " + warning);
            if (printUri) stdout.WriteLine("shareUri: " + uri);
            else stdout.WriteLine("shareUri: <not printed; see uriFile>");
            stdout.WriteLine("schema: " + SuccessSchema);
            stdout.WriteLine("v: " + SchemaVersion.ToString(CultureInfo.InvariantCulture));
            stdout.WriteLine("ok: true");
            stdout.WriteLine("started: false");
            stdout.WriteLine("serviceManaged: false");
            stdout.WriteLine("lookSiteChecked: false");
            stdout.WriteLine($"containsSecret: {(printUri ? "true" : "false")}");
            stdout.WriteLine("configContainsSecret: true");
            stdout.WriteLine("configPath: " + configPath);
            stdout.WriteLine("uriFile: " + (uriFile ?? "<none>"));
            stdout.WriteLine("name: " + config.Name);
            stdout.WriteLine("advertise: " + config.AdvertiseText);
            stdout.WriteLine("listen: " + config.ListenText);
            stdout.WriteLine("transport: udp");
            stdout.WriteLine("fecGeneration: " + config.FecGeneration.ToString(CultureInfo.InvariantCulture));
            stdout.WriteLine("fecRepairs: " + config.FecRepairs.ToString(CultureInfo.InvariantCulture));
            stdout.WriteLine($"harq: {(config.Harq ? "true" : "false")}");
            stdout.WriteLine($"reorder: {(config.Reorder ? "true" : "false")}");
            stdout.WriteLine("obfsPrefix: off");
            stdout.WriteLine($"terminalQr: {(terminalQr ? "true" : "false")}");
            stdout.WriteLine("qrPng: " + (qrPng ?? "<none>"));
            stdout.WriteLine($"qrPngContainsSecret: {(qrPngContainsSecret ? "true" : "false")}");
            stdout.WriteLine("nextSteps:");
            foreach (string step in nextSteps) stdout.WriteLine("  - " + step);
            if (terminalQr)
            {
                stdout.WriteLine("warning: The terminal QR code below contains the share URI and connection password. Do not screenshot, paste, or log it; share it only over a private channel.");
                stdout.WriteLine(terminalQrText);
            }
        }
        return 0;
    }

    public static SetupServerOptions Parse(string[] args)
    {
        if (args.Length == 0 || args[0] != "server")
            throw new CommandLineException("setup requires the 'server' subcommand");

        int? port = null;
        string? host = null;
        string? listen = null;
        string? name = null;
        string? configPath = null;
        string? uriFile = null;
        string? qrPng = null;
        bool force = false;
        bool json = false;
        for (int i = 1; i < args.Length; i++)
        {
            string raw = args[i];
            int equals = raw.IndexOf('=');
            string option = equals >= 0 ? raw[..equals] : raw;
            string? inline = equals >= 0 ? raw[(equals + 1)..] : null;
            string TakeValue()
            {
                if (inline is not null) return inline;
                if (i + 1 >= args.Length) throw new CommandLineException($"option {option} requires a value");
                return args[++i];
            }

            switch (option)
            {
                case "--port":
                    if (port is not null) throw new CommandLineException("--port may be specified only once");
                    string portText = TakeValue();
                    if (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedPort) || parsedPort is < 1 or > 65535)
                        throw new CommandLineException("--port must be an integer in 1..65535");
                    port = parsedPort;
                    break;
                case "--host":
                    string hostValue = TakeValue();
                    if (hostValue.Length == 0) throw new CommandLineException("--host requires a non-empty value");
                    host = hostValue;
                    break;
                case "--listen":
                    string listenValue = TakeValue();
                    if (listenValue.Length == 0) throw new CommandLineException("--listen requires a non-empty value");
                    listen = listenValue;
                    break;
                case "--name":
                    string nameValue = TakeValue();
                    if (nameValue.Length == 0) throw new CommandLineException("--name requires a non-empty value");
                    name = nameValue;
                    break;
                case "--config":
                    string configValue = TakeValue();
                    if (configValue.Length == 0) throw new CommandLineException("--config requires a non-empty path");
                    configPath = FullPath(configValue, "--config");
                    break;
                case "--uri-file":
                    string uriValue = TakeValue();
                    if (uriValue.Length == 0) throw new CommandLineException("--uri-file requires a non-empty path");
                    uriFile = FullPath(uriValue, "--uri-file");
                    break;
                case "--qr-png":
                    string qrValue = TakeValue();
                    if (qrValue.Length == 0) throw new CommandLineException("--qr-png requires a non-empty path");
                    qrPng = FullPath(qrValue, "--qr-png");
                    break;
                case "--force":
                    if (inline is not null) throw new CommandLineException("--force takes no value");
                    force = true;
                    break;
                case "--json":
                    if (inline is not null) throw new CommandLineException("--json takes no value");
                    json = true;
                    break;
                default:
                    throw new CommandLineException(option.StartsWith('-', StringComparison.Ordinal)
                        ? "unknown option for setup server"
                        : "unexpected argument for setup server");
            }
        }

        if (port is null) throw new CommandLineException("missing required option --port PORT");
        return new SetupServerOptions(Port: port.Value, Host: host, Listen: listen, Name: name, ConfigPath: configPath,
            UriFile: uriFile, QrPng: qrPng, Force: force, Json: json);
    }

    public static void WriteHelp(TextWriter writer)
    {
        writer.WriteLine("Usage: tsubasa-sharp setup server --port PORT [--host HOST] [--listen HOST:PORT] [--name NAME]");
        writer.WriteLine("                                    [--config PATH] [--uri-file PATH] [--qr-png PATH] [--force] [--json]");
        writer.WriteLine("");
        writer.WriteLine("Generates a random share password, a strict schema tsubasa-sharp.server.config version 2 gateway config,");
        writer.WriteLine("and its latest-compatible share URI. Default name: latest-v1. Default listen: *:PORT on IPv4 and IPv6.");
        writer.WriteLine("Default host: the first usable advertised IPv4 address from an up, non-loopback, non-tunnel interface,");
        writer.WriteLine("excluding loopback and 169.254.0.0/16, falling back to 127.0.0.1. Loopback endpoints produce a warning.");
        writer.WriteLine("Transport is authenticated UDP with hybrid post-quantum session establishment. Defaults: fecGeneration=16,");
        writer.WriteLine("fecRepairs=2, harq=true, reorder=true, no outer obfuscation. The shared profile carries only these current");
        writer.WriteLine("settings. No legacy transport, preset, post-quantum policy, obfuscation, or look-site switches exist.");
        writer.WriteLine("");
        writer.WriteLine("The generated gateway forwards allowed IPv4/IPv6 TCP/UDP, terminates local DNS, answers gateway-local ICMP");
        writer.WriteLine("echo, requires declared client source hosts in clientNetworks, enables IPv6, allows up to 64 sessions, and");
        writer.WriteLine("keeps client-to-client disabled. To customize those fields, edit the strict v2 gateway JSON.");
        writer.WriteLine("--config defaults to the platform server config path. --host must be a valid share host; --listen accepts an");
        writer.WriteLine("IP literal, '*' or 'localhost' with a port. No firewall rules are changed.");
        writer.WriteLine("Existing files are refused unless --force is given. Writes are atomic with owner-only permissions.");
        writer.WriteLine("");
        writer.WriteLine("Text output prints a warning, the secret share URI, and a terminal QR code unless --uri-file or --qr-png");
        writer.WriteLine("suppresses them. --uri-file PATH writes the secret URI to an owner-only file and suppresses URI and terminal QR");
        writer.WriteLine("from text output. --qr-png PATH writes a secret QR PNG and suppresses the terminal QR; text still prints the URI");
        writer.WriteLine("unless --uri-file is also supplied. --config, --uri-file and --qr-png must name different files.");
        writer.WriteLine("A URI larger than the QR maximum of 2331 UTF-8 bytes fails before files are written.");
        writer.WriteLine("");
        writer.WriteLine("JSON output never contains the share URI, password, QR payload, or terminal QR: shareUri is null,");
        writer.WriteLine("containsSecret is false, configContainsSecret is true, terminalQr is false. Use --uri-file for automation.");
        writer.WriteLine("JSON success schema tsubasa-sharp.setup.server v=1: ok, started, serviceManaged, lookSiteChecked, containsSecret,");
        writer.WriteLine("configContainsSecret, configPath, shareUri, uriFile, name, advertise, listen, transport, fecGeneration, fecRepairs,");
        writer.WriteLine("harq, reorder, obfsPrefix, terminalQr, qrPng, qrPngContainsSecret, warning, nextSteps.");
        writer.WriteLine("JSON error schema tsubasa-sharp.setup.server.error v=1: ok=false, started=false, code, message.");
        writer.WriteLine("Text output reports the same fields plus shareUri and terminalQr unless suppressed.");
        writer.WriteLine("This command never starts or installs a service. Exit codes: 0 created, 1 operational/config failure, 2 usage error.");
    }

    private static void TryDeleteNewFile(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception)
        {
        }
    }

    private static string FullPath(string value, string option)
    {
        try
        {
            return Path.GetFullPath(value);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CommandLineException($"{option}: path is not valid");
        }
    }

    private static bool SamePath(string left, string right)
    {
        StringComparison comparison = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;
        return string.Equals(left, right, comparison);
    }
}
