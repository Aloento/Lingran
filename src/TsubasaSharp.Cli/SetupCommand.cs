using System.Globalization;
using System.Net;
using TsubasaSharp.Client.Core;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Share;
using TsubasaSharp.Transport;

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
    bool Json,
    IReadOnlyList<SetupPeerOption>? Peers = null,
    string Transport = "udp",
    bool Streams = true,
    bool Firewall = true);

/// <summary>A repeatable setup peer request; password and URI are generated per peer.</summary>
internal sealed record SetupPeerOption(string Name, string[] AllowedClientPrefixes);
/// <summary>One generated peer or shared credential share artifact, including transient URI for writing only.</summary>
internal sealed record SetupShareArtifact(string PeerName, ShareProfile Profile, string Uri, string? UriFile, string? QrPng, byte[]? QrPngBytes, string? TerminalQr);

/// <summary>Generates shareable latest-only client profiles and a strict v5 unified server configuration.</summary>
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
        int listenPortEnd;
        try
        {
            IReadOnlyList<IPEndPoint> listenEndpoints = ServerConfigFile.ParseListenEndpoints(listenText);
            listen = listenEndpoints[0];
            listenPortEnd = listenEndpoints[^1].Port;
        }
        catch (CliOperationException ex) when (ex.Code == "E_SERVER_CONFIG_INVALID")
        {
            throw new CommandLineException("--listen: " + ex.Message);
        }

        SetupPeerOption[] peerOptions = options.Peers?.ToArray() ?? Array.Empty<SetupPeerOption>();
        bool peerMode = peerOptions.Length > 0;
        ServerConfigFile config;
        try
        {
            if (peerMode)
            {
                var configuredPeers = new List<ServerPeerConfigFile>(peerOptions.Length);
                foreach (SetupPeerOption peer in peerOptions)
                {
                    configuredPeers.Add(new ServerPeerConfigFile
                    {
                        Name = peer.Name,
                        Password = SharePassword.Generate(32),
                        AllowedClientPrefixes = peer.AllowedClientPrefixes,
                    });
                }
                config = ServerConfigFile.Create(
                    options.Name ?? DefaultName, null, advertisedHost, options.Port, listen,
                    fecGeneration: DefaultFecGeneration, fecRepairs: DefaultFecRepairs, harq: true, reorder: true,
                    peers: configuredPeers, transport: options.Transport, streams: options.Streams, listenPortEnd: listenPortEnd, firewall: options.Firewall);
            }
            else
            {
                config = ServerConfigFile.Create(
                    options.Name ?? DefaultName, SharePassword.Generate(32), advertisedHost, options.Port, listen,
                    fecGeneration: DefaultFecGeneration, fecRepairs: DefaultFecRepairs, harq: true, reorder: true,
                    transport: options.Transport, streams: options.Streams, listenPortEnd: listenPortEnd, firewall: options.Firewall);
            }
        }
        catch (CliOperationException ex) when (ex.Code == "E_SERVER_CONFIG_INVALID")
        {
            throw new CommandLineException("invalid setup server option: " + ex.Message);
        }

        var artifacts = new List<SetupShareArtifact>();
        if (peerMode)
        {
            foreach (ServerPeerConfigFile peer in config.Peers)
            {
                if (config.Peers.Count > 1 && options.UriFile is not null && !options.UriFile.Contains("{name}", StringComparison.Ordinal))
                    throw new CommandLineException("--uri-file must contain the {name} placeholder when multiple --peer entries are configured.");
                if (config.Peers.Count > 1 && options.QrPng is not null && !options.QrPng.Contains("{name}", StringComparison.Ordinal))
                    throw new CommandLineException("--qr-png must contain the {name} placeholder when multiple --peer entries are configured.");
                string? uriFile = options.UriFile?.Replace("{name}", peer.Name, StringComparison.Ordinal);
                string? qrPng = options.QrPng?.Replace("{name}", peer.Name, StringComparison.Ordinal);
                ShareProfile peerProfile = config.ToShareProfile(peer);
                artifacts.Add(new SetupShareArtifact(peer.Name, peerProfile, EncodeShareUri(peerProfile), uriFile, qrPng, null, null));
            }
        }
        else
        {
            ShareProfile profile = config.ToShareProfile();
            artifacts.Add(new SetupShareArtifact("", profile, EncodeShareUri(profile), options.UriFile, options.QrPng, null, null));
        }

        foreach (SetupShareArtifact artifact in artifacts)
        {
            if (artifact.UriFile is not null && SamePath(configPath, artifact.UriFile))
                throw new CliOperationException("E_SETUP_PATH_CONFLICT", "--config and --uri-file must name different files.");
            if (artifact.QrPng is not null && SamePath(configPath, artifact.QrPng))
                throw new CliOperationException("E_SETUP_PATH_CONFLICT", "--config and --qr-png must name different files.");
            if (artifact.QrPng is not null && artifact.UriFile is not null && SamePath(artifact.QrPng, artifact.UriFile))
                throw new CliOperationException("E_SETUP_PATH_CONFLICT", "--uri-file and --qr-png must name different files.");
        }
        var outputPaths = artifacts.SelectMany(static a => new[] { a.UriFile, a.QrPng })
            .Where(static p => p is not null).Select(static p => p!).ToArray();
        for (int i = 0; i < outputPaths.Length; i++)
            for (int j = i + 1; j < outputPaths.Length; j++)
                if (SamePath(outputPaths[i], outputPaths[j]))
                    throw new CliOperationException("E_SETUP_PATH_CONFLICT", "generated peer share output paths must be distinct.");

        if (Directory.Exists(configPath))
            throw new CliOperationException("E_SETUP_CONFIG_IS_DIRECTORY", $"--config target is a directory: '{configPath}'.");
        if (!options.Force && File.Exists(configPath))
            throw new CliOperationException("E_SETUP_CONFIG_EXISTS", $"server config already exists: '{configPath}'; pass --force to replace it.");
        foreach (SetupShareArtifact artifact in artifacts)
        {
            if (artifact.UriFile is not null)
            {
                if (Directory.Exists(artifact.UriFile))
                    throw new CliOperationException("E_SETUP_URI_FILE_IS_DIRECTORY", $"--uri-file target is a directory: '{artifact.UriFile}'.");
                if (!options.Force && File.Exists(artifact.UriFile))
                    throw new CliOperationException("E_SETUP_URI_FILE_EXISTS", $"share URI file already exists: '{artifact.UriFile}'; pass --force to replace it.");
            }
            if (artifact.QrPng is not null)
            {
                if (Directory.Exists(artifact.QrPng))
                    throw new CliOperationException("E_SETUP_QR_PNG_IS_DIRECTORY", $"--qr-png target is a directory: '{artifact.QrPng}'.");
                if (!options.Force && File.Exists(artifact.QrPng))
                    throw new CliOperationException("E_SETUP_QR_PNG_EXISTS", $"QR PNG file already exists: '{artifact.QrPng}'; pass --force to replace it.");
            }
        }

        for (int i = 0; i < artifacts.Count; i++)
        {
            SetupShareArtifact artifact = artifacts[i];
            byte[]? qrPngBytes = artifact.QrPng is null ? null : CliQr.RenderPng(artifact.Uri, "E_SETUP_QR_TOO_LARGE", "share URI");
            string? terminalQrText = !options.Json && artifact.UriFile is null && artifact.QrPng is null
                ? CliQr.RenderTerminal(artifact.Uri, "E_SETUP_QR_TOO_LARGE", "share URI")
                : null;
            artifacts[i] = artifact with { QrPngBytes = qrPngBytes, TerminalQr = terminalQrText };
        }

        bool anyPrintedUri = artifacts.Any(a => !options.Json && a.UriFile is null);
        bool anyTerminalQr = artifacts.Any(static a => a.TerminalQr is not null);
        bool qrPngContainsSecret = artifacts.Any(static a => a.QrPng is not null);
        string hostLoopbackPart = SetupEndpoint.IsLoopbackHost(config.AdvertiseHost)
            ? $" WARNING: advertised host '{config.AdvertiseHost}' is a loopback address, so this share URI is usable only on this machine. Pass --host <reachable-IPv4-or-DNS-name> to advertise a remote endpoint."
            : string.Empty;
        bool listenLoopback = IPAddress.IsLoopback(config.ListenAddress);
        string listenLoopbackPart = listenLoopback
            ? $" WARNING: listen endpoint '{config.ListenText}' is loopback-only and cannot accept remote clients; use --listen *:{options.Port.ToString(CultureInfo.InvariantCulture)} (or omit --listen) to accept remote IPv4 and IPv6 clients."
            : string.Empty;
        string endpointHint = hostLoopbackPart.Length > 0 || listenLoopback ? " Re-running setup to fix endpoints needs --force to replace existing files." : string.Empty;
        string qrPngPart;
        string warning;
        if (!peerMode)
        {
            qrPngPart = qrPngContainsSecret ? $" WARNING: The QR PNG '{artifacts[0].QrPng}' contains the share URI and password; keep it owner-only and delete it after import." : string.Empty;
            warning = (anyPrintedUri
                ? ShareUriCodec.SecretWarning
                : "WARNING: This server configuration contains a secret connection password" +
                  (qrPngContainsSecret ? " and the QR PNG contains that secret" : string.Empty) + ". Keep secret files private; do not log or share them.")
                + hostLoopbackPart + listenLoopbackPart + endpointHint + qrPngPart
                + " The latest transport uses its configured authenticated datagram carrier with an Argon2id-derived PSK, FEC/HARQ/reorder enabled, and always negotiates hybrid post-quantum key exchange. Setup changed no firewall rules.";
        }
        else
        {
            qrPngPart = qrPngContainsSecret ? " WARNING: The QR PNG files contain peer share URIs and passwords; keep them owner-only and delete them after import." : string.Empty;
            warning = (!anyPrintedUri
                ? $"WARNING: This server configuration contains secret connection passwords for {config.Peers.Count} named peer(s)" +
                  (qrPngContainsSecret ? " and QR PNG files contain those secrets" : string.Empty) + ". Keep secret files private; do not log or share them."
                : "WARNING: The printed peer share URIs and terminal QR codes contain secret connection passwords. Share each with its named peer only over a private channel; never post, screenshot, or log them.")
                + hostLoopbackPart + listenLoopbackPart + endpointHint + qrPngPart
                + " The latest transport uses its configured authenticated datagram carrier with Argon2id-derived PSKs, FEC/HARQ/reorder enabled, and always negotiates hybrid post-quantum key exchange. Setup changed no firewall rules.";
        }

        var steps = new List<string>
        {
            $"Start the server: tsubasa-sharp serve --config \"{configPath}\"",
        };
        if (hostLoopbackPart.Length > 0)
            steps.Add("For remote clients, re-run setup with --host <reachable-IPv4-or-IPv6-address-or-DNS-name> (use --force when replacing existing files); the current share URI is loopback-only.");
        if (listenLoopback)
            steps.Add($"For remote clients, use --listen *:{options.Port.ToString(CultureInfo.InvariantCulture)} or omit --listen; the current listener is loopback-only.");
        steps.Add($"If remote clients should connect, allow UDP port {options.Port.ToString(CultureInfo.InvariantCulture)} in the host firewall and any NAT/router.");
        steps.Add(config.Firewall
            ? "Setup changes no firewall rules. On Linux, serve installs and removes its own nftables anti-flood table for this port unless firewall=false (or serve --firewall off)."
            : "firewall=false is recorded in this config: setup changes no firewall rules and serve will not install its Linux nftables anti-flood table for this port.");
        if (options.Json)
            steps.Add(peerMode
                ? "JSON output never includes share URIs, passwords, or QR payloads. Use --uri-file PATH with {name} and/or --qr-png PATH with {name} to write private per-peer artifacts for automation."
                : "JSON output never includes the share URI, password, or QR code. Use --uri-file PATH to write the URI privately for automation, or omit --json to print the URI and terminal QR.");
        else if (anyPrintedUri)
            steps.Add(peerMode
                ? "Import each printed peer share URI or terminal QR privately with its named peer; never post, screenshot, or log these secret URIs/QRs."
                : "Import the share URI or terminal QR privately; never post, screenshot, or log the secret URI/QR.");
        else
            steps.Add("Import the share URI from the written file over a private channel, then delete it once it is no longer needed.");
        if (peerMode)
        {
            steps.Add($"Configured {config.Peers.Count} named peer credential(s): {string.Join(", ", config.Peers.Select(static p => p.Name))}. Each password is independent and each peer may declare only its allowedClientPrefixes inside gateway.clientNetworks; peers cannot overlap.");
            if (anyPrintedUri)
                steps.Add("The terminal output contains a separate secret QR for every printed peer URI; keep each QR private to its named peer.");
        }
        if (artifacts.Any(static a => a.UriFile is not null))
            steps.Add("Each written share URI file contains that peer's secret password; keep it owner-only and delete it after import.");
        if (qrPngContainsSecret)
            steps.Add("Each QR PNG contains its peer's share URI and password; keep it owner-only and delete it after import.");
        steps.Add(config.Streams
            ? "Serve handles upstream stream relays and the raw-IP gateway on the same authenticated listener and transport credentials."
            : "Serve handles only the raw-IP gateway; streams are disabled by this configuration.");
        steps.Add("Serve forwards allowed IPv4/IPv6 TCP and UDP, answers gateway-local ICMP echo, and rejects IPv6 on the server when enableIpv6 is false. TUN clients use IPv6 reachability activation against the configured gateway address.");
        steps.Add("The generated gateway config declares clientNetworks, localAddresses including the TUN peer addresses, dnsUpstream and allowedNetworks; adjust them before serving if you choose non-default inner addresses.");
        steps.Add("No service was installed or started.");
        string[] nextSteps = steps.ToArray();

        var newlyCreated = new List<string>();
        try
        {
            foreach (SetupShareArtifact artifact in artifacts)
            {
                if (artifact.QrPngBytes is null) continue;
                string path = artifact.QrPng!;
                bool existed = File.Exists(path);
                try
                {
                    CliSecureFile.WriteAtomicBytes(path, artifact.QrPngBytes, overwrite: options.Force, displayPath: path);
                }
                catch (CliOperationException ex)
                {
                    if (!options.Force && ex.Code == "E_FILE_EXISTS")
                        throw new CliOperationException("E_SETUP_QR_PNG_EXISTS", $"QR PNG file already exists: '{path}'; pass --force to replace it.");
                    throw new CliOperationException("E_SETUP_QR_PNG_WRITE_FAILED", $"could not write QR PNG '{path}': {ex.Message}");
                }
                if (!existed) newlyCreated.Add(path);
            }

            bool configExisted = File.Exists(configPath);
            try
            {
                CliSecureFile.WriteAtomic(configPath, config.Serialize() + "\n", overwrite: options.Force, aclPolicy: CliFileAclPolicy.ServerConfig);
            }
            catch (CliOperationException ex)
            {
                if (!options.Force && ex.Code == "E_FILE_EXISTS")
                    throw new CliOperationException("E_SETUP_CONFIG_EXISTS", $"server config already exists: '{configPath}'; pass --force to replace it.");
                throw new CliOperationException("E_SETUP_WRITE_FAILED", $"could not write server config '{configPath}': {ex.Message}");
            }
            if (!configExisted) newlyCreated.Add(configPath);

            foreach (SetupShareArtifact artifact in artifacts)
            {
                if (artifact.UriFile is null) continue;
                string path = artifact.UriFile;
                bool existed = File.Exists(path);
                try
                {
                    CliSecureFile.WriteAtomic(path, artifact.Uri + "\n", overwrite: options.Force);
                }
                catch (CliOperationException ex)
                {
                    if (!options.Force && ex.Code == "E_FILE_EXISTS")
                        throw new CliOperationException("E_SETUP_URI_FILE_EXISTS", $"share URI file already exists: '{path}'; pass --force to replace it.");
                    throw new CliOperationException("E_SETUP_URI_WRITE_FAILED", $"could not write share URI file '{path}': {ex.Message}");
                }
                if (!existed) newlyCreated.Add(path);
            }
        }
        catch
        {
            foreach (string path in newlyCreated) TryDeleteNewFile(path);
            throw;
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
                if (artifacts.Count == 1 && artifacts[0].UriFile is not null) writer.WriteString("uriFile", artifacts[0].UriFile);
                else writer.WriteNull("uriFile");
                writer.WriteString("name", config.Name);
                writer.WriteNumber("peerCount", config.Peers.Count);
                writer.WriteString("credentialMode", config.Password is null ? "peers" : "shared");
                writer.WriteString("advertise", config.AdvertiseText);
                writer.WriteString("listen", config.ListenText);
                writer.WriteString("transport", config.TransportText);
                writer.WriteBoolean("streams", config.Streams);
                writer.WriteBoolean("firewall", config.Firewall);
                writer.WriteNumber("fecGeneration", config.FecGeneration);
                writer.WriteNumber("fecRepairs", config.FecRepairs);
                writer.WriteBoolean("harq", config.Harq);
                writer.WriteBoolean("reorder", config.Reorder);
                writer.WriteString("obfsPrefix", "off");
                writer.WriteBoolean("terminalQr", false);
                if (artifacts.Count == 1 && artifacts[0].QrPng is not null) writer.WriteString("qrPng", artifacts[0].QrPng);
                else writer.WriteNull("qrPng");
                writer.WriteBoolean("qrPngContainsSecret", qrPngContainsSecret);
                writer.WriteString("warning", warning);
                writer.WriteStartArray("nextSteps");
                foreach (string step in nextSteps) writer.WriteStringValue(step);
                writer.WriteEndArray();
                writer.WriteStartArray("peers");
                if (peerMode)
                {
                    for (int i = 0; i < artifacts.Count; i++)
                    {
                        SetupShareArtifact artifact = artifacts[i];
                        ServerPeerConfigFile peer = config.Peers[i];
                        writer.WriteStartObject();
                        writer.WriteString("name", peer.Name);
                        writer.WriteStartArray("allowedClientPrefixes");
                        foreach (string prefix in peer.AllowedClientPrefixes) writer.WriteStringValue(prefix);
                        writer.WriteEndArray();
                        writer.WriteNull("shareUri");
                        if (artifact.UriFile is not null) writer.WriteString("uriFile", artifact.UriFile);
                        else writer.WriteNull("uriFile");
                        if (artifact.QrPng is not null) writer.WriteString("qrPng", artifact.QrPng);
                        else writer.WriteNull("qrPng");
                        writer.WriteBoolean("qrPngContainsSecret", artifact.QrPng is not null);
                        writer.WriteEndObject();
                    }
                }
                writer.WriteEndArray();
                writer.WriteEndObject();
            }));
        }
        else
        {
            stdout.WriteLine("warning: " + warning);
            if (!peerMode)
            {
                SetupShareArtifact artifact = artifacts[0];
                if (anyPrintedUri) stdout.WriteLine("shareUri: " + artifact.Uri);
                else stdout.WriteLine("shareUri: <not printed; see uriFile>");
                stdout.WriteLine("schema: " + SuccessSchema);
                stdout.WriteLine("v: " + SchemaVersion.ToString(CultureInfo.InvariantCulture));
                stdout.WriteLine("ok: true");
                stdout.WriteLine("started: false");
                stdout.WriteLine("serviceManaged: false");
                stdout.WriteLine("lookSiteChecked: false");
                stdout.WriteLine($"containsSecret: {(anyPrintedUri ? "true" : "false")}");
                stdout.WriteLine("configContainsSecret: true");
                stdout.WriteLine("configPath: " + configPath);
                stdout.WriteLine("uriFile: " + (artifact.UriFile ?? "<none>"));
                stdout.WriteLine("name: " + config.Name);
                stdout.WriteLine("advertise: " + config.AdvertiseText);
                stdout.WriteLine("listen: " + config.ListenText);
                stdout.WriteLine("transport: " + config.TransportText);
                stdout.WriteLine("streams: " + (config.Streams ? "true" : "false"));
                stdout.WriteLine("firewall: " + (config.Firewall ? "true" : "false"));
                stdout.WriteLine("fecGeneration: " + config.FecGeneration.ToString(CultureInfo.InvariantCulture));
                stdout.WriteLine("fecRepairs: " + config.FecRepairs.ToString(CultureInfo.InvariantCulture));
                stdout.WriteLine("harq: " + (config.Harq ? "true" : "false"));
                stdout.WriteLine("reorder: " + (config.Reorder ? "true" : "false"));
                stdout.WriteLine("obfsPrefix: off");
                stdout.WriteLine("terminalQr: " + (anyTerminalQr ? "true" : "false"));
                stdout.WriteLine("qrPng: " + (artifact.QrPng ?? "<none>"));
                stdout.WriteLine("qrPngContainsSecret: " + (qrPngContainsSecret ? "true" : "false"));
                stdout.WriteLine("nextSteps:");
                foreach (string step in nextSteps) stdout.WriteLine("  - " + step);
                if (artifact.TerminalQr is not null)
                {
                    stdout.WriteLine("warning: The terminal QR code below contains the share URI and connection password. Do not screenshot, paste, or log it; share it only over a private channel.");
                    stdout.WriteLine(artifact.TerminalQr);
                }
            }
            else
            {
                stdout.WriteLine(anyPrintedUri
                    ? "shareUri: <multiple peer URIs; see peerShareUri entries below>"
                    : "shareUri: <not printed; see peerUriFile entries below>");
                stdout.WriteLine("schema: " + SuccessSchema);
                stdout.WriteLine("v: " + SchemaVersion.ToString(CultureInfo.InvariantCulture));
                stdout.WriteLine("ok: true");
                stdout.WriteLine("started: false");
                stdout.WriteLine("serviceManaged: false");
                stdout.WriteLine("lookSiteChecked: false");
                stdout.WriteLine("containsSecret: " + (anyPrintedUri ? "true" : "false"));
                stdout.WriteLine("configContainsSecret: true");
                stdout.WriteLine("configPath: " + configPath);
                stdout.WriteLine("uriFile: <see peerUriFile below>");
                stdout.WriteLine("name: " + config.Name);
                stdout.WriteLine("peerCount: " + config.Peers.Count.ToString(CultureInfo.InvariantCulture));
                stdout.WriteLine("credentialMode: peers");
                stdout.WriteLine("advertise: " + config.AdvertiseText);
                stdout.WriteLine("listen: " + config.ListenText);
                stdout.WriteLine("transport: " + config.TransportText);
                stdout.WriteLine("streams: " + (config.Streams ? "true" : "false"));
                stdout.WriteLine("firewall: " + (config.Firewall ? "true" : "false"));
                stdout.WriteLine("fecGeneration: " + config.FecGeneration.ToString(CultureInfo.InvariantCulture));
                stdout.WriteLine("fecRepairs: " + config.FecRepairs.ToString(CultureInfo.InvariantCulture));
                stdout.WriteLine("harq: " + (config.Harq ? "true" : "false"));
                stdout.WriteLine("reorder: " + (config.Reorder ? "true" : "false"));
                stdout.WriteLine("obfsPrefix: off");
                stdout.WriteLine("terminalQr: " + (anyTerminalQr ? "true" : "false"));
                stdout.WriteLine("qrPng: <see peerQrPng below>");
                stdout.WriteLine("qrPngContainsSecret: " + (qrPngContainsSecret ? "true" : "false"));
                stdout.WriteLine("nextSteps:");
                foreach (string step in nextSteps) stdout.WriteLine("  - " + step);
                for (int i = 0; i < artifacts.Count; i++)
                {
                    SetupShareArtifact artifact = artifacts[i];
                    ServerPeerConfigFile peer = config.Peers[i];
                    stdout.WriteLine("peer: " + peer.Name);
                    stdout.WriteLine("peerAllowedClientPrefixes: " + string.Join(",", peer.AllowedClientPrefixes));
                    if (anyPrintedUri) stdout.WriteLine("peerShareUri: " + artifact.Uri);
                    else stdout.WriteLine("peerShareUri: <not printed>");
                    stdout.WriteLine("peerUriFile: " + (artifact.UriFile ?? "<none>"));
                    stdout.WriteLine("peerQrPng: " + (artifact.QrPng ?? "<none>"));
                    if (artifact.TerminalQr is not null)
                    {
                        stdout.WriteLine($"warning: The terminal QR code for peer '{peer.Name}' below contains its share URI and connection password. Do not screenshot, paste, or log it; share it only over a private channel.");
                        stdout.WriteLine(artifact.TerminalQr);
                    }
                }
            }
        }
        return 0;
    }

    private static string EncodeShareUri(ShareProfile profile)
    {
        try
        {
            return ShareUriCodec.Encode(profile);
        }
        catch (ShareUriException ex)
        {
            throw new CliOperationException("E_SETUP_URI_FAILED", $"could not encode the generated share URI ({ex.Error}).");
        }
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
        string transport = ServerConfigFile.DefaultTransportText;
        bool streams = true;
        bool firewall = true;
        var peers = new List<SetupPeerOption>();
        var peerNames = new HashSet<string>(StringComparer.Ordinal);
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
                case "--peer":
                    string peerValue = TakeValue();
                    int peerColon = peerValue.IndexOf(':');
                    if (peerColon <= 0 || peerColon == peerValue.Length - 1)
                        throw new CommandLineException("--peer must be NAME:CIDR[,CIDR...].");
                    string peerName = peerValue[..peerColon];
                    if (!TransportPeer.IsValidName(peerName))
                        throw new CommandLineException("--peer NAME must be 1-64 ASCII letters, digits, '_' or '-'.");
                    if (!peerNames.Add(peerName)) throw new CommandLineException($"--peer '{peerName}' may be specified only once.");
                    string[] peerCidrs = peerValue[(peerColon + 1)..].Split(',', StringSplitOptions.TrimEntries);
                    if (peerCidrs.Length == 0 || peerCidrs.Length > 64 || peerCidrs.Any(static c => c.Length == 0 || !L3VpnCidr.TryParse(c, out _)))
                        throw new CommandLineException("--peer prefixes must be a comma-separated list of 1..64 CIDR IPv4/IPv6 prefixes.");
                    peers.Add(new SetupPeerOption(peerName, peerCidrs));
                    break;
                case "--transport":
                    string transportText = TakeValue();
                    transport = transportText switch
                    {
                        "udp" => "udp",
                        "faketcp" or "fake-tcp" => "faketcp",
                        "auto" => "auto",
                        _ => throw new CommandLineException("--transport must be udp, faketcp, or auto"),
                    };
                    break;
                case "--streams":
                    string streamsText = TakeValue();
                    streams = streamsText switch
                    {
                        "on" => true,
                        "off" => false,
                        _ => throw new CommandLineException("--streams must be on or off"),
                    };
                    break;
                case "--firewall":
                    string firewallText = TakeValue();
                    firewall = firewallText switch
                    {
                        "on" => true,
                        "off" => false,
                        _ => throw new CommandLineException("--firewall must be on or off"),
                    };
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
            UriFile: uriFile, QrPng: qrPng, Force: force, Json: json, Peers: peers.Count == 0 ? null : peers.ToArray(),
            Transport: transport, Streams: streams, Firewall: firewall);
    }

    public static void WriteHelp(TextWriter writer)
    {
        writer.WriteLine("Usage: tsubasa-sharp setup server --port PORT [--host HOST] [--listen HOST:PORT] [--name NAME]");
        writer.WriteLine("                                    [--transport udp|faketcp|auto] [--streams on|off] [--firewall on|off]");
        writer.WriteLine("                                    [--config PATH] [--uri-file PATH] [--qr-png PATH] [--force] [--json]");
        writer.WriteLine("                                    [--peer NAME:CIDR[,CIDR...]]...");
        writer.WriteLine("");
        writer.WriteLine("Generates random credential passwords, a strict schema tsubasa-sharp.server.config version 5 server config,");
        writer.WriteLine("and latest-compatible share URIs. Default name: latest-v1. Default listen: *:PORT on IPv4 and IPv6.");
        writer.WriteLine("Default host: the first usable advertised IPv4 address from an up, non-loopback, non-tunnel");
        writer.WriteLine("interface, excluding loopback and 169.254.0.0/16, falling back to 127.0.0.1. Loopback endpoints warn.");
        writer.WriteLine("Transport is the latest authenticated raw-IP session with hybrid post-quantum session establishment.");
        writer.WriteLine("--transport udp (default) uses UDP only, faketcp uses the unreliable DatagramTcp carrier only, and auto");
        writer.WriteLine("serves both carriers on the same port with the same TransportPeerKeyring credentials. Defaults:");
        writer.WriteLine("fecGeneration=16, fecRepairs=2, harq=true, reorder=true, no outer obfuscation. The share profile carries");
        writer.WriteLine("this carrier policy and current settings. No legacy transport, post-quantum policy, obfuscation, or look-site switches exist.");
        writer.WriteLine("--streams on (default) serves upstream reliable streams and stream datagrams alongside the raw-IP gateway on");
        writer.WriteLine("that same listener and credentials. --streams off generates a raw-IP gateway-only server config.");
        writer.WriteLine("--firewall on (default) records firewall=true for serve, which on Linux installs its own nftables anti-flood");
        writer.WriteLine("table for the listen port while running. --firewall off records firewall=false so serve makes no firewall changes.");
        writer.WriteLine("");
        writer.WriteLine("Without --peer, the config has one shared password and one share URI/QR. Each repeatable --peer");
        writer.WriteLine("NAME:CIDR[,CIDR...] creates a named client credential with its own random password and explicit allowed");
        writer.WriteLine("client prefixes. --peer mode omits the shared password and produces one share URI/QR per peer. Names are");
        writer.WriteLine("1..64 ASCII letters, digits, '_' or '-', and must be unique. Peer prefixes must stay inside");
        writer.WriteLine("gateway.clientNetworks (10.111.222.0/24 and fd74:7375:6261::/64 by default), and different peers may not");
        writer.WriteLine("overlap; every peer still declares individual /32 or /128 addresses within its allowed prefixes.");
        writer.WriteLine("");
        writer.WriteLine("Server peers use TransportPeerKeyring: each password is derived with Argon2id into that peer's PSK,");
        writer.WriteLine("and the transport enforces the credential's bound prefixes as well as source ownership. The shared");
        writer.WriteLine("credential, when present, cannot claim addresses reserved to named peers. The generated gateway");
        writer.WriteLine("forwards allowed IPv4/IPv6 TCP/UDP, terminates local DNS, answers gateway-local ICMP echo, requires");
        writer.WriteLine("declared sources, enables IPv6, allows up to 64 sessions, and keeps client-to-client disabled. Edit");
        writer.WriteLine("the strict v5 server JSON to customize those fields.");
        writer.WriteLine("");
        writer.WriteLine("--config defaults to the platform server config path. --host must be a valid share host; --listen");
        writer.WriteLine("accepts an IP literal, '*' or 'localhost' with a port. Setup itself changes no firewall rules. Existing files");
        writer.WriteLine("are refused unless --force is given. Writes are atomic with owner-only permissions.");
        writer.WriteLine("");
        writer.WriteLine("Text output prints a warning and secrets: without --uri-file or --qr-png it prints the shared URI or");
        writer.WriteLine("each peer URI and terminal QR code. --uri-file PATH writes the secret URI to an owner-only file and");
        writer.WriteLine("suppresses that URI/terminal QR from text output. --qr-png PATH writes a secret QR PNG and suppresses");
        writer.WriteLine("that terminal QR. With multiple peers, --uri-file and --qr-png must contain the {name} placeholder");
        writer.WriteLine("(for example --uri-file 'shares/{name}.uri' and --qr-png 'shares/{name}.png'). For one peer or shared");
        writer.WriteLine("mode the path is used literally. --config, URI files and QR files must name different files. A URI");
        writer.WriteLine("larger than the QR maximum of 2331 UTF-8 bytes fails before files are written.");
        writer.WriteLine("");
        writer.WriteLine("JSON output never contains share URIs, passwords, QR payloads, or terminal QR text: shareUri is null,");
        writer.WriteLine("containsSecret is false, configContainsSecret is true, terminalQr is false, and each peers[] object");
        writer.WriteLine("has only name, allowedClientPrefixes, null shareUri, uriFile, qrPng and qrPngContainsSecret. Use");
        writer.WriteLine("--uri-file and --qr-png with {name} for automation. JSON success schema tsubasa-sharp.setup.server v=1:");
        writer.WriteLine("ok, started, serviceManaged, lookSiteChecked, containsSecret, configContainsSecret, configPath, shareUri,");
        writer.WriteLine("uriFile, name, peerCount, credentialMode, advertise, listen, transport, streams, firewall, fecGeneration, fecRepairs, harq,");
        writer.WriteLine("reorder, obfsPrefix, terminalQr, qrPng, qrPngContainsSecret, warning, nextSteps, peers. Text output reports");
        writer.WriteLine("the same fields plus each peerShareUri and peerAllowedClientPrefixes when --peer is used. JSON error schema");
        writer.WriteLine("tsubasa-sharp.setup.server.error v=1: ok=false, started=false, code, message.");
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
