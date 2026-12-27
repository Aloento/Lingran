using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Carrier;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Crypto;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.KernelGateway;
using TsubasaSharp.Share;
using TsubasaSharp.Transport;
using TsubasaSharp.Tun.Runtime;

namespace TsubasaSharp.Cli;

/// <summary>Strict latest-only unified server configuration shared by setup and serve. Instances contain credentials: never log them.</summary>
internal sealed record ServerConfigFile
{
    public const string Schema = "tsubasa-sharp.server.config";
    public const int Version = 6;
    public const int MaxBytes = 64 * 1024;
    public const string ServerMode = "server";
    public const string DefaultTransportText = "udp";

    public required string Name { get; init; }
    /// <summary>Optional shared-profile password; null is valid when named <see cref="Peers"/> exist.</summary>
    public required string? Password { get; init; }
    /// <summary>Named peer credentials; each binds a distinct client prefix set and password-derived PSK.</summary>
    public required IReadOnlyList<ServerPeerConfigFile> Peers { get; init; }
    /// <summary>Canonical carrier policy: udp, faketcp (fake-TCP listener only), or auto (UDP and fake-TCP on one port).</summary>
    public required string TransportText { get; init; }
    /// <summary>Whether the same transport also serves upstream reliable streams and stream datagrams.</summary>
    public required bool Streams { get; init; }
    /// <summary>Whether serve installs its own Linux nftables anti-flood table for the listen port (default true).</summary>
    public bool Firewall { get; init; } = true;
    public required string AdvertiseHost { get; init; }
    public required int AdvertisePort { get; init; }
    public required IPAddress ListenAddress { get; init; }
    public required int ListenPort { get; init; }
    /// <summary>Inclusive end of the same-service listen range; equals ListenPort for a single-port config.</summary>
    public required int ListenPortEnd { get; init; }
    public required int FecGeneration { get; init; }
    public required int FecRepairs { get; init; }
    public required bool Harq { get; init; }
    public required bool Reorder { get; init; }
    /// <summary>Optional in versions 4/5 for migration, always emitted in version 6. Defaults preserve prior behavior.</summary>
    public required TuningOptions Tuning { get; init; }
    public required ServerGatewayConfigFile Gateway { get; init; }

    public IPEndPoint ListenEndpoint => new(ListenAddress, ListenPort);
    public IReadOnlyList<IPEndPoint> ListenEndpoints => Enumerable.Range(ListenPort, ListenPortEnd - ListenPort + 1)
        .Select(port => new IPEndPoint(ListenAddress, port)).ToArray();
    public string ListenText => ListenPort == ListenPortEnd
        ? FormatEndpoint(ListenEndpoint)
        : FormatEndpoint(ListenEndpoint) + "-" + ListenPortEnd.ToString(CultureInfo.InvariantCulture);
    public string AdvertiseText => FormatEndpoint(new IPEndPoint(IPAddress.Parse(AdvertiseHost), AdvertisePort));

    public static ServerConfigFile Create(
        string name,
        string? password,
        string advertiseHost,
        int advertisePort,
        IPEndPoint listen,
        ServerGatewayConfigFile? gateway = null,
        int fecGeneration = 16,
        int fecRepairs = 2,
        bool harq = true,
        bool reorder = true,
        IReadOnlyList<ServerPeerConfigFile>? peers = null,
        string transport = DefaultTransportText,
        bool streams = true,
        int? listenPortEnd = null,
        bool firewall = true,
        TuningOptions? tuning = null)
    {
        var config = new ServerConfigFile
        {
            TransportText = transport,
            Streams = streams,
            Firewall = firewall,
            Name = name,
            Password = password,
            AdvertiseHost = advertiseHost,
            AdvertisePort = advertisePort,
            ListenAddress = listen.Address,
            ListenPort = listen.Port,
            ListenPortEnd = listenPortEnd ?? listen.Port,
            FecGeneration = fecGeneration,
            FecRepairs = fecRepairs,
            Harq = harq,
            Reorder = reorder,
            Tuning = tuning ?? new TuningOptions(),
            Peers = peers ?? Array.Empty<ServerPeerConfigFile>(),
            Gateway = gateway ?? ServerGatewayConfigFile.CreateDefault(),
        };
        config.Validate();
        return config;
    }

    /// <summary>Maps the configured server carrier policy to the share-profile carrier vocabulary.</summary>
    internal CarrierSelectionMode CarrierMode => TransportText switch
    {
        "udp" => CarrierSelectionMode.Udp,
        "faketcp" => CarrierSelectionMode.FakeTcp,
        "auto" => CarrierSelectionMode.Auto,
        _ => throw Invalid("server config transport must be 'udp', 'faketcp', or 'auto'."),
    };

    /// <summary>Produces the share-URI identity for this server: configured transport, no outer obfuscation, no look name.</summary>
    public ShareProfile ToShareProfile() => new()
    {
        Name = Name,
        ServerHost = AdvertiseHost,
        ServerPort = AdvertisePort,
        FecGeneration = FecGeneration,
        FecRepairs = FecRepairs,
        Harq = Harq,
        Reorder = Reorder,
        ObfsPrefix = ObfsPrefix.Off,
        Carrier = CarrierMode,
        LookName = null,
        Password = Password ?? throw new InvalidOperationException("server config has no shared password; use ToShareProfile(peer) for a named peer"),
    };

    /// <summary>Produces the share-URI identity for one named peer credential.</summary>
    public ShareProfile ToShareProfile(ServerPeerConfigFile peer) => new()
    {
        Name = peer.Name,
        ServerHost = AdvertiseHost,
        ServerPort = AdvertisePort,
        FecGeneration = FecGeneration,
        FecRepairs = FecRepairs,
        Harq = Harq,
        Reorder = Reorder,
        ObfsPrefix = ObfsPrefix.Off,
        Carrier = CarrierMode,
        LookName = null,
        Password = peer.Password,
    };

    /// <summary>Maps the strict server configuration onto the shared latest raw-IP transport options. Credentials travel in a separate keyring.</summary>
    public TransportOptions ToTransportOptions() => new()
    {
        FecEnabled = FecRepairs > 0,
        FecGeneration = FecGeneration,
        FecRepairs = FecRepairs,
        FecMinRepairs = Tuning.FecMinRepairs,
        FecResidualTarget = Tuning.FecResidualTarget,
        FecFlushInterval = TimeSpan.FromMilliseconds(Tuning.FecFlushMs),
        HarqEnabled = Harq,
        ReorderEnabled = Reorder,
        ReorderHold = TimeSpan.FromMilliseconds(Tuning.ReorderHoldMs),
        ReorderDepth = Tuning.ReorderDepth,
        KeepaliveInterval = TimeSpan.FromMilliseconds(Tuning.KeepaliveMs),
        ConnectTimeout = TimeSpan.FromMilliseconds(Tuning.ConnectTimeoutMs),
        SessionIdleTimeout = TimeSpan.FromMilliseconds(Tuning.SessionIdleTimeoutMs),
        RestRetention = TimeSpan.FromSeconds(Tuning.RestRetentionSeconds),
        RestOnCarrierLoss = Tuning.RestOnCarrierLoss,
        MaxRetainedSessions = Tuning.MaxRetainedSessions,
        PathMtuCalibrationEnabled = Tuning.PathMtuCalibrationEnabled,
        PathMtuDiscoveryEnabled = Tuning.PathMtuDiscoveryEnabled,
        SizingPolicy = Tuning.SizingPolicy switch
        {
            "auto" => PathMtuPolicy.Auto,
            "padup" => PathMtuPolicy.PadUp,
            "split" => PathMtuPolicy.Split,
            _ => throw Invalid("tuning.sizingPolicy must be auto, padup or split."),
        },
        MaxWireDatagram = Tuning.MaxWireDatagram,
        PathMtuWindowLow = Tuning.PathMtuWindowLow,
        PathMtuWindowHigh = Tuning.PathMtuWindowHigh,
        AllowedClientPrefixes = Gateway.ClientNetworks.Select(InnerPrefix.Parse).ToArray(),
        RequireDeclaredSource = true,
        ClientToClient = Gateway.ClientToClient,
        MaxSessions = Gateway.MaxSessions,
        IPv6Enabled = Gateway.EnableIpv6,
        MaxDeclaredPrefixesPerClient = Gateway.MaxDeclaredPrefixesPerClient,
        StreamLaneEnabled = Streams,
        StreamDatagramEnabled = Streams,
        StreamCap310Enabled = Streams,
        UdpListenerEnabled = CarrierMode != CarrierSelectionMode.FakeTcp,
    };

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(Name)) throw Invalid("name must not be empty.");
        if (Peers is null) throw Invalid("peers must be an array.");
        if (Peers.Count > TransportPeerKeyring.MaxPeers)
            throw Invalid($"peers may contain at most {TransportPeerKeyring.MaxPeers} named credentials.");
        if (Password is null && Peers.Count == 0)
            throw Invalid("server config needs password or at least one named peer.");
        _ = CarrierMode;
        ArgumentNullException.ThrowIfNull(Gateway);
        if (Tuning is null) throw Invalid("tuning must be an object when present.");
        try { Tuning.Validate(); }
        catch (ClientProfileValidationException ex) { throw Invalid("tuning." + ex.Field + ": " + ex.Message); }
        try { ToTransportOptions(); }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException) { throw Invalid("tuning is incompatible with this server config: " + ex.Message); }
        Gateway.Validate();
        var passwords = new HashSet<string>(StringComparer.Ordinal);
        if (Password is not null)
        {
            try { ToShareProfile().Validate(); }
            catch (ShareUriException ex) { throw Invalid($"server configuration validation failed ({ex.Error})."); }
            passwords.Add(Password);
        }
        var peerNames = new HashSet<string>(StringComparer.Ordinal);
        var boundPrefixes = new List<L3VpnCidr>();
        foreach (ServerPeerConfigFile peer in Peers)
        {
            if (peer is null) throw Invalid("peers entries must not be null.");
            if (!TransportPeer.IsValidName(peer.Name))
                throw Invalid("peers[].name must be 1-64 ASCII letters, digits, '_' or '-'.");
            if (!peerNames.Add(peer.Name)) throw Invalid("peers[].name must be unique.");
            if (string.IsNullOrWhiteSpace(peer.Password) || !passwords.Add(peer.Password))
                throw Invalid("every named peer must have a distinct non-empty password, different from the shared password.");
            try { ToShareProfile(peer).Validate(); }
            catch (ShareUriException ex) { throw Invalid($"peer configuration validation failed ({ex.Error})."); }
            if (peer.AllowedClientPrefixes is null || peer.AllowedClientPrefixes.Count == 0 || peer.AllowedClientPrefixes.Count > 64)
                throw Invalid("peers[].allowedClientPrefixes must contain 1..64 CIDR prefixes.");
            var own = new List<L3VpnCidr>();
            var ownText = new HashSet<string>(StringComparer.Ordinal);
            foreach (string text in peer.AllowedClientPrefixes)
            {
                if (!L3VpnCidr.TryParse(text, out L3VpnCidr? prefix) || prefix is null)
                    throw Invalid("peers[].allowedClientPrefixes entries must be CIDR IPv4/IPv6 prefixes.");
                if (!ownText.Add(prefix.ToString())) throw Invalid("peers[].allowedClientPrefixes must not contain duplicate or overlapping entries.");
                bool withinClientNetwork = false;
                foreach (string network in Gateway.ClientNetworks)
                    if (L3VpnCidr.Parse(network).Contains(prefix.Network)) withinClientNetwork = true;
                if (!withinClientNetwork)
                    throw Invalid("peers[].allowedClientPrefixes must stay inside gateway.clientNetworks.");
                foreach (L3VpnCidr other in own)
                    if (other.Contains(prefix.Network) || prefix.Contains(other.Network))
                        throw Invalid("peers[].allowedClientPrefixes must not contain duplicate or overlapping entries.");
                own.Add(prefix);
                foreach (L3VpnCidr other in boundPrefixes)
                    if (other.Contains(prefix.Network) || prefix.Contains(other.Network))
                        throw Invalid("named peers must not hold overlapping allowedClientPrefixes.");
                boundPrefixes.Add(prefix);
            }
        }
        if (ListenAddress is null || ListenAddress.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw Invalid("listen.host must be an IPv4 or IPv6 address.");
        if (ListenPort is < 1 or > 65535) throw Invalid("listen.port must be in 1..65535.");
        if (ListenPortEnd is < 1 or > 65535) throw Invalid("listen.portEnd must be in 1..65535.");
        if (ListenPortEnd < ListenPort) throw Invalid("listen.portEnd must be greater than or equal to listen.port.");
        if (ListenPortEnd - ListenPort + 1 > EndpointSpecs.MaxListenPorts)
            throw Invalid($"listen range may contain at most {EndpointSpecs.MaxListenPorts} ports.");
        if (FecGeneration is < 1 or > 256) throw Invalid("fecGeneration must be in 1..256.");
        if (FecRepairs is < 0 or > 64) throw Invalid("fecRepairs must be in 0..64 for the latest transport.");
        if (Harq && FecRepairs == 0) throw Invalid("harq requires fecRepairs to be positive.");
    }

    public static ServerConfigFile Load(string path)
    {
        byte[] bytes;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > MaxBytes)
                throw new CliOperationException("E_SERVER_CONFIG_TOO_LARGE", $"server config exceeds the {MaxBytes}-byte limit.");
            bytes = new byte[checked((int)stream.Length)];
            stream.ReadExactly(bytes);
        }
        catch (CliOperationException)
        {
            throw;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new CliOperationException("E_SERVER_CONFIG_NOT_FOUND", $"server config not found: '{path}'.");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or NotSupportedException)
        {
            throw new CliOperationException("E_SERVER_CONFIG_UNREADABLE", $"server config could not be read: '{path}' ({ex.GetType().Name}).");
        }

        string json;
        try
        {
            json = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            throw new CliOperationException("E_SERVER_CONFIG_INVALID", "server config is not valid UTF-8.");
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 16,
            });
            return Parse(document.RootElement);
        }
        catch (JsonException)
        {
            throw new CliOperationException("E_SERVER_CONFIG_INVALID", "server config is not valid JSON.");
        }
    }

    public string Serialize()
    {
        return CliJson.Write(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("schema", Schema);
            writer.WriteNumber("version", Version);
            writer.WriteString("mode", ServerMode);
            writer.WriteString("transport", TransportText);
            writer.WriteBoolean("streams", Streams);
            writer.WriteBoolean("firewall", Firewall);
            writer.WritePropertyName("listen");
            writer.WriteStartObject();
            writer.WriteString("host", ListenAddress.ToString());
            writer.WriteNumber("port", ListenPort);
            writer.WriteNumber("portEnd", ListenPortEnd);
            writer.WriteEndObject();
            writer.WritePropertyName("advertise");
            writer.WriteStartObject();
            writer.WriteString("host", AdvertiseHost);
            writer.WriteNumber("port", AdvertisePort);
            writer.WriteEndObject();
            writer.WriteString("name", Name);
            if (Password is null) writer.WriteNull("password");
            else writer.WriteString("password", Password);
            writer.WritePropertyName("peers");
            writer.WriteStartArray();
            foreach (ServerPeerConfigFile peer in Peers)
            {
                writer.WriteStartObject();
                writer.WriteString("name", peer.Name);
                writer.WriteString("password", peer.Password);
                WriteStringArray(writer, "allowedClientPrefixes", peer.AllowedClientPrefixes);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WriteNumber("fecGeneration", FecGeneration);
            writer.WriteNumber("fecRepairs", FecRepairs);
            writer.WriteBoolean("harq", Harq);
            writer.WriteBoolean("reorder", Reorder);
            writer.WritePropertyName("tuning");
            writer.WriteStartObject();
            writer.WriteNumber("fecMinRepairs", Tuning.FecMinRepairs);
            writer.WriteNumber("fecResidualTarget", Tuning.FecResidualTarget);
            writer.WriteNumber("fecFlushMs", Tuning.FecFlushMs);
            writer.WriteNumber("reorderHoldMs", Tuning.ReorderHoldMs);
            writer.WriteNumber("reorderDepth", Tuning.ReorderDepth);
            writer.WriteNumber("keepaliveMs", Tuning.KeepaliveMs);
            writer.WriteNumber("connectTimeoutMs", Tuning.ConnectTimeoutMs);
            writer.WriteNumber("sessionIdleTimeoutMs", Tuning.SessionIdleTimeoutMs);
            writer.WriteNumber("restRetentionSeconds", Tuning.RestRetentionSeconds);
            writer.WriteBoolean("restOnCarrierLoss", Tuning.RestOnCarrierLoss);
            writer.WriteNumber("maxRetainedSessions", Tuning.MaxRetainedSessions);
            writer.WriteBoolean("pathMtuCalibrationEnabled", Tuning.PathMtuCalibrationEnabled);
            writer.WriteBoolean("pathMtuDiscoveryEnabled", Tuning.PathMtuDiscoveryEnabled);
            writer.WriteString("sizingPolicy", Tuning.SizingPolicy);
            writer.WriteNumber("maxWireDatagram", Tuning.MaxWireDatagram);
            if (Tuning.PathMtuWindowLow is null) writer.WriteNull("pathMtuWindowLow");
            else writer.WriteNumber("pathMtuWindowLow", Tuning.PathMtuWindowLow.Value);
            if (Tuning.PathMtuWindowHigh is null) writer.WriteNull("pathMtuWindowHigh");
            else writer.WriteNumber("pathMtuWindowHigh", Tuning.PathMtuWindowHigh.Value);
            writer.WriteNumber("connectionWindowBytes", Tuning.ConnectionWindowBytes);
            writer.WriteNumber("streamWindowBytes", Tuning.StreamWindowBytes);
            if (Tuning.MaxRateBitsPerSecond is { } maxRate) writer.WriteNumber("maxRateBitsPerSecond", maxRate);
            if (Tuning.TailRepairEnabled is { } tailRepair) writer.WriteBoolean("tailRepairEnabled", tailRepair);
            writer.WriteEndObject();
            writer.WritePropertyName("gateway");
            writer.WriteStartObject();
            WriteStringArray(writer, "allowedNetworks", Gateway.AllowedNetworks);
            WriteStringArray(writer, "clientNetworks", Gateway.ClientNetworks);
            WriteStringArray(writer, "localAddresses", Gateway.LocalAddresses);
            WriteStringArray(writer, "dnsUpstream", Gateway.DnsUpstream);
            writer.WriteNumber("maxPacketBytes", Gateway.MaxPacketBytes);
            writer.WriteNumber("maxSessions", Gateway.MaxSessions);
            writer.WriteNumber("maxDeclaredPrefixesPerClient", Gateway.MaxDeclaredPrefixesPerClient);
            writer.WriteBoolean("enableIpv6", Gateway.EnableIpv6);
            writer.WriteBoolean("clientToClient", Gateway.ClientToClient);
            writer.WriteString("mode", KernelGatewayModes.Format(Gateway.GatewayMode));
            writer.WritePropertyName("kernel");
            writer.WriteStartObject();
            writer.WriteString("interfaceName", Gateway.Kernel.InterfaceName);
            writer.WriteNumber("routeTable", Gateway.Kernel.RouteTable);
            writer.WriteNumber("rulePriority", Gateway.Kernel.RulePriority);
            writer.WriteString("journalPath", Gateway.Kernel.JournalPath);
            writer.WriteBoolean("udpFullCone", Gateway.Kernel.UdpFullCone);
            writer.WriteEndObject();
            writer.WriteEndObject();
            writer.WriteEndObject();
        });
    }

    public void Save(string path, bool overwrite)
    {
        string json = Serialize();
        CliSecureFile.WriteAtomic(path, json + "\n", overwrite, aclPolicy: CliFileAclPolicy.ServerConfig);
    }

    /// <summary>Config value parser for <c>listen.host</c>: IP literals, <c>*</c> or <c>localhost</c>; never DNS.</summary>
    internal static IPAddress ParseListenHost(string host) => ParseListenHostOnly(host);

    /// <summary>Yields the configured credential strings so a log ring can scrub them; never log the result.</summary>
    internal IEnumerable<string> SensitiveValues()
    {
        if (!string.IsNullOrEmpty(Password)) yield return Password;
        foreach (ServerPeerConfigFile peer in Peers)
        {
            if (!string.IsNullOrEmpty(peer.Password)) yield return peer.Password;
        }
    }

    /// <summary>Offline HOST:PORT parser for local listeners. Uses IP literals, '*' or 'localhost' only (never DNS).</summary>
    public static IPEndPoint ParseListenEndpoint(string value)
    {
        return ParseListenEndpoints(value)[0];
    }

    /// <summary>Offline HOST:PORT or HOST:FIRST-LAST parser producing each concrete listener in ascending order.</summary>
    public static IReadOnlyList<IPEndPoint> ParseListenEndpoints(string value)
    {
        if (!EndpointSpecs.TryParseListen(value, out string host, out int firstPort, out int lastPort, out string error))
            throw Invalid(error);
        IPAddress address = ParseListenHostOnly(host);
        return Enumerable.Range(firstPort, lastPort - firstPort + 1)
            .Select(port => new IPEndPoint(address, port)).ToArray();
    }

    public static string FormatEndpoint(IPEndPoint endpoint) => endpoint.AddressFamily == AddressFamily.InterNetworkV6
        ? $"[{endpoint.Address}]:{endpoint.Port}"
        : $"{endpoint.Address}:{endpoint.Port}";

    private static ServerConfigFile Parse(JsonElement root)
    {
        string[] properties =
        [
            "schema", "version", "mode", "transport", "streams", "listen", "advertise", "name", "password", "peers",
            "fecGeneration", "fecRepairs", "harq", "reorder", "gateway",
        ];
        string[] optionalProperties = ["firewall", "tuning"];
        Dictionary<string, JsonElement> values = ReadObject(root, properties, "server config", optionalProperties);
        if (RequireString(values, "schema", "schema") != Schema)
            throw Invalid("server config schema must be '" + Schema + "'.");
        int version = RequireInt(values, "version", "version");
        if (version is not (4 or 5 or 6))
            throw Invalid("server config version must be 4, 5 or 6.");
        if (RequireString(values, "mode", "mode") != ServerMode)
            throw Invalid("server config mode must be 'server'.");
        string transport = RequireString(values, "transport", "transport");
        if (transport is not ("udp" or "faketcp" or "auto"))
            throw Invalid("server config transport must be 'udp', 'faketcp', or 'auto'.");
        bool streams = RequireBool(values, "streams", "streams");
        bool firewall = true;
        if (values.TryGetValue("firewall", out JsonElement firewallValue))
            firewall = RequireBool(firewallValue, "firewall");

        string[] endpointProperties = version >= 5 ? ["host", "port", "portEnd"] : ["host", "port"];
        Dictionary<string, JsonElement> listenValues = ReadObject(values["listen"], endpointProperties, "listen");
        string listenHost = RequireString(listenValues, "host", "listen.host");
        int listenPort = RequireInt(listenValues, "port", "listen.port");
        int listenPortEnd = listenPort;
        if (version >= 5)
        {
            if (!values["listen"].TryGetProperty("portEnd", out JsonElement portEndElement) ||
                portEndElement.ValueKind != JsonValueKind.Number || !portEndElement.TryGetInt32(out listenPortEnd) ||
                !string.Equals(portEndElement.GetRawText(), listenPortEnd.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal))
                throw Invalid("listen.portEnd must be an integer.");
        }
        IPAddress listenAddress = ParseListenHostOnly(listenHost);
        if (listenPort is < 1 or > 65535) throw Invalid("listen.port must be in 1..65535.");

        Dictionary<string, JsonElement> advertiseValues = ReadObject(values["advertise"], ["host", "port"], "advertise");
        string advertiseHost = RequireString(advertiseValues, "host", "advertise.host");
        int advertisePort = RequireInt(advertiseValues, "port", "advertise.port");

        string name = RequireString(values, "name", "name");
        string? password = values["password"].ValueKind == JsonValueKind.Null
            ? null
            : RequireString(values, "password", "password");
        ServerPeerConfigFile[] peers = ParsePeers(values["peers"]);
        int fecGeneration = RequireInt(values, "fecGeneration", "fecGeneration");
        int fecRepairs = RequireInt(values, "fecRepairs", "fecRepairs");
        bool harq = RequireBool(values, "harq", "harq");
        bool reorder = RequireBool(values, "reorder", "reorder");
        TuningOptions tuning = values.TryGetValue("tuning", out JsonElement tuningElement)
            ? ParseTuning(tuningElement) : new TuningOptions();
        ServerGatewayConfigFile gateway = ParseGateway(values["gateway"]);
        return Create(name, password, advertiseHost, advertisePort, new IPEndPoint(listenAddress, listenPort),
            gateway, fecGeneration, fecRepairs, harq, reorder, peers, transport, streams, listenPortEnd, firewall, tuning);
    }

    private static TuningOptions ParseTuning(JsonElement element)
    {
        string[] properties =
        [
            "fecMinRepairs", "fecResidualTarget", "fecFlushMs", "reorderHoldMs", "reorderDepth",
            "keepaliveMs", "connectTimeoutMs", "sessionIdleTimeoutMs", "restRetentionSeconds",
            "restOnCarrierLoss", "maxRetainedSessions", "pathMtuCalibrationEnabled", "pathMtuDiscoveryEnabled",
            "sizingPolicy", "maxWireDatagram", "pathMtuWindowLow", "pathMtuWindowHigh",
            "connectionWindowBytes", "streamWindowBytes", "maxRateBitsPerSecond", "tailRepairEnabled",
        ];
        Dictionary<string, JsonElement> values = ReadObject(element, Array.Empty<string>(), "tuning", properties);
        TuningOptions result = new()
        {
            FecMinRepairs = OptionalInt(values, "fecMinRepairs", 0),
            FecResidualTarget = OptionalDouble(values, "fecResidualTarget", 0.001),
            FecFlushMs = OptionalInt(values, "fecFlushMs", 25),
            ReorderHoldMs = OptionalInt(values, "reorderHoldMs", 40),
            ReorderDepth = OptionalInt(values, "reorderDepth", 256),
            KeepaliveMs = OptionalInt(values, "keepaliveMs", 15000),
            ConnectTimeoutMs = OptionalInt(values, "connectTimeoutMs", 15000),
            SessionIdleTimeoutMs = OptionalInt(values, "sessionIdleTimeoutMs", 120000),
            RestRetentionSeconds = OptionalInt(values, "restRetentionSeconds", 86400),
            RestOnCarrierLoss = OptionalBool(values, "restOnCarrierLoss", true),
            MaxRetainedSessions = OptionalInt(values, "maxRetainedSessions", 64),
            PathMtuCalibrationEnabled = OptionalBool(values, "pathMtuCalibrationEnabled", true),
            PathMtuDiscoveryEnabled = OptionalBool(values, "pathMtuDiscoveryEnabled", true),
            SizingPolicy = OptionalString(values, "sizingPolicy", "auto"),
            MaxWireDatagram = OptionalInt(values, "maxWireDatagram", 1452),
            PathMtuWindowLow = OptionalNullableInt(values, "pathMtuWindowLow"),
            PathMtuWindowHigh = OptionalNullableInt(values, "pathMtuWindowHigh"),
            ConnectionWindowBytes = OptionalLong(values, "connectionWindowBytes", 64L * 1024 * 1024),
            StreamWindowBytes = OptionalLong(values, "streamWindowBytes", 32L * 1024 * 1024),
            MaxRateBitsPerSecond = OptionalNullableLong(values, "maxRateBitsPerSecond"),
            TailRepairEnabled = OptionalNullableBool(values, "tailRepairEnabled"),
        };
        try { result.Validate(); }
        catch (ClientProfileValidationException ex) { throw Invalid("tuning." + ex.Field + ": " + ex.Message); }
        return result;
    }

    private static ServerPeerConfigFile[] ParsePeers(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Array) throw Invalid("peers must be an array of named credentials.");
        var peers = new List<ServerPeerConfigFile>();
        string[] properties = ["name", "password", "allowedClientPrefixes"];
        foreach (JsonElement item in element.EnumerateArray())
        {
            if (peers.Count >= TransportPeerKeyring.MaxPeers)
                throw Invalid($"peers may contain at most {TransportPeerKeyring.MaxPeers} named credentials.");
            Dictionary<string, JsonElement> values = ReadObject(item, properties, "peers[]");
            peers.Add(new ServerPeerConfigFile
            {
                Name = RequireString(values, "name", "peers[].name"),
                Password = RequireString(values, "password", "peers[].password"),
                AllowedClientPrefixes = RequireStringArray(values["allowedClientPrefixes"], "peers[].allowedClientPrefixes", 64, allowEmpty: false),
            });
        }
        return peers.ToArray();
    }

    private static ServerGatewayConfigFile ParseGateway(JsonElement element)
    {
        string[] required =
        [
            "allowedNetworks", "clientNetworks", "localAddresses", "dnsUpstream", "maxPacketBytes",
            "maxSessions", "maxDeclaredPrefixesPerClient", "enableIpv6", "clientToClient",
        ];
        Dictionary<string, JsonElement> values = ReadObject(element, required, "gateway", ["mode", "kernel"]);
        KernelGatewayMode gatewayMode = KernelGatewayMode.Userspace;
        if (values.TryGetValue("mode", out JsonElement modeValue))
        {
            string modeText = RequireString(values, "mode", "gateway.mode");
            if (!KernelGatewayModes.TryParse(modeText, out gatewayMode))
                throw Invalid("gateway.mode must be 'userspace', 'kernel', or 'auto'.");
        }
        KernelGatewaySettings kernel;
        try
        {
            kernel = values.TryGetValue("kernel", out JsonElement kernelValue)
                ? ParseKernelSettings(kernelValue)
                : new KernelGatewaySettings();
        }
        catch (ArgumentException ex)
        {
            throw Invalid(ex.Message);
        }
        return new ServerGatewayConfigFile
        {
            AllowedNetworks = RequireStringArray(values["allowedNetworks"], "gateway.allowedNetworks", 256, allowEmpty: false),
            ClientNetworks = RequireStringArray(values["clientNetworks"], "gateway.clientNetworks", 256, allowEmpty: false),
            LocalAddresses = RequireStringArray(values["localAddresses"], "gateway.localAddresses", 256, allowEmpty: false),
            DnsUpstream = RequireStringArray(values["dnsUpstream"], "gateway.dnsUpstream", 8, allowEmpty: false),
            MaxPacketBytes = RequireInt(values, "maxPacketBytes", "gateway.maxPacketBytes"),
            MaxSessions = RequireInt(values, "maxSessions", "gateway.maxSessions"),
            MaxDeclaredPrefixesPerClient = RequireInt(values, "maxDeclaredPrefixesPerClient", "gateway.maxDeclaredPrefixesPerClient"),
            EnableIpv6 = RequireBool(values, "enableIpv6", "gateway.enableIpv6"),
            ClientToClient = RequireBool(values, "clientToClient", "gateway.clientToClient"),
            GatewayMode = gatewayMode,
            Kernel = kernel,
        };
    }

    private static KernelGatewaySettings ParseKernelSettings(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object) throw Invalid("gateway.kernel must be a JSON object.");
        string[] properties = ["interfaceName", "routeTable", "rulePriority", "journalPath", "udpFullCone"];
        var values = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (!properties.Contains(property.Name, StringComparer.Ordinal))
                throw Invalid("gateway.kernel contains an unknown property.");
            if (!values.TryAdd(property.Name, property.Value))
                throw Invalid("gateway.kernel contains a duplicate property.");
        }
        KernelGatewaySettings settings = new();
        if (values.ContainsKey("interfaceName"))
            settings = settings with { InterfaceName = RequireString(values, "interfaceName", "gateway.kernel.interfaceName") };
        if (values.ContainsKey("routeTable"))
            settings = settings with { RouteTable = RequireInt(values, "routeTable", "gateway.kernel.routeTable") };
        if (values.ContainsKey("rulePriority"))
            settings = settings with { RulePriority = RequireInt(values, "rulePriority", "gateway.kernel.rulePriority") };
        if (values.ContainsKey("journalPath"))
            settings = settings with { JournalPath = RequireString(values, "journalPath", "gateway.kernel.journalPath") };
        if (values.ContainsKey("udpFullCone"))
            settings = settings with { UdpFullCone = RequireBool(values, "udpFullCone", "gateway.kernel.udpFullCone") };
        try { settings.Validate(); }
        catch (ArgumentException ex) { throw Invalid(ex.Message); }
        return settings;
    }

    private static IPAddress ParseListenHostOnly(string host)
    {
        if (host == "*") return IPAddress.IPv6Any;
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)) return IPAddress.Loopback;
        if (IPAddress.TryParse(host, out IPAddress? parsed) && !host.Contains('%', StringComparison.Ordinal)) return parsed;
        throw Invalid("listen.host must be an IP literal, '*' or 'localhost'.");
    }

    private static Dictionary<string, JsonElement> ReadObject(JsonElement element, string[] properties, string scope, string[]? optionalProperties = null)
    {
        if (element.ValueKind != JsonValueKind.Object) throw Invalid($"{scope} must be a JSON object.");
        var values = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (!properties.Contains(property.Name, StringComparer.Ordinal) && !(optionalProperties?.Contains(property.Name, StringComparer.Ordinal) ?? false))
                throw Invalid($"{scope} contains an unknown property.");
            if (!values.TryAdd(property.Name, property.Value))
                throw Invalid($"{scope} contains a duplicate property.");
        }

        foreach (string expected in properties)
            if (!values.ContainsKey(expected))
                throw Invalid($"{scope} is missing required property '{expected}'.");
        return values;
    }

    private static string RequireString(Dictionary<string, JsonElement> values, string key, string field)
    {
        JsonElement value = values[key];
        if (value.ValueKind != JsonValueKind.String) throw Invalid($"{field} must be a string.");
        return value.GetString()!;
    }

    private static int RequireInt(Dictionary<string, JsonElement> values, string key, string field)
    {
        JsonElement value = values[key];
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out int parsed) ||
            !string.Equals(value.GetRawText(), parsed.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal))
            throw Invalid($"{field} must be an integer.");
        return parsed;
    }

    private static bool RequireBool(Dictionary<string, JsonElement> values, string key, string field)
        => RequireBool(values[key], field);

    private static bool RequireBool(JsonElement value, string field)
    {
        if (value.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw Invalid($"{field} must be a boolean.");
        return value.GetBoolean();
    }

    private static int OptionalInt(Dictionary<string, JsonElement> values, string key, int fallback)
        => values.TryGetValue(key, out JsonElement value) ? StrictInt(value, "tuning." + key) : fallback;

    private static int? OptionalNullableInt(Dictionary<string, JsonElement> values, string key)
    {
        if (!values.TryGetValue(key, out JsonElement value) || value.ValueKind == JsonValueKind.Null) return null;
        return StrictInt(value, "tuning." + key);
    }

    private static long? OptionalNullableLong(Dictionary<string, JsonElement> values, string key)
    {
        if (!values.TryGetValue(key, out JsonElement value) || value.ValueKind == JsonValueKind.Null) return null;
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt64(out long parsed) ||
            !string.Equals(value.GetRawText(), parsed.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal))
            throw Invalid("tuning." + key + " must be an integer.");
        return parsed;
    }

    private static bool? OptionalNullableBool(Dictionary<string, JsonElement> values, string key)
    {
        if (!values.TryGetValue(key, out JsonElement value)) return null;
        if (value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw Invalid("tuning." + key + " must be a boolean.");
        return value.GetBoolean();
    }

    private static long OptionalLong(Dictionary<string, JsonElement> values, string key, long fallback)
    {
        if (!values.TryGetValue(key, out JsonElement value)) return fallback;
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt64(out long parsed) ||
            !string.Equals(value.GetRawText(), parsed.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal))
            throw Invalid("tuning." + key + " must be an integer.");
        return parsed;
    }

    private static int StrictInt(JsonElement value, string field)
    {
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out int parsed) ||
            !string.Equals(value.GetRawText(), parsed.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal))
            throw Invalid(field + " must be an integer.");
        return parsed;
    }

    private static double OptionalDouble(Dictionary<string, JsonElement> values, string key, double fallback)
    {
        if (!values.TryGetValue(key, out JsonElement value)) return fallback;
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetDouble(out double parsed) || !double.IsFinite(parsed))
            throw Invalid("tuning." + key + " must be a finite number.");
        return parsed;
    }

    private static bool OptionalBool(Dictionary<string, JsonElement> values, string key, bool fallback)
    {
        if (!values.TryGetValue(key, out JsonElement value)) return fallback;
        if (value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw Invalid("tuning." + key + " must be a boolean.");
        return value.GetBoolean();
    }

    private static string OptionalString(Dictionary<string, JsonElement> values, string key, string fallback)
    {
        if (!values.TryGetValue(key, out JsonElement value)) return fallback;
        if (value.ValueKind != JsonValueKind.String) throw Invalid("tuning." + key + " must be a string.");
        return value.GetString()!;
    }

    private static string[] RequireStringArray(JsonElement element, string field, int maxCount, bool allowEmpty)
    {
        if (element.ValueKind != JsonValueKind.Array) throw Invalid(field + " must be an array of strings.");
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement item in element.EnumerateArray())
        {
            if (result.Count >= maxCount) throw Invalid($"{field} may contain at most {maxCount} entries.");
            if (item.ValueKind != JsonValueKind.String) throw Invalid(field + " must be an array of strings.");
            string value = item.GetString()!;
            if (string.IsNullOrWhiteSpace(value)) throw Invalid(field + " entries must not be empty.");
            if (!seen.Add(value)) throw Invalid(field + " must not contain duplicate entries.");
            result.Add(value);
        }
        if (!allowEmpty && result.Count == 0) throw Invalid(field + " must contain at least one entry.");
        return result.ToArray();
    }

    private static void WriteStringArray(Utf8JsonWriter writer, string name, IReadOnlyList<string> values)
    {
        writer.WritePropertyName(name);
        writer.WriteStartArray();
        foreach (string value in values) writer.WriteStringValue(value);
        writer.WriteEndArray();
    }

    private static CliOperationException Invalid(string message) => new("E_SERVER_CONFIG_INVALID", message);
}

/// <summary>One named latest Transport credential in the server keyring and the client prefixes bound to it.</summary>
internal sealed record ServerPeerConfigFile
{
    public required string Name { get; init; }
    public required string Password { get; init; }
    public required IReadOnlyList<string> AllowedClientPrefixes { get; init; }

    /// <summary>Converts validated CIDRs to canonical transport prefixes accepted by TransportPeer.</summary>
    public IReadOnlyList<InnerPrefix> ToTransportPrefixes()
    {
        var result = new InnerPrefix[AllowedClientPrefixes.Count];
        for (int i = 0; i < result.Length; i++)
        {
            L3VpnCidr cidr = L3VpnCidr.Parse(AllowedClientPrefixes[i]);
            int bits = cidr.PrefixLength;
            result[i] = new InnerPrefix(cidr.Network, bits);
        }
        return result;
    }
}

/// <summary>Derived server keyring plus the temporary derived PSKs; dispose to zero the local copies. Secrets are never formatted.</summary>
internal sealed class ServerCredentialSet : IDisposable
{
    private readonly List<byte[]> _derived;
    public TransportPeerKeyring Keyring { get; }
    public int PeerCount => Keyring.Peers.Count;
    public bool HasSharedKey => Keyring.HasSharedKey;
    /// <summary>Derived PSKs for the configured shared and named credentials, used only to admit fake-TCP SYNs.</summary>
    internal IReadOnlyList<byte[]> DerivedPsks => _derived;

    private ServerCredentialSet(TransportPeerKeyring keyring, List<byte[]> derived)
    {
        Keyring = keyring;
        _derived = derived;
    }

    /// <summary>Derives the shared and named peer PSKs and assembles the latest transport keyring.</summary>
    public static ServerCredentialSet Derive(ServerConfigFile config)
    {
        ArgumentNullException.ThrowIfNull(config);
        config.Validate();
        var derived = new List<byte[]>(config.Peers.Count + 1);
        try
        {
            byte[] shared = [];
            if (config.Password is not null)
            {
                shared = PasswordKeyDerivation.DerivePsk(config.Password);
                derived.Add(shared);
            }
            var peers = new List<TransportPeer>(config.Peers.Count);
            foreach (ServerPeerConfigFile peer in config.Peers)
            {
                byte[] psk = PasswordKeyDerivation.DerivePsk(peer.Password);
                derived.Add(psk);
                peers.Add(new TransportPeer(peer.Name, psk, peer.ToTransportPrefixes()));
            }
            TransportPeerKeyring keyring = shared.Length == 0
                ? TransportPeerKeyring.Create(peers)
                : TransportPeerKeyring.Create(peers, shared);
            return new ServerCredentialSet(keyring, derived);
        }
        catch
        {
            foreach (byte[] psk in derived) CryptographicOperations.ZeroMemory(psk);
            throw;
        }
    }

    /// <summary>
    /// Returns a new credential set containing the configured keys plus mesh node pair keys. The
    /// original set stays owned by its caller; both sets zero their own derived copies on dispose.
    /// </summary>
    internal ServerCredentialSet WithAdditionalPeers(IReadOnlyList<TransportPeer> additionalPeers)
    {
        ArgumentNullException.ThrowIfNull(additionalPeers);
        var peers = new List<TransportPeer>(Keyring.Peers.Count + additionalPeers.Count);
        peers.AddRange(Keyring.Peers);
        peers.AddRange(additionalPeers);
        ReadOnlySpan<byte> shared = HasSharedKey && _derived.Count > 0 ? _derived[0] : default;
        TransportPeerKeyring merged = TransportPeerKeyring.Create(peers, shared);
        var derived = new List<byte[]>(_derived.Count + additionalPeers.Count);
        try
        {
            foreach (byte[] psk in _derived) derived.Add((byte[])psk.Clone());
            foreach (TransportPeer peer in additionalPeers) derived.Add(peer.Psk.ToArray());
            return new ServerCredentialSet(merged, derived);
        }
        catch
        {
            foreach (byte[] psk in derived) CryptographicOperations.ZeroMemory(psk);
            throw;
        }
    }

    public void Dispose()
    {
        foreach (byte[] psk in _derived) CryptographicOperations.ZeroMemory(psk);
        _derived.Clear();
    }
}

/// <summary>Strict latest-only userspace gateway policy. Every value is explicit in the configuration file.</summary>
internal sealed record ServerGatewayConfigFile
{
    public required IReadOnlyList<string> AllowedNetworks { get; init; }
    public required IReadOnlyList<string> ClientNetworks { get; init; }
    public required IReadOnlyList<string> LocalAddresses { get; init; }
    public required IReadOnlyList<string> DnsUpstream { get; init; }
    public required int MaxPacketBytes { get; init; }
    public required int MaxSessions { get; init; }
    public required int MaxDeclaredPrefixesPerClient { get; init; }
    public required bool EnableIpv6 { get; init; }
    public required bool ClientToClient { get; init; }
    /// <summary>Optional gateway.mode (defaults to userspace); serve --gateway overrides it.</summary>
    public KernelGatewayMode GatewayMode { get; init; } = KernelGatewayMode.Userspace;
    /// <summary>Optional gateway.kernel settings; omitted fields use the documented Linux defaults.</summary>
    public KernelGatewaySettings Kernel { get; init; } = new();

    public static ServerGatewayConfigFile CreateDefault() => new()
    {
        AllowedNetworks = ["0.0.0.0/0", "::/0"],
        ClientNetworks = ["10.111.222.0/24", "fd74:7375:6261::/64"],
        LocalAddresses = ["10.111.222.2", "fd74:7375:6261::2"],
        DnsUpstream = ["1.1.1.1", "9.9.9.9"],
        MaxPacketBytes = L3VpnProtocol.MaxPacketBytes,
        MaxSessions = 64,
        MaxDeclaredPrefixesPerClient = 8,
        EnableIpv6 = true,
        ClientToClient = false,
    };

    /// <summary>Produces reusable protocol-neutral forwarder options and validates every CIDR and address.</summary>
    public L3VpnUserspaceForwarderOptions ToForwarderOptions()
    {
        Validate();
        return new L3VpnUserspaceForwarderOptions
        {
            AllowedNetworks = AllowedNetworks.Select(L3VpnCidr.Parse).ToArray(),
            ClientNetworks = ClientNetworks.Select(L3VpnCidr.Parse).ToArray(),
            LocalAddresses = LocalAddresses.Select(IPAddress.Parse).ToArray(),
            DnsUpstream = DnsUpstream.Select(IPAddress.Parse).ToArray(),
            MaxPacketBytes = MaxPacketBytes,
        };
    }

    /// <summary>Maps the validated gateway policy onto the kernel planner's network inputs.</summary>
    public KernelGatewayNetworks ToKernelNetworks()
    {
        Validate();
        return new KernelGatewayNetworks
        {
            AllowedNetworks = AllowedNetworks.Select(L3VpnCidr.Parse).ToArray(),
            ClientNetworks = ClientNetworks.Select(L3VpnCidr.Parse).ToArray(),
            LocalAddresses = LocalAddresses.Select(IPAddress.Parse).ToArray(),
            EnableIpv6 = EnableIpv6,
            ClientToClient = ClientToClient,
        };
    }

    internal void Validate()
    {
        ValidateCidrList(AllowedNetworks, "gateway.allowedNetworks", allowEmpty: false, 256);
        ValidateCidrList(ClientNetworks, "gateway.clientNetworks", allowEmpty: false, 256);
        if (LocalAddresses is null || LocalAddresses.Count == 0 || LocalAddresses.Count > 256)
            throw Invalid("gateway.localAddresses must contain 1..256 addresses.");
        var localSeen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string text in LocalAddresses)
        {
            if (!IPAddress.TryParse(text, out IPAddress? address) || !L3VpnPacketCodec.IsUnicast(address))
                throw Invalid("gateway.localAddresses entries must be unicast IPv4 or IPv6 addresses.");
            if (!localSeen.Add(address.ToString())) throw Invalid("gateway.localAddresses must not contain duplicates.");
        }
        if (DnsUpstream is null || DnsUpstream.Count == 0 || DnsUpstream.Count > 8)
            throw Invalid("gateway.dnsUpstream must contain 1..8 addresses.");
        var dnsSeen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string text in DnsUpstream)
        {
            if (!IPAddress.TryParse(text, out IPAddress? address) || !L3VpnPacketCodec.IsUnicast(address))
                throw Invalid("gateway.dnsUpstream entries must be unicast IPv4 or IPv6 addresses.");
            if (!dnsSeen.Add(address.ToString())) throw Invalid("gateway.dnsUpstream must not contain duplicates.");
        }
        if (MaxPacketBytes is < L3VpnProtocol.MinPacketBytes or > L3VpnProtocol.MaxPacketBytes)
            throw Invalid($"gateway.maxPacketBytes must be in {L3VpnProtocol.MinPacketBytes}..{L3VpnProtocol.MaxPacketBytes}.");
        if (MaxSessions < 0) throw Invalid("gateway.maxSessions must not be negative.");
        if (MaxDeclaredPrefixesPerClient is < 1 or > 8) throw Invalid("gateway.maxDeclaredPrefixesPerClient must be in 1..8.");
        if (GatewayMode is not (KernelGatewayMode.Userspace or KernelGatewayMode.Kernel or KernelGatewayMode.Auto))
            throw Invalid("gateway.mode must be 'userspace', 'kernel', or 'auto'.");
        if (Kernel is null) throw Invalid("gateway.kernel must be configured.");
        try { Kernel.Validate(); }
        catch (ArgumentException ex) { throw Invalid(ex.Message); }
    }

    private static void ValidateCidrList(IReadOnlyList<string>? values, string field, bool allowEmpty, int maxCount)
    {
        if (values is null || values.Count > maxCount || (!allowEmpty && values.Count == 0))
            throw Invalid($"{field} must contain 1..{maxCount} CIDR prefixes.");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string text in values)
        {
            if (!L3VpnCidr.TryParse(text, out _))
                throw Invalid($"{field} entries must be CIDR IPv4/IPv6 prefixes.");
            if (!seen.Add(text)) throw Invalid(field + " must not contain duplicate entries.");
        }
    }

    private static CliOperationException Invalid(string message) => new("E_SERVER_CONFIG_INVALID", message);
}
