using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Carrier;
using TsubasaSharp.Client.Core;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Share;
using TsubasaSharp.Transport;
using TsubasaSharp.Tun.Runtime;

namespace TsubasaSharp.Cli;

/// <summary>Strict latest-only server configuration shared by setup and serve. Instances contain a password: never log them.</summary>
internal sealed record ServerConfigFile
{
    public const string Schema = "tsubasa-sharp.server.config";
    public const int Version = 2;
    public const int MaxBytes = 64 * 1024;
    public const string GatewayMode = "gateway";
    public const string TransportText = "udp";

    public required string Name { get; init; }
    public required string Password { get; init; }
    public required string AdvertiseHost { get; init; }
    public required int AdvertisePort { get; init; }
    public required IPAddress ListenAddress { get; init; }
    public required int ListenPort { get; init; }
    public required int FecGeneration { get; init; }
    public required int FecRepairs { get; init; }
    public required bool Harq { get; init; }
    public required bool Reorder { get; init; }
    public required ServerGatewayConfigFile Gateway { get; init; }

    public IPEndPoint ListenEndpoint => new(ListenAddress, ListenPort);
    public string ListenText => FormatEndpoint(ListenEndpoint);
    public string AdvertiseText => FormatEndpoint(new IPEndPoint(IPAddress.Parse(AdvertiseHost), AdvertisePort));

    public static ServerConfigFile Create(
        string name,
        string password,
        string advertiseHost,
        int advertisePort,
        IPEndPoint listen,
        ServerGatewayConfigFile? gateway = null,
        int fecGeneration = 16,
        int fecRepairs = 2,
        bool harq = true,
        bool reorder = true)
    {
        var config = new ServerConfigFile
        {
            Name = name,
            Password = password,
            AdvertiseHost = advertiseHost,
            AdvertisePort = advertisePort,
            ListenAddress = listen.Address,
            ListenPort = listen.Port,
            FecGeneration = fecGeneration,
            FecRepairs = fecRepairs,
            Harq = harq,
            Reorder = reorder,
            Gateway = gateway ?? ServerGatewayConfigFile.CreateDefault(),
        };
        config.Validate();
        return config;
    }

    /// <summary>Produces the share-URI identity for this server: UDP transport, no outer obfuscation, no look name.</summary>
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
        Carrier = CarrierSelectionMode.Udp,
        UpstreamStreams = false,
        LookName = null,
        Password = Password,
    };

    /// <summary>Maps the strict server configuration onto the latest raw-IP transport options.</summary>
    public TransportOptions ToTransportOptions(byte[] psk) => new()
    {
        Psk = psk,
        FecEnabled = FecRepairs > 0,
        FecGeneration = FecGeneration,
        FecRepairs = FecRepairs,
        HarqEnabled = Harq,
        ReorderEnabled = Reorder,
        AllowedClientPrefixes = Gateway.ClientNetworks.Select(InnerPrefix.Parse).ToArray(),
        RequireDeclaredSource = true,
        ClientToClient = Gateway.ClientToClient,
        MaxSessions = Gateway.MaxSessions,
        IPv6Enabled = Gateway.EnableIpv6,
        MaxDeclaredPrefixesPerClient = Gateway.MaxDeclaredPrefixesPerClient,
    };

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(Name)) throw Invalid("name must not be empty.");
        try
        {
            ToShareProfile().Validate();
        }
        catch (ShareUriException ex)
        {
            throw Invalid($"server configuration validation failed ({ex.Error}).");
        }
        if (ListenAddress is null || ListenAddress.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw Invalid("listen.host must be an IPv4 or IPv6 address.");
        if (ListenPort is < 1 or > 65535) throw Invalid("listen.port must be in 1..65535.");
        if (FecGeneration is < 1 or > 256) throw Invalid("fecGeneration must be in 1..256.");
        if (FecRepairs is < 0 or > 64) throw Invalid("fecRepairs must be in 0..64 for the latest transport.");
        if (Harq && FecRepairs == 0) throw Invalid("harq requires fecRepairs to be positive.");
        ArgumentNullException.ThrowIfNull(Gateway);
        Gateway.Validate();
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
            writer.WriteString("mode", GatewayMode);
            writer.WriteString("transport", TransportText);
            writer.WritePropertyName("listen");
            writer.WriteStartObject();
            writer.WriteString("host", ListenAddress.ToString());
            writer.WriteNumber("port", ListenPort);
            writer.WriteEndObject();
            writer.WritePropertyName("advertise");
            writer.WriteStartObject();
            writer.WriteString("host", AdvertiseHost);
            writer.WriteNumber("port", AdvertisePort);
            writer.WriteEndObject();
            writer.WriteString("name", Name);
            writer.WriteString("password", Password);
            writer.WriteNumber("fecGeneration", FecGeneration);
            writer.WriteNumber("fecRepairs", FecRepairs);
            writer.WriteBoolean("harq", Harq);
            writer.WriteBoolean("reorder", Reorder);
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
            writer.WriteEndObject();
            writer.WriteEndObject();
        });
    }

    public void Save(string path, bool overwrite)
    {
        string json = Serialize();
        CliSecureFile.WriteAtomic(path, json + "\n", overwrite, aclPolicy: CliFileAclPolicy.ServerConfig);
    }

    /// <summary>Offline HOST:PORT parser for local listeners. Uses IP literals, '*' or 'localhost' only (never DNS).</summary>
    public static IPEndPoint ParseListenEndpoint(string value)
    {
        string host;
        string portText;
        if (value.StartsWith('[', StringComparison.Ordinal))
        {
            int close = value.IndexOf(']', StringComparison.Ordinal);
            if (close <= 1 || close + 1 >= value.Length || value[close + 1] != ':')
                throw Invalid("listen must be HOST:PORT; bracket IPv6 literals.");
            host = value[1..close];
            portText = value[(close + 2)..];
        }
        else
        {
            int colon = value.LastIndexOf(':');
            if (colon <= 0 || colon == value.Length - 1)
                throw Invalid("listen must be HOST:PORT.");
            host = value[..colon];
            portText = value[(colon + 1)..];
            if (host.Contains(':', StringComparison.Ordinal))
                throw Invalid("listen: bracket IPv6 hosts, e.g. [::1]:port.");
        }

        if (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 1 or > 65535)
            throw Invalid("listen port must be in 1..65535.");

        IPAddress address;
        if (host == "*") address = IPAddress.IPv6Any;
        else if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)) address = IPAddress.Loopback;
        else if (IPAddress.TryParse(host, out IPAddress? parsed) && !host.Contains('%', StringComparison.Ordinal)) address = parsed;
        else throw Invalid("listen host must be an IP literal, '*' or 'localhost'.");

        return new IPEndPoint(address, port);
    }

    public static string FormatEndpoint(IPEndPoint endpoint) => endpoint.AddressFamily == AddressFamily.InterNetworkV6
        ? $"[{endpoint.Address}]:{endpoint.Port}"
        : $"{endpoint.Address}:{endpoint.Port}";

    private static ServerConfigFile Parse(JsonElement root)
    {
        string[] properties =
        [
            "schema", "version", "mode", "transport", "listen", "advertise", "name", "password",
            "fecGeneration", "fecRepairs", "harq", "reorder", "gateway",
        ];
        Dictionary<string, JsonElement> values = ReadObject(root, properties, "server config");
        if (RequireString(values, "schema", "schema") != Schema)
            throw Invalid("server config schema must be '" + Schema + "'.");
        if (RequireInt(values, "version", "version") != Version)
            throw Invalid("server config version must be 2.");
        if (RequireString(values, "mode", "mode") != GatewayMode)
            throw Invalid("server config mode must be 'gateway'.");
        if (RequireString(values, "transport", "transport") != TransportText)
            throw Invalid("server config transport must be 'udp'.");

        string[] endpointProperties = ["host", "port"];
        Dictionary<string, JsonElement> listenValues = ReadObject(values["listen"], endpointProperties, "listen");
        string listenHost = RequireString(listenValues, "host", "listen.host");
        int listenPort = RequireInt(listenValues, "port", "listen.port");
        IPAddress listenAddress = ParseListenHostOnly(listenHost);
        if (listenPort is < 1 or > 65535) throw Invalid("listen.port must be in 1..65535.");

        Dictionary<string, JsonElement> advertiseValues = ReadObject(values["advertise"], endpointProperties, "advertise");
        string advertiseHost = RequireString(advertiseValues, "host", "advertise.host");
        int advertisePort = RequireInt(advertiseValues, "port", "advertise.port");

        string name = RequireString(values, "name", "name");
        string password = RequireString(values, "password", "password");
        int fecGeneration = RequireInt(values, "fecGeneration", "fecGeneration");
        int fecRepairs = RequireInt(values, "fecRepairs", "fecRepairs");
        bool harq = RequireBool(values, "harq", "harq");
        bool reorder = RequireBool(values, "reorder", "reorder");
        ServerGatewayConfigFile gateway = ParseGateway(values["gateway"]);
        return Create(name, password, advertiseHost, advertisePort, new IPEndPoint(listenAddress, listenPort),
            gateway, fecGeneration, fecRepairs, harq, reorder);
    }

    private static ServerGatewayConfigFile ParseGateway(JsonElement element)
    {
        string[] properties =
        [
            "allowedNetworks", "clientNetworks", "localAddresses", "dnsUpstream", "maxPacketBytes",
            "maxSessions", "maxDeclaredPrefixesPerClient", "enableIpv6", "clientToClient",
        ];
        Dictionary<string, JsonElement> values = ReadObject(element, properties, "gateway");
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
        };
    }

    private static IPAddress ParseListenHostOnly(string host)
    {
        if (host == "*") return IPAddress.IPv6Any;
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)) return IPAddress.Loopback;
        if (IPAddress.TryParse(host, out IPAddress? parsed) && !host.Contains('%', StringComparison.Ordinal)) return parsed;
        throw Invalid("listen.host must be an IP literal, '*' or 'localhost'.");
    }

    private static Dictionary<string, JsonElement> ReadObject(JsonElement element, string[] properties, string scope)
    {
        if (element.ValueKind != JsonValueKind.Object) throw Invalid($"{scope} must be a JSON object.");
        var values = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (!properties.Contains(property.Name, StringComparer.Ordinal))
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
    {
        JsonElement value = values[key];
        if (value.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw Invalid($"{field} must be a boolean.");
        return value.GetBoolean();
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
