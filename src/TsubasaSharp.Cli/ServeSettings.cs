using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Telemetry.Management;

namespace TsubasaSharp.Cli;

/// <summary>
/// Metadata-driven catalog for <c>GET/POST /v1/settings</c>. The starter set covers server
/// identity, transport/FEC knobs, gateway limits and the command-line control endpoint.
/// Passwords and peers are deliberately absent: credential rotation stays on the existing
/// <c>POST /v1/reload</c> path and is never echoed by this catalog.
/// </summary>
internal static class ServeSettingsCatalog
{
    public const string ReloadLive = "live";
    public const string ReloadRestart = "restart";
    private const string ConfigSource = "config";
    private const string CommandLineSource = "command-line";

    public static IReadOnlyList<SettingInfo> Describe(ServerConfigFile config, string? controlAddress, bool congestionControl)
    {
        ServerGatewayConfigFile defaults = ServerGatewayConfigFile.CreateDefault();
        ServerGatewayConfigFile gateway = config.Gateway;
        return
        [
            Setting("name", Str(config.Name), null, ConfigSource, ReloadLive,
                "Server display name. POST applies it live through the existing credential reload path."),
            Setting("transport", Str(config.TransportText), Str(ServerConfigFile.DefaultTransportText), ConfigSource, ReloadRestart,
                "Carrier policy: 'udp', 'faketcp', or 'auto' (UDP and fake-TCP on one port)."),
            Setting("streams", Bool(config.Streams), Bool(true), ConfigSource, ReloadRestart,
                "Whether the same transport also serves reliable streams and stream datagrams."),
            Setting("listen.host", Str(config.ListenAddress.ToString()), null, ConfigSource, ReloadRestart,
                "Listener host: an IP literal, '*' (all interfaces; dual-stack where available), or 'localhost'."),
            Setting("listen.port", Int(config.ListenPort), null, ConfigSource, ReloadRestart,
                "Listener UDP/TCP port in 1..65535."),
            Setting("advertise.host", Str(config.AdvertiseHost), null, ConfigSource, ReloadRestart,
                "Host clients are told to connect to (profiles and share URIs)."),
            Setting("advertise.port", Int(config.AdvertisePort), null, ConfigSource, ReloadRestart,
                "Port clients are told to connect to (profiles and share URIs), in 1..65535."),
            Setting("fecGeneration", Int(config.FecGeneration), Int(16), ConfigSource, ReloadRestart,
                $"FEC generation window in packets (1..256)."),
            Setting("fecRepairs", Int(config.FecRepairs), Int(2), ConfigSource, ReloadRestart,
                $"FEC repair packets per block (0..64); 0 disables FEC and requires harq=false."),
            Setting("harq", Bool(config.Harq), Bool(true), ConfigSource, ReloadRestart,
                "Enable HARQ; requires fecRepairs to be positive."),
            Setting("reorder", Bool(config.Reorder), Bool(true), ConfigSource, ReloadRestart,
                "Enable the packet reorder buffer."),
            Setting("gateway.allowedNetworks", Strings(gateway.AllowedNetworks), Strings(defaults.AllowedNetworks), ConfigSource, ReloadRestart,
                "Allowed exit destination CIDRs (1..256 prefixes); the default allows all IPv4 and IPv6 destinations."),
            Setting("gateway.clientNetworks", Strings(gateway.ClientNetworks), Strings(defaults.ClientNetworks), ConfigSource, ReloadRestart,
                "Client address CIDRs (1..256 prefixes) admitted inside the tunnel."),
            Setting("gateway.localAddresses", Strings(gateway.LocalAddresses), Strings(defaults.LocalAddresses), ConfigSource, ReloadRestart,
                "Gateway addresses inside clientNetworks (1..256 unique unicast addresses)."),
            Setting("gateway.dnsUpstream", Strings(gateway.DnsUpstream), Strings(defaults.DnsUpstream), ConfigSource, ReloadRestart,
                "DNS servers used by gateway DNS forwarding (1..8 unique unicast addresses)."),
            Setting("gateway.maxPacketBytes", Int(gateway.MaxPacketBytes), Int(defaults.MaxPacketBytes), ConfigSource, ReloadRestart,
                $"Maximum IP packet bytes accepted by the gateway ({L3VpnProtocol.MinPacketBytes}..{L3VpnProtocol.MaxPacketBytes})."),
            Setting("gateway.maxSessions", Int(gateway.MaxSessions), Int(defaults.MaxSessions), ConfigSource, ReloadRestart,
                "Maximum concurrent gateway sessions; 0 means unlimited."),
            Setting("gateway.maxDeclaredPrefixesPerClient", Int(gateway.MaxDeclaredPrefixesPerClient), Int(defaults.MaxDeclaredPrefixesPerClient), ConfigSource, ReloadRestart,
                "Maximum prefixes one client may declare (1..8)."),
            Setting("gateway.enableIpv6", Bool(gateway.EnableIpv6), Bool(defaults.EnableIpv6), ConfigSource, ReloadRestart,
                "Allow IPv6 traffic inside the tunnel."),
            Setting("gateway.clientToClient", Bool(gateway.ClientToClient), Bool(defaults.ClientToClient), ConfigSource, ReloadRestart,
                "Allow clients to send traffic to other clients."),
            Setting("control.address", Str(controlAddress), null, CommandLineSource, ReloadRestart,
                "Control endpoint chosen by --control ADDRESS (loopback TCP host:port or unix:PATH)."),
            Setting("control.congestionControl", Bool(congestionControl), Bool(false), CommandLineSource, ReloadRestart,
                "Whether --cc on enabled congestion control."),
        ];
    }

    /// <summary>
    /// Validates every requested value and builds the candidate config without touching disk.
    /// Returns null when the request is acceptable: <paramref name="liveChanged"/> names the live
    /// settings whose values differ. A non-null result is a structured rejection, and nothing may
    /// be written or reloaded. Non-reloadable changes are rejected as a whole so a mixed request
    /// never partially applies. JSON null restores a setting's default when it has one.
    /// </summary>
    public static SettingsUpdateOutcome? ValidateUpdate(
        ServerConfigFile current,
        IReadOnlyDictionary<string, JsonNode?> values,
        string? controlAddress,
        bool congestionControl,
        out ServerConfigFile candidate,
        out IReadOnlyList<string> liveChanged)
    {
        candidate = current;
        liveChanged = [];
        if (values.Count == 0) return null;
        IReadOnlyList<SettingInfo> currentCatalog = Describe(current, controlAddress, congestionControl);
        var currentByName = new Dictionary<string, SettingInfo>(StringComparer.Ordinal);
        foreach (SettingInfo setting in currentCatalog) currentByName.Add(setting.Name, setting);
        var effective = new Dictionary<string, JsonNode?>(StringComparer.Ordinal);
        ServerConfigFile next = current;
        try
        {
            foreach (KeyValuePair<string, JsonNode?> pair in values)
            {
                string key = pair.Key;
                if (!currentByName.TryGetValue(key, out SettingInfo? currentSetting))
                    return Failed(400, "unknown_setting", $"unknown setting '{key}'", field: key);
                JsonNode? requested = pair.Value;
                if (requested is null)
                {
                    if (currentSetting.Default is not null) requested = currentSetting.Default.DeepClone();
                    else if (currentSetting.Value is not null)
                        return Failed(400, "invalid_value", $"{key} has no default and cannot be reset to null.", field: key);
                }
                effective[key] = requested;
                if (key == "control.address")
                {
                    if (requested is not null && (!TryString(requested, out string? address) || string.IsNullOrWhiteSpace(address)))
                        return TypeFailure(key, "a non-empty JSON string or null");
                    continue;
                }
                if (key == "control.congestionControl")
                {
                    if (!TryBool(requested, out _)) return TypeFailure(key, "a JSON boolean");
                    continue;
                }
                switch (key)
                {
                    case "name":
                        if (!TryString(requested, out string? name)) return TypeFailure(key, "a JSON string");
                        next = next with { Name = name! };
                        break;
                    case "transport":
                        if (!TryString(requested, out string? transport)) return TypeFailure(key, "a JSON string");
                        next = next with { TransportText = transport! };
                        break;
                    case "streams":
                        if (!TryBool(requested, out bool streams)) return TypeFailure(key, "a JSON boolean");
                        next = next with { Streams = streams };
                        break;
                    case "listen.host":
                        if (!TryString(requested, out string? listenHost)) return TypeFailure(key, "a JSON string");
                        next = next with { ListenAddress = ServerConfigFile.ParseListenHost(listenHost!) };
                        break;
                    case "listen.port":
                        if (!TryInt32(requested, out int listenPort)) return TypeFailure(key, "a JSON integer");
                        next = next with { ListenPort = listenPort };
                        break;
                    case "advertise.host":
                        if (!TryString(requested, out string? advertiseHost)) return TypeFailure(key, "a JSON string");
                        next = next with { AdvertiseHost = advertiseHost! };
                        break;
                    case "advertise.port":
                        if (!TryInt32(requested, out int advertisePort)) return TypeFailure(key, "a JSON integer");
                        next = next with { AdvertisePort = advertisePort };
                        break;
                    case "fecGeneration":
                        if (!TryInt32(requested, out int fecGeneration)) return TypeFailure(key, "a JSON integer");
                        next = next with { FecGeneration = fecGeneration };
                        break;
                    case "fecRepairs":
                        if (!TryInt32(requested, out int fecRepairs)) return TypeFailure(key, "a JSON integer");
                        next = next with { FecRepairs = fecRepairs };
                        break;
                    case "harq":
                        if (!TryBool(requested, out bool harq)) return TypeFailure(key, "a JSON boolean");
                        next = next with { Harq = harq };
                        break;
                    case "reorder":
                        if (!TryBool(requested, out bool reorder)) return TypeFailure(key, "a JSON boolean");
                        next = next with { Reorder = reorder };
                        break;
                    case "gateway.allowedNetworks":
                        if (!TryStringArray(requested, out string[]? allowed)) return TypeFailure(key, "a JSON array of strings");
                        next = next with { Gateway = next.Gateway with { AllowedNetworks = allowed! } };
                        break;
                    case "gateway.clientNetworks":
                        if (!TryStringArray(requested, out string[]? clientNetworks)) return TypeFailure(key, "a JSON array of strings");
                        next = next with { Gateway = next.Gateway with { ClientNetworks = clientNetworks! } };
                        break;
                    case "gateway.localAddresses":
                        if (!TryStringArray(requested, out string[]? localAddresses)) return TypeFailure(key, "a JSON array of strings");
                        next = next with { Gateway = next.Gateway with { LocalAddresses = localAddresses! } };
                        break;
                    case "gateway.dnsUpstream":
                        if (!TryStringArray(requested, out string[]? dnsUpstream)) return TypeFailure(key, "a JSON array of strings");
                        next = next with { Gateway = next.Gateway with { DnsUpstream = dnsUpstream! } };
                        break;
                    case "gateway.maxPacketBytes":
                        if (!TryInt32(requested, out int maxPacketBytes)) return TypeFailure(key, "a JSON integer");
                        next = next with { Gateway = next.Gateway with { MaxPacketBytes = maxPacketBytes } };
                        break;
                    case "gateway.maxSessions":
                        if (!TryInt32(requested, out int maxSessions)) return TypeFailure(key, "a JSON integer");
                        next = next with { Gateway = next.Gateway with { MaxSessions = maxSessions } };
                        break;
                    case "gateway.maxDeclaredPrefixesPerClient":
                        if (!TryInt32(requested, out int maxDeclaredPrefixes)) return TypeFailure(key, "a JSON integer");
                        next = next with { Gateway = next.Gateway with { MaxDeclaredPrefixesPerClient = maxDeclaredPrefixes } };
                        break;
                    case "gateway.enableIpv6":
                        if (!TryBool(requested, out bool enableIpv6)) return TypeFailure(key, "a JSON boolean");
                        next = next with { Gateway = next.Gateway with { EnableIpv6 = enableIpv6 } };
                        break;
                    case "gateway.clientToClient":
                        if (!TryBool(requested, out bool clientToClient)) return TypeFailure(key, "a JSON boolean");
                        next = next with { Gateway = next.Gateway with { ClientToClient = clientToClient } };
                        break;
                    default:
                        return Failed(400, "unknown_setting", $"unknown setting '{key}'", field: key);
                }
            }
            next.Validate();
        }
        catch (CliOperationException ex)
        {
            string? field = values.Count == 1 ? values.Keys.First() : null;
            return Failed(400, "invalid_value", ex.Message, field: field);
        }
        IReadOnlyList<SettingInfo> nextCatalog = Describe(next, controlAddress, congestionControl);
        var nextByName = new Dictionary<string, SettingInfo>(StringComparer.Ordinal);
        foreach (SettingInfo setting in nextCatalog) nextByName.Add(setting.Name, setting);
        var changed = new List<string>();
        foreach (string key in values.Keys)
        {
            JsonNode? desired = key.StartsWith("control.", StringComparison.Ordinal) ? effective[key] : nextByName[key].Value;
            if (!JsonNode.DeepEquals(currentByName[key].Value, desired)) changed.Add(key);
        }
        var restartChanged = changed.Where(key => string.Equals(currentByName[key].Reload, ReloadRestart, StringComparison.Ordinal))
            .OrderBy(key => key, StringComparer.Ordinal).ToArray();
        if (restartChanged.Length > 0)
        {
            return Failed(409, "restart_required",
                "changing " + string.Join(", ", restartChanged) + " requires a server restart; no settings were changed.",
                fields: restartChanged, restartRequired: true);
        }
        liveChanged = changed.Where(key => string.Equals(currentByName[key].Reload, ReloadLive, StringComparison.Ordinal))
            .OrderBy(key => key, StringComparer.Ordinal).ToArray();
        candidate = next;
        return null;
    }

    private static SettingsUpdateOutcome Failed(int status, string code, string message, string? field = null, IReadOnlyList<string>? fields = null, bool restartRequired = false) =>
        SettingsUpdateOutcome.Failed(new SettingsFailure
        {
            StatusCode = status,
            Code = code,
            Message = message,
            Field = field,
            Fields = fields ?? [],
            RestartRequired = restartRequired,
        });

    private static SettingsUpdateOutcome TypeFailure(string field, string expected) =>
        Failed(400, "invalid_value", $"{field} must be {expected}.", field: field);

    private static bool TryBool(JsonNode? node, out bool value)
    {
        value = false;
        if (node is not JsonValue json) return false;
        if (json.GetValueKind() == JsonValueKind.True) { value = true; return true; }
        return json.GetValueKind() == JsonValueKind.False;
    }

    private static bool TryString(JsonNode? node, out string? value)
    {
        value = null;
        if (node is not JsonValue json || json.GetValueKind() != JsonValueKind.String) return false;
        return json.TryGetValue(out value);
    }

    private static bool TryStringArray(JsonNode? node, out string[]? value)
    {
        value = null;
        if (node is not JsonArray array) return false;
        var values = new string[array.Count];
        for (int index = 0; index < array.Count; index++)
        {
            if (!TryString(array[index], out string? item) || item is null) return false;
            values[index] = item;
        }
        value = values;
        return true;
    }

    private static bool TryInt32(JsonNode? node, out int value)
    {
        value = 0;
        if (node is not JsonValue json || json.GetValueKind() != JsonValueKind.Number) return false;
        string raw = json.ToJsonString();
        return int.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value);
    }

    private static SettingInfo Setting(string name, JsonNode? value, JsonNode? defaultValue, string source, string reload, string meaning) =>
        new() { Name = name, Value = value, Default = defaultValue, Meaning = meaning, Source = source, Reload = reload };

    private static JsonNode? Str(string? value) => value is null ? null : JsonValue.Create(value);
    private static JsonNode? Int(int value) => JsonValue.Create(value);
    private static JsonNode? Bool(bool value) => JsonValue.Create(value);

    private static JsonNode Strings(IReadOnlyList<string> values)
    {
        var array = new JsonArray();
        foreach (string item in values) array.Add((JsonNode?)JsonValue.Create(item));
        return array;
    }
}
