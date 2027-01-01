using System.Collections.Immutable;
using System.Text.Json;

namespace Lingran.Config;

/// <summary>Strict, bounded JSON readers for the v1 documents.</summary>
internal static class ConfigJsonReader
{
    private static readonly JsonDocumentOptions DocumentOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = ConfigLimits.MaxJsonDepth,
    };

    public static ConfigResult<ServerConfig> ParseServer(ReadOnlySpan<byte> utf8) =>
        ParseCore(utf8, ReadServerRoot, ConfigValidator.Validate);

    public static ConfigResult<ClientConfig> ParseClient(ReadOnlySpan<byte> utf8) =>
        ParseCore(utf8, ReadClientRoot, ConfigValidator.Validate);

    private static ConfigResult<T> ParseCore<T>(
        ReadOnlySpan<byte> utf8,
        Func<JsonElement, DiagnosticBag, T> read,
        Func<T, IReadOnlyList<ConfigDiagnostic>> validate)
        where T : class
    {
        if (utf8.Length >= 3 && utf8[0] == 0xEF && utf8[1] == 0xBB && utf8[2] == 0xBF)
        {
            utf8 = utf8[3..];
        }

        var bag = new DiagnosticBag();
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(utf8.ToArray(), DocumentOptions);
        }
        catch (JsonException ex)
        {
            var code = ex.Message.Contains("maximum configured depth", StringComparison.OrdinalIgnoreCase)
                ? ConfigErrorCodes.JsonDepthExceeded
                : ConfigErrorCodes.InvalidJson;
            bag.Add(code, "$");
            return ConfigResult<T>.Invalid(bag.ToArray());
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                bag.Add(ConfigErrorCodes.ExpectedObject, "$");
                return ConfigResult<T>.Invalid(bag.ToArray());
            }

            if (!CheckVersion(root, bag))
            {
                return ConfigResult<T>.Invalid(bag.ToArray());
            }

            var candidate = read(root, bag);
            var diagnostics = bag.ToArray().Concat(validate(candidate)).Distinct().ToArray();
            return diagnostics.Length == 0
                ? ConfigResult<T>.Valid(candidate)
                : ConfigResult<T>.Invalid(diagnostics);
        }
    }

    private static bool CheckVersion(JsonElement root, DiagnosticBag bag)
    {
        JsonElement? version = null;
        var seen = false;
        foreach (var property in root.EnumerateObject())
        {
            if (property.Name != "version")
            {
                continue;
            }

            if (seen)
            {
                bag.Add(ConfigErrorCodes.DuplicateField, "$.version");
                continue;
            }

            seen = true;
            version = property.Value;
        }

        if (version is null)
        {
            bag.Add(ConfigErrorCodes.MissingVersion, "$.version");
            return false;
        }

        if (!TryGetInt32Exact(version.Value, out var number))
        {
            bag.Add(ConfigErrorCodes.InvalidVersion, "$.version");
            return false;
        }

        if (number == 0)
        {
            bag.Add(ConfigErrorCodes.LegacyVersion, "$.version");
            return false;
        }

        if (number != ConfigDefaults.SchemaVersion)
        {
            bag.Add(ConfigErrorCodes.UnsupportedVersion, "$.version");
            return false;
        }

        return true;
    }

    private static bool TryGetInt32Exact(JsonElement value, out int number)
    {
        number = 0;
        if (value.ValueKind != JsonValueKind.Number)
        {
            return false;
        }

        var raw = value.GetRawText();
        if (raw.Contains('.') || raw.Contains('e') || raw.Contains('E'))
        {
            return false;
        }

        return value.TryGetInt32(out number);
    }

    private static bool TryGetInt64Exact(JsonElement value, out long number)
    {
        number = 0;
        if (value.ValueKind != JsonValueKind.Number)
        {
            return false;
        }

        var raw = value.GetRawText();
        if (raw.Contains('.') || raw.Contains('e') || raw.Contains('E'))
        {
            return false;
        }

        return value.TryGetInt64(out number);
    }

    private static int ReadInt32(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Number)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return 0;
        }

        var raw = value.GetRawText();
        if (raw.Contains('.') || raw.Contains('e') || raw.Contains('E'))
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return 0;
        }

        if (!value.TryGetInt32(out var number))
        {
            bag.Add(ConfigErrorCodes.OutOfRange, path);
            return 0;
        }

        return number;
    }

    private static int? ReadOptionalInt32(JsonField field, DiagnosticBag bag)
    {
        if (field.Value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (field.Value.ValueKind != JsonValueKind.Number)
        {
            bag.Add(ConfigErrorCodes.InvalidType, field.Path);
            return null;
        }

        return ReadInt32(field.Value, field.Path, bag);
    }

    private static long? ReadOptionalInt64(JsonField field, DiagnosticBag bag)
    {
        if (field.Value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (field.Value.ValueKind != JsonValueKind.Number)
        {
            bag.Add(ConfigErrorCodes.InvalidType, field.Path);
            return null;
        }

        if (!TryGetInt64Exact(field.Value, out var number))
        {
            var raw = field.Value.GetRawText();
            var isIntegerShape = !raw.Contains('.') && !raw.Contains('e') && !raw.Contains('E');
            bag.Add(isIntegerShape ? ConfigErrorCodes.OutOfRange : ConfigErrorCodes.InvalidType, field.Path);
            return null;
        }

        return number;
    }

    private static double? ReadOptionalDouble(JsonField field, DiagnosticBag bag)
    {
        if (field.Value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (field.Value.ValueKind != JsonValueKind.Number)
        {
            bag.Add(ConfigErrorCodes.InvalidType, field.Path);
            return null;
        }

        if (!field.Value.TryGetDouble(out var number) || double.IsNaN(number) || double.IsInfinity(number))
        {
            bag.Add(ConfigErrorCodes.OutOfRange, field.Path);
            return null;
        }

        return number;
    }

    private static bool ReadBoolean(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            return value.GetBoolean();
        }

        bag.Add(ConfigErrorCodes.InvalidType, path);
        return false;
    }

    private static string ReadString(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return string.Empty;
        }

        return value.GetString() ?? string.Empty;
    }

    private static string? ReadOptionalString(JsonField field, DiagnosticBag bag)
    {
        if (field.Value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (field.Value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, field.Path);
            return null;
        }

        return field.Value.GetString() ?? string.Empty;
    }

    private static string ChildPath(string parent, string name)
    {
        if (name.Length is 0 or > 64)
        {
            return parent + ".<field>";
        }

        foreach (var c in name)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not '_' and not '-')
            {
                return parent + ".<field>";
            }
        }

        return parent + "." + name;
    }

    private readonly record struct JsonField(string Name, JsonElement Value, string Path);

    private static JsonField[]? ReadFields(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return null;
        }

        var fields = new List<JsonField>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in value.EnumerateObject())
        {
            var childPath = ChildPath(path, property.Name);
            if (!seen.Add(property.Name))
            {
                bag.Add(ConfigErrorCodes.DuplicateField, childPath);
                continue;
            }

            fields.Add(new JsonField(property.Name, property.Value, childPath));
        }

        return fields.ToArray();
    }

    private static ImmutableArray<string> ReadStringArray(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return ImmutableArray<string>.Empty;
        }

        var builder = ImmutableArray.CreateBuilder<string>();
        var index = 0;
        foreach (var item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                bag.Add(ConfigErrorCodes.InvalidType, $"{path}[{index}]");
                builder.Add(string.Empty);
            }
            else
            {
                builder.Add(item.GetString() ?? string.Empty);
            }

            index++;
        }

        return builder.ToImmutable();
    }

    private static ServerConfig ReadServerRoot(JsonElement root, DiagnosticBag bag)
    {
        var fields = ReadFields(root, "$", bag)!;
        var domains = ImmutableArray<string>.Empty;
        var listeners = ImmutableArray<ListenerConfig>.Empty;
        CertificateConfig? certificate = null;
        CoverConfig? cover = null;
        ServerQuicStreamConfig? quicStream = null;
        ServerL3Config? l3 = null;
        var hasDomains = false;
        var hasListeners = false;
        var hasCertificate = false;
        var hasCover = false;

        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "version":
                    break;
                case "redacted":
                    bag.Add(ConfigErrorCodes.RedactedDocument, field.Path);
                    break;
                case "domains":
                    hasDomains = true;
                    domains = ReadStringArray(field.Value, field.Path, bag);
                    break;
                case "listeners":
                    hasListeners = true;
                    listeners = ReadListeners(field.Value, field.Path, bag);
                    break;
                case "certificate":
                    hasCertificate = true;
                    certificate = ReadCertificate(field.Value, field.Path, bag);
                    break;
                case "cover":
                    hasCover = true;
                    cover = ReadCover(field.Value, field.Path, bag);
                    break;
                case "quicStream":
                    quicStream = ReadServerQuicStream(field.Value, field.Path, bag);
                    break;
                case "l3":
                    l3 = ReadServerL3(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasDomains)
        {
            bag.Add(ConfigErrorCodes.MissingField, "$.domains");
        }

        if (!hasListeners)
        {
            bag.Add(ConfigErrorCodes.MissingField, "$.listeners");
        }

        if (!hasCertificate)
        {
            bag.Add(ConfigErrorCodes.MissingField, "$.certificate");
        }

        if (!hasCover)
        {
            bag.Add(ConfigErrorCodes.MissingField, "$.cover");
        }

        return new ServerConfig
        {
            Version = ConfigDefaults.SchemaVersion,
            Domains = domains,
            Listeners = listeners,
            Certificate = certificate!,
            Cover = cover!,
            QuicStream = quicStream,
            L3 = l3,
        };
    }

    private static ClientConfig ReadClientRoot(JsonElement root, DiagnosticBag bag)
    {
        var fields = ReadFields(root, "$", bag)!;
        var localProxy = new LocalProxyConfig();
        var nodes = ImmutableArray<NodeConfig>.Empty;
        var pools = ImmutableArray<ExitPoolConfig>.Empty;
        ClientPolicyConfig? policy = null;
        var dns = new DnsConfig();
        var tun = new TunConfig();
        var systemProxy = new SystemProxyConfig();
        var lanShare = new LanShareConfig();
        ClientQuicStreamConfig? quicStream = null;
        ClientL3Config? l3 = null;
        var hasNodes = false;
        var hasPools = false;
        var hasPolicy = false;

        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "version":
                    break;
                case "redacted":
                    bag.Add(ConfigErrorCodes.RedactedDocument, field.Path);
                    break;
                case "localProxy":
                    localProxy = ReadLocalProxy(field.Value, field.Path, bag) ?? new LocalProxyConfig();
                    break;
                case "nodes":
                    hasNodes = true;
                    nodes = ReadNodes(field.Value, field.Path, bag);
                    break;
                case "pools":
                    hasPools = true;
                    pools = ReadPools(field.Value, field.Path, bag);
                    break;
                case "policy":
                    hasPolicy = true;
                    policy = ReadPolicy(field.Value, field.Path, bag);
                    break;
                case "dns":
                    dns = ReadDns(field.Value, field.Path, bag) ?? new DnsConfig();
                    break;
                case "tun":
                    tun = ReadTun(field.Value, field.Path, bag) ?? new TunConfig();
                    break;
                case "systemProxy":
                    systemProxy = ReadSystemProxy(field.Value, field.Path, bag) ?? new SystemProxyConfig();
                    break;
                case "lanShare":
                    lanShare = ReadLanShare(field.Value, field.Path, bag) ?? new LanShareConfig();
                    break;
                case "quicStream":
                    quicStream = ReadClientQuicStream(field.Value, field.Path, bag);
                    break;
                case "l3":
                    l3 = ReadClientL3(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasNodes)
        {
            bag.Add(ConfigErrorCodes.MissingField, "$.nodes");
        }

        if (!hasPools)
        {
            bag.Add(ConfigErrorCodes.MissingField, "$.pools");
        }

        if (!hasPolicy)
        {
            bag.Add(ConfigErrorCodes.MissingField, "$.policy");
        }

        return new ClientConfig
        {
            Version = ConfigDefaults.SchemaVersion,
            LocalProxy = localProxy,
            Nodes = nodes,
            Pools = pools,
            Policy = policy!,
            Dns = dns,
            Tun = tun,
            SystemProxy = systemProxy,
            LanShare = lanShare,
            QuicStream = quicStream,
            L3 = l3,
        };
    }

    private static ClientL3Config? ReadClientL3(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null) return null;
        var nodeId = string.Empty;
        var port = 0;
        var capture = new L3ClientCaptureConfig();
        string? interfaceName = null;
        var requestedMtu = 1500;
        var captureTable = 51820;
        var bypassPriorities = 16000;
        var dispatchPriority = 17000;
        var hasNodeId = false;
        var hasPort = false;
        var hasCapture = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "nodeId":
                    hasNodeId = true;
                    nodeId = ReadString(field.Value, field.Path, bag);
                    break;
                case "port":
                    hasPort = true;
                    port = ReadInt32(field.Value, field.Path, bag);
                    break;
                case "capture":
                    hasCapture = true;
                    capture = ReadL3ClientCapture(field.Value, field.Path, bag) ?? new L3ClientCaptureConfig();
                    break;
                case "interfaceName":
                    interfaceName = ReadOptionalString(field, bag);
                    break;
                case "requestedMtu":
                    requestedMtu = ReadOptionalInt32(field, bag) ?? 1500;
                    break;
                case "captureTable":
                    captureTable = ReadOptionalInt32(field, bag) ?? 51820;
                    break;
                case "bypassRuleBasePriority":
                    bypassPriorities = ReadOptionalInt32(field, bag) ?? 16000;
                    break;
                case "dispatchRulePriority":
                    dispatchPriority = ReadOptionalInt32(field, bag) ?? 17000;
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }
        if (!hasNodeId) bag.Add(ConfigErrorCodes.MissingField, path + ".nodeId");
        if (!hasPort) bag.Add(ConfigErrorCodes.MissingField, path + ".port");
        if (!hasCapture) bag.Add(ConfigErrorCodes.MissingField, path + ".capture");
        return new ClientL3Config
        {
            NodeId = nodeId,
            Port = port,
            Capture = capture,
            InterfaceName = interfaceName,
            RequestedMtu = requestedMtu,
            CaptureTable = captureTable,
            BypassRuleBasePriority = bypassPriorities,
            DispatchRulePriority = dispatchPriority,
        };
    }

    private static L3ClientCaptureConfig? ReadL3ClientCapture(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null) return null;
        var mode = L3ClientCaptureMode.Split;
        ImmutableArray<string> routes = [];
        var hasMode = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "mode":
                    hasMode = true;
                    mode = ReadL3ClientCaptureMode(field.Value, field.Path, bag);
                    break;
                case "routes":
                    routes = ReadStringArray(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }
        if (!hasMode) bag.Add(ConfigErrorCodes.MissingField, path + ".mode");
        return new L3ClientCaptureConfig { Mode = mode, Routes = routes };
    }

    private static L3ClientCaptureMode ReadL3ClientCaptureMode(JsonElement value, string path, DiagnosticBag bag)
    {
        var text = ReadString(value, path, bag);
        return text switch
        {
            "split" => L3ClientCaptureMode.Split,
            "full" => L3ClientCaptureMode.Full,
            _ => AddInvalidEnum<L3ClientCaptureMode>(path, bag),
        };
    }

    private static T AddInvalidEnum<T>(string path, DiagnosticBag bag)
    {
        bag.Add(ConfigErrorCodes.InvalidEnum, path);
        return default!;
    }

    private static ServerL3Config? ReadServerL3(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null) return null;
        var bind = string.Empty;
        var port = 0;
        var tokenStoreDirectory = string.Empty;
        ImmutableArray<L3AllowRuleConfig> allow = [];
        var egressInterface = string.Empty;
        var stateDirectory = string.Empty;
        string? tunName = null;
        string? pfAnchorName = null;
        var nftTableName = "tsl3";
        var routeTable = 4242;
        var rulePriority = 4240;
        var includeIpv6 = true;
        var ipv4Pool = string.Empty;
        var ipv4Gateway = string.Empty;
        string? ipv6Pool = null;
        string? ipv6Gateway = null;
        var maxSessions = 8;
        var mtu = 1500;
        var ttlSeconds = 60;
        string? ipCommandPath = null;
        string? nftCommandPath = null;
        string? winDivertDllDirectory = null;
        string? winDivertExternalIpv4 = null;
        string? winDivertExternalIpv6 = null;
        var winDivertUdpIdleSeconds = 60;
        var winDivertTcpIdleSeconds = 300;
        var winDivertIcmpIdleSeconds = 60;
        var winDivertPortRangeStart = 49152;
        var winDivertPortRangeEnd = 65535;
        var winDivertWfpSublayerWeight = 32768;
        var hasBind = false;
        var hasPort = false;
        var hasTokenStore = false;
        var hasAllow = false;
        var hasEgress = false;
        var hasState = false;
        var hasV4Pool = false;
        var hasV4Gateway = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "bind":
                    hasBind = true;
                    bind = ReadString(field.Value, field.Path, bag);
                    break;
                case "port":
                    hasPort = true;
                    port = ReadInt32(field.Value, field.Path, bag);
                    break;
                case "tokenStoreDirectory":
                    hasTokenStore = true;
                    tokenStoreDirectory = ReadString(field.Value, field.Path, bag);
                    break;
                case "allow":
                    hasAllow = true;
                    allow = ReadL3AllowRules(field.Value, field.Path, bag);
                    break;
                case "egressInterface":
                    hasEgress = true;
                    egressInterface = ReadString(field.Value, field.Path, bag);
                    break;
                case "stateDirectory":
                    hasState = true;
                    stateDirectory = ReadString(field.Value, field.Path, bag);
                    break;
                case "tunName":
                    tunName = ReadOptionalString(field, bag);
                    break;
                case "pfAnchorName":
                    pfAnchorName = ReadOptionalString(field, bag);
                    break;
                case "nftTableName":
                    nftTableName = ReadOptionalString(field, bag) ?? "tsl3";
                    break;
                case "routeTable":
                    routeTable = ReadOptionalInt32(field, bag) ?? 4242;
                    break;
                case "rulePriority":
                    rulePriority = ReadOptionalInt32(field, bag) ?? 4240;
                    break;
                case "includeIpv6":
                    includeIpv6 = field.Value.ValueKind == JsonValueKind.Null ? true : ReadBoolean(field.Value, field.Path, bag);
                    break;
                case "ipv4Pool":
                    hasV4Pool = true;
                    ipv4Pool = ReadString(field.Value, field.Path, bag);
                    break;
                case "ipv4Gateway":
                    hasV4Gateway = true;
                    ipv4Gateway = ReadString(field.Value, field.Path, bag);
                    break;
                case "ipv6Pool":
                    ipv6Pool = ReadOptionalString(field, bag);
                    break;
                case "ipv6Gateway":
                    ipv6Gateway = ReadOptionalString(field, bag);
                    break;
                case "maxSessions":
                    maxSessions = ReadOptionalInt32(field, bag) ?? 8;
                    break;
                case "mtu":
                    mtu = ReadOptionalInt32(field, bag) ?? 1500;
                    break;
                case "ttlSeconds":
                    ttlSeconds = ReadOptionalInt32(field, bag) ?? 60;
                    break;
                case "ipCommandPath":
                    ipCommandPath = ReadOptionalString(field, bag);
                    break;
                case "nftCommandPath":
                    nftCommandPath = ReadOptionalString(field, bag);
                    break;
                case "winDivertDllDirectory":
                    winDivertDllDirectory = ReadOptionalString(field, bag);
                    break;
                case "winDivertExternalIpv4":
                    winDivertExternalIpv4 = ReadOptionalString(field, bag);
                    break;
                case "winDivertExternalIpv6":
                    winDivertExternalIpv6 = ReadOptionalString(field, bag);
                    break;
                case "winDivertUdpIdleSeconds":
                    winDivertUdpIdleSeconds = ReadOptionalInt32(field, bag) ?? 60;
                    break;
                case "winDivertTcpIdleSeconds":
                    winDivertTcpIdleSeconds = ReadOptionalInt32(field, bag) ?? 300;
                    break;
                case "winDivertIcmpIdleSeconds":
                    winDivertIcmpIdleSeconds = ReadOptionalInt32(field, bag) ?? 60;
                    break;
                case "winDivertPortRangeStart":
                    winDivertPortRangeStart = ReadOptionalInt32(field, bag) ?? 49152;
                    break;
                case "winDivertPortRangeEnd":
                    winDivertPortRangeEnd = ReadOptionalInt32(field, bag) ?? 65535;
                    break;
                case "winDivertWfpSublayerWeight":
                    winDivertWfpSublayerWeight = ReadOptionalInt32(field, bag) ?? 32768;
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }
        if (!hasBind) bag.Add(ConfigErrorCodes.MissingField, path + ".bind");
        if (!hasPort) bag.Add(ConfigErrorCodes.MissingField, path + ".port");
        if (!hasTokenStore) bag.Add(ConfigErrorCodes.MissingField, path + ".tokenStoreDirectory");
        if (!hasAllow) bag.Add(ConfigErrorCodes.MissingField, path + ".allow");
        if (!hasEgress) bag.Add(ConfigErrorCodes.MissingField, path + ".egressInterface");
        if (!hasState) bag.Add(ConfigErrorCodes.MissingField, path + ".stateDirectory");
        if (!hasV4Pool) bag.Add(ConfigErrorCodes.MissingField, path + ".ipv4Pool");
        if (!hasV4Gateway) bag.Add(ConfigErrorCodes.MissingField, path + ".ipv4Gateway");
        return new ServerL3Config
        {
            Bind = bind,
            Port = port,
            TokenStoreDirectory = tokenStoreDirectory,
            Allow = allow,
            EgressInterface = egressInterface,
            StateDirectory = stateDirectory,
            TunName = tunName,
            PfAnchorName = pfAnchorName,
            NftTableName = nftTableName,
            RouteTable = routeTable,
            RulePriority = rulePriority,
            IncludeIpv6 = includeIpv6,
            Ipv4Pool = ipv4Pool,
            Ipv4Gateway = ipv4Gateway,
            Ipv6Pool = ipv6Pool,
            Ipv6Gateway = ipv6Gateway,
            MaxSessions = maxSessions,
            Mtu = mtu,
            TtlSeconds = ttlSeconds,
            IpCommandPath = ipCommandPath,
            NftCommandPath = nftCommandPath,
            WinDivertDllDirectory = winDivertDllDirectory,
            WinDivertExternalIpv4 = winDivertExternalIpv4,
            WinDivertExternalIpv6 = winDivertExternalIpv6,
            WinDivertUdpIdleSeconds = winDivertUdpIdleSeconds,
            WinDivertTcpIdleSeconds = winDivertTcpIdleSeconds,
            WinDivertIcmpIdleSeconds = winDivertIcmpIdleSeconds,
            WinDivertPortRangeStart = winDivertPortRangeStart,
            WinDivertPortRangeEnd = winDivertPortRangeEnd,
            WinDivertWfpSublayerWeight = winDivertWfpSublayerWeight,
        };
    }

    private static ImmutableArray<L3AllowRuleConfig> ReadL3AllowRules(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return [];
        }
        var builder = ImmutableArray.CreateBuilder<L3AllowRuleConfig>();
        var index = 0;
        foreach (var item in value.EnumerateArray())
        {
            var itemPath = $"{path}[{index}]";
            if (item.ValueKind != JsonValueKind.Object)
            {
                bag.Add(ConfigErrorCodes.InvalidType, itemPath);
            }
            else
            {
                var rule = ReadL3AllowRule(item, itemPath, bag);
                if (rule is not null) builder.Add(rule);
            }
            index++;
        }
        return builder.ToImmutable();
    }

    private static L3AllowRuleConfig? ReadL3AllowRule(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null) return null;
        var cidr = string.Empty;
        ImmutableArray<string> protocols = [];
        ImmutableArray<int> ports = [];
        var anyPorts = false;
        var hasCidr = false;
        var hasProtocols = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "cidr":
                    hasCidr = true;
                    cidr = ReadString(field.Value, field.Path, bag);
                    break;
                case "protocols":
                    hasProtocols = true;
                    protocols = ReadStringArray(field.Value, field.Path, bag);
                    break;
                case "ports":
                    ports = ReadExitAllowPorts(field.Value, field.Path, bag);
                    break;
                case "anyPorts":
                    anyPorts = ReadBoolean(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }
        if (!hasCidr) bag.Add(ConfigErrorCodes.MissingField, path + ".cidr");
        if (!hasProtocols) bag.Add(ConfigErrorCodes.MissingField, path + ".protocols");
        return new L3AllowRuleConfig { Cidr = cidr, Protocols = protocols, Ports = ports, AnyPorts = anyPorts };
    }


    private static ServerQuicStreamConfig? ReadServerQuicStream(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
            return null;

        var profile = QuicStreamProfile.LegacyV0;
        var tlsBackend = QuicStreamTlsBackend.Auto;
        var tcpFallback = false;
        var bind = string.Empty;
        var port = 0;
        var tokenStoreDirectory = string.Empty;
        var allow = ImmutableArray<ExitAllowRuleConfig>.Empty;
        ServerQuicStreamUdpExitConfig? udpExit = null;
        var fec = new QuicStreamFecConfig();
        var udpFec = new QuicStreamUdpFecConfig();
        var hasBind = false;
        var hasPort = false;
        var hasTokenStoreDirectory = false;
        var hasAllow = false;
        var streamReceiveWindowBytes = ConfigDefaults.QuicStreamStreamReceiveWindowBytes;
        var streamReceiveBufferBytes = ConfigDefaults.QuicStreamStreamReceiveBufferBytes;
        var tlsTcpFlowWindowBytes = ConfigDefaults.TlsTcpFlowWindowBytes;
        var connectionFlowControlWindowBytes = ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes;
        long receiveWindowBudgetBytes = ConfigDefaults.QuicStreamReceiveWindowBudgetBytes;
        QuicStreamCongestionControl? congestionControl = null;
        double? bbrInflightGain = null;
        var maxConcurrentSessions = ConfigDefaults.QuicStreamMaxConcurrentSessions;
        var maxConcurrentFlowsPerConnection = ConfigDefaults.QuicStreamMaxConcurrentFlowsPerConnection;
        var maxConcurrentFlows = ConfigDefaults.QuicStreamMaxConcurrentFlows;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "profile":
                    profile = ReadQuicStreamProfile(field.Value, field.Path, bag);
                    break;
                case "tlsBackend":
                    tlsBackend = ReadQuicStreamTlsBackend(field.Value, field.Path, bag);
                    break;
                case "tcpFallback":
                    tcpFallback = ReadBoolean(field.Value, field.Path, bag);
                    break;
                case "bind":
                    hasBind = true;
                    bind = ReadString(field.Value, field.Path, bag);
                    break;
                case "port":
                    hasPort = true;
                    port = ReadInt32(field.Value, field.Path, bag);
                    break;
                case "tokenStoreDirectory":
                    hasTokenStoreDirectory = true;
                    tokenStoreDirectory = ReadString(field.Value, field.Path, bag);
                    break;
                case "allow":
                    hasAllow = true;
                    allow = ReadExitAllowRules(field.Value, field.Path, bag);
                    break;
                case "udpExit":
                    udpExit = ReadServerQuicStreamUdpExit(field.Value, field.Path, bag);
                    break;
                case "fec":
                    fec = ReadQuicStreamFec(field.Value, field.Path, bag) ?? fec;
                    break;
                case "udpFec":
                    udpFec = ReadQuicStreamUdpFec(field.Value, field.Path, bag) ?? udpFec;
                    break;
                case "streamReceiveWindowBytes":
                    streamReceiveWindowBytes = ReadOptionalInt32(field, bag) ?? ConfigDefaults.QuicStreamStreamReceiveWindowBytes;
                    break;
                case "streamReceiveBufferBytes":
                    streamReceiveBufferBytes = ReadOptionalInt32(field, bag) ?? ConfigDefaults.QuicStreamStreamReceiveBufferBytes;
                    break;
                case "tlsTcpFlowWindowBytes":
                    tlsTcpFlowWindowBytes = ReadOptionalInt32(field, bag) ?? ConfigDefaults.TlsTcpFlowWindowBytes;
                    break;
                case "connectionFlowControlWindowBytes":
                    connectionFlowControlWindowBytes = ReadOptionalInt32(field, bag) ?? ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes;
                    break;
                case "receiveWindowBudgetBytes":
                    receiveWindowBudgetBytes = ReadOptionalInt64(field, bag) ?? ConfigDefaults.QuicStreamReceiveWindowBudgetBytes;
                    break;
                case "congestionControl":
                    congestionControl = ReadCongestionControl(field.Value, field.Path, bag);
                    break;
                case "bbrInflightGain":
                    bbrInflightGain = ReadOptionalDouble(field, bag);
                    break;
                case "maxConcurrentSessions":
                    maxConcurrentSessions = ReadOptionalInt32(field, bag) ?? ConfigDefaults.QuicStreamMaxConcurrentSessions;
                    break;
                case "maxConcurrentFlowsPerConnection":
                    maxConcurrentFlowsPerConnection = ReadOptionalInt32(field, bag) ?? ConfigDefaults.QuicStreamMaxConcurrentFlowsPerConnection;
                    break;
                case "maxConcurrentFlows":
                    maxConcurrentFlows = ReadOptionalInt32(field, bag) ?? ConfigDefaults.QuicStreamMaxConcurrentFlows;
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasBind) bag.Add(ConfigErrorCodes.MissingField, path + ".bind");
        if (!hasPort) bag.Add(ConfigErrorCodes.MissingField, path + ".port");
        if (!hasTokenStoreDirectory) bag.Add(ConfigErrorCodes.MissingField, path + ".tokenStoreDirectory");
        if (!hasAllow) bag.Add(ConfigErrorCodes.MissingField, path + ".allow");

        return new ServerQuicStreamConfig
        {
            Profile = profile,
            TlsBackend = tlsBackend,
            TcpFallback = tcpFallback,
            Bind = bind,
            Port = port,
            TokenStoreDirectory = tokenStoreDirectory,
            Allow = allow,
            UdpExit = udpExit,
            Fec = fec,
            UdpFec = udpFec,
            StreamReceiveWindowBytes = streamReceiveWindowBytes,
            StreamReceiveBufferBytes = streamReceiveBufferBytes,
            TlsTcpFlowWindowBytes = tlsTcpFlowWindowBytes,
            ConnectionFlowControlWindowBytes = connectionFlowControlWindowBytes,
            ReceiveWindowBudgetBytes = receiveWindowBudgetBytes,
            CongestionControl = congestionControl ?? (profile == QuicStreamProfile.LegacyV0 ? QuicStreamCongestionControl.Bbr : QuicStreamCongestionControl.Cubic),
            BbrInflightGain = bbrInflightGain,
            MaxConcurrentSessions = maxConcurrentSessions,
            MaxConcurrentFlowsPerConnection = maxConcurrentFlowsPerConnection,
            MaxConcurrentFlows = maxConcurrentFlows,
        };
    }

    private static ClientQuicStreamConfig? ReadClientQuicStream(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
            return null;

        var profile = QuicStreamProfile.LegacyV0;
        var tlsBackend = QuicStreamTlsBackend.Auto;
        var lookProfile = QuicStreamLookProfile.Default;
        var streamReceiveWindowBytes = ConfigDefaults.QuicStreamStreamReceiveWindowBytes;
        var streamReceiveBufferBytes = ConfigDefaults.QuicStreamStreamReceiveBufferBytes;
        var tlsTcpFlowWindowBytes = ConfigDefaults.TlsTcpFlowWindowBytes;
        var connectionFlowControlWindowBytes = ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes;
        QuicStreamCongestionControl? congestionControl = null;
        double? bbrInflightGain = null;
        var tcpFallback = false;
        var enableDatagrams = false;
        var fec = new QuicStreamFecConfig();
        var udpFec = new QuicStreamUdpFecConfig();
        var explicitStreamReceiveWindow = false;
        var explicitStreamReceiveBuffer = false;
        var explicitConnectionFlowControlWindow = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "profile":
                    profile = ReadQuicStreamProfile(field.Value, field.Path, bag);
                    break;
                case "tlsBackend":
                    tlsBackend = ReadQuicStreamTlsBackend(field.Value, field.Path, bag);
                    break;
                case "lookProfile":
                    lookProfile = ReadQuicStreamLookProfile(field.Value, field.Path, bag);
                    break;
                case "streamReceiveWindowBytes":
                    explicitStreamReceiveWindow = true;
                    streamReceiveWindowBytes = ReadOptionalInt32(field, bag) ?? ConfigDefaults.QuicStreamStreamReceiveWindowBytes;
                    break;
                case "streamReceiveBufferBytes":
                    explicitStreamReceiveBuffer = true;
                    streamReceiveBufferBytes = ReadOptionalInt32(field, bag) ?? ConfigDefaults.QuicStreamStreamReceiveBufferBytes;
                    break;
                case "tlsTcpFlowWindowBytes":
                    tlsTcpFlowWindowBytes = ReadOptionalInt32(field, bag) ?? ConfigDefaults.TlsTcpFlowWindowBytes;
                    break;
                case "connectionFlowControlWindowBytes":
                    explicitConnectionFlowControlWindow = true;
                    connectionFlowControlWindowBytes = ReadOptionalInt32(field, bag) ?? ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes;
                    break;
                case "congestionControl":
                    congestionControl = ReadCongestionControl(field.Value, field.Path, bag);
                    break;
                case "bbrInflightGain":
                    bbrInflightGain = ReadOptionalDouble(field, bag);
                    break;
                case "tcpFallback":
                    tcpFallback = ReadBoolean(field.Value, field.Path, bag);
                    break;
                case "enableDatagrams":
                    enableDatagrams = ReadBoolean(field.Value, field.Path, bag);
                    break;
                case "fec":
                    fec = ReadQuicStreamFec(field.Value, field.Path, bag) ?? fec;
                    break;
                case "udpFec":
                    udpFec = ReadQuicStreamUdpFec(field.Value, field.Path, bag) ?? udpFec;
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (lookProfile == QuicStreamLookProfile.U2Look)
        {
            if (explicitStreamReceiveWindow) bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".streamReceiveWindowBytes");
            if (explicitStreamReceiveBuffer) bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".streamReceiveBufferBytes");
            if (explicitConnectionFlowControlWindow) bag.Add(ConfigErrorCodes.OptionNotAllowed, path + ".connectionFlowControlWindowBytes");
        }

        return new ClientQuicStreamConfig
        {
            Profile = profile,
            TlsBackend = tlsBackend,
            LookProfile = lookProfile,
            StreamReceiveWindowBytes = streamReceiveWindowBytes,
            StreamReceiveBufferBytes = streamReceiveBufferBytes,
            TlsTcpFlowWindowBytes = tlsTcpFlowWindowBytes,
            ConnectionFlowControlWindowBytes = connectionFlowControlWindowBytes,
            CongestionControl = congestionControl ?? (profile == QuicStreamProfile.LegacyV0 ? QuicStreamCongestionControl.Bbr : QuicStreamCongestionControl.Cubic),
            BbrInflightGain = bbrInflightGain,
            TcpFallback = tcpFallback,
            EnableDatagrams = enableDatagrams,
            Fec = fec,
            UdpFec = udpFec,
        };
    }

    private static QuicStreamFecConfig? ReadQuicStreamFec(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
            return null;

        var fec = new QuicStreamFecConfig();
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "enabled":
                    fec = fec with { Enabled = ReadBoolean(field.Value, field.Path, bag) };
                    break;
                case "tcpFec":
                    fec = fec with { TcpFec = ReadBoolean(field.Value, field.Path, bag) };
                    break;
                case "udpFec":
                    fec = fec with { UdpFec = ReadBoolean(field.Value, field.Path, bag) };
                    break;
                case "maxBlockK":
                    fec = fec with { MaxBlockK = ReadOptionalInt32(field, bag) ?? fec.MaxBlockK };
                    break;
                case "maxParityR":
                    fec = fec with { MaxParityR = ReadOptionalInt32(field, bag) ?? fec.MaxParityR };
                    break;
                case "maxSymbolBytes":
                    fec = fec with { MaxSymbolBytes = ReadOptionalInt32(field, bag) ?? fec.MaxSymbolBytes };
                    break;
                case "blockFlushMs":
                    fec = fec with { BlockFlushMs = ReadOptionalInt32(field, bag) ?? fec.BlockFlushMs };
                    break;
                case "targetResidual":
                    fec = fec with { TargetResidual = ReadOptionalDouble(field, bag) ?? fec.TargetResidual };
                    break;
                case "maxOverheadRatio":
                    fec = fec with { MaxOverheadRatio = ReadOptionalDouble(field, bag) ?? fec.MaxOverheadRatio };
                    break;
                case "reportIntervalMs":
                    fec = fec with { ReportIntervalMs = ReadOptionalInt32(field, bag) ?? fec.ReportIntervalMs };
                    break;
                case "harqEnabled":
                    fec = fec with { HarqEnabled = ReadBoolean(field.Value, field.Path, bag) };
                    break;
                case "directRetransmitEnabled":
                    fec = fec with { DirectRetransmitEnabled = ReadBoolean(field.Value, field.Path, bag) };
                    break;
                case "flowWindowBytes":
                    fec = fec with { FlowWindowBytes = ReadOptionalInt32(field, bag) ?? fec.FlowWindowBytes };
                    break;
                case "connectionWindowBytes":
                    fec = fec with { ConnectionWindowBytes = ReadOptionalInt32(field, bag) ?? fec.ConnectionWindowBytes };
                    break;
                case "maxBlocksAhead":
                    fec = fec with { MaxBlocksAhead = ReadOptionalInt32(field, bag) ?? fec.MaxBlocksAhead };
                    break;
                case "allowPlainFallback":
                    fec = fec with { AllowPlainFallback = ReadBoolean(field.Value, field.Path, bag) };
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }
        return fec;
    }

    private static QuicStreamUdpFecConfig? ReadQuicStreamUdpFec(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
            return null;

        var udpFec = new QuicStreamUdpFecConfig();
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "enabled":
                    udpFec = udpFec with { Enabled = ReadBoolean(field.Value, field.Path, bag) };
                    break;
                case "mode":
                    udpFec = udpFec with { Mode = ReadQuicStreamUdpFecMode(field.Value, field.Path, bag) };
                    break;
                case "smallDatagramBytes":
                    udpFec = udpFec with { SmallDatagramBytes = ReadOptionalInt32(field, bag) ?? udpFec.SmallDatagramBytes };
                    break;
                case "smallMaxPacketsPerSecond":
                    udpFec = udpFec with { SmallMaxPacketsPerSecond = ReadOptionalInt32(field, bag) ?? udpFec.SmallMaxPacketsPerSecond };
                    break;
                case "tailMinLoss":
                    udpFec = udpFec with { TailMinLoss = ReadOptionalDouble(field, bag) ?? udpFec.TailMinLoss };
                    break;
                case "allowPlainFallback":
                    udpFec = udpFec with { AllowPlainFallback = ReadBoolean(field.Value, field.Path, bag) };
                    break;
                case "maxBlockK":
                    udpFec = udpFec with { MaxBlockK = ReadOptionalInt32(field, bag) ?? udpFec.MaxBlockK };
                    break;
                case "maxParityR":
                    udpFec = udpFec with { MaxParityR = ReadOptionalInt32(field, bag) ?? udpFec.MaxParityR };
                    break;
                case "maxSymbolBytes":
                    udpFec = udpFec with { MaxSymbolBytes = ReadOptionalInt32(field, bag) ?? udpFec.MaxSymbolBytes };
                    break;
                case "blockFlushMs":
                    udpFec = udpFec with { BlockFlushMs = ReadOptionalInt32(field, bag) ?? udpFec.BlockFlushMs };
                    break;
                case "targetResidual":
                    udpFec = udpFec with { TargetResidual = ReadOptionalDouble(field, bag) ?? udpFec.TargetResidual };
                    break;
                case "maxOverheadRatio":
                    udpFec = udpFec with { MaxOverheadRatio = ReadOptionalDouble(field, bag) ?? udpFec.MaxOverheadRatio };
                    break;
                case "reportIntervalMs":
                    udpFec = udpFec with { ReportIntervalMs = ReadOptionalInt32(field, bag) ?? udpFec.ReportIntervalMs };
                    break;
                case "flowWindowBytes":
                    udpFec = udpFec with { FlowWindowBytes = ReadOptionalInt32(field, bag) ?? udpFec.FlowWindowBytes };
                    break;
                case "connectionWindowBytes":
                    udpFec = udpFec with { ConnectionWindowBytes = ReadOptionalInt32(field, bag) ?? udpFec.ConnectionWindowBytes };
                    break;
                case "maxBlocksAhead":
                    udpFec = udpFec with { MaxBlocksAhead = ReadOptionalInt32(field, bag) ?? udpFec.MaxBlocksAhead };
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }
        return udpFec;
    }

    private static QuicStreamUdpFecMode ReadQuicStreamUdpFecMode(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return QuicStreamUdpFecMode.Tail;
        }
        return value.GetString() switch
        {
            "tail" => QuicStreamUdpFecMode.Tail,
            "block" => QuicStreamUdpFecMode.Block,
            "both" => QuicStreamUdpFecMode.Both,
            _ => AddInvalidEnum<QuicStreamUdpFecMode>(path, bag),
        };
    }

    private static ServerQuicStreamUdpExitConfig? ReadServerQuicStreamUdpExit(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
            return null;

        var allow = ImmutableArray<ExitAllowRuleConfig>.Empty;
        var socketReceiveBufferBytes = ConfigDefaults.UdpExitSocketReceiveBufferBytes;
        var hasAllow = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "allow":
                    hasAllow = true;
                    allow = ReadExitAllowRules(field.Value, field.Path, bag);
                    break;
                case "socketReceiveBufferBytes":
                    socketReceiveBufferBytes = ReadOptionalInt32(field, bag) ?? ConfigDefaults.UdpExitSocketReceiveBufferBytes;
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasAllow)
            bag.Add(ConfigErrorCodes.MissingField, path + ".allow");

        return new ServerQuicStreamUdpExitConfig { Allow = allow, SocketReceiveBufferBytes = socketReceiveBufferBytes };
    }

    private static QuicStreamCongestionControl ReadCongestionControl(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return QuicStreamCongestionControl.Cubic;
        }
        var parsed = value.GetString() switch
        {
            "cubic" => QuicStreamCongestionControl.Cubic,
            "bbr" => QuicStreamCongestionControl.Bbr,
            _ => (QuicStreamCongestionControl?)null,
        };
        if (parsed is null)
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
            return QuicStreamCongestionControl.Cubic;
        }
        return parsed.Value;
    }

    private static QuicStreamProfile ReadQuicStreamProfile(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return QuicStreamProfile.LegacyV0;
        }
        var parsed = value.GetString() switch
        {
            "legacyV0" => QuicStreamProfile.LegacyV0,
            "http3Exit" => QuicStreamProfile.Http3Exit,
            "streamCoreV1" => QuicStreamProfile.StreamCoreV1,
            "tlsTcpV1" => QuicStreamProfile.TlsTcpV1,
            _ => (QuicStreamProfile?)null,
        };
        if (parsed is null)
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
            return QuicStreamProfile.LegacyV0;
        }
        return parsed.Value;
    }

    private static QuicStreamTlsBackend ReadQuicStreamTlsBackend(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return QuicStreamTlsBackend.Auto;
        }
        var parsed = value.GetString() switch
        {
            "auto" => QuicStreamTlsBackend.Auto,
            "platform" => QuicStreamTlsBackend.Platform,
            "portable" => QuicStreamTlsBackend.Portable,
            _ => (QuicStreamTlsBackend?)null,
        };
        if (parsed is null)
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
            return QuicStreamTlsBackend.Auto;
        }
        return parsed.Value;
    }

    private static QuicStreamLookProfile ReadQuicStreamLookProfile(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return QuicStreamLookProfile.Default;
        }
        var parsed = value.GetString() switch
        {
            "u2Look" => QuicStreamLookProfile.U2Look,
            _ => (QuicStreamLookProfile?)null,
        };
        if (parsed is null)
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
            return QuicStreamLookProfile.Default;
        }
        return parsed.Value;
    }

    private static ImmutableArray<ExitAllowRuleConfig> ReadExitAllowRules(
        JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return ImmutableArray<ExitAllowRuleConfig>.Empty;
        }

        var builder = ImmutableArray.CreateBuilder<ExitAllowRuleConfig>();
        var index = 0;
        foreach (var item in value.EnumerateArray())
        {
            var itemPath = $"{path}[{index}]";
            if (item.ValueKind != JsonValueKind.Object)
            {
                bag.Add(ConfigErrorCodes.InvalidType, itemPath);
            }
            else
            {
                var rule = ReadExitAllowRule(item, itemPath, bag);
                if (rule is not null)
                {
                    builder.Add(rule);
                }
            }

            index++;
        }

        return builder.ToImmutable();
    }

    private static ExitAllowRuleConfig? ReadExitAllowRule(
        JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var cidr = string.Empty;
        var ports = ImmutableArray<int>.Empty;
        var hasCidr = false;
        var hasPorts = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "cidr":
                    hasCidr = true;
                    cidr = ReadString(field.Value, field.Path, bag);
                    break;
                case "ports":
                    hasPorts = true;
                    ports = ReadExitAllowPorts(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasCidr)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".cidr");
        }

        if (!hasPorts)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".ports");
        }

        return new ExitAllowRuleConfig { Cidr = cidr, Ports = ports };
    }

    private static ImmutableArray<int> ReadExitAllowPorts(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return ImmutableArray<int>.Empty;
        }

        var builder = ImmutableArray.CreateBuilder<int>();
        var index = 0;
        foreach (var item in value.EnumerateArray())
        {
            builder.Add(ReadInt32(item, $"{path}[{index}]", bag));
            index++;
        }

        return builder.ToImmutable();
    }

    private static ImmutableArray<ListenerConfig> ReadListeners(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return ImmutableArray<ListenerConfig>.Empty;
        }

        var builder = ImmutableArray.CreateBuilder<ListenerConfig>();
        var index = 0;
        foreach (var item in value.EnumerateArray())
        {
            var itemPath = $"{path}[{index}]";
            if (item.ValueKind != JsonValueKind.Object)
            {
                bag.Add(ConfigErrorCodes.InvalidType, itemPath);
            }
            else
            {
                var listener = ReadListener(item, itemPath, bag);
                if (listener is not null)
                {
                    builder.Add(listener);
                }
            }

            index++;
        }

        return builder.ToImmutable();
    }

    private static ListenerConfig? ReadListener(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var id = string.Empty;
        var bind = string.Empty;
        var port = 0;
        var hasId = false;
        var hasBind = false;
        var hasPort = false;

        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "id":
                    hasId = true;
                    id = ReadString(field.Value, field.Path, bag);
                    break;
                case "bind":
                    hasBind = true;
                    bind = ReadString(field.Value, field.Path, bag);
                    break;
                case "port":
                    hasPort = true;
                    port = ReadInt32(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasId)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".id");
        }

        if (!hasBind)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".bind");
        }

        if (!hasPort)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".port");
        }

        return new ListenerConfig { Id = id, Bind = bind, Port = port };
    }

    private static ImmutableArray<NodeConfig> ReadNodes(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return ImmutableArray<NodeConfig>.Empty;
        }

        var builder = ImmutableArray.CreateBuilder<NodeConfig>();
        var index = 0;
        foreach (var item in value.EnumerateArray())
        {
            var itemPath = $"{path}[{index}]";
            if (item.ValueKind != JsonValueKind.Object)
            {
                bag.Add(ConfigErrorCodes.InvalidType, itemPath);
            }
            else
            {
                var node = ReadNode(item, itemPath, bag);
                if (node is not null)
                {
                    builder.Add(node);
                }
            }

            index++;
        }

        return builder.ToImmutable();
    }

    private static NodeConfig? ReadNode(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var id = string.Empty;
        var endpoint = string.Empty;
        string? name = null;
        string? serverName = null;
        SecretReference? credential = null;
        var hasId = false;
        var hasEndpoint = false;

        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "id":
                    hasId = true;
                    id = ReadString(field.Value, field.Path, bag);
                    break;
                case "name":
                    name = ReadOptionalString(field, bag);
                    break;
                case "endpoint":
                    hasEndpoint = true;
                    endpoint = ReadString(field.Value, field.Path, bag);
                    break;
                case "serverName":
                    serverName = ReadOptionalString(field, bag);
                    break;
                case "credential":
                    if (field.Value.ValueKind != JsonValueKind.Null)
                    {
                        credential = ReadSecretReference(field.Value, field.Path, bag);
                    }
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasId)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".id");
        }

        if (!hasEndpoint)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".endpoint");
        }

        return new NodeConfig { Id = id, Name = name, Endpoint = endpoint, ServerName = serverName, Credential = credential };
    }

    private static ImmutableArray<ExitPoolConfig> ReadPools(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return ImmutableArray<ExitPoolConfig>.Empty;
        }

        var builder = ImmutableArray.CreateBuilder<ExitPoolConfig>();
        var index = 0;
        foreach (var item in value.EnumerateArray())
        {
            var itemPath = $"{path}[{index}]";
            if (item.ValueKind != JsonValueKind.Object)
            {
                bag.Add(ConfigErrorCodes.InvalidType, itemPath);
            }
            else
            {
                var pool = ReadPool(item, itemPath, bag);
                if (pool is not null)
                {
                    builder.Add(pool);
                }
            }

            index++;
        }

        return builder.ToImmutable();
    }

    private static ExitPoolConfig? ReadPool(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var id = string.Empty;
        var members = ImmutableArray<string>.Empty;
        var selector = ExitSelectorKind.Auto;
        string? manualNodeId = null;
        var hasId = false;
        var hasMembers = false;

        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "id":
                    hasId = true;
                    id = ReadString(field.Value, field.Path, bag);
                    break;
                case "members":
                    hasMembers = true;
                    members = ReadStringArray(field.Value, field.Path, bag);
                    break;
                case "selector":
                    selector = ReadExitSelector(field.Value, field.Path, bag);
                    break;
                case "manualNodeId":
                    manualNodeId = ReadOptionalString(field, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasId)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".id");
        }

        if (!hasMembers)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".members");
        }

        return new ExitPoolConfig { Id = id, Members = members, Selector = selector, ManualNodeId = manualNodeId };
    }

    private static ClientPolicyConfig? ReadPolicy(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var defaultPool = string.Empty;
        var ruleSetIds = ImmutableArray<string>.Empty;
        int? rulesVersion = null;
        var rules = ImmutableArray<ClientPolicyRuleConfig>.Empty;
        var hasDefaultPool = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "defaultPool":
                    hasDefaultPool = true;
                    defaultPool = ReadString(field.Value, field.Path, bag);
                    break;
                case "ruleSetIds":
                    ruleSetIds = ReadStringArray(field.Value, field.Path, bag);
                    break;
                case "rulesVersion":
                    rulesVersion = ReadInt32(field.Value, field.Path, bag);
                    break;
                case "rules":
                    rules = ReadPolicyRules(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasDefaultPool)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".defaultPool");
        }

        return new ClientPolicyConfig
        {
            DefaultPool = defaultPool,
            RuleSetIds = ruleSetIds,
            RulesVersion = rulesVersion,
            Rules = rules,
        };
    }

    private static ImmutableArray<ClientPolicyRuleConfig> ReadPolicyRules(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return ImmutableArray<ClientPolicyRuleConfig>.Empty;
        }

        var builder = ImmutableArray.CreateBuilder<ClientPolicyRuleConfig>();
        var index = 0;
        foreach (var item in value.EnumerateArray())
        {
            var itemPath = $"{path}[{index}]";
            if (item.ValueKind != JsonValueKind.Object)
            {
                bag.Add(ConfigErrorCodes.InvalidType, itemPath);
            }
            else
            {
                var rule = ReadPolicyRule(item, itemPath, bag);
                if (rule is not null)
                {
                    builder.Add(rule);
                }
            }

            index++;
        }

        return builder.ToImmutable();
    }

    private static ClientPolicyRuleConfig? ReadPolicyRule(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var id = string.Empty;
        var match = new ClientPolicyRuleMatchConfig();
        var action = ClientPolicyRuleAction.Block;
        string? pool = null;
        var hasId = false;
        var hasMatch = false;
        var hasAction = false;

        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "id":
                    hasId = true;
                    id = ReadString(field.Value, field.Path, bag);
                    break;
                case "match":
                    hasMatch = true;
                    var parsedMatch = ReadPolicyRuleMatch(field.Value, field.Path, bag);
                    if (parsedMatch is not null)
                    {
                        match = parsedMatch;
                    }

                    break;
                case "action":
                    hasAction = true;
                    action = ReadPolicyRuleAction(field.Value, field.Path, bag);
                    break;
                case "pool":
                    pool = ReadString(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasId)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".id");
        }

        if (!hasMatch)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".match");
        }

        if (!hasAction)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".action");
        }

        return new ClientPolicyRuleConfig { Id = id, Match = match, Action = action, Pool = pool };
    }

    private static ClientPolicyRuleMatchConfig? ReadPolicyRuleMatch(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        ImmutableArray<string> domainExact = default;
        ImmutableArray<string> domainSuffix = default;
        ImmutableArray<string> destinationCidr = default;
        ImmutableArray<int> destinationPorts = default;
        ClientPolicyRuleTransport? transport = null;
        string? ruleSet = null;
        string? ruleSetVersion = null;

        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "domainExact":
                    domainExact = ReadStringArray(field.Value, field.Path, bag);
                    break;
                case "domainSuffix":
                    domainSuffix = ReadStringArray(field.Value, field.Path, bag);
                    break;
                case "destinationCidr":
                    destinationCidr = ReadStringArray(field.Value, field.Path, bag);
                    break;
                case "destinationPorts":
                    destinationPorts = ReadPolicyRulePorts(field.Value, field.Path, bag);
                    break;
                case "transport":
                    transport = ReadPolicyRuleTransport(field.Value, field.Path, bag);
                    break;
                case "ruleSet":
                    ruleSet = ReadString(field.Value, field.Path, bag);
                    break;
                case "ruleSetVersion":
                    ruleSetVersion = ReadString(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new ClientPolicyRuleMatchConfig
        {
            DomainExact = domainExact,
            DomainSuffix = domainSuffix,
            DestinationCidr = destinationCidr,
            DestinationPorts = destinationPorts,
            Transport = transport,
            RuleSet = ruleSet,
            RuleSetVersion = ruleSetVersion,
        };
    }

    private static ImmutableArray<int> ReadPolicyRulePorts(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return ImmutableArray<int>.Empty;
        }

        var builder = ImmutableArray.CreateBuilder<int>();
        var index = 0;
        foreach (var item in value.EnumerateArray())
        {
            builder.Add(ReadInt32(item, $"{path}[{index}]", bag));
            index++;
        }

        return builder.ToImmutable();
    }

    private static ClientPolicyRuleAction ReadPolicyRuleAction(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return ClientPolicyRuleAction.Block;
        }

        var parsed = value.GetString() switch
        {
            "block" => ClientPolicyRuleAction.Block,
            "reject" => ClientPolicyRuleAction.Reject,
            "route" => ClientPolicyRuleAction.Route,
            _ => (ClientPolicyRuleAction?)null,
        };
        if (parsed is null)
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
            return ClientPolicyRuleAction.Block;
        }

        return parsed.Value;
    }

    private static ClientPolicyRuleTransport? ReadPolicyRuleTransport(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return null;
        }

        var parsed = value.GetString() switch
        {
            "tcp" => ClientPolicyRuleTransport.Tcp,
            "udp" => ClientPolicyRuleTransport.Udp,
            _ => (ClientPolicyRuleTransport?)null,
        };
        if (parsed is null)
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
        }

        return parsed;
    }

    private static LocalProxyConfig? ReadLocalProxy(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var bind = ConfigDefaults.LocalProxyBind;
        var port = ConfigDefaults.LocalProxyPort;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "bind":
                    bind = ReadString(field.Value, field.Path, bag);
                    break;
                case "port":
                    port = ReadInt32(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new LocalProxyConfig { Bind = bind, Port = port };
    }

    private static DnsConfig? ReadDns(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var mode = DnsMode.System;
        var pools = ImmutableArray<DnsPoolConfig>.Empty;
        string? defaultPool = null;
        var fakeIp = new FakeIpConfig();
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "mode":
                    mode = ReadDnsMode(field.Value, field.Path, bag);
                    break;
                case "pools":
                    pools = ReadDnsPools(field.Value, field.Path, bag);
                    break;
                case "defaultPool":
                    defaultPool = ReadOptionalString(field, bag);
                    break;
                case "fakeIp":
                    fakeIp = ReadFakeIp(field.Value, field.Path, bag) ?? new FakeIpConfig();
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new DnsConfig { Mode = mode, Pools = pools, DefaultPool = defaultPool, FakeIp = fakeIp };
    }

    private static FakeIpConfig? ReadFakeIp(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var enabled = false;
        var prefixes = ImmutableArray<string>.Empty;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "enabled":
                    enabled = ReadBoolean(field.Value, field.Path, bag);
                    break;
                case "prefixes":
                    prefixes = ReadStringArray(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new FakeIpConfig { Enabled = enabled, Prefixes = prefixes };
    }

    private static ImmutableArray<DnsPoolConfig> ReadDnsPools(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return ImmutableArray<DnsPoolConfig>.Empty;
        }

        var builder = ImmutableArray.CreateBuilder<DnsPoolConfig>();
        var index = 0;
        foreach (var item in value.EnumerateArray())
        {
            var itemPath = $"{path}[{index}]";
            if (item.ValueKind != JsonValueKind.Object)
            {
                bag.Add(ConfigErrorCodes.InvalidType, itemPath);
            }
            else
            {
                var pool = ReadDnsPool(item, itemPath, bag);
                if (pool is not null)
                {
                    builder.Add(pool);
                }
            }

            index++;
        }

        return builder.ToImmutable();
    }

    private static DnsPoolConfig? ReadDnsPool(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var id = string.Empty;
        var upstreams = ImmutableArray<DnsUpstreamConfig>.Empty;
        var hasId = false;
        var hasUpstreams = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "id":
                    hasId = true;
                    id = ReadString(field.Value, field.Path, bag);
                    break;
                case "upstreams":
                    hasUpstreams = true;
                    upstreams = ReadUpstreams(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasId)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".id");
        }

        if (!hasUpstreams)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".upstreams");
        }

        return new DnsPoolConfig { Id = id, Upstreams = upstreams };
    }

    private static ImmutableArray<DnsUpstreamConfig> ReadUpstreams(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.Array)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return ImmutableArray<DnsUpstreamConfig>.Empty;
        }

        var builder = ImmutableArray.CreateBuilder<DnsUpstreamConfig>();
        var index = 0;
        foreach (var item in value.EnumerateArray())
        {
            var itemPath = $"{path}[{index}]";
            if (item.ValueKind != JsonValueKind.Object)
            {
                bag.Add(ConfigErrorCodes.InvalidType, itemPath);
            }
            else
            {
                var upstream = ReadUpstream(item, itemPath, bag);
                if (upstream is not null)
                {
                    builder.Add(upstream);
                }
            }

            index++;
        }

        return builder.ToImmutable();
    }

    private static DnsUpstreamConfig? ReadUpstream(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        DnsUpstreamKind? type = null;
        var hasType = false;
        foreach (var field in fields)
        {
            if (field.Name != "type")
            {
                continue;
            }

            hasType = true;
            if (field.Value.ValueKind != JsonValueKind.String)
            {
                bag.Add(ConfigErrorCodes.InvalidType, field.Path);
            }
            else
            {
                var parsed = ParseDnsUpstreamKind(field.Value.GetString());
                if (parsed is null)
                {
                    bag.Add(ConfigErrorCodes.InvalidEnum, field.Path);
                }
                else
                {
                    type = parsed;
                }
            }
        }

        if (!hasType)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".type");
        }

        if (type is null)
        {
            return null;
        }

        string? url = null;
        string? host = null;
        string? address = null;
        int? port = null;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "type":
                    break;
                case "url":
                    url = ReadOptionalString(field, bag);
                    break;
                case "host":
                    host = ReadOptionalString(field, bag);
                    break;
                case "address":
                    address = ReadOptionalString(field, bag);
                    break;
                case "port":
                    port = ReadOptionalInt32(field, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new DnsUpstreamConfig { Type = type.Value, Url = url, Host = host, Address = address, Port = port };
    }

    private static TunConfig? ReadTun(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var mode = TunMode.Disabled;
        var includeIpv6 = false;
        var routes = ImmutableArray<string>.Empty;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "mode":
                    mode = ReadTunMode(field.Value, field.Path, bag);
                    break;
                case "includeIpv6":
                    includeIpv6 = ReadBoolean(field.Value, field.Path, bag);
                    break;
                case "routes":
                    routes = ReadStringArray(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new TunConfig { Mode = mode, IncludeIpv6 = includeIpv6, Routes = routes };
    }

    private static SystemProxyConfig? ReadSystemProxy(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var enabled = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "enabled":
                    enabled = ReadBoolean(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new SystemProxyConfig { Enabled = enabled };
    }

    private static LanShareConfig? ReadLanShare(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var config = new LanShareConfig();
        var enabled = false;
        var bind = ConfigDefaults.LanShareBind;
        var port = ConfigDefaults.LanSharePort;
        var authentication = LanShareAuthentication.Required;
        var acknowledgeRisk = false;
        var allowedSources = ImmutableArray<string>.Empty;
        var maxConnections = ConfigDefaults.LanShareMaxConnections;
        long? maxBytesPerSecond = null;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "enabled":
                    enabled = ReadBoolean(field.Value, field.Path, bag);
                    break;
                case "bind":
                    bind = ReadString(field.Value, field.Path, bag);
                    break;
                case "port":
                    port = ReadInt32(field.Value, field.Path, bag);
                    break;
                case "authentication":
                    authentication = ReadLanShareAuthentication(field.Value, field.Path, bag);
                    break;
                case "acknowledgeUnauthenticatedRisk":
                    acknowledgeRisk = ReadBoolean(field.Value, field.Path, bag);
                    break;
                case "allowedSources":
                    allowedSources = ReadStringArray(field.Value, field.Path, bag);
                    break;
                case "maxConnections":
                    maxConnections = ReadInt32(field.Value, field.Path, bag);
                    break;
                case "maxBytesPerSecond":
                    maxBytesPerSecond = ReadOptionalInt64(field, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new LanShareConfig
        {
            Enabled = enabled,
            Bind = bind,
            Port = port,
            Authentication = authentication,
            AcknowledgeUnauthenticatedRisk = acknowledgeRisk,
            AllowedSources = allowedSources,
            MaxConnections = maxConnections,
            MaxBytesPerSecond = maxBytesPerSecond,
        };
    }

    private static CertificateConfig? ReadCertificate(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        JsonField? kindField = null;
        foreach (var field in fields)
        {
            if (field.Name == "kind")
            {
                kindField = field;
                break;
            }
        }

        if (kindField is null)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".kind");
            return null;
        }

        if (kindField.Value.Value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, kindField.Value.Path);
            return null;
        }

        var kind = ParseCertificateKind(kindField.Value.Value.GetString());
        if (kind is null)
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, kindField.Value.Path);
            return null;
        }

        return kind switch
        {
            CertificateKind.ManualPem => ReadManualPem(fields, path, bag),
            CertificateKind.ManualPfx => ReadManualPfx(fields, path, bag),
            CertificateKind.SelfSigned => ReadSelfSigned(fields, path, bag),
            CertificateKind.Acme => ReadAcme(fields, path, bag),
            _ => null,
        };
    }

    private static ManualPemCertificateConfig ReadManualPem(JsonField[] fields, string path, DiagnosticBag bag)
    {
        ExternalReference? certificate = null;
        ExternalReference? privateKey = null;
        SecretReference? password = null;
        var hasCertificate = false;
        var hasPrivateKey = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "kind":
                    break;
                case "certificate":
                    hasCertificate = true;
                    certificate = ReadExternalReference(field.Value, field.Path, bag);
                    break;
                case "privateKey":
                    hasPrivateKey = true;
                    privateKey = ReadExternalReference(field.Value, field.Path, bag);
                    break;
                case "privateKeyPassword":
                    if (field.Value.ValueKind != JsonValueKind.Null)
                    {
                        password = ReadSecretReference(field.Value, field.Path, bag);
                    }
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasCertificate)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".certificate");
        }

        if (!hasPrivateKey)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".privateKey");
        }

        return new ManualPemCertificateConfig
        {
            Certificate = certificate!,
            PrivateKey = privateKey!,
            PrivateKeyPassword = password,
        };
    }

    private static ManualPfxCertificateConfig ReadManualPfx(JsonField[] fields, string path, DiagnosticBag bag)
    {
        ExternalReference? file = null;
        SecretReference? password = null;
        var hasFile = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "kind":
                    break;
                case "file":
                    hasFile = true;
                    file = ReadExternalReference(field.Value, field.Path, bag);
                    break;
                case "password":
                    if (field.Value.ValueKind != JsonValueKind.Null)
                    {
                        password = ReadSecretReference(field.Value, field.Path, bag);
                    }
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasFile)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".file");
        }

        return new ManualPfxCertificateConfig { File = file!, Password = password };
    }

    private static SelfSignedCertificateConfig ReadSelfSigned(JsonField[] fields, string path, DiagnosticBag bag)
    {
        var acknowledgeRisk = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "kind":
                    break;
                case "acknowledgeRisk":
                    acknowledgeRisk = ReadBoolean(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new SelfSignedCertificateConfig { AcknowledgeRisk = acknowledgeRisk };
    }

    private static AcmeCertificateConfig ReadAcme(JsonField[] fields, string path, DiagnosticBag bag)
    {
        SecretReference? account = null;
        string? directoryUrl = null;
        string? contactEmail = null;
        var terms = false;
        var allowIssuance = false;
        string? stateDirectory = null;
        AcmeChallengeConfig? challenges = null;
        AcmeRenewalConfig? renewal = null;
        var hasAccount = false;
        var hasDirectoryUrl = false;
        var hasTerms = false;
        var hasAllowIssuance = false;
        var hasStateDirectory = false;
        var hasChallenges = false;
        var hasRenewal = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "kind":
                    break;
                case "account":
                    hasAccount = true;
                    if (field.Value.ValueKind != JsonValueKind.Null)
                    {
                        account = ReadSecretReference(field.Value, field.Path, bag);
                    }
                    break;
                case "directoryUrl":
                    hasDirectoryUrl = true;
                    directoryUrl = ReadString(field.Value, field.Path, bag);
                    break;
                case "contactEmail":
                    if (field.Value.ValueKind != JsonValueKind.Null)
                    {
                        contactEmail = ReadString(field.Value, field.Path, bag);
                    }
                    break;
                case "termsOfServiceAgreed":
                    hasTerms = true;
                    terms = ReadBoolean(field.Value, field.Path, bag);
                    break;
                case "allowIssuance":
                    hasAllowIssuance = true;
                    allowIssuance = ReadBoolean(field.Value, field.Path, bag);
                    break;
                case "stateDirectory":
                    hasStateDirectory = true;
                    stateDirectory = ReadString(field.Value, field.Path, bag);
                    break;
                case "challenges":
                    hasChallenges = true;
                    challenges = ReadAcmeChallenges(field.Value, field.Path, bag);
                    break;
                case "renewal":
                    hasRenewal = true;
                    renewal = ReadAcmeRenewal(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasAccount) bag.Add(ConfigErrorCodes.MissingField, path + ".account");
        if (!hasDirectoryUrl) bag.Add(ConfigErrorCodes.MissingField, path + ".directoryUrl");
        if (!hasTerms) bag.Add(ConfigErrorCodes.MissingField, path + ".termsOfServiceAgreed");
        if (!hasAllowIssuance) bag.Add(ConfigErrorCodes.MissingField, path + ".allowIssuance");
        if (!hasStateDirectory) bag.Add(ConfigErrorCodes.MissingField, path + ".stateDirectory");
        if (!hasChallenges) bag.Add(ConfigErrorCodes.MissingField, path + ".challenges");
        if (!hasRenewal) bag.Add(ConfigErrorCodes.MissingField, path + ".renewal");

        return new AcmeCertificateConfig
        {
            Account = account!,
            DirectoryUrl = directoryUrl ?? string.Empty,
            ContactEmail = contactEmail,
            TermsOfServiceAgreed = terms,
            AllowIssuance = allowIssuance,
            StateDirectory = stateDirectory ?? string.Empty,
            Challenges = challenges!,
            Renewal = renewal!,
        };
    }

    private static AcmeChallengeConfig? ReadAcmeChallenges(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        AcmeHttp01ChallengeConfig? http01 = null;
        AcmeTlsAlpn01ChallengeConfig? tlsAlpn01 = null;
        AcmeDns01ChallengeConfig? dns01 = null;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "http01":
                    if (field.Value.ValueKind != JsonValueKind.Null)
                    {
                        http01 = ReadAcmeHttp01(field.Value, field.Path, bag);
                    }
                    break;
                case "tlsAlpn01":
                    if (field.Value.ValueKind != JsonValueKind.Null)
                    {
                        tlsAlpn01 = ReadAcmeTlsAlpn01(field.Value, field.Path, bag);
                    }
                    break;
                case "dns01":
                    if (field.Value.ValueKind != JsonValueKind.Null)
                    {
                        dns01 = ReadAcmeDnsChallenge(field.Value, field.Path, bag);
                    }
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new AcmeChallengeConfig { Http01 = http01, TlsAlpn01 = tlsAlpn01, Dns01 = dns01 };
    }

    private static AcmeHttp01ChallengeConfig? ReadAcmeHttp01(JsonElement value, string path, DiagnosticBag bag)
    {
        var parsed = ReadAcmePortChallenge(value, path, bag);
        return parsed is null ? null : new AcmeHttp01ChallengeConfig { Bind = parsed.Value.Bind, Port = parsed.Value.Port };
    }

    private static AcmeTlsAlpn01ChallengeConfig? ReadAcmeTlsAlpn01(JsonElement value, string path, DiagnosticBag bag)
    {
        var parsed = ReadAcmePortChallenge(value, path, bag);
        return parsed is null ? null : new AcmeTlsAlpn01ChallengeConfig { Bind = parsed.Value.Bind, Port = parsed.Value.Port };
    }

    private static (string Bind, int Port)? ReadAcmePortChallenge(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        string? bind = null;
        var hasBind = false;
        var port = 0;
        var hasPort = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "bind":
                    hasBind = true;
                    bind = ReadString(field.Value, field.Path, bag);
                    break;
                case "port":
                    hasPort = true;
                    port = ReadInt32(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasBind)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".bind");
        }

        if (!hasPort)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".port");
        }

        return (bind ?? string.Empty, port);
    }

    private static AcmeDns01ChallengeConfig? ReadAcmeDnsChallenge(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        AcmeDnsProviderKind? provider = null;
        var hasProvider = false;
        SecretReference? credential = null;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "provider":
                    hasProvider = true;
                    if (field.Value.ValueKind != JsonValueKind.String)
                    {
                        bag.Add(ConfigErrorCodes.InvalidType, field.Path);
                    }
                    else
                    {
                        provider = field.Value.GetString() switch
                        {
                            "manual" => AcmeDnsProviderKind.Manual,
                            "cloudflare" => AcmeDnsProviderKind.Cloudflare,
                            _ => null,
                        };
                        if (provider is null)
                        {
                            bag.Add(ConfigErrorCodes.InvalidEnum, field.Path);
                        }
                    }
                    break;
                case "credential":
                    if (field.Value.ValueKind != JsonValueKind.Null)
                    {
                        credential = ReadSecretReference(field.Value, field.Path, bag);
                    }
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasProvider)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".provider");
        }

        return new AcmeDns01ChallengeConfig { Provider = provider ?? AcmeDnsProviderKind.Manual, Credential = credential };
    }

    private static AcmeRenewalConfig? ReadAcmeRenewal(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var checkInterval = 0;
        var hasCheckInterval = false;
        var renewBefore = 1.0 / 3.0;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "checkIntervalSeconds":
                    hasCheckInterval = true;
                    checkInterval = ReadInt32(field.Value, field.Path, bag);
                    break;
                case "renewBeforeFraction":
                    if (field.Value.ValueKind == JsonValueKind.Number && field.Value.TryGetDouble(out var fraction))
                    {
                        renewBefore = fraction;
                    }
                    else
                    {
                        bag.Add(ConfigErrorCodes.InvalidType, field.Path);
                    }
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasCheckInterval)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".checkIntervalSeconds");
        }

        return new AcmeRenewalConfig { CheckIntervalSeconds = checkInterval, RenewBeforeFraction = renewBefore };
    }

    private static CoverConfig? ReadCover(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        JsonField? modeField = null;
        foreach (var field in fields)
        {
            if (field.Name == "mode")
            {
                modeField = field;
                break;
            }
        }

        if (modeField is null)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".mode");
            return null;
        }

        if (modeField.Value.Value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, modeField.Value.Path);
            return null;
        }

        var mode = ParseCoverMode(modeField.Value.Value.GetString());
        if (mode is null)
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, modeField.Value.Path);
            return null;
        }

        WelcomeCoverConfig? welcome = null;
        StaticCoverConfig? staticCover = null;
        MirrorCoverConfig? mirror = null;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "mode":
                    break;
                case "welcome":
                    welcome = field.Value.ValueKind == JsonValueKind.Null
                        ? null
                        : ReadWelcome(field.Value, field.Path, bag);
                    break;
                case "static":
                    staticCover = field.Value.ValueKind == JsonValueKind.Null
                        ? null
                        : ReadStaticCover(field.Value, field.Path, bag);
                    break;
                case "mirror":
                    mirror = field.Value.ValueKind == JsonValueKind.Null
                        ? null
                        : ReadMirrorCover(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new CoverConfig { Mode = mode.Value, Welcome = welcome, Static = staticCover, Mirror = mirror };
    }

    private static WelcomeCoverConfig? ReadWelcome(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        string? brandName = null;
        string? tagline = null;
        string? description = null;
        string? contactEmail = null;
        string? language = null;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "brandName":
                    brandName = ReadOptionalString(field, bag);
                    break;
                case "tagline":
                    tagline = ReadOptionalString(field, bag);
                    break;
                case "description":
                    description = ReadOptionalString(field, bag);
                    break;
                case "contactEmail":
                    contactEmail = ReadOptionalString(field, bag);
                    break;
                case "language":
                    language = ReadOptionalString(field, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new WelcomeCoverConfig
        {
            BrandName = brandName,
            Tagline = tagline,
            Description = description,
            ContactEmail = contactEmail,
            Language = language,
        };
    }

    private static StaticCoverConfig? ReadStaticCover(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var rootDirectory = string.Empty;
        var hasRootDirectory = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "rootDirectory":
                    hasRootDirectory = true;
                    rootDirectory = ReadString(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasRootDirectory)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".rootDirectory");
        }

        return new StaticCoverConfig { RootDirectory = rootDirectory };
    }

    private static MirrorCoverConfig? ReadMirrorCover(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        var upstreamUrl = string.Empty;
        var hasUpstreamUrl = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "upstreamUrl":
                    hasUpstreamUrl = true;
                    upstreamUrl = ReadString(field.Value, field.Path, bag);
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasUpstreamUrl)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".upstreamUrl");
        }

        return new MirrorCoverConfig { UpstreamUrl = upstreamUrl };
    }

    private static ExternalReference? ReadExternalReference(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        string? pathValue = null;
        SecretReference? secret = null;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "path":
                    pathValue = ReadOptionalString(field, bag);
                    break;
                case "secret":
                    if (field.Value.ValueKind != JsonValueKind.Null)
                    {
                        secret = ReadSecretReference(field.Value, field.Path, bag);
                    }
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        return new ExternalReference { Path = pathValue, Secret = secret };
    }

    private static SecretReference? ReadSecretReference(JsonElement value, string path, DiagnosticBag bag)
    {
        var fields = ReadFields(value, path, bag);
        if (fields is null)
        {
            return null;
        }

        SecretReferenceKind? kind = null;
        string? name = null;
        var hasKind = false;
        var hasName = false;
        foreach (var field in fields)
        {
            switch (field.Name)
            {
                case "kind":
                    hasKind = true;
                    if (field.Value.ValueKind != JsonValueKind.String)
                    {
                        bag.Add(ConfigErrorCodes.InvalidType, field.Path);
                    }
                    else
                    {
                        var parsed = ParseSecretReferenceKind(field.Value.GetString());
                        if (parsed is null)
                        {
                            bag.Add(ConfigErrorCodes.InvalidEnum, field.Path);
                        }
                        else
                        {
                            kind = parsed;
                        }
                    }
                    break;
                case "name":
                    hasName = true;
                    if (field.Value.ValueKind != JsonValueKind.String)
                    {
                        bag.Add(ConfigErrorCodes.InvalidType, field.Path);
                    }
                    else
                    {
                        name = field.Value.GetString() ?? string.Empty;
                    }
                    break;
                default:
                    bag.Add(ConfigErrorCodes.UnknownField, field.Path);
                    break;
            }
        }

        if (!hasKind)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".kind");
        }

        if (!hasName)
        {
            bag.Add(ConfigErrorCodes.MissingField, path + ".name");
        }

        if (kind is null)
        {
            return null;
        }

        return new SecretReference(kind.Value, new SecretValue(name ?? string.Empty));
    }

    private static ExitSelectorKind ReadExitSelector(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return ExitSelectorKind.Auto;
        }

        var parsed = value.GetString() switch
        {
            "auto" => ExitSelectorKind.Auto,
            "smart" => ExitSelectorKind.Smart,
            "manual" => ExitSelectorKind.Manual,
            "failover" => ExitSelectorKind.Failover,
            "loadBalance" => ExitSelectorKind.LoadBalance,
            _ => (ExitSelectorKind?)null,
        };
        if (parsed is null)
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
            return ExitSelectorKind.Auto;
        }

        return parsed.Value;
    }

    private static DnsMode ReadDnsMode(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return DnsMode.System;
        }

        var parsed = value.GetString() switch
        {
            "system" => DnsMode.System,
            "custom" => DnsMode.Custom,
            _ => (DnsMode?)null,
        };
        if (parsed is null)
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
            return DnsMode.System;
        }

        return parsed.Value;
    }

    private static TunMode ReadTunMode(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return TunMode.Disabled;
        }

        var parsed = value.GetString() switch
        {
            "disabled" => TunMode.Disabled,
            "split" => TunMode.Split,
            "full" => TunMode.Full,
            _ => (TunMode?)null,
        };
        if (parsed is null)
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
            return TunMode.Disabled;
        }

        return parsed.Value;
    }

    private static LanShareAuthentication ReadLanShareAuthentication(JsonElement value, string path, DiagnosticBag bag)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            bag.Add(ConfigErrorCodes.InvalidType, path);
            return LanShareAuthentication.Required;
        }

        var parsed = value.GetString() switch
        {
            "required" => LanShareAuthentication.Required,
            "none" => LanShareAuthentication.None,
            _ => (LanShareAuthentication?)null,
        };
        if (parsed is null)
        {
            bag.Add(ConfigErrorCodes.InvalidEnum, path);
            return LanShareAuthentication.Required;
        }

        return parsed.Value;
    }

    private static DnsUpstreamKind? ParseDnsUpstreamKind(string? value) => value switch
    {
        "doh" => DnsUpstreamKind.Doh,
        "dot" => DnsUpstreamKind.Dot,
        "udp" => DnsUpstreamKind.Udp,
        "tcp" => DnsUpstreamKind.Tcp,
        _ => null,
    };

    private static CertificateKind? ParseCertificateKind(string? value) => value switch
    {
        "manualPem" => CertificateKind.ManualPem,
        "manualPfx" => CertificateKind.ManualPfx,
        "selfSigned" => CertificateKind.SelfSigned,
        "acme" => CertificateKind.Acme,
        _ => null,
    };

    private static CoverMode? ParseCoverMode(string? value) => value switch
    {
        "welcome" => CoverMode.Welcome,
        "static" => CoverMode.Static,
        "mirror" => CoverMode.Mirror,
        _ => null,
    };

    private static SecretReferenceKind? ParseSecretReferenceKind(string? value) => value switch
    {
        "environment" => SecretReferenceKind.Environment,
        "file" => SecretReferenceKind.File,
        "store" => SecretReferenceKind.Store,
        _ => null,
    };
}
