using System.Globalization;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using TsubasaSharp.KernelGateway;

namespace TsubasaSharp.KernelGateway;

/// <summary>Durable pre-change record of every artifact the kernel gateway is about to create.</summary>
public sealed record KernelGatewayJournal
{
    public const string SchemaName = "tsubasa-sharp.kernel-gateway.journal";
    public const int CurrentVersion = 1;
    public const int MaxRules = 1024;
    public const int MaxRoutes = 512;
    public const int MaxSysctls = 8;
    public const int MaxFirewallRules = 4;

    public required string TransactionId { get; init; }
    public required DateTimeOffset CreatedAtUtc { get; init; }
    public required string InterfaceName { get; init; }
    public required string NftTableName { get; init; }
    public required string OwnershipMarker { get; init; }
    public required int RouteTable { get; init; }
    public required int RulePriority { get; init; }
    public required bool UdpFullCone { get; init; }
    public required IReadOnlyList<KernelGatewaySysctlChange> Sysctls { get; init; }
    public required IReadOnlyList<KernelGatewayRuleSpec> Rules { get; init; }
    public required IReadOnlyList<KernelGatewayRouteSpec> Routes { get; init; }
    public required IReadOnlyList<KernelGatewayFirewallRuleSpec> FirewallRules { get; init; }
    /// <summary>Filter tables absent before iptables-nft first inserted our FORWARD rule; safe to delete only while still empty.</summary>
    public IReadOnlyList<AddressFamily> CreatedFilterTables { get; init; } = [];
}

/// <summary>Strict manual JSON codec (AOT-safe, rejects duplicates, unknown fields, and inconsistent records).</summary>
public static class KernelGatewayJournalCodec
{
    public static string Serialize(KernelGatewayJournal journal)
    {
        ArgumentNullException.ThrowIfNull(journal);
        Validate(journal);
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartObject();
            writer.WriteString("schema", KernelGatewayJournal.SchemaName);
            writer.WriteNumber("version", KernelGatewayJournal.CurrentVersion);
            writer.WriteString("transactionId", journal.TransactionId);
            writer.WriteString("createdAtUtc", journal.CreatedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            writer.WriteString("interfaceName", journal.InterfaceName);
            writer.WriteString("nftTableName", journal.NftTableName);
            writer.WriteString("ownershipMarker", journal.OwnershipMarker);
            writer.WriteNumber("routeTable", journal.RouteTable);
            writer.WriteNumber("rulePriority", journal.RulePriority);
            writer.WriteBoolean("udpFullCone", journal.UdpFullCone);
            writer.WritePropertyName("sysctls");
            writer.WriteStartArray();
            foreach (KernelGatewaySysctlChange change in journal.Sysctls)
            {
                writer.WriteStartObject();
                writer.WriteString("name", change.Name);
                writer.WriteString("previousValue", change.PreviousValue);
                writer.WriteString("appliedValue", change.AppliedValue);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WritePropertyName("rules");
            writer.WriteStartArray();
            foreach (KernelGatewayRuleSpec rule in journal.Rules)
            {
                writer.WriteStartObject();
                writer.WriteString("family", FamilyText(rule.Family));
                writer.WriteString("destination", rule.Destination);
                writer.WriteNumber("priority", rule.Priority);
                writer.WriteNumber("table", rule.RouteTable);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WritePropertyName("routes");
            writer.WriteStartArray();
            foreach (KernelGatewayRouteSpec route in journal.Routes)
            {
                writer.WriteStartObject();
                writer.WriteString("family", FamilyText(route.Family));
                writer.WriteString("destination", route.Destination);
                writer.WriteNumber("table", route.RouteTable);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WritePropertyName("firewallRules");
            writer.WriteStartArray();
            foreach (KernelGatewayFirewallRuleSpec rule in journal.FirewallRules)
            {
                writer.WriteStartObject();
                writer.WriteString("family", FamilyText(rule.Family));
                writer.WriteString("interfaceName", rule.InterfaceName);
                writer.WriteString("direction", rule.Direction);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WritePropertyName("createdFilterTables");
            writer.WriteStartArray();
            foreach (AddressFamily family in journal.CreatedFilterTables) writer.WriteStringValue(FamilyText(family));
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(stream.ToArray());
    }

    public static KernelGatewayJournal Deserialize(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        using JsonDocument document = JsonDocument.Parse(json, new JsonDocumentOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = 32,
        });
        JsonElement root = document.RootElement;
        Dictionary<string, JsonElement> values = ReadObjectWithOptional(root, "journal",
            ["schema", "version", "transactionId", "createdAtUtc", "interfaceName", "nftTableName", "ownershipMarker", "routeTable", "rulePriority", "udpFullCone", "sysctls", "rules", "routes", "firewallRules"],
            ["createdFilterTables"]);
        string schema = String(values, "schema", "journal.schema");
        if (!string.Equals(schema, KernelGatewayJournal.SchemaName, StringComparison.Ordinal))
            throw new FormatException($"journal.schema must be '{KernelGatewayJournal.SchemaName}'.");
        int version = Int(values, "version", "journal.version");
        if (version != KernelGatewayJournal.CurrentVersion) throw new FormatException($"journal.version {version} is not supported.");
        string createdText = String(values, "createdAtUtc", "journal.createdAtUtc");
        if (!DateTimeOffset.TryParseExact(createdText, "O", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset created))
            throw new FormatException("journal.createdAtUtc must be an ISO-8601 round-trip timestamp.");

        var sysctls = new List<KernelGatewaySysctlChange>();
        foreach (JsonElement element in Array(values, "sysctls", "journal.sysctls"))
        {
            Dictionary<string, JsonElement> item = ReadObject(element, "journal.sysctls[]", "name", "previousValue", "appliedValue");
            sysctls.Add(new KernelGatewaySysctlChange(String(item, "name", "journal.sysctls[].name"),
                String(item, "previousValue", "journal.sysctls[].previousValue"),
                String(item, "appliedValue", "journal.sysctls[].appliedValue")));
        }
        var rules = new List<KernelGatewayRuleSpec>();
        foreach (JsonElement element in Array(values, "rules", "journal.rules"))
        {
            Dictionary<string, JsonElement> item = ReadObject(element, "journal.rules[]", "family", "destination", "priority", "table");
            rules.Add(new KernelGatewayRuleSpec(ParseFamily(String(item, "family", "journal.rules[].family"), "journal.rules[].family"),
                String(item, "destination", "journal.rules[].destination"),
                Int(item, "priority", "journal.rules[].priority"),
                Int(item, "table", "journal.rules[].table")));
        }
        var routes = new List<KernelGatewayRouteSpec>();
        foreach (JsonElement element in Array(values, "routes", "journal.routes"))
        {
            Dictionary<string, JsonElement> item = ReadObject(element, "journal.routes[]", "family", "destination", "table");
            routes.Add(new KernelGatewayRouteSpec(ParseFamily(String(item, "family", "journal.routes[].family"), "journal.routes[].family"),
                String(item, "destination", "journal.routes[].destination"),
                Int(item, "table", "journal.routes[].table")));
        }
        var firewallRules = new List<KernelGatewayFirewallRuleSpec>();
        foreach (JsonElement element in Array(values, "firewallRules", "journal.firewallRules"))
        {
            Dictionary<string, JsonElement> item = ReadObject(element, "journal.firewallRules[]", "family", "interfaceName", "direction");
            firewallRules.Add(new KernelGatewayFirewallRuleSpec(
                ParseFamily(String(item, "family", "journal.firewallRules[].family"), "journal.firewallRules[].family"),
                String(item, "interfaceName", "journal.firewallRules[].interfaceName"),
                String(item, "direction", "journal.firewallRules[].direction")));
        }
        var createdFilterTables = new List<AddressFamily>();
        if (values.TryGetValue("createdFilterTables", out JsonElement createdFilterTablesElement))
        {
            if (createdFilterTablesElement.ValueKind != JsonValueKind.Array) throw new FormatException("journal.createdFilterTables must be an array.");
            foreach (JsonElement element in createdFilterTablesElement.EnumerateArray())
            {
                if (element.ValueKind != JsonValueKind.String) throw new FormatException("journal.createdFilterTables entries must be strings.");
                createdFilterTables.Add(ParseFamily(element.GetString()!, "journal.createdFilterTables[]"));
            }
        }
        var journal = new KernelGatewayJournal
        {
            TransactionId = String(values, "transactionId", "journal.transactionId"),
            CreatedAtUtc = created,
            InterfaceName = String(values, "interfaceName", "journal.interfaceName"),
            NftTableName = String(values, "nftTableName", "journal.nftTableName"),
            OwnershipMarker = String(values, "ownershipMarker", "journal.ownershipMarker"),
            RouteTable = Int(values, "routeTable", "journal.routeTable"),
            RulePriority = Int(values, "rulePriority", "journal.rulePriority"),
            UdpFullCone = Bool(values, "udpFullCone", "journal.udpFullCone"),
            Sysctls = sysctls,
            Rules = rules,
            Routes = routes,
            FirewallRules = firewallRules,
            CreatedFilterTables = createdFilterTables,
        };
        Validate(journal);
        return journal;
    }

    public static void Validate(KernelGatewayJournal journal)
    {
        ArgumentNullException.ThrowIfNull(journal);
        if (string.IsNullOrWhiteSpace(journal.TransactionId) || journal.TransactionId.Length > 64 ||
            !Guid.TryParse(journal.TransactionId, out _)) throw new FormatException("journal.transactionId must be a GUID.");
        if (journal.CreatedAtUtc == default) throw new FormatException("journal.createdAtUtc must be set.");
        if (!KernelGatewaySettings.IsValidInterfaceName(journal.InterfaceName)) throw new FormatException("journal.interfaceName is invalid.");
        if (!string.Equals(journal.NftTableName, KernelGatewayPlanner.GetNftTableName(journal.InterfaceName), StringComparison.Ordinal))
            throw new FormatException("journal.nftTableName is not derived from journal.interfaceName.");
        if (!string.Equals(journal.OwnershipMarker, KernelGatewayPlanner.GetOwnershipMarker(journal.NftTableName), StringComparison.Ordinal))
            throw new FormatException("journal.ownershipMarker is not derived from journal.nftTableName.");
        if (!KernelGatewaySettings.IsValidRouteTable(journal.RouteTable)) throw new FormatException("journal.routeTable is invalid.");
        if (!KernelGatewaySettings.IsValidRulePriority(journal.RulePriority)) throw new FormatException("journal.rulePriority is invalid.");
        if (journal.Sysctls is null || journal.Sysctls.Count > KernelGatewayJournal.MaxSysctls || journal.Sysctls.Count == 0)
            throw new FormatException("journal.sysctls must contain 1..8 entries.");
        var sysctlNames = new HashSet<string>(StringComparer.Ordinal);
        bool hasIpv4 = false;
        foreach (KernelGatewaySysctlChange? change in journal.Sysctls)
        {
            if (change is null) throw new FormatException("journal.sysctls contains a null entry.");
            if (change.Name is not (KernelGatewayPlanner.Ipv4ForwardSysctl or KernelGatewayPlanner.Ipv6ForwardSysctl))
                throw new FormatException($"journal.sysctls contains unsupported sysctl '{change.Name}'.");
            if (change.AppliedValue is not ("0" or "1") || change.PreviousValue is not ("0" or "1"))
                throw new FormatException("journal sysctl values must be 0 or 1.");
            if (!sysctlNames.Add(change.Name)) throw new FormatException("journal.sysctls contains a duplicate sysctl.");
            if (change.Name == KernelGatewayPlanner.Ipv4ForwardSysctl) hasIpv4 = true;
        }
        if (!hasIpv4) throw new FormatException("journal.sysctls must record net.ipv4.ip_forward.");
        if (journal.Rules is null || journal.Rules.Count > KernelGatewayJournal.MaxRules)
            throw new FormatException("journal.rules is missing or too large.");
        var ruleKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (KernelGatewayRuleSpec? rule in journal.Rules)
        {
            if (rule is null) throw new FormatException("journal.rules contains a null entry.");
            ValidateDestination(rule.Family, rule.Destination, "journal.rules[].destination");
            if (rule.Priority != journal.RulePriority || rule.RouteTable != journal.RouteTable)
                throw new FormatException("journal rule priority/table does not match the journal header.");
            if (!ruleKeys.Add(rule.Destination)) throw new FormatException("journal.rules contains a duplicate destination.");
        }
        if (journal.Routes is null || journal.Routes.Count > KernelGatewayJournal.MaxRoutes)
            throw new FormatException("journal.routes is missing or too large.");
        var routeKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (KernelGatewayRouteSpec? route in journal.Routes)
        {
            if (route is null) throw new FormatException("journal.routes contains a null entry.");
            ValidateDestination(route.Family, route.Destination, "journal.routes[].destination");
            if (route.RouteTable != journal.RouteTable)
                throw new FormatException("journal route table does not match the journal header.");
            if (!routeKeys.Add(route.Destination)) throw new FormatException("journal.routes contains a duplicate destination.");
        }
        if (journal.FirewallRules is null || journal.FirewallRules.Count > KernelGatewayJournal.MaxFirewallRules)
            throw new FormatException("journal.firewallRules is missing or too large.");
        var firewallKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (KernelGatewayFirewallRuleSpec? rule in journal.FirewallRules)
        {
            if (rule is null) throw new FormatException("journal.firewallRules contains a null entry.");
            if (rule.Family is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                throw new FormatException("journal.firewallRules supports only IPv4 and IPv6.");
            if (!string.Equals(rule.InterfaceName, journal.InterfaceName, StringComparison.Ordinal))
                throw new FormatException("journal firewall rule interfaceName does not match the journal header.");
            if (rule.Direction is not ("in" or "out"))
                throw new FormatException("journal firewall rule direction must be 'in' or 'out'.");
            if (!firewallKeys.Add(FamilyText(rule.Family) + ":" + rule.Direction))
                throw new FormatException("journal.firewallRules contains a duplicate family/direction pair.");
        }
        if (journal.CreatedFilterTables is null || journal.CreatedFilterTables.Count > 2)
            throw new FormatException("journal.createdFilterTables must contain at most two families.");
        var createdFamilies = new HashSet<AddressFamily>();
        foreach (AddressFamily family in journal.CreatedFilterTables)
            if (family is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6) || !createdFamilies.Add(family))
                throw new FormatException("journal.createdFilterTables must contain unique IPv4/IPv6 families.");
    }

    private static void ValidateDestination(AddressFamily family, string destination, string field)
    {
        if (!KernelGatewayCidr.TryParse(destination, out KernelGatewayCidr? cidr) || cidr!.AddressFamily != family ||
            !string.Equals(cidr.ToString(), destination, StringComparison.Ordinal))
            throw new FormatException($"{field} must be a canonical CIDR matching its family.");
    }

    private static string FamilyText(AddressFamily family) => family switch
    {
        AddressFamily.InterNetwork => "ipv4",
        AddressFamily.InterNetworkV6 => "ipv6",
        _ => throw new FormatException("Only IPv4 and IPv6 are supported."),
    };

    private static AddressFamily ParseFamily(string value, string field) => value switch
    {
        "ipv4" => AddressFamily.InterNetwork,
        "ipv6" => AddressFamily.InterNetworkV6,
        _ => throw new FormatException($"{field} must be ipv4 or ipv6."),
    };

    private static Dictionary<string, JsonElement> ReadObject(JsonElement element, string scope, params string[] properties)
        => ReadObjectCore(element, scope, properties, []);

    private static Dictionary<string, JsonElement> ReadObjectWithOptional(JsonElement element, string scope, string[] required, string[] optional)
        => ReadObjectCore(element, scope, required, optional);

    private static Dictionary<string, JsonElement> ReadObjectCore(JsonElement element, string scope, string[] required, string[] optional)
    {
        if (element.ValueKind != JsonValueKind.Object) throw new FormatException($"{scope} must be an object.");
        var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (!result.TryAdd(property.Name, property.Value)) throw new FormatException($"{scope} contains duplicate property '{property.Name}'.");
        }
        foreach (string property in required)
            if (!result.ContainsKey(property)) throw new FormatException($"{scope} is missing property '{property}'.");
        var allowed = new HashSet<string>(required, StringComparer.Ordinal);
        allowed.UnionWith(optional);
        foreach (string key in result.Keys)
            if (!allowed.Contains(key)) throw new FormatException($"{scope} contains unknown property '{key}'.");
        return result;
    }

    private static string String(Dictionary<string, JsonElement> values, string key, string field)
    {
        JsonElement value = values[key];
        if (value.ValueKind != JsonValueKind.String) throw new FormatException($"{field} must be a string.");
        return value.GetString()!;
    }

    private static int Int(Dictionary<string, JsonElement> values, string key, string field)
    {
        JsonElement value = values[key];
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out int parsed)) throw new FormatException($"{field} must be a 32-bit integer.");
        return parsed;
    }

    private static bool Bool(Dictionary<string, JsonElement> values, string key, string field)
    {
        JsonElement value = values[key];
        if (value.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw new FormatException($"{field} must be a boolean.");
        return value.GetBoolean();
    }

    private static JsonElement.ArrayEnumerator Array(Dictionary<string, JsonElement> values, string key, string field)
    {
        JsonElement value = values[key];
        if (value.ValueKind != JsonValueKind.Array) throw new FormatException($"{field} must be an array.");
        return value.EnumerateArray();
    }
}

/// <summary>Atomic journal storage plus a non-blocking process-lifetime lock next to the journal.</summary>
public sealed class KernelGatewayJournalStore
{
    public const long MaxJournalBytes = 1024 * 1024;

    public KernelGatewayJournalStore(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) throw new ArgumentException("A journal path is required.", nameof(path));
        FilePath = Path.GetFullPath(path);
        string? directory = Path.GetDirectoryName(FilePath);
        if (string.IsNullOrEmpty(directory)) throw new ArgumentException("The journal path must have a parent directory.", nameof(path));
        DirectoryPath = directory;
        LockPath = FilePath + ".lock";
    }

    public string FilePath { get; }
    public string DirectoryPath { get; }
    public string LockPath { get; }

    public bool Exists => File.Exists(FilePath);

    public KernelGatewayJournalLock AcquireLock()
    {
        try
        {
            Directory.CreateDirectory(DirectoryPath);
            var stream = new FileStream(LockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.None);
            return new KernelGatewayJournalLock(stream);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new KernelGatewayException($"Another kernel gateway appears to be running, or the journal lock cannot be created at '{LockPath}': {ex.Message}", ex);
        }
    }

    public KernelGatewayJournal? Read()
    {
        if (!File.Exists(FilePath)) return null;
        try
        {
            var info = new FileInfo(FilePath);
            if (info.Length > MaxJournalBytes)
                throw new KernelGatewayException($"Kernel gateway journal '{FilePath}' is larger than {MaxJournalBytes} bytes.");
            string json = File.ReadAllText(FilePath, Encoding.UTF8);
            return KernelGatewayJournalCodec.Deserialize(json);
        }
        catch (FormatException ex)
        {
            throw new KernelGatewayException($"Kernel gateway journal '{FilePath}' is invalid; refusing to guess at host changes: {ex.Message}", ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            throw new KernelGatewayException($"Failed to read kernel gateway journal '{FilePath}': {ex.Message}", ex);
        }
    }

    public void Write(KernelGatewayJournal journal)
    {
        ArgumentNullException.ThrowIfNull(journal);
        string json;
        try { json = KernelGatewayJournalCodec.Serialize(journal); }
        catch (FormatException ex) { throw new KernelGatewayException($"Refusing to write an invalid kernel gateway journal: {ex.Message}", ex); }
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        if (bytes.Length > MaxJournalBytes) throw new KernelGatewayException("Kernel gateway journal exceeds its size limit.");
        string temp = FilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            Directory.CreateDirectory(DirectoryPath);
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temp, FilePath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            try { if (File.Exists(temp)) File.Delete(temp); } catch (Exception) { }
            throw new KernelGatewayException($"Failed to write kernel gateway journal '{FilePath}': {ex.Message}", ex);
        }
    }

    public void Delete()
    {
        try
        {
            if (File.Exists(FilePath)) File.Delete(FilePath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new KernelGatewayException($"Failed to delete kernel gateway journal '{FilePath}': {ex.Message}", ex);
        }
    }
}

public sealed class KernelGatewayJournalLock : IDisposable
{
    private FileStream? _stream;
    internal KernelGatewayJournalLock(FileStream stream) => _stream = stream;

    public void Dispose()
    {
        FileStream? stream = Interlocked.Exchange(ref _stream, null);
        stream?.Dispose();
    }
}
