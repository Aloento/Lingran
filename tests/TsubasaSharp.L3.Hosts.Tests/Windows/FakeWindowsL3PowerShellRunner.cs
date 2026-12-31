using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using TsubasaSharp.Tun.Platform;

namespace TsubasaSharp.L3.Hosts.Tests.Windows;

/// <summary>
/// Stateful fake of the Windows PowerShell/NetTCPIP snapshot and mutation contract used by the L3 client backend.
/// It decodes the real request envelope and applies the same cmdlet effects to an in-memory adapter/address/route
/// model, including OS-style Local routes for lease addresses. It is a fake system for unit tests only, not OS proof.
/// </summary>
internal sealed class FakeWindowsL3PowerShellRunner : ICommandRunner
{
    public const string PowerShellPath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    public const int TunIndex = 42;
    public const int PhysicalIndex = 7;
    public const string TunAlias = "ts-tun0";
    public const string PhysicalAlias = "Ethernet";

    private static readonly Regex RequestPattern = new(@"FromBase64String\('([A-Za-z0-9+/=]+)'\)", RegexOptions.CultureInvariant);

    private int _mutateOperationCounter;
    private readonly Queue<string> _scheduledMutateFailures = new();
    private readonly Dictionary<string, int> _mutateKindSeen = new(StringComparer.Ordinal);

    public FakeWindowsL3PowerShellRunner(bool withAutoLinkLocal = false)
    {
        Adapters.Add(new AdapterState
        {
            Name = TunAlias,
            InterfaceIndex = TunIndex,
            InterfaceDescription = "TsubasaSharp Interface Tunnel",
            DriverDescription = "Wintun Userspace Tunnel",
            ComponentID = "Wintun",
            Status = "Up",
            InterfaceGuid = "{11111111-1111-1111-1111-111111111111}",
        });
        Adapters.Add(new AdapterState
        {
            Name = PhysicalAlias,
            InterfaceIndex = PhysicalIndex,
            InterfaceDescription = "Intel(R) Ethernet Test Adapter",
            DriverDescription = "Intel(R) Ethernet Test Driver",
            ComponentID = "",
            Status = "Up",
            InterfaceGuid = "{22222222-2222-2222-2222-222222222222}",
        });
        foreach (AdapterState adapter in Adapters)
        {
            bool tun = adapter.InterfaceIndex == TunIndex;
            int metric = tun ? 75 : 25;
            Interfaces.Add(new InterfaceState
            {
                InterfaceIndex = adapter.InterfaceIndex,
                InterfaceAlias = adapter.Name,
                AddressFamily = "IPv4",
                NlMtu = 1500,
                InterfaceMetric = metric,
                ConnectionState = "Connected",
                Dhcp = "Enabled",
                RouterDiscovery = "Disabled",
                AutomaticMetric = "Enabled",
                ManagedAddressConfiguration = "Disabled",
                OtherStatefulConfiguration = "Disabled",
                DadTransmits = 1,
            });
            Interfaces.Add(new InterfaceState
            {
                InterfaceIndex = adapter.InterfaceIndex,
                InterfaceAlias = adapter.Name,
                AddressFamily = "IPv6",
                NlMtu = 1500,
                InterfaceMetric = metric,
                ConnectionState = "Connected",
                Dhcp = "Enabled",
                RouterDiscovery = "Enabled",
                AutomaticMetric = "Enabled",
                ManagedAddressConfiguration = "Enabled",
                OtherStatefulConfiguration = "Disabled",
                DadTransmits = 1,
            });
        }
        AddRoute("IPv4", "0.0.0.0/0", PhysicalIndex, "192.0.2.1", 0, "NetMgmt");
        AddRoute("IPv6", "::/0", PhysicalIndex, "fe80::1", 0, "NetMgmt");
        AddRoute("IPv4", "192.0.2.0/24", PhysicalIndex, "0.0.0.0", 0, "Local");
        AddRoute("IPv6", "fe80::/64", PhysicalIndex, "::", 256, "Local");
        // Fresh Windows Wintun adapters carry OS-created Protocol Local routes for multicast, broadcast and
        // link-local handling (observed on windows-latest). Keep the fake baseline realistic for preflight tests.
        AddRoute("IPv4", "255.255.255.255/32", TunIndex, "0.0.0.0", 256, "Local");
        AddRoute("IPv4", "224.0.0.0/4", TunIndex, "0.0.0.0", 256, "Local");
        AddRoute("IPv6", "ff00::/8", TunIndex, "::", 256, "Local");
        if (withAutoLinkLocal)
        {
            AddAddress("IPv6", 42, "fe80::abcd%42", 64, "WellKnown", "Link", "Preferred");
            // privacy-scan: allow-next-line ip.linklocal reason="synthetic OS auto link-local baseline route for the fake Windows NetTCPIP snapshot"
            AddRoute("IPv6", "fe80::abcd/128", TunIndex, "::", 256, "Local");
            AddRoute("IPv6", "fe80::/64", TunIndex, "::", 256, "Local");
        }
    }

    public List<AdapterState> Adapters { get; } = new();
    public List<InterfaceState> Interfaces { get; } = new();
    public List<AddressRecord> Addresses { get; } = new();
    public List<RouteState> Routes { get; } = new();
    public List<FirewallRuleState> FirewallRules { get; } = new();

    /// <summary>Request operation names (snapshot/mutate) and mutation operation kinds in execution order.</summary>
    public List<string> Operations { get; } = new();
    /// <summary>Mutation operations with their affected route/address/family, in execution order, for ordering assertions.</summary>
    public List<string> MutationDetails { get; } = new();
    public List<string> RequestOps { get; } = new();
    public int SnapshotCount { get; private set; }
    public int MutationCount { get; private set; }

    /// <summary>Fails the first mutate batch that contains this operation kind, after earlier operations in that batch were applied.</summary>
    public string? FailOnMutateKindOnce { get; set; }

    /// <summary>Fails the first later operation of each kind in order, before that operation mutates state; used to fail both apply and its first compensation batch.</summary>
    public void FailMutateKindsInOrder(params string[] kinds)
    {
        _scheduledMutateFailures.Clear();
        foreach (string kind in kinds) _scheduledMutateFailures.Enqueue(kind);
    }

    /// <summary>Fails one mutate batch at the Nth occurrence of a kind (1-based), before that operation mutates state.</summary>
    public (string Kind, int Occurrence)? FailOnMutateKindOccurrenceOnce { get; set; }

    /// <summary>When non-empty, the fake snapshot reports firewall readback unavailable with this error.</summary>
    public string FirewallError { get; set; } = "";

    /// <summary>Optional raw JSON snapshot override used to test malformed DTO readbacks without touching real OS state.</summary>
    public string? SnapshotOutputOverride { get; set; }

    /// <summary>Fails snapshot requests while set; used to test retained-journal/failed-read behavior.</summary>
    public bool FailSnapshots { get; set; }

    /// <summary>When true, a successful mutate returns the post-mutation snapshot in the same response, like the real PowerShell worker.</summary>
    public bool MutationReturnsSnapshot { get; set; }

    /// <summary>Optional raw stdout overrides consumed by the next mutate requests, in order (to test parse/ok=false handling).</summary>
    public Queue<string> MutationOutputOverrides { get; } = new();

    /// <summary>Fails the snapshot whose post-increment SnapshotCount equals this value; zero disables.</summary>
    public int FailSnapshotAtCount { get; set; }

    /// <summary>Optional hook invoked before each snapshot response, for testing state drift between read/verify.</summary>
    public Action? BeforeSnapshot { get; set; }

    public InterfaceState Interface(int interfaceIndex, string family)
        => Interfaces.Single(row => row.InterfaceIndex == interfaceIndex && row.AddressFamily == family);

    public IEnumerable<AddressRecord> TunAddresses => Addresses.Where(address => address.InterfaceIndex == TunIndex);
    public IEnumerable<RouteState> TunRoutes => Routes.Where(route => route.InterfaceIndex == TunIndex);

    public void AddAddress(string family, int interfaceIndex, string ipAddress, int prefixLength, string prefixOrigin = "Manual", string suffixOrigin = "Manual", string addressState = "Preferred")
    {
        Addresses.Add(new AddressRecord
        {
            InterfaceIndex = interfaceIndex,
            InterfaceAlias = Adapters.Single(adapter => adapter.InterfaceIndex == interfaceIndex).Name,
            AddressFamily = family,
            IPAddress = ipAddress,
            PrefixLength = prefixLength,
            PrefixOrigin = prefixOrigin,
            SuffixOrigin = suffixOrigin,
            AddressState = addressState,
            SkipAsSource = false,
        });
    }

    public void AddRoute(string family, string destinationPrefix, int interfaceIndex, string nextHop, int routeMetric, string protocol)
    {
        Routes.Add(new RouteState
        {
            DestinationPrefix = destinationPrefix,
            InterfaceIndex = interfaceIndex,
            AddressFamily = family,
            NextHop = nextHop,
            RouteMetric = routeMetric,
            Protocol = protocol,
        });
    }

    public void RenameAdapter(int interfaceIndex, string newName)
    {
        AdapterState adapter = Adapters.Single(candidate => candidate.InterfaceIndex == interfaceIndex);
        string oldName = adapter.Name;
        adapter.Name = newName;
        foreach (InterfaceState row in Interfaces.Where(row => row.InterfaceIndex == interfaceIndex)) row.InterfaceAlias = newName;
        foreach (AddressRecord address in Addresses.Where(address => address.InterfaceIndex == interfaceIndex)) address.InterfaceAlias = newName;
        foreach (FirewallRuleState rule in FirewallRules.Where(rule => string.Equals(rule.InterfaceAlias, oldName, StringComparison.OrdinalIgnoreCase))) rule.InterfaceAlias = newName;
    }

    public void ReplaceAdapterIdentity(int interfaceIndex, string newName, string newGuid)
    {
        RenameAdapter(interfaceIndex, newName);
        Adapters.Single(candidate => candidate.InterfaceIndex == interfaceIndex).InterfaceGuid = newGuid;
    }

    public string[] RouteLines()
        => Routes.OrderBy(route => route.InterfaceIndex).ThenBy(route => route.DestinationPrefix, StringComparer.Ordinal)
            .ThenBy(route => route.NextHop, StringComparer.Ordinal).ThenBy(route => route.RouteMetric)
            .Select(route => $"{route.DestinationPrefix}|{route.InterfaceIndex}|{route.NextHop}|{route.RouteMetric}|{route.Protocol}")
            .ToArray();

    public string[] AddressLines()
        => Addresses.OrderBy(address => address.InterfaceIndex).ThenBy(address => address.IPAddress, StringComparer.Ordinal)
            .Select(address => $"{address.InterfaceIndex}|{address.AddressFamily}|{address.IPAddress}/{address.PrefixLength}|{address.PrefixOrigin}|{address.SuffixOrigin}")
            .ToArray();

    public ValueTask<CommandResult> RunAsync(CommandRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!string.Equals(request.ExecutablePath, PowerShellPath, StringComparison.OrdinalIgnoreCase))
        {
            throw new CommandRunnerException("fake.powershell", $"Unexpected executable '{request.ExecutablePath}'.");
        }
        if (request.Arguments.Length != 7 || request.Arguments[5] != "-EncodedCommand")
        {
            throw new CommandRunnerException("fake.powershell", "Unexpected PowerShell argument vector.");
        }
        string script = Encoding.Unicode.GetString(Convert.FromBase64String(request.Arguments[6]));
        Match match = RequestPattern.Match(script);
        if (!match.Success) throw new CommandRunnerException("fake.powershell", "The encoded PowerShell script did not contain a request envelope.");
        string requestJson = Encoding.UTF8.GetString(Convert.FromBase64String(match.Groups[1].Value));
        using JsonDocument document = JsonDocument.Parse(requestJson);
        string op = document.RootElement.GetProperty("op").GetString() ?? "";
        RequestOps.Add(op);
        Operations.Add(op);
        if (op == "snapshot")
        {
            BeforeSnapshot?.Invoke();
            if (FailSnapshots) return new ValueTask<CommandResult>(new CommandResult(1, "", "fake snapshot failure"));
            SnapshotCount++;
            if (FailSnapshotAtCount == SnapshotCount) return new ValueTask<CommandResult>(new CommandResult(1, "", "fake snapshot failure"));
            return new ValueTask<CommandResult>(new CommandResult(0, SnapshotOutputOverride ?? SnapshotJson(), ""));
        }
        if (op == "mutate")
        {
            MutationCount++;
            try
            {
                foreach (JsonElement operation in document.RootElement.GetProperty("operations").EnumerateArray())
                {
                    string kind = GetString(operation, "Kind");
                    int kindOccurrence = _mutateKindSeen.TryGetValue(kind, out int kindSeen) ? kindSeen + 1 : 1;
                    _mutateKindSeen[kind] = kindOccurrence;
                    _mutateOperationCounter++;
                    if (FailOnMutateKindOccurrenceOnce is { } occurrenceFailure
                        && string.Equals(occurrenceFailure.Kind, kind, StringComparison.Ordinal)
                        && occurrenceFailure.Occurrence == kindOccurrence)
                    {
                        FailOnMutateKindOccurrenceOnce = null;
                        return new ValueTask<CommandResult>(new CommandResult(1, "", $"fake injected failure at {kind} occurrence {kindOccurrence}"));
                    }
                    if (_scheduledMutateFailures.Count != 0 && string.Equals(_scheduledMutateFailures.Peek(), kind, StringComparison.Ordinal))
                    {
                        _scheduledMutateFailures.Dequeue();
                        return new ValueTask<CommandResult>(new CommandResult(1, "", $"fake injected failure before {kind}"));
                    }
                    if (FailOnMutateKindOnce is not null && string.Equals(FailOnMutateKindOnce, kind, StringComparison.Ordinal))
                    {
                        FailOnMutateKindOnce = null;
                        return new ValueTask<CommandResult>(new CommandResult(1, "", $"fake injected failure before {kind}"));
                    }
                    Operations.Add(kind);
                    string family = Has(operation, "AddressFamily") ? GetString(operation, "AddressFamily") : Has(operation, "Protocol") ? GetString(operation, "Protocol") : "";
                    string target = kind switch
                    {
                        "addRoute" or "removeRoute" => GetString(operation, "DestinationPrefix"),
                        "addAddress" or "removeAddress" => GetString(operation, "IpAddress"),
                        "addFirewallRule" or "removeFirewallRule" => GetString(operation, "Name"),
                        _ => family,
                    };
                    MutationDetails.Add($"{kind}:{family}:{target}");
                    ApplyOperation(kind, operation);
                }
            }
            catch (Exception exception)
            {
                return new ValueTask<CommandResult>(new CommandResult(1, "", "fake mutate failure: " + exception.Message));
            }
            if (MutationOutputOverrides.Count != 0) return new ValueTask<CommandResult>(new CommandResult(0, MutationOutputOverrides.Dequeue(), ""));
            if (MutationReturnsSnapshot)
            {
                return new ValueTask<CommandResult>(new CommandResult(0, "{\"ok\":true,\"snapshot\":" + SnapshotJson() + "}", ""));
            }
            return new ValueTask<CommandResult>(new CommandResult(0, "{\"ok\":true}", ""));
        }
        return new ValueTask<CommandResult>(new CommandResult(1, "", "fake unsupported op " + op));
    }

    private void ApplyOperation(string kind, JsonElement operation)
    {
        int ifIndex = Has(operation, "IfIndex") ? GetInt(operation, "IfIndex") : 0;
        string family = Has(operation, "AddressFamily") ? GetString(operation, "AddressFamily") : "";
        switch (kind)
        {
            case "setInterface":
            {
                InterfaceState row = Interfaces.Single(candidate => candidate.InterfaceIndex == ifIndex && candidate.AddressFamily == family);
                if (Has(operation, "Mtu")) row.NlMtu = GetInt(operation, "Mtu");
                if (Has(operation, "Metric")) row.InterfaceMetric = GetInt(operation, "Metric");
                if (Has(operation, "Dhcp")) row.Dhcp = GetString(operation, "Dhcp");
                if (Has(operation, "RouterDiscovery")) row.RouterDiscovery = GetString(operation, "RouterDiscovery");
                if (Has(operation, "ManagedAddressConfiguration")) row.ManagedAddressConfiguration = GetString(operation, "ManagedAddressConfiguration");
                if (Has(operation, "AutomaticMetric")) row.AutomaticMetric = GetString(operation, "AutomaticMetric");
                if (Has(operation, "DadTransmits")) row.DadTransmits = GetInt(operation, "DadTransmits");
                break;
            }
            case "addAddress":
            {
                string ipAddress = GetString(operation, "IpAddress");
                int prefixLength = GetInt(operation, "PrefixLength");
                if (Addresses.Any(address => address.InterfaceIndex == ifIndex && address.AddressFamily == family
                    && Canonical(address.IPAddress) == Canonical(ipAddress) && address.PrefixLength == prefixLength))
                {
                    throw new InvalidOperationException("address already exists");
                }
                AddAddress(family, ifIndex, ipAddress, prefixLength);
                AddRoute(family, ipAddress + "/" + prefixLength.ToString(CultureInfo.InvariantCulture), ifIndex, family == "IPv4" ? "0.0.0.0" : "::", 0, "Local");
                break;
            }
            case "removeAddress":
            {
                string ipAddress = GetString(operation, "IpAddress");
                int prefixLength = GetInt(operation, "PrefixLength");
                int removed = Addresses.RemoveAll(address => address.InterfaceIndex == ifIndex && address.AddressFamily == family
                    && Canonical(address.IPAddress) == Canonical(ipAddress) && address.PrefixLength == prefixLength);
                if (removed == 0) throw new InvalidOperationException("address not found");
                string prefix = ipAddress + "/" + prefixLength.ToString(CultureInfo.InvariantCulture);
                Routes.RemoveAll(route => route.InterfaceIndex == ifIndex && route.AddressFamily == family && route.DestinationPrefix == prefix && route.Protocol == "Local");
                break;
            }
            case "addRoute":
            {
                AddRoute(family, GetString(operation, "DestinationPrefix"), ifIndex, GetString(operation, "NextHop"), GetInt(operation, "RouteMetric"), "NetMgmt");
                break;
            }
            case "removeRoute":
            {
                string prefix = GetString(operation, "DestinationPrefix");
                string nextHop = GetString(operation, "NextHop");
                int metric = GetInt(operation, "RouteMetric");
                int removed = Routes.RemoveAll(route => route.InterfaceIndex == ifIndex && route.AddressFamily == family
                    && route.DestinationPrefix == prefix && Canonical(route.NextHop) == Canonical(nextHop)
                    && route.RouteMetric == metric && route.Protocol == "NetMgmt");
                if (removed == 0) throw new InvalidOperationException("owned NetMgmt route not found");
                break;
            }
            case "addFirewallRule":
            {
                string name = GetString(operation, "Name");
                if (FirewallRules.Any(rule => string.Equals(rule.Name, name, StringComparison.Ordinal)))
                {
                    throw new InvalidOperationException("firewall rule already exists");
                }
                FirewallRules.Add(new FirewallRuleState
                {
                    Name = name,
                    DisplayName = GetString(operation, "DisplayName"),
                    Description = GetString(operation, "Description"),
                    Direction = GetString(operation, "Direction"),
                    Action = GetString(operation, "Action"),
                    Protocol = GetString(operation, "Protocol"),
                    IcmpType = GetInt(operation, "IcmpType"),
                    InterfaceAlias = GetString(operation, "InterfaceAlias"),
                    LocalAddress = Canonical(GetString(operation, "LocalAddress")),
                    Profile = GetString(operation, "Profile"),
                    Enabled = GetBool(operation, "Enabled"),
                });
                break;
            }
            case "removeFirewallRule":
            {
                string name = GetString(operation, "Name");
                int removed = FirewallRules.RemoveAll(rule => string.Equals(rule.Name, name, StringComparison.Ordinal));
                if (removed == 0) throw new InvalidOperationException("owned firewall rule not found");
                break;
            }
            default:
                throw new InvalidOperationException($"unsupported mutation kind '{kind}'");
        }
    }

    private string SnapshotJson()
    {
        var document = new
        {
            adapters = Adapters.Select(adapter => new
            {
                adapter.Name,
                adapter.InterfaceIndex,
                adapter.InterfaceDescription,
                adapter.DriverDescription,
                adapter.ComponentID,
                adapter.Status,
                adapter.InterfaceGuid,
            }).ToArray(),
            ipInterfaces = Interfaces.Select(row => new
            {
                row.InterfaceIndex,
                row.InterfaceAlias,
                row.AddressFamily,
                row.NlMtu,
                InterfaceMetric = row.InterfaceMetric,
                row.ConnectionState,
                row.Dhcp,
                row.RouterDiscovery,
                row.AutomaticMetric,
                row.ManagedAddressConfiguration,
                row.OtherStatefulConfiguration,
                row.DadTransmits,
            }).ToArray(),
            addresses = Addresses.Select(address => new
            {
                address.InterfaceIndex,
                address.InterfaceAlias,
                address.AddressFamily,
                address.IPAddress,
                address.PrefixLength,
                address.PrefixOrigin,
                address.SuffixOrigin,
                address.AddressState,
                address.SkipAsSource,
            }).ToArray(),
            routes = Routes.Select(route => new
            {
                route.DestinationPrefix,
                route.InterfaceIndex,
                route.AddressFamily,
                route.NextHop,
                route.RouteMetric,
                route.Protocol,
            }).ToArray(),
            firewallRules = FirewallRules.Select(rule => new
            {
                rule.Name,
                rule.DisplayName,
                rule.Description,
                rule.Direction,
                rule.Action,
                rule.Protocol,
                rule.IcmpType,
                rule.InterfaceAlias,
                rule.LocalAddress,
                rule.Profile,
                rule.Enabled,
            }).ToArray(),
            firewallError = FirewallError,
        };
        return JsonSerializer.Serialize(document);
    }

    private static string Canonical(string address)
        => IPAddress.TryParse(address, out IPAddress? parsed)
            ? (parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? new IPAddress(parsed.GetAddressBytes()).ToString() : parsed.ToString())
            : address;

    private static bool Has(JsonElement element, string name)
    {
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                return property.Value.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined);
            }
        }
        return false;
    }

    private static string GetString(JsonElement element, string name)
    {
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase)) return property.Value.GetString() ?? "";
        }
        throw new InvalidOperationException($"missing property {name}");
    }

    private static int GetInt(JsonElement element, string name)
    {
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase)) return property.Value.GetInt32();
        }
        throw new InvalidOperationException($"missing property {name}");
    }

    private static bool GetBool(JsonElement element, string name)
    {
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase)) return property.Value.GetBoolean();
        }
        throw new InvalidOperationException($"missing property {name}");
    }

    internal sealed class AdapterState
    {
        public string Name { get; set; } = "";
        public int InterfaceIndex { get; set; }
        public string InterfaceDescription { get; set; } = "";
        public string DriverDescription { get; set; } = "";
        public string ComponentID { get; set; } = "";
        public string Status { get; set; } = "";
        public string InterfaceGuid { get; set; } = "";
    }

    internal sealed class InterfaceState
    {
        public int InterfaceIndex { get; set; }
        public string InterfaceAlias { get; set; } = "";
        public string AddressFamily { get; set; } = "";
        public long NlMtu { get; set; }
        public int InterfaceMetric { get; set; }
        public string ConnectionState { get; set; } = "";
        public string Dhcp { get; set; } = "";
        public string RouterDiscovery { get; set; } = "";
        public string AutomaticMetric { get; set; } = "";
        public string ManagedAddressConfiguration { get; set; } = "";
        public string OtherStatefulConfiguration { get; set; } = "";
        public int? DadTransmits { get; set; }
    }

    internal sealed class AddressRecord
    {
        public int InterfaceIndex { get; set; }
        public string InterfaceAlias { get; set; } = "";
        public string AddressFamily { get; set; } = "";
        public string IPAddress { get; set; } = "";
        public int PrefixLength { get; set; }
        public string PrefixOrigin { get; set; } = "";
        public string SuffixOrigin { get; set; } = "";
        public string AddressState { get; set; } = "";
        public bool SkipAsSource { get; set; }
    }

    internal sealed class RouteState
    {
        public string DestinationPrefix { get; set; } = "";
        public int InterfaceIndex { get; set; }
        public string AddressFamily { get; set; } = "";
        public string NextHop { get; set; } = "";
        public int RouteMetric { get; set; }
        public string Protocol { get; set; } = "";
    }

    internal sealed class FirewallRuleState
    {
        public string Name { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public string Description { get; set; } = "";
        public string Direction { get; set; } = "";
        public string Action { get; set; } = "";
        public string Protocol { get; set; } = "";
        public int IcmpType { get; set; }
        public string InterfaceAlias { get; set; } = "";
        public string LocalAddress { get; set; } = "";
        public string Profile { get; set; } = "";
        public bool Enabled { get; set; }
    }
}
