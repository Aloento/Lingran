using System.Globalization;
using System.Net;
using System.Text;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.L3.Hosts.Tests;

internal sealed class FakePlatformTun : ITunDevice
{
    public string? InterfaceName { get; set; } = "tsl3s0";
    public bool Disposed;
    public int DisposeCount;
    public int FailDisposeTimes;
    public int ReadResult;
    public byte[] Written = [];
    public Action? OnDispose;
    public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.FromResult(ReadResult);
    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) { Written = packet.ToArray(); return ValueTask.CompletedTask; }
    public ValueTask DisposeAsync()
    {
        DisposeCount++;
        if (FailDisposeTimes > 0) { FailDisposeTimes--; throw new IOException("injected TUN close failure"); }
        Disposed = true;
        OnDispose?.Invoke();
        return ValueTask.CompletedTask;
    }
}

internal sealed class FakeSysctl : IL3Sysctl
{
    public Dictionary<string, string> Values = new(StringComparer.Ordinal);
    public List<string> Writes = [];
    public HashSet<string> FailWrites = new(StringComparer.Ordinal);
    /// <summary>Fails the next write for a key once (so rollback's restoration write can still succeed).</summary>
    public HashSet<string> FailWritesOnce = new(StringComparer.Ordinal);
    /// <summary>Simulates /proc/sys disappearing for per-interface keys when the interface is gone.</summary>
    public Func<string, bool>? KeyExists;

    public ValueTask<string> ReadAsync(string key, CancellationToken cancellationToken = default)
    {
        if (KeyExists is not null && !KeyExists(key)) throw new FileNotFoundException("missing sysctl " + key);
        if (!Values.TryGetValue(key, out string? value)) throw new FileNotFoundException("missing sysctl " + key);
        return ValueTask.FromResult(value);
    }

    public ValueTask WriteAsync(string key, string value, CancellationToken cancellationToken = default)
    {
        if (KeyExists is not null && !KeyExists(key)) throw new FileNotFoundException("missing sysctl " + key);
        if (FailWrites.Contains(key)) throw new IOException("injected sysctl write failure " + key);
        if (FailWritesOnce.Remove(key)) throw new IOException("injected one-shot sysctl write failure " + key);
        Writes.Add(key + "=" + value);
        Values[key] = value;
        return ValueTask.CompletedTask;
    }
}

internal sealed class FakeConntrack : IL3ConntrackCleaner
{
    public List<string> Pools = [];
    public List<string> Addresses = [];
    public bool PoolResult = true;
    public bool AddressResult = true;
    public ValueTask<bool> ClearPoolAsync(L3IpPrefix prefix, CancellationToken cancellationToken = default) { Pools.Add(prefix.ToString()); return ValueTask.FromResult(PoolResult); }
    public ValueTask<bool> ClearAddressAsync(IPAddress address, CancellationToken cancellationToken = default) { Addresses.Add(address.ToString()); return ValueTask.FromResult(AddressResult); }
}

internal sealed class FakeKernel : IL3CommandRunner
{
    public bool EgressExists = true;
    public bool EgressUp = true;
    public int EgressMtu = 1500;
    public bool HasEgressV4 = true;
    public bool HasEgressV6 = true;
    public bool DefaultRouteV4 = true;
    public bool DefaultRouteV6 = true;
    public bool TunExists;
    public int TunMtu;
    public HashSet<string> Tables = new(StringComparer.Ordinal) { "other" };
    public Dictionary<string, string> TableScripts = new(StringComparer.Ordinal);
    public Dictionary<int, List<(int Priority, string Pool, int Table)>> Rules = new() { [4] = [], [6] = [] };
    public Dictionary<int, List<string>> Routes = new() { [4] = [], [6] = [] };
    // Linux keeps an allocated FIB table after its last route is deleted, but reading a table that was never
    // allocated fails exactly like iproute2 on a fresh namespace: exit 2 + "FIB table does not exist".
    public Dictionary<int, HashSet<int>> AllocatedRouteTables = new() { [4] = [], [6] = [] };
    public Dictionary<int, List<(string Interface, string Cidr)>> Addresses = new()
    {
        [4] = [("eth0", "10.0.0.2/24")],
        [6] = [("eth0", "2001:4860:4860::2/64")],
    };
    public Func<string, IReadOnlyList<string>, bool>? FailWhen;
    public string FailMessage = "injected failure";
    public List<string> Invocations = [];
    public string? LastNftScript;
    public string? LastNftProbeScript;
    public int NftApplyCount;
    public string? OverrideNftReadback;

    public ValueTask<L3CommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default)
    {
        Invocations.Add(executable + " " + string.Join(' ', arguments));
        if (FailWhen?.Invoke(executable, arguments) == true) return ValueTask.FromResult(new L3CommandResult(1, "", FailMessage));
        if (executable.EndsWith("/nft", StringComparison.Ordinal)) return ValueTask.FromResult(RunNft(arguments));
        if (executable.EndsWith("/ip", StringComparison.Ordinal)) return ValueTask.FromResult(RunIp(arguments));
        throw new InvalidOperationException("Unexpected executable " + executable);
    }

    private L3CommandResult RunNft(IReadOnlyList<string> a)
    {
        if (a.Count == 2 && a[0] == "list" && a[1] == "tables")
            return Ok(string.Join('\n', Tables.OrderBy(static x => x, StringComparer.Ordinal).Select(static t => "table inet " + t)));
        if (a.Count == 4 && a[0] == "list" && a[1] == "table" && a[2] == "inet")
        {
            if (!Tables.Contains(a[3])) return new L3CommandResult(1, "", "Error: No such file or directory");
            return Ok("table inet " + a[3] + " {\n  chain input { }\n  chain forward { }\n  chain postrouting { }\n}");
        }
        if (a.Count == 5 && a[0] == "-j" && a[1] == "list" && a[2] == "table" && a[3] == "inet")
        {
            if (!Tables.Contains(a[4])) return new L3CommandResult(1, "", "Error: No such file or directory");
            return Ok(OverrideNftReadback ?? (TableScripts.TryGetValue(a[4], out string? script) ? BuildNftJson(a[4], script) : "{\"nftables\":[{\"table\":{\"family\":\"inet\",\"name\":\"" + a[4] + "\"}}]}"));
        }
        if (a.Count == 4 && a[0] == "delete" && a[1] == "table" && a[2] == "inet")
        {
            TableScripts.Remove(a[3]);
            return Tables.Remove(a[3]) ? Ok("") : new L3CommandResult(1, "", "Error: No such file or directory");
        }
        if ((a.Count == 3 && a[0] == "-c" && a[1] == "-f") || (a.Count == 2 && a[0] == "-f"))
        {
            bool checkOnly = a[0] == "-c";
            string script = File.ReadAllText(a[^1]);
            if (checkOnly) LastNftProbeScript = script; else LastNftScript = script;
            string first = script.Split('\n')[0];
            const string prefix = "table inet ";
            if (!first.StartsWith(prefix, StringComparison.Ordinal) || !first.EndsWith(" {", StringComparison.Ordinal)) throw new InvalidOperationException("bad nft script heading");
            string name = first[prefix.Length..^2];
            if (checkOnly) return Ok("");
            if (!Tables.Add(name)) return new L3CommandResult(1, "", "Error: File exists");
            TableScripts[name] = script;
            NftApplyCount++;
            return Ok("");
        }
        throw new InvalidOperationException("Unexpected nft args: " + string.Join(' ', a));
    }

    private static string BuildNftJson(string tableName, string script)
    {
        var chains = new List<(string Name, int Prio)>();
        var rules = new List<(string Chain, string Comment, string Expr)>();
        string currentChain = string.Empty;
        foreach (string raw in script.Split('\n'))
        {
            string line = raw.Trim();
            if (line.StartsWith("chain ", StringComparison.Ordinal) && line.EndsWith(" {", StringComparison.Ordinal))
            {
                currentChain = line[6..^2];
                continue;
            }
            if (line.StartsWith("type ", StringComparison.Ordinal) && currentChain.Length > 0)
            {
                string[] tokens = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                int priority = 0;
                for (int i = 0; i + 1 < tokens.Length; i++) if (tokens[i] == "priority") _ = int.TryParse(tokens[i + 1].TrimEnd(';'), NumberStyles.Integer, CultureInfo.InvariantCulture, out priority);
                chains.Add((currentChain, priority));
                continue;
            }
            const string tagMarker = " comment \"tsl3:v1:";
            int marker = line.IndexOf(tagMarker, StringComparison.Ordinal);
            if (marker <= 0 || !line.EndsWith("\"", StringComparison.Ordinal)) continue;
            int commentStart = line.IndexOf('"', marker + " comment ".Length) + 1;
            string comment = line[commentStart..^1];
            string body = line[..marker];
            string expr;
            if (body.Contains("maxseg size set ", StringComparison.Ordinal))
            {
                string tail = body[(body.LastIndexOf("maxseg size set ", StringComparison.Ordinal) + "maxseg size set ".Length)..].Trim();
                expr = "{\"mangle\":{\"key\":{\"tcp option\":{\"name\":\"maxseg\",\"field\":\"size\"}},\"value\":" + tail + "}}";
            }
            else if (body.Contains("masquerade", StringComparison.Ordinal)) expr = "{\"masquerade\":null}";
            else if (body.EndsWith(" accept", StringComparison.Ordinal)) expr = "{\"accept\":null}";
            else if (body.EndsWith(" drop", StringComparison.Ordinal)) expr = "{\"drop\":null}";
            else throw new InvalidOperationException("fake nft cannot classify rule: " + line);
            rules.Add((currentChain, comment, expr));
        }
        var sb = new StringBuilder();
        sb.Append("{\"nftables\":[{\"metainfo\":{\"version\":\"fake\",\"json_schema_version\":1}},{\"table\":{\"family\":\"inet\",\"name\":\"").Append(tableName).Append("\",\"handle\":1}");
        int handle = 1;
        foreach ((string name, int prio) in chains)
        {
            string type = name == "postrouting" ? "nat" : "filter";
            sb.Append("},{\"chain\":{\"family\":\"inet\",\"table\":\"").Append(tableName).Append("\",\"name\":\"").Append(name).Append("\",\"handle\":").Append(++handle)
              .Append(",\"type\":\"").Append(type).Append("\",\"hook\":\"").Append(name).Append("\",\"prio\":").Append(prio).Append(",\"policy\":\"accept\"}");
        }
        foreach ((string chain, string comment, string expr) in rules)
        {
            sb.Append("},{\"rule\":{\"family\":\"inet\",\"table\":\"").Append(tableName).Append("\",\"chain\":\"").Append(chain).Append("\",\"handle\":").Append(++handle)
              .Append(",\"comment\":\"").Append(comment).Append("\",\"expr\":[").Append(expr).Append("]}");
        }
        sb.Append("}]}");
        return sb.ToString();
    }

    private L3CommandResult RunIp(IReadOnlyList<string> a)
    {
        int family = 0; int index = 0;
        if (a.Count > 0 && (a[0] == "-4" || a[0] == "-6")) { family = a[0] == "-4" ? 4 : 6; index = 1; }
        List<string> rest = a.Skip(index).ToList();
        if (rest.Count == 4 && rest[0] == "link" && rest[1] == "show" && rest[2] == "dev")
        {
            string name = rest[3];
            if (name == "eth0")
            {
                if (!EgressExists) return new L3CommandResult(1, "", "Device \"eth0\" does not exist.");
                string flags = EgressUp ? "<BROADCAST,MULTICAST,UP,LOWER_UP>" : "<BROADCAST,NO-CARRIER>";
                return Ok($"2: eth0: {flags} mtu {EgressMtu} state {(EgressUp ? "UP" : "DOWN")}");
            }
            if (name == "tsl3s0") return TunExists ? Ok($"3: tsl3s0: <POINTOPOINT,NOARP,UP> mtu {TunMtu} state UNKNOWN") : new L3CommandResult(1, "", "Device \"tsl3s0\" does not exist.");
            throw new InvalidOperationException("unknown link " + name);
        }
        if (rest.Count >= 7 && rest[0] == "link" && rest[1] == "set" && rest[2] == "dev" && rest[4] == "mtu" && rest[6] == "up")
        {
            TunExists = true; TunMtu = int.Parse(rest[5], CultureInfo.InvariantCulture); return Ok("");
        }
        if (rest.Count >= 2 && rest[0] == "addr" && rest[1] == "show")
        {
            string? onlyDev = rest.Count == 4 && rest[2] == "dev" ? rest[3] : null;
            var output = new List<string>();
            if (onlyDev is null || onlyDev == "lo") output.Add(family == 6 ? "inet6 ::1/128 scope host lo" : "inet 127.0.0.1/8 scope host lo");
            if (onlyDev is "eth0" && !EgressExists) return new L3CommandResult(1, "", "Device \"eth0\" does not exist.");
            if (onlyDev is "tsl3s0" && !TunExists) return new L3CommandResult(1, "", "Device \"tsl3s0\" does not exist.");
            foreach ((string iface, string cidr) in Addresses[family])
            {
                if (onlyDev is not null && iface != onlyDev) continue;
                if (iface == "eth0" && (!EgressExists || (family == 4 && !HasEgressV4) || (family == 6 && !HasEgressV6))) continue;
                if (iface == "tsl3s0" && !TunExists) continue;
                output.Add($"    inet{(family == 6 ? "6" : string.Empty)} {cidr} scope global {iface}");
            }
            return Ok(string.Join('\n', output));
        }
        if (rest.Count >= 5 && rest[0] == "addr" && rest[1] == "add")
        {
            if (!TunExists) return new L3CommandResult(1, "", "Device \"tsl3s0\" does not exist.");
            if (rest.Count >= 5 && rest[3] == "dev" && rest[4] == "tsl3s0") Addresses[family].Add(("tsl3s0", rest[2]));
            return Ok("");
        }
        if (family != 0 && rest.Count >= 2 && rest[0] == "rule" && rest[1] == "show")
        {
            return Ok(string.Join('\n', Rules[family].Select(r => $"{r.Priority}:\tfrom all to {r.Pool} lookup {r.Table}")));
        }
        if (family != 0 && rest.Count >= 2 && rest[0] == "rule" && rest[1] == "add")
        {
            int priority = int.Parse(rest[rest.IndexOf("priority") + 1], CultureInfo.InvariantCulture);
            string pool = rest[rest.IndexOf("to") + 1];
            int table = int.Parse(rest[rest.IndexOf("lookup") + 1], CultureInfo.InvariantCulture);
            Rules[family].Add((priority, pool, table));
            return Ok("");
        }
        if (family != 0 && rest.Count >= 2 && rest[0] == "rule" && rest[1] == "del")
        {
            int priority = int.Parse(rest[rest.IndexOf("priority") + 1], CultureInfo.InvariantCulture);
            int table = int.Parse(rest[rest.IndexOf("lookup") + 1], CultureInfo.InvariantCulture);
            string pool = rest[rest.IndexOf("to") + 1];
            int removed = Rules[family].RemoveAll(r => r.Priority == priority && r.Table == table && r.Pool == pool);
            return removed > 0 ? Ok("") : new L3CommandResult(1, "", "RTNETLINK answers: No such file or directory");
        }
        if (family != 0 && rest.Count >= 3 && rest[0] == "route" && rest[1] == "show" && rest[2] == "default")
        {
            bool has = family == 4 ? DefaultRouteV4 : DefaultRouteV6;
            if (!has) return Ok("");
            return Ok(family == 4 ? "default via 10.0.0.1 dev eth0" : "default via 2001:4860::1 dev eth0");
        }
        if (family != 0 && rest.Count >= 4 && rest[0] == "route" && rest[1] == "show" && rest[2] == "table")
        {
            int table = int.Parse(rest[3], CultureInfo.InvariantCulture);
            string[] matching = Routes[family].Where(r => r.EndsWith(" table " + table, StringComparison.Ordinal)).ToArray();
            if (matching.Length > 0) return Ok(string.Join('\n', matching));
            if (!AllocatedRouteTables[family].Contains(table))
                return new L3CommandResult(2, "", (family == 4 ? "Error: ipv4: FIB table does not exist.\n" : "Error: ipv6: FIB table does not exist.\n") + "Dump terminated");
            return Ok("");
        }
        if (family != 0 && rest.Count >= 2 && rest[0] == "route" && rest[1] == "add")
        {
            Routes[family].Add(rest[2] + " dev " + rest[4] + " table " + rest[6]);
            AllocatedRouteTables[family].Add(int.Parse(rest[6], CultureInfo.InvariantCulture));
            return Ok("");
        }
        if (family != 0 && rest.Count >= 2 && rest[0] == "route" && rest[1] == "del")
        {
            string pool = rest[2]; string dev = rest[4]; int table = int.Parse(rest[6], CultureInfo.InvariantCulture);
            int removed = Routes[family].RemoveAll(r => r.StartsWith(pool + " ", StringComparison.Ordinal) && r.Contains(" dev " + dev + " ", StringComparison.Ordinal) && r.EndsWith(" table " + table, StringComparison.Ordinal));
            if (removed > 0) { AllocatedRouteTables[family].Add(table); return Ok(""); }
            return new L3CommandResult(1, "", "RTNETLINK answers: No such file or directory");
        }
        if (family != 0 && rest.Count >= 2 && rest[0] == "route" && rest[1] == "flush")
        {
            int table = int.Parse(rest[3], CultureInfo.InvariantCulture);
            Routes[family].RemoveAll(r => r.EndsWith(" table " + table, StringComparison.Ordinal));
            AllocatedRouteTables[family].Add(table);
            return Ok("");
        }
        throw new InvalidOperationException("Unexpected ip args: " + string.Join(' ', a));
    }

    private static L3CommandResult Ok(string stdout) => new(0, stdout, "");
}

internal static class HostTestOptions
{
    public static L3LinuxGatewayOptions Create(string directory, byte families = L3AddressFamilies.All, L3PolicyTable? policy = null)
    {
        return new L3LinuxGatewayOptions
        {
            StateDirectory = directory,
            EgressInterface = "eth0",
            LeaseOptions = L3LeaseOptions.CreateDefault(families),
            Policy = policy ?? L3PolicyTable.Create([]),
        };
    }

    public static FakeSysctl CreateSysctl(byte families = L3AddressFamilies.All)
    {
        var sysctl = new FakeSysctl();
        sysctl.Values["net.ipv4.ip_forward"] = "0";
        sysctl.Values["net.ipv6.conf.all.forwarding"] = "0";
        sysctl.Values["net.ipv4.conf.tsl3s0.rp_filter"] = "1";
        sysctl.Values["net.ipv6.conf.tsl3s0.accept_ra"] = "1";
        sysctl.Values["net.ipv6.conf.tsl3s0.autoconf"] = "1";
        sysctl.Values["net.ipv4.conf.tsl3s0.disable_ipv6"] = "0";
        return sysctl;
    }

    public static L3LeaseSnapshot Lease(ulong id = 1, IPAddress? v4 = null, IPAddress? v6 = null, byte families = L3AddressFamilies.All) => new()
    {
        LeaseId = id, State = L3LeaseState.Active, FamilyMask = families, Mtu = 1500, TtlSeconds = 60,
        Ipv4Address = v4 ?? IPAddress.Parse("100.64.10.2"), Ipv6Address = v6 ?? IPAddress.Parse("fd00:10::2"),
        CreatedAt = TimeSpan.Zero, ExpiresAt = TimeSpan.FromSeconds(120),
    };
}
