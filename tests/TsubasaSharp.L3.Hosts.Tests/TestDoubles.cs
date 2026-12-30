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
    public int ReadResult;
    public byte[] Written = [];
    public Action? OnDispose;
    public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.FromResult(ReadResult);
    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) { Written = packet.ToArray(); return ValueTask.CompletedTask; }
    public ValueTask DisposeAsync() { Disposed = true; DisposeCount++; OnDispose?.Invoke(); return ValueTask.CompletedTask; }
}

internal sealed class FakeSysctl : IL3Sysctl
{
    public Dictionary<string, string> Values = new(StringComparer.Ordinal);
    public List<string> Writes = [];
    public HashSet<string> FailWrites = new(StringComparer.Ordinal);

    public ValueTask<string> ReadAsync(string key, CancellationToken cancellationToken = default)
    {
        if (!Values.TryGetValue(key, out string? value)) throw new FileNotFoundException("missing sysctl " + key);
        return ValueTask.FromResult(value);
    }

    public ValueTask WriteAsync(string key, string value, CancellationToken cancellationToken = default)
    {
        if (FailWrites.Contains(key)) throw new IOException("injected sysctl write failure " + key);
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
    public bool TunExists;
    public int TunMtu;
    public HashSet<string> Tables = new(StringComparer.Ordinal) { "other" };
    public Dictionary<int, List<(int Priority, string Pool, int Table)>> Rules = new() { [4] = [], [6] = [] };
    public Dictionary<int, List<string>> Routes = new() { [4] = [], [6] = [] };
    public Func<string, IReadOnlyList<string>, bool>? FailWhen;
    public string FailMessage = "injected failure";
    public List<string> Invocations = [];
    public string? LastNftScript;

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
        if (a.Count == 4 && a[0] == "delete" && a[1] == "table" && a[2] == "inet")
        {
            return Tables.Remove(a[3]) ? Ok("") : new L3CommandResult(1, "", "Error: No such file or directory");
        }
        if (a.Count == 2 && a[0] == "-f")
        {
            string script = File.ReadAllText(a[1]);
            LastNftScript = script;
            string first = script.Split('\n')[0];
            const string prefix = "table inet ";
            if (!first.StartsWith(prefix, StringComparison.Ordinal) || !first.EndsWith(" {", StringComparison.Ordinal)) throw new InvalidOperationException("bad nft script heading");
            string name = first[prefix.Length..^2];
            if (!Tables.Add(name)) return new L3CommandResult(1, "", "Error: File exists");
            return Ok("");
        }
        throw new InvalidOperationException("Unexpected nft args: " + string.Join(' ', a));
    }

    private L3CommandResult RunIp(IReadOnlyList<string> a)
    {
        int family = 0; int index = 0;
        if (a.Count > 0 && (a[0] == "-4" || a[0] == "-6")) { family = a[0] == "-4" ? 4 : 6; index = 1; }
        List<string> rest = a.Skip(index).ToList();
        if (rest.Count == 4 && rest[0] == "link" && rest[1] == "show" && rest[2] == "dev")
        {
            string name = rest[3];
            if (name == "eth0") return EgressExists ? Ok("2: eth0: <BROADCAST,UP> mtu 1500 state UP") : new L3CommandResult(1, "", "Device \"eth0\" does not exist.");
            if (name == "tsl3s0") return TunExists ? Ok($"3: tsl3s0: <POINTOPOINT,NOARP,UP> mtu {TunMtu} state UNKNOWN") : new L3CommandResult(1, "", "Device \"tsl3s0\" does not exist.");
            throw new InvalidOperationException("unknown link " + name);
        }
        if (rest.Count >= 7 && rest[0] == "link" && rest[1] == "set" && rest[2] == "dev" && rest[4] == "mtu" && rest[6] == "up")
        {
            TunExists = true; TunMtu = int.Parse(rest[5], System.Globalization.CultureInfo.InvariantCulture); return Ok("");
        }
        if (rest.Count == 5 && rest[0] == "addr" && rest[1] == "add") return Ok("");
        if (family != 0 && rest.Count >= 2 && rest[0] == "rule" && rest[1] == "show")
        {
            return Ok(string.Join('\n', Rules[family].Select(r => $"{r.Priority}:\tfrom all to {r.Pool} lookup {r.Table}")));
        }
        if (family != 0 && rest.Count >= 2 && rest[0] == "rule" && rest[1] == "add")
        {
            int priority = int.Parse(rest[rest.IndexOf("priority") + 1], System.Globalization.CultureInfo.InvariantCulture);
            string pool = rest[rest.IndexOf("to") + 1];
            int table = int.Parse(rest[rest.IndexOf("lookup") + 1], System.Globalization.CultureInfo.InvariantCulture);
            Rules[family].Add((priority, pool, table));
            return Ok("");
        }
        if (family != 0 && rest.Count >= 2 && rest[0] == "rule" && rest[1] == "del")
        {
            int priority = int.Parse(rest[rest.IndexOf("priority") + 1], System.Globalization.CultureInfo.InvariantCulture);
            int table = int.Parse(rest[rest.IndexOf("lookup") + 1], System.Globalization.CultureInfo.InvariantCulture);
            int removed = Rules[family].RemoveAll(r => r.Priority == priority && r.Table == table);
            return removed > 0 ? Ok("") : new L3CommandResult(1, "", "RTNETLINK answers: No such file or directory");
        }
        if (family != 0 && rest.Count >= 3 && rest[0] == "route" && rest[1] == "show" && rest[2] == "table")
        {
            int table = int.Parse(rest[3], System.Globalization.CultureInfo.InvariantCulture);
            return Ok(string.Join('\n', Routes[family].Where(r => r.EndsWith(" table " + table, StringComparison.Ordinal))));
        }
        if (family != 0 && rest.Count >= 2 && rest[0] == "route" && rest[1] == "add")
        {
            Routes[family].Add(rest[2] + " dev " + rest[4] + " table " + rest[6]);
            return Ok("");
        }
        if (family != 0 && rest.Count >= 2 && rest[0] == "route" && rest[1] == "flush")
        {
            int table = int.Parse(rest[3], System.Globalization.CultureInfo.InvariantCulture);
            Routes[family].RemoveAll(r => r.EndsWith(" table " + table, StringComparison.Ordinal));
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

    public static L3LeaseSnapshot Lease(ulong id = 1, IPAddress? v4 = null, IPAddress? v6 = null) => new()
    {
        LeaseId = id, State = L3LeaseState.Active, FamilyMask = L3AddressFamilies.All, Mtu = 1500, TtlSeconds = 60,
        Ipv4Address = v4 ?? IPAddress.Parse("100.64.10.2"), Ipv6Address = v6 ?? IPAddress.Parse("fd00:10::2"),
        CreatedAt = TimeSpan.Zero, ExpiresAt = TimeSpan.FromSeconds(60),
    };
}