using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.L3.Hosts.Tests;

internal sealed class FakeMacStateCleaner : IL3MacOsStateCleaner
{
    public List<string> Pools = [];
    public List<string> Addresses = [];
    public bool PoolResult = true;
    public bool AddressResult = true;

    public ValueTask<bool> ClearPoolAsync(L3IpPrefix prefix, CancellationToken cancellationToken = default)
    {
        Pools.Add(prefix.ToString());
        return ValueTask.FromResult(PoolResult);
    }

    public ValueTask<bool> ClearAddressAsync(IPAddress address, CancellationToken cancellationToken = default)
    {
        Addresses.Add(address.ToString());
        return ValueTask.FromResult(AddressResult);
    }
}

internal sealed class FakeMacKernel : IL3CommandRunner
{
    internal sealed class Link
    {
        public string Name = string.Empty;
        public int Mtu = 1500;
        public bool Up = true;
        public bool Running = true;
        public bool Loopback;
        public List<(IPAddress Address, int Prefix)> Addresses = [];
    }

    internal sealed record Route(L3IpPrefix Prefix, string Interface)
    {
        public string Destination => Prefix.Network.ToString();
        public string Mask => L3MacOsSystemProbe.FormatMask(Prefix);
    }

    public readonly string PfConfPath;
    public string FilterAnchor;
    public string NatAnchor;
    public string ScrubAnchor;
    public readonly Dictionary<string, Link> Links = new(StringComparer.Ordinal);
    public readonly Dictionary<string, Route> Routes = new(StringComparer.Ordinal);
    public readonly Dictionary<string, string> FilterAnchors = new(StringComparer.Ordinal);
    public readonly Dictionary<string, string> NatAnchors = new(StringComparer.Ordinal);
    public readonly List<string> Invocations = [];
    public readonly HashSet<string> PfTokens = new(StringComparer.Ordinal);

    public bool HasDefaultV4 = true;
    public string DefaultV4Gateway = "192.168.64.1";
    public string DefaultV4Interface = "en0";
    public bool HasDefaultV6 = true;
    public bool MissingRouteGetReportedWithZeroExit;
    public string DefaultV6Gateway = "fe80::1";
    public string DefaultV6Interface = "en0";
    public int PfRefCount;
    public int NextToken = 1000;
    public bool MainFilterHook;
    public bool MainNatHook;
    public bool MainScrubHook;
    public string StateOutput = string.Empty;
    public bool FailMainProbe;
    public bool FailFilterProbe;
    public bool FailNatProbe;
    public bool FailScrubProbe;
    public bool FailPfEnable;
    public bool FailPfConfReloadOnce;
    public bool FailAnchorLoad;
    public Action? AfterRouteAdd;
    public Action<Link, IPAddress, int>? AfterIfconfigAddress;
    public bool StripIfBoundOnReadback;
    public bool CorruptScrubReadback;
    public bool FailNetstat;
    public bool FailNetstatAfterRouteDelete;
    private bool _routeDeleted;

    public FakeMacKernel(string pfConfPath, string filterAnchor, string natAnchor)
    {
        PfConfPath = pfConfPath;
        FilterAnchor = filterAnchor;
        NatAnchor = natAnchor;
        ScrubAnchor = filterAnchor + "_scrub";
        var lo = new Link { Name = "lo0", Mtu = 16384, Loopback = true };
        lo.Addresses.Add((IPAddress.Loopback, 8));
        lo.Addresses.Add((IPAddress.IPv6Loopback, 128));
        Links["lo0"] = lo;
        var en0 = new Link { Name = "en0", Mtu = 1500 };
        en0.Addresses.Add((IPAddress.Parse("192.168.64.2"), 24));
        en0.Addresses.Add((IPAddress.Parse("2001:4860:4860::2"), 64));
        Links["en0"] = en0;
    }

    public void AddInterface(string name, bool up = true, bool loopback = false, int mtu = 1500)
    {
        Links[name] = new Link { Name = name, Up = up, Running = up, Loopback = loopback, Mtu = mtu };
    }

    public void AddRoute(string poolText, string iface)
    {
        Routes[poolText] = new Route(ParsePrefix(poolText), iface);
    }

    public void SetExternalPfReference(string token)
    {
        PfTokens.Add(token);
        PfRefCount++;
    }

    public ValueTask<L3CommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default)
    {
        Invocations.Add(executable + " " + string.Join(' ', arguments));
        if (executable.EndsWith("/ifconfig", StringComparison.Ordinal)) return ValueTask.FromResult(RunIfconfig(arguments));
        if (executable.EndsWith("/route", StringComparison.Ordinal)) return ValueTask.FromResult(RunRoute(arguments));
        if (executable.EndsWith("/netstat", StringComparison.Ordinal)) return ValueTask.FromResult(RunNetstat(arguments));
        if (executable.EndsWith("/pfctl", StringComparison.Ordinal)) return ValueTask.FromResult(RunPfctl(arguments));
        throw new InvalidOperationException("Unexpected executable " + executable);
    }

    private L3CommandResult RunIfconfig(IReadOnlyList<string> args)
    {
        if (args.Count == 1 && args[0] == "-l") return Ok(string.Join(' ', Links.Keys));
        if (args.Count == 0) return Ok(string.Join('\n', Links.Values.Select(RenderLink)));
        string name = args[0];
        if (args.Count == 1)
            return Links.TryGetValue(name, out Link? link) ? Ok(RenderLink(link)) : new L3CommandResult(1, "", $"ifconfig: interface {name} does not exist");
        if (!Links.TryGetValue(name, out Link? current))
        {
            if (!name.StartsWith("utun", StringComparison.Ordinal))
                return new L3CommandResult(1, "", $"ifconfig: interface {name} does not exist");
            current = new Link { Name = name, Up = false, Running = false };
            Links[name] = current;
        }
        for (int i = 1; i < args.Count; i++)
        {
            string token = args[i];
            if (token == "mtu" && i + 1 < args.Count)
            {
                current.Mtu = int.Parse(args[i + 1], NumberStyles.None, CultureInfo.InvariantCulture);
                i++;
            }
            else if (token == "up")
            {
                current.Up = true;
                current.Running = true;
            }
            else if (token is "inet" or "inet6")
            {
                bool v6 = token == "inet6";
                if (i + 1 >= args.Count) return new L3CommandResult(1, "", "ifconfig: missing address");
                string cidr = args[++i];
                int slash = cidr.IndexOf('/');
                string text = slash >= 0 ? cidr[..slash] : cidr;
                int prefix = slash >= 0 ? int.Parse(cidr[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture) : (v6 ? 128 : 32);
                if (!IPAddress.TryParse(text, out IPAddress? address)) return new L3CommandResult(1, "", "ifconfig: bad address");
                if (!current.Addresses.Contains((address, prefix))) current.Addresses.Add((address, prefix));
                AfterIfconfigAddress?.Invoke(current, address, prefix);
                if (i + 1 < args.Count && args[i + 1] is not ("up" or "mtu" or "inet" or "inet6") && IPAddress.TryParse(args[i + 1], out _)) i++;
            }
        }
        return Ok("");
    }

    private static string RenderLink(Link link)
    {
        var flags = new List<string>();
        if (link.Up) flags.Add("UP");
        if (link.Running) flags.Add("RUNNING");
        if (link.Loopback) flags.Add("LOOPBACK");
        var sb = new StringBuilder();
        sb.Append(link.Name).Append(": flags=8863<").Append(string.Join(',', flags)).Append("> mtu ").Append(link.Mtu).Append('\n');
        foreach ((IPAddress address, int prefix) in link.Addresses)
        {
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                uint mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
                sb.Append("\tinet ").Append(address).Append(" netmask 0x").Append(mask.ToString("x8", CultureInfo.InvariantCulture)).Append('\n');
            }
            else
            {
                sb.Append("\tinet6 ").Append(address).Append(" prefixlen ").Append(prefix).Append('\n');
            }
        }
        return sb.ToString().TrimEnd('\n');
    }

    private L3CommandResult RunRoute(IReadOnlyList<string> args)
    {
        if (args.Count < 3 || args[0] != "-n") return new L3CommandResult(1, "", "fake route: bad args");
        string action = args[1];
        if (action == "get")
        {
            bool v6 = args[2] == "-inet6";
            string destination = v6 ? args[3] : args[2];
            if (destination == "default") return RenderDefault(v6);
            if (!IPAddress.TryParse(destination, out IPAddress? address)) return new L3CommandResult(1, "", "route: bad address");
            Route? route = Routes.Values
                .Where(r => r.Prefix.Network.AddressFamily == address.AddressFamily && r.Prefix.Contains(address))
                .OrderByDescending(r => r.Prefix.PrefixLength)
                .FirstOrDefault();
            if (route is not null) return Ok(RenderRouteGet(route.Destination, route.Mask, route.Interface, null));
            return RenderDefault(v6);
        }
        if (action is "add" or "delete")
        {
            bool v6 = args[2] == "-inet6";
            string poolText = args[3];
            if (args[4] != "-interface" || args.Count < 6) return new L3CommandResult(1, "", "fake route: missing interface");
            string tun = args[5];
            if (action == "add")
            {
                if (!Links.ContainsKey(tun)) return new L3CommandResult(1, "", $"route: bad interface {tun}");
                if (Routes.ContainsKey(poolText)) return new L3CommandResult(1, "", "route: File exists");
                Routes[poolText] = new Route(ParsePrefix(poolText), tun);
                AfterRouteAdd?.Invoke();
                _ = v6;
                return Ok("");
            }
            if (!Routes.TryGetValue(poolText, out Route? existing)) return new L3CommandResult(1, "", "route: not in table");
            if (existing.Interface != tun) return new L3CommandResult(1, "", "route: gateway/interface mismatch");
            Routes.Remove(poolText);
            _routeDeleted = true;
            return Ok("");
        }
        return new L3CommandResult(1, "", "fake route: unknown action");
    }

    private L3CommandResult RunNetstat(IReadOnlyList<string> args)
    {
        if (args.Count != 3 || args[0] != "-rn" || args[1] != "-f" || args[2] is not ("inet" or "inet6"))
            return new L3CommandResult(1, "", "fake netstat: unexpected args " + string.Join(' ', args));
        bool v6 = args[2] == "inet6";
        if (FailNetstat || (FailNetstatAfterRouteDelete && _routeDeleted))
            return new L3CommandResult(1, "", "netstat: injected routing table read failure");
        var sb = new StringBuilder();
        sb.Append("Routing tables\n\n").Append(v6 ? "Internet6:" : "Internet:").Append('\n');
        sb.Append("Destination        Gateway            Flags               Netif Expire\n");
        if (v6 ? HasDefaultV6 : HasDefaultV4)
            sb.Append("default ").Append(v6 ? DefaultV6Gateway : DefaultV4Gateway).Append(" UGScg ")
                .Append(v6 ? DefaultV6Interface : DefaultV4Interface).Append('\n');
        int bits = v6 ? 128 : 32;
        foreach (Route route in Routes.Values.Where(r => (r.Prefix.Network.AddressFamily == AddressFamily.InterNetworkV6) == v6))
        {
            sb.Append(RenderNetstatDestination(route.Prefix)).Append(' ').Append(route.Interface).Append(' ')
                .Append(route.Prefix.PrefixLength == bits ? "UH" : "USc").Append(' ').Append(route.Interface).Append('\n');
        }
        return Ok(sb.ToString());
    }

    private static string RenderNetstatDestination(L3IpPrefix prefix)
    {
        if (prefix.PrefixLength == 0) return "default";
        if (prefix.Network.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] octets = prefix.Network.GetAddressBytes();
            if (prefix.PrefixLength == 32) return new IPAddress(octets).ToString();
            if (prefix.PrefixLength % 8 == 0)
                return string.Join('.', octets.Take(prefix.PrefixLength / 8)) + "/" + prefix.PrefixLength.ToString(CultureInfo.InvariantCulture);
        }
        return prefix.Network + "/" + prefix.PrefixLength.ToString(CultureInfo.InvariantCulture);
    }

    private L3CommandResult RenderDefault(bool v6)
    {
        if (v6)
        {
            if (!HasDefaultV6) return MissingRouteGet();
            return Ok(RenderRouteGet("default", "default", DefaultV6Interface, DefaultV6Gateway));
        }
        if (!HasDefaultV4) return MissingRouteGet();
        return Ok(RenderRouteGet("default", "default", DefaultV4Interface, DefaultV4Gateway));
    }

    private L3CommandResult MissingRouteGet() =>
        new(MissingRouteGetReportedWithZeroExit ? 0 : 1, "", "route: writing to routing socket: not in table");

    private static string RenderRouteGet(string destination, string mask, string iface, string? gateway)
    {
        var sb = new StringBuilder();
        sb.Append("   route to: ").Append(destination).Append('\n');
        sb.Append("destination: ").Append(destination).Append('\n');
        sb.Append("       mask: ").Append(mask).Append('\n');
        if (gateway is not null) sb.Append("    gateway: ").Append(gateway).Append('\n');
        sb.Append("  interface: ").Append(iface).Append('\n');
        sb.Append("      flags: <UP,DONE,STATIC,PRCLONING>\n");
        return sb.ToString();
    }

    private L3CommandResult RunPfctl(IReadOnlyList<string> a)
    {
        if (a.Count == 1 && a[0] == "-si")
            return Ok(PfRefCount > 0 ? "Status: Enabled for 0 days 00:00:00           Debug: Urgent\n" : "Status: Disabled                              Debug: Urgent\n");
        if (a.Count == 1 && a[0] == "-sr")
        {
            var sb = new StringBuilder();
            if (MainScrubHook) sb.Append("scrub-anchor \"").Append(ScrubAnchor).Append("\" all fragment reassemble\n");
            sb.Append("scrub-anchor \"com.apple/*\" all fragment reassemble\n");
            if (MainFilterHook) sb.Append("anchor \"").Append(FilterAnchor).Append("\" all\n");
            sb.Append("anchor \"com.apple/*\" all\n");
            return Ok(sb.ToString());
        }
        if (a.Count == 1 && a[0] == "-sn")
        {
            var sb = new StringBuilder();
            if (MainNatHook) sb.Append("nat-anchor \"").Append(NatAnchor).Append("\" all\n");
            sb.Append("nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n");
            return Ok(sb.ToString());
        }
        if (a.Count == 1 && a[0] == "-ss") return Ok(StateOutput);
        if (a.Count == 1 && a[0] == "-E")
        {
            if (FailPfEnable) return new L3CommandResult(1, "", "pfctl: injected enable failure");
            PfRefCount++;
            string token = (NextToken++).ToString(CultureInfo.InvariantCulture);
            PfTokens.Add(token);
            return Ok("pf enabled\nToken : " + token + "\n");
        }
        if (a.Count == 2 && a[0] == "-X")
        {
            if (!PfTokens.Remove(a[1])) return new L3CommandResult(1, "", "pfctl: invalid token");
            PfRefCount = Math.Max(0, PfRefCount - 1);
            return Ok(PfRefCount > 0 ? "pf enabled\n" : "pf disabled\n");
        }
        if (a.Count == 3 && a[0] == "-n" && a[1] == "-f")
        {
            if (FailMainProbe) return new L3CommandResult(1, "", "pfctl: injected main syntax failure");
            return Ok("");
        }
        if (a.Count == 2 && a[0] == "-f")
        {
            if (FailPfConfReloadOnce)
            {
                FailPfConfReloadOnce = false;
                return new L3CommandResult(1, "", "pfctl: injected reload failure");
            }
            string text = File.Exists(a[1]) ? File.ReadAllText(a[1]) : string.Empty;
            MainFilterHook = HasHook(text, "anchor", FilterAnchor);
            MainNatHook = HasHook(text, "nat-anchor", NatAnchor);
            MainScrubHook = HasHook(text, "scrub-anchor", ScrubAnchor);
            return Ok("");
        }
        if (a.Count >= 3 && a[0] == "-a")
        {
            string anchor = a[1];
            bool nat = anchor.EndsWith("_nat", StringComparison.Ordinal);
            bool scrub = anchor.EndsWith("_scrub", StringComparison.Ordinal);
            if (a.Count >= 3 && a[2] == "-sr")
            {
                string stored = nat ? string.Empty : FilterAnchors.GetValueOrDefault(anchor, string.Empty);
                if (!nat && StripIfBoundOnReadback) stored = stored.Replace(" (if-bound)", string.Empty, StringComparison.Ordinal);
                if (scrub && CorruptScrubReadback) stored = stored.Replace("max-mss 1460", "max-mss 1000", StringComparison.Ordinal);
                return Ok(stored);
            }
            if (a.Count >= 3 && a[2] == "-sn") return Ok(nat ? NatAnchors.GetValueOrDefault(anchor, string.Empty) : string.Empty);
            if (a.Count == 4 && a[2] == "-F" && a[3] == "all")
            {
                if (nat) NatAnchors.Remove(anchor); else FilterAnchors.Remove(anchor);
                return Ok("");
            }
            if (a.Count == 5 && a[2] == "-n" && a[3] == "-f")
            {
                if (nat ? FailNatProbe : (scrub ? FailScrubProbe : FailFilterProbe)) return new L3CommandResult(1, "", "pfctl: injected anchor syntax failure");
                return Ok("");
            }
            if (a.Count == 4 && a[2] == "-f")
            {
                if (FailAnchorLoad) return new L3CommandResult(1, "", "pfctl: injected anchor load failure");
                string content = File.ReadAllText(a[3]);
                if (scrub) content = CanonicalizeScrubReadback(content);
                if (nat) NatAnchors[anchor] = content; else FilterAnchors[anchor] = content;
                return Ok("");
            }
        }
        return new L3CommandResult(1, "", "fake pfctl: unexpected args " + string.Join(' ', a));
    }

    private static string CanonicalizeScrubReadback(string text)
    {
        // Mirror macOS pfctl readback: "from any to any" is printed as "all" and the default fragment reassemble
        // normalization option is printed explicitly.
        var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < lines.Length; i++)
        {
            if (lines[i].Contains(" from any to any max-mss ", StringComparison.Ordinal))
                lines[i] = lines[i].Replace(" from any to any max-mss ", " all max-mss ", StringComparison.Ordinal) + " fragment reassemble";
        }
        return lines.Length == 0 ? string.Empty : string.Join('\n', lines) + "\n";
    }

    private static bool HasHook(string text, string keyword, string anchor)
    {
        foreach (string raw in text.Split('\n'))
        {
            string line = raw.Trim();
            string prefix = keyword + " \"";
            if (!line.StartsWith(prefix, StringComparison.Ordinal)) continue;
            int end = line.IndexOf('"', prefix.Length);
            if (end > prefix.Length && line[prefix.Length..end] == anchor) return true;
        }
        return false;
    }

    private static L3IpPrefix ParsePrefix(string text)
    {
        int slash = text.IndexOf('/');
        return new L3IpPrefix(IPAddress.Parse(text.AsSpan(0, slash)), int.Parse(text.AsSpan(slash + 1), CultureInfo.InvariantCulture));
    }

    private static L3CommandResult Ok(string stdout) => new(0, stdout, "");
}

public sealed class MacOsGatewayBackendTests
{
    private sealed class Fixture
    {
        public required string Dir { get; init; }
        public required string PfConfPath { get; init; }
        public required string OriginalPfConf { get; init; }
        public required L3MacOsGatewayOptions Options { get; init; }
        public required FakeMacKernel Kernel { get; init; }
        public required FakeSysctl Sysctl { get; init; }
        public required FakePlatformTun Tun { get; init; }
        public required FakeMacStateCleaner Cleaner { get; init; }
        public required L3MacOsGatewayBackend Backend { get; init; }
    }

    private static Fixture CreateFixture(
        byte families = L3AddressFamilies.IPv4,
        string tunName = "utun7",
        string? openedTunName = null,
        L3PolicyTable? policy = null,
        Action<FakeMacKernel>? configure = null,
        string anchor = "tsl3gw",
        string? egressOverride = null)
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-mac-be-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string pfConfPath = Path.Combine(dir, "pf.conf");
        File.WriteAllText(pfConfPath, MacOsGatewayUnitTests.DefaultPfConf, new UTF8Encoding(false));
        var options = MacOsGatewayUnitTests.MacOptions(dir, families, policy, anchor) with { TunName = tunName, PfConfPath = pfConfPath };
        if (egressOverride is not null) options = options with { EgressInterface = egressOverride };
        var kernel = new FakeMacKernel(pfConfPath, anchor, anchor + "_nat");
        configure?.Invoke(kernel);
        var sysctl = new FakeSysctl();
        sysctl.Values["net.inet.ip.forwarding"] = "0";
        sysctl.Values["net.inet6.ip6.forwarding"] = "0";
        var tun = new FakePlatformTun { InterfaceName = openedTunName ?? (tunName == "auto" ? "utun9" : tunName) };
        var cleaner = new FakeMacStateCleaner();
        var backend = new L3MacOsGatewayBackend(options, kernel, sysctl, _ => tun, cleaner);
        return new Fixture
        {
            Dir = dir, PfConfPath = pfConfPath, OriginalPfConf = MacOsGatewayUnitTests.DefaultPfConf, Options = options,
            Kernel = kernel, Sysctl = sysctl, Tun = tun, Cleaner = cleaner, Backend = backend,
        };
    }

    private static void AssertNoMutations(Fixture f)
    {
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        Assert.Empty(f.Sysctl.Writes);
        Assert.False(f.Kernel.MainFilterHook);
        Assert.False(f.Kernel.MainNatHook);
        Assert.False(f.Kernel.MainScrubHook);
        Assert.Empty(f.Kernel.FilterAnchors);
        Assert.Empty(f.Kernel.NatAnchors);
        Assert.Empty(f.Kernel.Routes);
        Assert.Equal(0, f.Kernel.PfRefCount);
        Assert.False(File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)));
        Assert.False(f.Tun.Disposed);
    }

    [Fact]
    public async Task Start_ipv4_applies_kernel_state_and_rollback_restores_only_owned_state()
    {
        var f = CreateFixture();
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        Assert.Null(f.Backend.LastError);
        Assert.Equal("utun7", f.Backend.TunDevice.Name);
        Assert.Equal(1500, f.Backend.TunDevice.Mtu);
        Assert.Equal("1", f.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Equal("0", f.Sysctl.Values["net.inet6.ip6.forwarding"]);
        Assert.Contains("net.inet.ip.forwarding=1", f.Sysctl.Writes);
        Assert.DoesNotContain(f.Sysctl.Writes, w => w.StartsWith("net.inet6", StringComparison.Ordinal));
        string applied = File.ReadAllText(f.PfConfPath);
        Assert.Contains("scrub-anchor \"tsl3gw_scrub\"", applied);
        Assert.Contains("nat-anchor \"tsl3gw_nat\"", applied);
        Assert.Contains("anchor \"tsl3gw\"", applied);
        Assert.True(f.Kernel.MainFilterHook && f.Kernel.MainNatHook && f.Kernel.MainScrubHook);
        Assert.True(f.Kernel.FilterAnchors.ContainsKey("tsl3gw"));
        Assert.True(f.Kernel.FilterAnchors.ContainsKey("tsl3gw_scrub"));
        Assert.True(f.Kernel.NatAnchors.ContainsKey("tsl3gw_nat"));
        Assert.Contains("scrub in on utun7 inet proto tcp all max-mss 1460 fragment reassemble", f.Kernel.FilterAnchors["tsl3gw_scrub"]);
        Assert.Contains("scrub out on utun7 inet proto tcp all max-mss 1460 fragment reassemble", f.Kernel.FilterAnchors["tsl3gw_scrub"]);
        Assert.DoesNotContain("inet6", f.Kernel.FilterAnchors["tsl3gw_scrub"]);
        Assert.Contains("icmp-type 5", f.Kernel.FilterAnchors["tsl3gw"]);
        Assert.Contains("keep state (if-bound)", f.Kernel.FilterAnchors["tsl3gw"]);
        Assert.DoesNotContain("inet6", f.Kernel.FilterAnchors["tsl3gw"]);
        Assert.Contains("nat on en0 inet from 100.64.10.0/24 to any -> (en0)", f.Kernel.NatAnchors["tsl3gw_nat"]);
        Assert.DoesNotContain("inet6", f.Kernel.NatAnchors["tsl3gw_nat"]);
        Assert.Equal("utun7", f.Kernel.Routes["100.64.10.0/24"].Interface);
        Assert.DoesNotContain("fd00:10::/64", f.Kernel.Routes.Keys);
        Assert.Equal(1, f.Kernel.PfRefCount);
        Assert.Equal(["100.64.10.0/24"], f.Cleaner.Pools.TakeLast(1).ToArray());
        Assert.DoesNotContain(f.Kernel.Invocations, i => i.Contains("default", StringComparison.Ordinal) && i.Contains(" add ", StringComparison.Ordinal));
        Assert.DoesNotContain(f.Kernel.Invocations, i => i.Contains(" add ", StringComparison.Ordinal) && i.Contains("-net default", StringComparison.Ordinal));
        Assert.True(File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)));

        // The TUN adapter handed to the server is non-owning.
        await f.Backend.TunDevice.DisposeAsync();
        Assert.False(f.Tun.Disposed);
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);

        Assert.True(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.Null(f.Backend.LastError);
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        Assert.False(f.Kernel.MainFilterHook || f.Kernel.MainNatHook || f.Kernel.MainScrubHook);
        Assert.Empty(f.Kernel.FilterAnchors);
        Assert.Empty(f.Kernel.NatAnchors);
        Assert.Empty(f.Kernel.Routes);
        Assert.Equal("0", f.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Equal("0", f.Sysctl.Values["net.inet6.ip6.forwarding"]);
        Assert.True(f.Tun.Disposed);
        Assert.Equal(0, f.Kernel.PfRefCount);
        Assert.Empty(f.Kernel.PfTokens);
        Assert.False(File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)));
        Assert.Throws<InvalidOperationException>(() => f.Backend.TunDevice);
        Assert.True(await f.Backend.RollbackAsync());
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Start_auto_tun_uses_kernel_assigned_name_and_journals_it()
    {
        var f = CreateFixture(tunName: "auto");
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        Assert.Equal("utun9", f.Backend.TunDevice.Name);
        Assert.Equal("utun9", f.Kernel.Routes["100.64.10.0/24"].Interface);
        Assert.Single(f.Kernel.Routes);
        string journal = File.ReadAllText(Path.Combine(f.Dir, f.Options.JournalFileName));
        Assert.Contains("\"TunNameRequested\":\"auto\"", journal);
        Assert.Contains("\"TunNameActual\":\"utun9\"", journal);
        Assert.Contains(f.Kernel.Invocations, i => i.EndsWith("ifconfig utun9 mtu 1500 up", StringComparison.Ordinal));
        Assert.True(await f.Backend.RollbackAsync());
        Assert.Empty(f.Kernel.Routes);
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Clear_lease_cleanup_contract_quarantines_on_failure_and_skips_reserved()
    {
        var f = CreateFixture();
        await f.Backend.StartAsync();
        L3LeaseSnapshot active = HostTestOptions.Lease(families: L3AddressFamilies.IPv4);
        Assert.True(await f.Backend.ClearLeaseAsync(active));
        Assert.Equal(["100.64.10.2"], f.Cleaner.Addresses.TakeLast(1).ToArray());
        // A lease carrying an IPv6 claim is rejected by this IPv4-only configured backend and never reaches the cleaner.
        Assert.False(await f.Backend.ClearLeaseAsync(active with { FamilyMask = L3AddressFamilies.All }));

        int addressCalls = f.Cleaner.Addresses.Count;
        L3LeaseSnapshot reserved = HostTestOptions.Lease() with { State = L3LeaseState.Reserved };
        Assert.True(await f.Backend.ClearLeaseAsync(reserved));
        Assert.Equal(addressCalls, f.Cleaner.Addresses.Count);

        Assert.False(await f.Backend.ClearLeaseAsync(active with { State = L3LeaseState.Quarantined }));
        Assert.False(await f.Backend.ClearLeaseAsync(active with { Ipv4Address = IPAddress.Parse("192.168.1.2") }));
        Assert.False(await f.Backend.ClearLeaseAsync(active with { FamilyMask = L3AddressFamilies.IPv4, Ipv4Address = IPAddress.Any }));
        Assert.False(await f.Backend.ClearLeaseAsync(active with { FamilyMask = 0 }));
        int beforeV4Only = f.Cleaner.Addresses.Count;
        Assert.True(await f.Backend.ClearLeaseAsync(active with { FamilyMask = L3AddressFamilies.IPv4, Ipv6Address = IPAddress.IPv6Any }));
        Assert.Equal(["100.64.10.2"], f.Cleaner.Addresses.Skip(beforeV4Only).ToArray());

        f.Cleaner.AddressResult = false;
        Assert.False(await f.Backend.ClearLeaseAsync(active));
        f.Cleaner.AddressResult = true;
        Assert.True(await f.Backend.RollbackAsync());
        Assert.False(await f.Backend.ClearLeaseAsync(active));
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Apply_failure_at_enable_rolls_back_cleanly()
    {
        var f = CreateFixture(configure: k => k.FailPfEnable = true);
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => f.Backend.StartAsync().AsTask());
        Assert.Contains("pfctl -E", ex.Message);
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        Assert.False(f.Kernel.MainFilterHook || f.Kernel.MainNatHook);
        Assert.Empty(f.Kernel.FilterAnchors);
        Assert.Empty(f.Kernel.NatAnchors);
        Assert.Empty(f.Kernel.Routes);
        Assert.Empty(f.Kernel.PfTokens);
        Assert.Equal(0, f.Kernel.PfRefCount);
        Assert.Equal("0", f.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Equal("0", f.Sysctl.Values["net.inet6.ip6.forwarding"]);
        Assert.True(f.Tun.Disposed);
        Assert.False(File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)));
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Apply_failures_during_pf_conf_reload_or_anchor_load_roll_back_cleanly()
    {
        var reload = CreateFixture(configure: k => k.FailPfConfReloadOnce = true);
        L3GatewayException reloadEx = await Assert.ThrowsAsync<L3GatewayException>(() => reload.Backend.StartAsync().AsTask());
        Assert.Contains("injected reload failure", reloadEx.Message);
        Assert.Equal(L3GatewayBackendState.RolledBack, reload.Backend.State);
        Assert.Equal(reload.OriginalPfConf, File.ReadAllText(reload.PfConfPath));
        Assert.False(reload.Kernel.MainFilterHook || reload.Kernel.MainNatHook);
        Assert.Empty(reload.Kernel.FilterAnchors);
        Assert.Empty(reload.Kernel.NatAnchors);
        Assert.Empty(reload.Kernel.Routes);
        Assert.Equal(0, reload.Kernel.PfRefCount);
        Assert.True(reload.Tun.Disposed);
        await reload.Backend.DisposeAsync();

        var anchor = CreateFixture(configure: k => k.FailAnchorLoad = true);
        L3GatewayException anchorEx = await Assert.ThrowsAsync<L3GatewayException>(() => anchor.Backend.StartAsync().AsTask());
        Assert.Contains("Loading PF anchor", anchorEx.Message);
        Assert.Equal(L3GatewayBackendState.RolledBack, anchor.Backend.State);
        Assert.Equal(anchor.OriginalPfConf, File.ReadAllText(anchor.PfConfPath));
        Assert.Empty(anchor.Kernel.FilterAnchors);
        Assert.Empty(anchor.Kernel.NatAnchors);
        Assert.Empty(anchor.Kernel.Routes);
        Assert.Equal(0, anchor.Kernel.PfRefCount);
        Assert.True(anchor.Tun.Disposed);
        await anchor.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Apply_failure_during_sysctl_write_rolls_back_routes_pf_and_partial_sysctl_state()
    {
        var f = CreateFixture();
        f.Sysctl.FailWritesOnce.Add("net.inet.ip.forwarding");
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => f.Backend.StartAsync().AsTask());
        Assert.Contains("injected one-shot sysctl write failure", ex.Message);
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.Equal("0", f.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Equal("0", f.Sysctl.Values["net.inet6.ip6.forwarding"]);
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        Assert.Empty(f.Kernel.Routes);
        Assert.Empty(f.Kernel.FilterAnchors);
        Assert.Empty(f.Kernel.NatAnchors);
        Assert.Equal(0, f.Kernel.PfRefCount);
        Assert.True(f.Tun.Disposed);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Rollback_failure_keeps_journal_and_retry_is_idempotent()
    {
        var f = CreateFixture();
        await f.Backend.StartAsync();
        f.Sysctl.FailWrites.Add("net.inet.ip.forwarding");
        Assert.False(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.Faulted, f.Backend.State);
        Assert.Contains("net.inet.ip.forwarding", f.Backend.LastError);
        Assert.True(File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)));
        Assert.Empty(f.Kernel.Routes);
        Assert.Empty(f.Kernel.FilterAnchors);
        Assert.True(f.Tun.Disposed);
        Assert.Equal(0, f.Kernel.PfRefCount);
        string json = File.ReadAllText(Path.Combine(f.Dir, f.Options.JournalFileName));
        Assert.Contains("\"PfConfTouched\":false", json);
        Assert.Contains("\"PfEnableRequested\":false", json);

        f.Sysctl.FailWrites.Clear();
        Assert.True(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.Null(f.Backend.LastError);
        Assert.Equal("0", f.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Equal("0", f.Sysctl.Values["net.inet6.ip6.forwarding"]);
        Assert.False(File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)));
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Rollback_refuses_to_overwrite_externally_changed_pf_conf()
    {
        var f = CreateFixture();
        await f.Backend.StartAsync();
        string applied = File.ReadAllText(f.PfConfPath);
        File.WriteAllText(f.PfConfPath, "# foreign edit\n");
        Assert.False(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.Faulted, f.Backend.State);
        Assert.Contains("pf.conf changed outside this gateway", f.Backend.LastError);
        Assert.Equal("# foreign edit\n", File.ReadAllText(f.PfConfPath));
        Assert.True(File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)));

        File.WriteAllText(f.PfConfPath, applied);
        Assert.True(await f.Backend.RollbackAsync());
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Rollback_refuses_to_delete_a_foreign_route_at_the_pool_prefix()
    {
        var f = CreateFixture();
        await f.Backend.StartAsync();
        f.Kernel.Routes["100.64.10.0/24"] = new FakeMacKernel.Route(new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24), "en0");
        Assert.False(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.Faulted, f.Backend.State);
        Assert.Contains("refusing to delete a foreign route", f.Backend.LastError);
        Assert.Equal("en0", f.Kernel.Routes["100.64.10.0/24"].Interface);
        f.Kernel.Routes["100.64.10.0/24"] = new FakeMacKernel.Route(new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24), "utun7");
        Assert.True(await f.Backend.RollbackAsync());
        Assert.Empty(f.Kernel.Routes);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Unrelated_routes_outside_pool_are_ignored_and_preserved()
    {
        var f = CreateFixture();
        f.Kernel.AddRoute("100.64.11.0/24", "en0");
        f.Kernel.AddRoute("100.65.0.0/16", "en0");
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        Assert.Equal("utun7", f.Kernel.Routes["100.64.10.0/24"].Interface);
        Assert.Equal("en0", f.Kernel.Routes["100.64.11.0/24"].Interface);
        Assert.Equal("en0", f.Kernel.Routes["100.65.0.0/16"].Interface);
        Assert.True(await f.Backend.RollbackAsync());
        Assert.False(f.Kernel.Routes.ContainsKey("100.64.10.0/24"));
        Assert.Equal("en0", f.Kernel.Routes["100.64.11.0/24"].Interface);
        Assert.Equal("en0", f.Kernel.Routes["100.65.0.0/16"].Interface);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Apply_time_overlapping_route_fails_verification_rolls_back_and_keeps_foreign_route()
    {
        var f = CreateFixture();
        f.Kernel.AfterRouteAdd = () => f.Kernel.AddRoute("100.64.10.2/32", "en0");
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => f.Backend.StartAsync().AsTask());
        Assert.Contains("conflicting overlapping route 100.64.10.2/32 via 'en0'", ex.Message);
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.Equal("en0", f.Kernel.Routes["100.64.10.2/32"].Interface);
        Assert.False(f.Kernel.Routes.ContainsKey("100.64.10.0/24"));
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        Assert.Equal("0", f.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Empty(f.Kernel.FilterAnchors);
        Assert.Empty(f.Kernel.NatAnchors);
        Assert.Equal(0, f.Kernel.PfRefCount);
        Assert.True(f.Tun.Disposed);
        Assert.False(File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)));
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Owned_gateway_host_route_created_by_ifconfig_is_not_an_overlapping_conflict()
    {
        var f = CreateFixture();
        f.Kernel.AfterIfconfigAddress = (link, address, prefix) =>
        {
            if (prefix == 32 && address.Equals(IPAddress.Parse("100.64.10.1"))) f.Kernel.AddRoute("100.64.10.1/32", link.Name);
        };
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        Assert.Equal("utun7", f.Kernel.Routes["100.64.10.0/24"].Interface);
        Assert.Equal("utun7", f.Kernel.Routes["100.64.10.1/32"].Interface);
        Assert.True(await f.Backend.RollbackAsync());
        Assert.False(f.Kernel.Routes.ContainsKey("100.64.10.0/24"));
        // The fake kernel does not auto-remove interface addresses/routes when the utun closes (macOS does).
        f.Kernel.Routes.Remove("100.64.10.1/32");
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Owned_ipv6_gateway_host_route_created_by_ifconfig_via_lo0_is_not_an_overlapping_conflict()
    {
        var f = CreateFixture(families: L3AddressFamilies.All);
        f.Kernel.AfterIfconfigAddress = (link, address, prefix) =>
        {
            // Observed on macOS 26: assigning an IPv6 address to the owned utun makes netstat show the
            // local-address host route via lo0, not via the utun itself.
            if (prefix == 128 && address.Equals(IPAddress.Parse("fd00:10::1"))) f.Kernel.AddRoute("fd00:10::1/128", "lo0");
        };
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        Assert.Equal("utun7", f.Kernel.Routes["fd00:10::/64"].Interface);
        Assert.Equal("lo0", f.Kernel.Routes["fd00:10::1/128"].Interface);
        Assert.True(await f.Backend.RollbackAsync());
        Assert.False(f.Kernel.Routes.ContainsKey("fd00:10::/64"));
        // The fake kernel does not auto-remove interface addresses/routes when the utun closes (macOS does).
        f.Kernel.Routes.Remove("fd00:10::1/128");
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Pre_existing_foreign_route_for_gateway_address_still_fails_preflight()
    {
        var f = CreateFixture(families: L3AddressFamilies.All, configure: k => k.AddRoute("fd00:10::1/128", "lo0"));
        string before = Snapshot(f);
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => f.Backend.StartAsync().AsTask());
        Assert.Contains("overlaps IPv6 lease pool fd00:10::/64", ex.Message);
        Assert.Equal(L3GatewayBackendState.Stopped, f.Backend.State);
        Assert.Equal(before, Snapshot(f));
        Assert.Equal("lo0", f.Kernel.Routes["fd00:10::1/128"].Interface);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Apply_rejects_filter_anchor_readback_without_if_bound_and_rolls_back()
    {
        var f = CreateFixture(configure: k => k.StripIfBoundOnReadback = true);
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => f.Backend.StartAsync().AsTask());
        Assert.Contains("stateful rule without if-bound", ex.Message);
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        Assert.Empty(f.Kernel.FilterAnchors);
        Assert.Empty(f.Kernel.NatAnchors);
        Assert.Empty(f.Kernel.Routes);
        Assert.Equal(0, f.Kernel.PfRefCount);
        Assert.True(f.Tun.Disposed);
        Assert.False(File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)));
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Rollback_fails_closed_when_post_delete_routing_table_read_fails()
    {
        var f = CreateFixture();
        await f.Backend.StartAsync();
        f.Kernel.FailNetstatAfterRouteDelete = true;
        Assert.False(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.Faulted, f.Backend.State);
        Assert.Contains("Could not read the IPv4 routing table", f.Backend.LastError);
        Assert.True(File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)));
        Assert.False(f.Kernel.Routes.ContainsKey("100.64.10.0/24"));

        f.Kernel.FailNetstatAfterRouteDelete = false;
        Assert.True(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        Assert.False(File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)));
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Existing_pf_enable_reference_is_preserved()
    {
        var f = CreateFixture(configure: k => k.SetExternalPfReference("system-token"));
        await f.Backend.StartAsync();
        Assert.Equal(2, f.Kernel.PfRefCount);
        Assert.Contains("system-token", f.Kernel.PfTokens);
        Assert.True(await f.Backend.RollbackAsync());
        Assert.Equal(1, f.Kernel.PfRefCount);
        Assert.Equal(["system-token"], f.Kernel.PfTokens.ToArray());
        Assert.True(f.Kernel.MainFilterHook == false && f.Kernel.MainNatHook == false);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Wrong_explicit_tun_name_fails_closed_and_rolls_back()
    {
        var f = CreateFixture(tunName: "utun7", openedTunName: "utun8");
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => f.Backend.StartAsync().AsTask());
        Assert.Contains("Opened TUN reports name 'utun8', expected 'utun7'", ex.Message);
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        Assert.True(f.Tun.Disposed);
        Assert.Empty(f.Kernel.FilterAnchors);
        Assert.Empty(f.Kernel.NatAnchors);
        Assert.Empty(f.Kernel.Routes);
        Assert.Empty(f.Sysctl.Writes);
        Assert.Equal(0, f.Kernel.PfRefCount);
        Assert.False(File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)));
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Preflight_failures_do_not_mutate_the_system()
    {
        await ExpectPreflightFailure(k => k.Links["en0"].Up = k.Links["en0"].Running = false, "not UP and RUNNING");
        await ExpectPreflightFailure(k => k.Links["en0"].Addresses.Add((IPAddress.Parse("100.64.10.9"), 24)), "overlaps local address");
        // Any non-default route overlapping the lease pool must be rejected before mutation: a host route inside the
        // pool, a split prefix inside the pool, and a covering non-default prefix all win LPM over the owned /24.
        await ExpectPreflightFailure(k => k.AddRoute("100.64.10.2/32", "en0"), "overlaps IPv4 lease pool 100.64.10.0/24");
        await ExpectPreflightFailure(k => k.AddRoute("100.64.10.128/25", "en0"), "overlaps IPv4 lease pool 100.64.10.0/24");
        await ExpectPreflightFailure(k => k.AddRoute("100.64.0.0/16", "en0"), "overlaps IPv4 lease pool 100.64.10.0/24");
        await ExpectPreflightFailure(k => k.FailNetstat = true, "Could not read the IPv4 routing table");
        await ExpectPreflightFailure(k => k.MainFilterHook = true, "already contains this gateway's anchor hook");
        await ExpectPreflightFailure(k => k.FilterAnchors["tsl3gw"] = "pass all\n", "already has rules");
        await ExpectPreflightFailure(k => k.AddRoute("100.64.10.0/24", "en0"), "already exists via 'en0'");
        await ExpectPreflightFailure(k => k.AddInterface("utun7"), "already exists");
        await ExpectPreflightFailure(k => k.FailMainProbe = true, "main ruleset syntax probe failed");
        await ExpectPreflightFailure(k => k.FailScrubProbe = true, "anchor 'tsl3gw_scrub' syntax probe failed");
        await ExpectPreflightFailure(k => k.FailFilterProbe = true, "anchor 'tsl3gw' syntax probe failed");
        await ExpectPreflightFailure(k => k.FailNatProbe = true, "anchor 'tsl3gw_nat' syntax probe failed");
        await ExpectPreflightFailure(k => k.MainScrubHook = true, "already contains this gateway's anchor hook");
        await ExpectPreflightFailure(k => k.FilterAnchors["tsl3gw_scrub"] = "scrub all\n", "already has rules");
    }

    [Fact]
    public async Task Start_dual_stack_configures_both_families_and_all_three_anchors()
    {
        var f = CreateFixture(families: L3AddressFamilies.All, configure: k =>
        {
            k.HasDefaultV4 = false;
            k.HasDefaultV6 = false;
            // The kernel table always has non-default routes; the parser intentionally rejects an empty table.
            k.AddRoute("127.0.0.0/8", "lo0");
            k.AddRoute("fe80::/64", "lo0");
        });
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        Assert.Equal("net.inet.ip.forwarding=1", string.Join(',', f.Sysctl.Writes.Where(w => w.StartsWith("net.inet.", StringComparison.Ordinal))));
        Assert.Equal("1", f.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Equal("1", f.Sysctl.Values["net.inet6.ip6.forwarding"]);
        string applied = File.ReadAllText(f.PfConfPath);
        Assert.Contains("scrub-anchor \"tsl3gw_scrub\"\n", applied);
        Assert.Contains("nat-anchor \"tsl3gw_nat\"\n", applied);
        Assert.Contains("anchor \"tsl3gw\"\n", applied);
        Assert.True(f.Kernel.MainFilterHook && f.Kernel.MainNatHook && f.Kernel.MainScrubHook);
        Assert.Contains("scrub in on utun7 inet6 proto tcp all max-mss 1440 fragment reassemble", f.Kernel.FilterAnchors["tsl3gw_scrub"]);
        Assert.Contains("scrub out on utun7 inet proto tcp all max-mss 1460 fragment reassemble", f.Kernel.FilterAnchors["tsl3gw_scrub"]);
        Assert.Contains("block drop in quick on utun7 inet6 from any to ::1/128", f.Kernel.FilterAnchors["tsl3gw"]);
        Assert.Contains("pass out quick on en0 inet6 proto icmp6 from fd00:10::/64 to 2606:4700:4700::1001/128 keep state (if-bound)", f.Kernel.FilterAnchors["tsl3gw"]);
        Assert.Contains("pass out quick on en0 inet6 proto tcp from fd00:10::/64 to 2606:4700:4700::1111/128 port 443 flags S/SA keep state (if-bound)", f.Kernel.FilterAnchors["tsl3gw"]);
        Assert.Contains("nat on en0 inet6 from fd00:10::/64 to any -> (en0)", f.Kernel.NatAnchors["tsl3gw_nat"]);
        Assert.Equal("utun7", f.Kernel.Routes["100.64.10.0/24"].Interface);
        Assert.Equal("utun7", f.Kernel.Routes["fd00:10::/64"].Interface);
        Assert.Equal(4, f.Kernel.Routes.Count); // two unrelated fixture routes + the two owned pool routes
        Assert.Equal(1, f.Kernel.PfRefCount);
        Assert.DoesNotContain(f.Kernel.Invocations, i => i.Contains(" add ", StringComparison.Ordinal) && i.Contains("default", StringComparison.Ordinal));
        Assert.Equal(["100.64.10.0/24", "fd00:10::/64"], f.Cleaner.Pools.TakeLast(2).ToArray());
        L3LeaseSnapshot both = HostTestOptions.Lease(families: L3AddressFamilies.All);
        Assert.True(await f.Backend.ClearLeaseAsync(both));
        Assert.Equal(["100.64.10.2", "fd00:10::2"], f.Cleaner.Addresses.TakeLast(2).ToArray());
        string journal = File.ReadAllText(Path.Combine(f.Dir, f.Options.JournalFileName));
        Assert.Contains("\"EnabledFamilies\":3", journal);

        Assert.True(await f.Backend.RollbackAsync());
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        Assert.False(f.Kernel.MainFilterHook || f.Kernel.MainNatHook || f.Kernel.MainScrubHook);
        Assert.Empty(f.Kernel.FilterAnchors);
        Assert.Empty(f.Kernel.NatAnchors);
        Assert.Equal(["127.0.0.0/8", "fe80::/64"], f.Kernel.Routes.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray()); // only unrelated pre-existing routes remain
        Assert.Equal("0", f.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Equal("0", f.Sysctl.Values["net.inet6.ip6.forwarding"]);
        Assert.Equal(0, f.Kernel.PfRefCount);
        Assert.True(f.Tun.Disposed);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Missing_ipv6_default_route_reported_on_stderr_with_exit_zero_is_recorded_absent()
    {
        // Observed on GitHub's macOS 26 runner: route -n get -inet6 default returns status 0 with empty stdout
        // and "route: writing to routing socket: not in table" on stderr. Baseline capture must accept absence.
        var f = CreateFixture(families: L3AddressFamilies.All, configure: k =>
        {
            k.HasDefaultV6 = false;
            k.MissingRouteGetReportedWithZeroExit = true;
            k.AddRoute("127.0.0.0/8", "lo0");
            k.AddRoute("fe80::/64", "lo0");
        });
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        Assert.True(await f.Backend.RollbackAsync());
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        Assert.Equal("0", f.Sysctl.Values["net.inet6.ip6.forwarding"]);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Foreign_default_route_is_preserved_as_baseline_and_change_after_apply_fails_closed()
    {
        // A default route via another interface is not owned or modified; apply succeeds and rollback preserves it.
        var accepted = CreateFixture(families: L3AddressFamilies.All, configure: k =>
        {
            k.DefaultV4Interface = "lo0";
            k.DefaultV6Interface = "utun0";
        });
        await accepted.Backend.StartAsync();
        Assert.Equal("lo0", accepted.Kernel.DefaultV4Interface);
        Assert.Equal("utun0", accepted.Kernel.DefaultV6Interface);
        Assert.True(await accepted.Backend.RollbackAsync());
        Assert.Equal("lo0", accepted.Kernel.DefaultV4Interface);
        Assert.Equal("utun0", accepted.Kernel.DefaultV6Interface);
        await accepted.Backend.DisposeAsync();

        var changed = CreateFixture(configure: k => k.AfterRouteAdd = () => k.DefaultV4Interface = "lo0");
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => changed.Backend.StartAsync().AsTask());
        Assert.Contains("IPv4 default route changed after gateway apply", ex.Message);
        Assert.Equal(L3GatewayBackendState.RolledBack, changed.Backend.State);
        Assert.Equal(changed.OriginalPfConf, File.ReadAllText(changed.PfConfPath));
        Assert.False(changed.Kernel.MainFilterHook || changed.Kernel.MainNatHook || changed.Kernel.MainScrubHook);
        Assert.Empty(changed.Kernel.FilterAnchors);
        Assert.Empty(changed.Kernel.NatAnchors);
        Assert.Empty(changed.Kernel.Routes);
        Assert.Equal("0", changed.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Equal(0, changed.Kernel.PfRefCount);
        Assert.False(File.Exists(Path.Combine(changed.Dir, changed.Options.JournalFileName)));
        await changed.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Scrub_anchor_readback_mismatch_fails_closed_and_rolls_back()
    {
        var f = CreateFixture(configure: k => k.CorruptScrubReadback = true);
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => f.Backend.StartAsync().AsTask());
        Assert.Contains("PF scrub anchor readback mismatch", ex.Message);
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        Assert.False(f.Kernel.MainFilterHook || f.Kernel.MainNatHook || f.Kernel.MainScrubHook);
        Assert.Empty(f.Kernel.FilterAnchors);
        Assert.Empty(f.Kernel.NatAnchors);
        Assert.Equal(0, f.Kernel.PfRefCount);
        await f.Backend.DisposeAsync();
    }

    private static string Snapshot(Fixture f)
    {
        return string.Join('\n',
            File.ReadAllText(f.PfConfPath),
            string.Join(',', f.Sysctl.Writes),
            f.Kernel.MainFilterHook,
            f.Kernel.MainNatHook,
            string.Join(';', f.Kernel.FilterAnchors.OrderBy(p => p.Key).Select(p => p.Key + "=" + p.Value)),
            string.Join(';', f.Kernel.NatAnchors.OrderBy(p => p.Key).Select(p => p.Key + "=" + p.Value)),
            string.Join(';', f.Kernel.Routes.OrderBy(p => p.Key).Select(p => p.Key + "=" + p.Value.Interface)),
            f.Kernel.PfRefCount,
            string.Join(',', f.Kernel.PfTokens.OrderBy(t => t)),
            File.Exists(Path.Combine(f.Dir, f.Options.JournalFileName)),
            f.Tun.Disposed);
    }

    private static async Task ExpectPreflightFailure(Action<FakeMacKernel> configure, string expected)
    {
        var f = CreateFixture(configure: configure);
        string before = Snapshot(f);
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => f.Backend.StartAsync().AsTask());
        Assert.Contains(expected, ex.Message);
        Assert.Equal(L3GatewayBackendState.Stopped, f.Backend.State);
        Assert.Equal(before, Snapshot(f));
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Preflight_rejects_loopback_egress_and_bad_main_hook_probe()
    {
        var loop = CreateFixture(egressOverride: "lo0");
        await Assert.ThrowsAsync<L3GatewayException>(() => loop.Backend.StartAsync().AsTask());
        Assert.Equal(L3GatewayBackendState.Stopped, loop.Backend.State);
        AssertNoMutations(loop);
        await loop.Backend.DisposeAsync();

        var f = CreateFixture();
        f.Kernel.MainNatHook = true;
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => f.Backend.StartAsync().AsTask());
        Assert.Contains("already contains this gateway's anchor hook", ex.Message);
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        await f.Backend.DisposeAsync();
    }

    private static L3MacOsGatewayJournal PrepareOrphan(Fixture f, bool pfConfChanged = false, bool keepToken = true, string? actualTun = "utun7")
    {
        var options = f.Options;
        byte[] original = Encoding.UTF8.GetBytes(f.OriginalPfConf);
        string applied = L3MacOsPfPlanBuilder.InjectAnchorHooks(f.OriginalPfConf, options.PfAnchorName, options.PfAnchorName + "_nat", options.PfAnchorName + "_scrub");
        File.WriteAllText(f.PfConfPath, pfConfChanged ? "# foreign config\n" : applied);
        f.Kernel.MainFilterHook = !pfConfChanged;
        f.Kernel.MainNatHook = !pfConfChanged;
        f.Kernel.MainScrubHook = !pfConfChanged;
        f.Kernel.FilterAnchors[options.PfAnchorName + "_scrub"] = "scrub in on utun7 inet proto tcp all max-mss 1460 fragment reassemble\n";
        f.Kernel.FilterAnchors[options.PfAnchorName] = "block drop in quick on utun7 from any to any\n";
        f.Kernel.NatAnchors[options.PfAnchorName + "_nat"] = "nat on en0 inet from 100.64.10.0/24 to any -> (en0)\n";
        f.Kernel.AddRoute("100.64.10.0/24", actualTun ?? "utun7");
        f.Sysctl.Values["net.inet.ip.forwarding"] = "1";
        f.Kernel.SetExternalPfReference(keepToken ? "777" : "system-token");
        var journal = L3MacOsGatewayJournal.Create(options, 1500, original, applied);
        journal.TunNameActual = actualTun;
        journal.PfConfTouched = true;
        journal.PfEnableRequested = true;
        journal.PfToken = keepToken ? "777" : null;
        journal.Sysctls.Add(new L3SysctlJournalEntry { Key = "net.inet.ip.forwarding", Original = "0", Applied = "1" });
        File.WriteAllText(Path.Combine(f.Dir, options.JournalFileName), JsonSerializer.Serialize(journal));
        return journal;
    }

    [Fact]
    public async Task Journal_recovery_rolls_back_orphan_and_reapplies()
    {
        var f = CreateFixture();
        PrepareOrphan(f);
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        Assert.Null(f.Backend.LastError);
        Assert.True(f.Kernel.MainFilterHook && f.Kernel.MainNatHook);
        Assert.Equal("1", f.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Equal("0", f.Sysctl.Values["net.inet6.ip6.forwarding"]);
        Assert.Equal("utun7", f.Kernel.Routes["100.64.10.0/24"].Interface);
        Assert.DoesNotContain("777", f.Kernel.PfTokens);
        Assert.Single(f.Kernel.PfTokens);
        Assert.True(f.Cleaner.Pools.Count >= 2); // recovery cleanup + fresh startup cleanup (final rollback adds a third)
        Assert.Contains(f.Kernel.Invocations, i => i.EndsWith("pfctl -X 777", StringComparison.Ordinal));
        Assert.True(await f.Backend.RollbackAsync());
        Assert.Equal(f.OriginalPfConf, File.ReadAllText(f.PfConfPath));
        Assert.Equal("0", f.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Equal("0", f.Sysctl.Values["net.inet6.ip6.forwarding"]);
        Assert.Empty(f.Kernel.Routes);
        Assert.Equal(0, f.Kernel.PfRefCount);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Recovery_fails_closed_when_pf_conf_changed_or_token_missing()
    {
        var changed = CreateFixture();
        PrepareOrphan(changed, pfConfChanged: true);
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => changed.Backend.StartAsync().AsTask());
        Assert.Contains("pf.conf changed outside this gateway", ex.Message);
        Assert.Equal(L3GatewayBackendState.Faulted, changed.Backend.State);
        Assert.Equal("# foreign config\n", File.ReadAllText(changed.PfConfPath));
        Assert.True(File.Exists(Path.Combine(changed.Dir, changed.Options.JournalFileName)));
        // Other owned objects are still cleaned up, but the journal and fault remain because pf.conf could not be restored.
        Assert.Empty(changed.Kernel.PfTokens);
        Assert.Equal(0, changed.Kernel.PfRefCount);
        Assert.Equal("0", changed.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Empty(changed.Kernel.Routes);
        await changed.Backend.DisposeAsync();

        var missing = CreateFixture();
        PrepareOrphan(missing, keepToken: false);
        L3GatewayException ex2 = await Assert.ThrowsAsync<L3GatewayException>(() => missing.Backend.StartAsync().AsTask());
        Assert.Contains("token was not journaled", ex2.Message);
        Assert.Equal(L3GatewayBackendState.Faulted, missing.Backend.State);
        Assert.True(File.Exists(Path.Combine(missing.Dir, missing.Options.JournalFileName)));
        Assert.Contains("system-token", missing.Kernel.PfTokens);
        await missing.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Recovery_rejects_journal_belonging_to_different_options_without_mutating()
    {
        var f = CreateFixture();
        PrepareOrphan(f);
        string journalPath = Path.Combine(f.Dir, f.Options.JournalFileName);
        string before = File.ReadAllText(journalPath);
        var other = new L3MacOsGatewayBackend(f.Options with { PfAnchorName = "othergw" }, f.Kernel, f.Sysctl, _ => f.Tun, f.Cleaner);
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => other.StartAsync().AsTask());
        Assert.Contains("belongs to different gateway options", ex.Message);
        Assert.Equal(L3GatewayBackendState.Stopped, other.State);
        Assert.Equal(before, File.ReadAllText(journalPath));
        Assert.True(f.Kernel.MainFilterHook && f.Kernel.MainNatHook);
        Assert.Equal("utun7", f.Kernel.Routes["100.64.10.0/24"].Interface);
        Assert.Equal("1", f.Sysctl.Values["net.inet.ip.forwarding"]);
        Assert.Contains("777", f.Kernel.PfTokens);
        await other.DisposeAsync();
    }
}
