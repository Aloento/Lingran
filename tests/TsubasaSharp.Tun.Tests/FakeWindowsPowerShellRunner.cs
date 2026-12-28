using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using TsubasaSharp.Tun.Platform;

namespace TsubasaSharp.Tun.Tests;

internal sealed record FakeWindowsParsedRequest(string Operation, JsonElement Payload);

internal sealed class FakeWindowsAdapter
{
    public required string Name { get; init; }
    public required int InterfaceIndex { get; init; }
    public required string Description { get; set; }
    public required string Status { get; set; }
}

internal sealed class FakeWindowsIpInterface
{
    public required int InterfaceIndex { get; init; }
    public required string Alias { get; init; }
    public required int NlMtuBytes { get; set; }
    public required int InterfaceMetric { get; set; }
    public string ConnectionState { get; set; } = "Connected";
}

internal sealed class FakeWindowsAddress
{
    public required int InterfaceIndex { get; init; }
    public required IPAddress Address { get; init; }
    public required int PrefixLength { get; init; }
}

internal sealed class FakeWindowsRoute
{
    public required string DestinationPrefix { get; init; }
    public required int InterfaceIndex { get; init; }
    public required string NextHop { get; init; }
    public required int RouteMetric { get; init; }
    public required string Protocol { get; init; }
}

/// <summary>
/// In-memory interpreter for the bounded WindowsTunPlatformBackend PowerShell request surface. It never starts a
/// process and changes only its own test state. The request is decoded from the same encoded command and embedded JSON
/// envelope the real backend sends, so the mock exercises argument construction rather than an alternate test API.
/// </summary>
internal sealed class FakeWindowsPowerShellRunner : ICommandRunner
{
    public const string PowerShellPath = @"C:\FakeWindows\System32\WindowsPowerShell\v1.0\powershell.exe";

    private readonly List<CommandRequest> _requests = new();
    private readonly List<FakeWindowsParsedRequest> _parsedRequests = new();
    private static readonly Regex RequestPattern = new(@"FromBase64String\('(?<data>[A-Za-z0-9+/=]+)'\)", RegexOptions.CultureInvariant);

    public FakeWindowsPowerShellRunner()
    {
        Adapters.Add(new FakeWindowsAdapter { Name = "Ethernet", InterfaceIndex = 7, Description = "Intel(R) Ethernet Test Adapter", Status = "Up" });
        Adapters.Add(new FakeWindowsAdapter { Name = "ts-tun0", InterfaceIndex = 42, Description = "Wintun Userspace Tunnel", Status = "Up" });
        IpInterfaces.Add(new FakeWindowsIpInterface { InterfaceIndex = 7, Alias = "Ethernet", NlMtuBytes = 1500, InterfaceMetric = 25 });
        IpInterfaces.Add(new FakeWindowsIpInterface { InterfaceIndex = 42, Alias = "ts-tun0", NlMtuBytes = 1400, InterfaceMetric = 75 });
        Routes.Add(new FakeWindowsRoute { DestinationPrefix = "0.0.0.0/0", InterfaceIndex = 7, NextHop = "192.0.2.1", RouteMetric = 0, Protocol = "Dhcp" });
        Routes.Add(new FakeWindowsRoute { DestinationPrefix = "192.0.2.0/24", InterfaceIndex = 7, NextHop = "192.0.2.0", RouteMetric = 256, Protocol = "Local" });
    }

    public List<FakeWindowsAdapter> Adapters { get; } = new();
    public List<FakeWindowsIpInterface> IpInterfaces { get; } = new();
    public List<FakeWindowsAddress> Addresses { get; } = new();
    public List<FakeWindowsRoute> Routes { get; } = new();

    public Func<CommandRequest, FakeWindowsParsedRequest, CommandResult?>? Interceptor { get; set; }

    public IReadOnlyList<CommandRequest> Requests => _requests.ToArray();
    public IReadOnlyList<FakeWindowsParsedRequest> ParsedRequests => _parsedRequests.ToArray();
    public IReadOnlyList<string> Operations => _parsedRequests.Select(request => request.Operation).ToArray();

    public int TunIndex => Adapters.Single(adapter => adapter.Name == "ts-tun0").InterfaceIndex;

    public FakeWindowsIpInterface TunInterface => IpInterfaces.Single(ip => ip.InterfaceIndex == TunIndex);

    public FakeWindowsIpInterface PhysicalInterface => IpInterfaces.Single(ip => ip.InterfaceIndex == 7);

    public int Mtu(string alias) => IpInterfaces.Single(ip => string.Equals(ip.Alias, alias, StringComparison.OrdinalIgnoreCase)).NlMtuBytes;

    public int Metric(string alias) => IpInterfaces.Single(ip => string.Equals(ip.Alias, alias, StringComparison.OrdinalIgnoreCase)).InterfaceMetric;

    public string[] AddressStrings(int interfaceIndex)
        => Addresses.Where(address => address.InterfaceIndex == interfaceIndex)
            .Select(address => address.Address + "/" + address.PrefixLength)
            .OrderBy(value => value, StringComparer.Ordinal)
            .ToArray();

    public FakeWindowsRoute[] RoutesFor(int interfaceIndex)
        => Routes.Where(route => route.InterfaceIndex == interfaceIndex).ToArray();

    public ValueTask<CommandResult> RunAsync(CommandRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _requests.Add(request);
        if (!string.Equals(request.ExecutablePath, PowerShellPath, StringComparison.Ordinal))
        {
            return ValueTask.FromResult(Error("unexpected executable path"));
        }
        int encodedIndex = -1;
        for (int index = 0; index < request.Arguments.Length; index++)
        {
            if (request.Arguments[index] == "-EncodedCommand")
            {
                encodedIndex = index;
                break;
            }
        }
        if (encodedIndex < 0 || encodedIndex + 1 >= request.Arguments.Length || encodedIndex != 5)
        {
            return ValueTask.FromResult(Error("unexpected PowerShell argument vector"));
        }
        if (request.Arguments.Contains("-Command") || request.Arguments.Contains("-File"))
        {
            return ValueTask.FromResult(Error("the backend must not send a command string or script file"));
        }
        FakeWindowsParsedRequest parsed;
        try
        {
            string script = Encoding.Unicode.GetString(Convert.FromBase64String(request.Arguments[encodedIndex + 1]));
            Match match = RequestPattern.Match(script);
            if (!match.Success)
            {
                return ValueTask.FromResult(Error("encoded command does not contain a request envelope"));
            }
            string requestJson = Encoding.UTF8.GetString(Convert.FromBase64String(match.Groups["data"].Value));
            using JsonDocument document = JsonDocument.Parse(requestJson);
            parsed = new FakeWindowsParsedRequest(document.RootElement.GetProperty("op").GetString() ?? "", document.RootElement.Clone());
            _parsedRequests.Add(parsed);
        }
        catch (Exception exception) when (exception is FormatException or JsonException)
        {
            return ValueTask.FromResult(Error("invalid encoded request: " + exception.Message));
        }
        CommandResult? intercepted = Interceptor?.Invoke(request, parsed);
        if (intercepted is not null)
        {
            return ValueTask.FromResult(intercepted);
        }
        return ValueTask.FromResult(Execute(parsed));
    }

    private CommandResult Execute(FakeWindowsParsedRequest request)
    {
        return request.Operation switch
        {
            "snapshot" => Success(JsonSerializer.Serialize(new
            {
                adapters = Adapters.Select(adapter => new { adapter.Name, adapter.InterfaceIndex, InterfaceDescription = adapter.Description, adapter.Status }).ToArray(),
                ipInterfaces = IpInterfaces.Select(ip => new { ip.InterfaceIndex, InterfaceAlias = ip.Alias, NlMtu = ip.NlMtuBytes, ip.InterfaceMetric, ip.ConnectionState }).ToArray(),
                addresses = Addresses.Select(address => new { address.InterfaceIndex, IPAddress = address.Address.ToString(), address.PrefixLength }).ToArray(),
                routes = Routes.Select(route => new { route.DestinationPrefix, route.InterfaceIndex, route.NextHop, route.RouteMetric, Protocol = ProtocolNumber(route.Protocol) }).ToArray(),
            })),
            "setMtu" => SetMtu(request.Payload),
            "setMetric" => SetMetric(request.Payload),
            "addAddress" => AddAddress(request.Payload),
            "removeAddress" => RemoveAddress(request.Payload),
            "addRoute" => AddRoute(request.Payload),
            "removeRoute" => RemoveRoute(request.Payload),
            _ => Error("unsupported operation " + request.Operation),
        };
    }

    private CommandResult SetMtu(JsonElement payload)
    {
        int ifIndex = payload.GetProperty("ifIndex").GetInt32();
        int mtu = payload.GetProperty("mtu").GetInt32();
        FakeWindowsIpInterface? ip = IpInterfaces.FirstOrDefault(entry => entry.InterfaceIndex == ifIndex);
        if (ip is null)
        {
            return Error("No MSFT_NetIPInterface objects found");
        }
        ip.NlMtuBytes = mtu;
        return Ok();
    }

    private CommandResult SetMetric(JsonElement payload)
    {
        int ifIndex = payload.GetProperty("ifIndex").GetInt32();
        int metric = payload.GetProperty("metric").GetInt32();
        FakeWindowsIpInterface? ip = IpInterfaces.FirstOrDefault(entry => entry.InterfaceIndex == ifIndex);
        if (ip is null)
        {
            return Error("No MSFT_NetIPInterface objects found");
        }
        ip.InterfaceMetric = metric;
        return Ok();
    }

    private CommandResult AddAddress(JsonElement payload)
    {
        int ifIndex = payload.GetProperty("ifIndex").GetInt32();
        IPAddress address = IPAddress.Parse(payload.GetProperty("ipAddress").GetString() ?? "");
        int prefixLength = payload.GetProperty("prefixLength").GetInt32();
        if (IpInterfaces.All(ip => ip.InterfaceIndex != ifIndex))
        {
            return Error("No MSFT_NetIPAddress objects found for the interface");
        }
        if (Addresses.Any(existing => existing.InterfaceIndex == ifIndex && existing.Address.Equals(address) && existing.PrefixLength == prefixLength))
        {
            return Error("Instance already exists");
        }
        Addresses.Add(new FakeWindowsAddress { InterfaceIndex = ifIndex, Address = address, PrefixLength = prefixLength });
        return Ok();
    }

    private CommandResult RemoveAddress(JsonElement payload)
    {
        int ifIndex = payload.GetProperty("ifIndex").GetInt32();
        IPAddress address = IPAddress.Parse(payload.GetProperty("ipAddress").GetString() ?? "");
        int prefixLength = payload.GetProperty("prefixLength").GetInt32();
        int removed = Addresses.RemoveAll(existing => existing.InterfaceIndex == ifIndex && existing.Address.Equals(address) && existing.PrefixLength == prefixLength);
        return removed == 0 ? Error("No MSFT_NetIPAddress objects found") : Ok();
    }

    private CommandResult AddRoute(JsonElement payload)
    {
        string destination = payload.GetProperty("destinationPrefix").GetString() ?? "";
        int ifIndex = payload.GetProperty("ifIndex").GetInt32();
        string nextHop = payload.GetProperty("nextHop").GetString() ?? "";
        int metric = payload.GetProperty("routeMetric").GetInt32();
        if (IpInterfaces.All(ip => ip.InterfaceIndex != ifIndex))
        {
            return Error("No MSFT_NetRoute objects found for the interface");
        }
        if (Routes.Any(route => route.DestinationPrefix == destination && route.InterfaceIndex == ifIndex && route.NextHop == nextHop && route.RouteMetric == metric))
        {
            return Error("Instance already exists");
        }
        Routes.Add(new FakeWindowsRoute
        {
            DestinationPrefix = destination,
            InterfaceIndex = ifIndex,
            NextHop = nextHop,
            RouteMetric = metric,
            Protocol = "NetMgmt",
        });
        return Ok();
    }

    private CommandResult RemoveRoute(JsonElement payload)
    {
        string destination = payload.GetProperty("destinationPrefix").GetString() ?? "";
        int ifIndex = payload.GetProperty("ifIndex").GetInt32();
        string nextHop = payload.GetProperty("nextHop").GetString() ?? "";
        int metric = payload.GetProperty("routeMetric").GetInt32();
        int removed = Routes.RemoveAll(route => route.DestinationPrefix == destination && route.InterfaceIndex == ifIndex && route.NextHop == nextHop && route.RouteMetric == metric);
        return removed == 0 ? Error("No MSFT_NetRoute objects found") : Ok();
    }

    private static CommandResult Ok() => Success("{\"ok\":true}");
    private static CommandResult Success(string stdout) => new(0, stdout, "");
    private static CommandResult Error(string message) => new(1, "", message);

    private static int ProtocolNumber(string protocol) => protocol switch
    {
        "Other" => 1,
        "Local" => 2,
        "NetMgmt" => 3,
        "Icmp" => 4,
        "Egp" => 5,
        "Ggp" => 6,
        "Hello" => 7,
        "Rip" => 8,
        "IsIs" => 9,
        "EsIs" => 10,
        "Igrp" => 11,
        "Bbn" => 12,
        "Ospf" => 13,
        "Bgp" => 14,
        "Idpr" => 15,
        "Eigrp" => 16,
        "Dvmrp" => 17,
        "Rpl" => 18,
        "Dhcp" => 19,
        _ => throw new InvalidOperationException("Unsupported fake route protocol " + protocol),
    };
}
