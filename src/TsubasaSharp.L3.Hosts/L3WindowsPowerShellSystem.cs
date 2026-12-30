using System.Globalization;
using System.Net;
using System.Text.Json;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Real Windows host-system adapter. Every call runs one built-in PowerShell cmdlet script through
/// <see cref="IL3CommandRunner"/> as an explicit argument vector (no shell, no concatenated command line) and parses
/// the UTF-8 JSON emitted on stdout. Failures surface the captured stderr/stdout and exit code.
/// </summary>
public sealed class L3WindowsPowerShellSystem : IL3WindowsHostSystem
{
    private const int MaxErrorText = 512;
    private readonly string _powershellPath;
    private readonly IL3CommandRunner _runner;

    public L3WindowsPowerShellSystem(string powershellPath, IL3CommandRunner? runner = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(powershellPath);
        _powershellPath = powershellPath;
        _runner = runner ?? new L3ProcessCommandRunner();
    }

    public async ValueTask<IReadOnlyList<L3WindowsAdapterInfo>> GetAdaptersAsync(CancellationToken cancellationToken = default)
    {
        string stdout = await RunAsync(L3WindowsPowerShellScript.GetAdapters(), cancellationToken).ConfigureAwait(false);
        return ParseArray(stdout, static e => new L3WindowsAdapterInfo(
            RequiredString(e, "Name"),
            RequiredUInt32(e, "InterfaceIndex"),
            RequiredUInt64(e, "NetLuid"),
            OptionalString(e, "InterfaceDescription") ?? string.Empty,
            OptionalString(e, "Status") ?? string.Empty,
            ParseGuid(e, "InterfaceGuid")));
    }

    public async ValueTask<IReadOnlyList<L3WindowsIpInterfaceInfo>> GetIpInterfacesAsync(CancellationToken cancellationToken = default)
    {
        string stdout = await RunAsync(L3WindowsPowerShellScript.GetIpInterfaces(), cancellationToken).ConfigureAwait(false);
        return ParseArray(stdout, static e => new L3WindowsIpInterfaceInfo(
            RequiredUInt32(e, "InterfaceIndex"),
            OptionalString(e, "InterfaceAlias") ?? string.Empty,
            string.Equals(OptionalString(e, "AddressFamily"), "IPv6", StringComparison.OrdinalIgnoreCase),
            OptionalString(e, "ConnectionState") ?? string.Empty,
            OptionalString(e, "Forwarding") ?? string.Empty,
            OptionalString(e, "Dhcp"),
            OptionalString(e, "RouterDiscovery"),
            OptionalString(e, "ManagedAddressConfiguration"),
            OptionalString(e, "OtherStatefulConfiguration"),
            RequiredUInt32(e, "NlMtu")));
    }

    public async ValueTask<IReadOnlyList<L3WindowsAddressInfo>> GetAddressesAsync(CancellationToken cancellationToken = default)
    {
        string stdout = await RunAsync(L3WindowsPowerShellScript.GetAddresses(), cancellationToken).ConfigureAwait(false);
        return ParseArray(stdout, static e => new L3WindowsAddressInfo(
            RequiredUInt32(e, "InterfaceIndex"),
            OptionalString(e, "InterfaceAlias") ?? string.Empty,
            RequiredIp(e, "IPAddress"),
            RequiredInt32(e, "PrefixLength"),
            string.Equals(OptionalString(e, "AddressFamily"), "IPv6", StringComparison.OrdinalIgnoreCase)));
    }

    public async ValueTask<IReadOnlyList<L3WindowsRouteInfo>> GetRoutesAsync(bool ipv6, CancellationToken cancellationToken = default)
    {
        string stdout = await RunAsync(L3WindowsPowerShellScript.GetRoutes(ipv6), cancellationToken).ConfigureAwait(false);
        return ParseArray(stdout, e => new L3WindowsRouteInfo(
            string.Equals(OptionalString(e, "AddressFamily"), "IPv6", StringComparison.OrdinalIgnoreCase) || ipv6,
            RequiredString(e, "DestinationPrefix"),
            RequiredUInt32(e, "InterfaceIndex"),
            OptionalString(e, "InterfaceAlias") ?? string.Empty,
            RequiredIp(e, "NextHop"),
            RequiredInt32(e, "RouteMetric"),
            OptionalString(e, "Protocol"),
            OptionalString(e, "State")));
    }

    public async ValueTask<IReadOnlyList<L3WindowsNatInfo>> GetNatsAsync(CancellationToken cancellationToken = default)
    {
        string stdout = await RunAsync(L3WindowsPowerShellScript.GetNats(), cancellationToken).ConfigureAwait(false);
        return ParseArray(stdout, static e => new L3WindowsNatInfo(
            RequiredString(e, "Name"),
            OptionalString(e, "InternalIPInterfaceAddressPrefix"),
            OptionalString(e, "ExternalIPInterfaceAddressPrefix")));
    }

    public async ValueTask<IReadOnlyList<L3WindowsNatSessionInfo>> GetNatSessionsAsync(CancellationToken cancellationToken = default)
    {
        string stdout = await RunAsync(L3WindowsPowerShellScript.GetNatSessions(), cancellationToken).ConfigureAwait(false);
        return ParseArray(stdout, static e => new L3WindowsNatSessionInfo(
            OptionalString(e, "NatName"),
            OptionalIp(e, "InternalSourceIPAddress"),
            OptionalIp(e, "ExternalSourceIPAddress"),
            OptionalString(e, "Protocol"),
            OptionalString(e, "InternalSourcePort"),
            OptionalString(e, "ExternalSourcePort")));
    }

    public ValueTask SetForwardingAsync(uint interfaceIndex, bool ipv6, bool enabled, CancellationToken cancellationToken = default) =>
        RunNoResultAsync(L3WindowsPowerShellScript.SetForwarding(interfaceIndex, ipv6, enabled), cancellationToken);

    public ValueTask SetMtuAsync(uint interfaceIndex, bool ipv6, uint mtu, CancellationToken cancellationToken = default) =>
        RunNoResultAsync(L3WindowsPowerShellScript.SetMtu(interfaceIndex, ipv6, mtu), cancellationToken);

    public ValueTask DisableAutoconfigAsync(uint interfaceIndex, bool ipv6, CancellationToken cancellationToken = default) =>
        RunNoResultAsync(L3WindowsPowerShellScript.DisableAutoconfig(interfaceIndex, ipv6), cancellationToken);

    public ValueTask AddAddressAsync(uint interfaceIndex, IPAddress address, int prefixLength, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        return RunNoResultAsync(L3WindowsPowerShellScript.AddAddress(interfaceIndex, address.ToString(), prefixLength), cancellationToken);
    }

    public ValueTask AddRouteAsync(uint interfaceIndex, L3IpPrefix destination, IPAddress nextHop, int metric, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(nextHop);
        return RunNoResultAsync(L3WindowsPowerShellScript.AddRoute(interfaceIndex, destination.ToString(), nextHop.ToString(), metric), cancellationToken);
    }

    public ValueTask RemoveRouteAsync(uint interfaceIndex, L3IpPrefix destination, IPAddress nextHop, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(nextHop);
        return RunNoResultAsync(L3WindowsPowerShellScript.RemoveRoute(interfaceIndex, destination.ToString(), nextHop.ToString()), cancellationToken);
    }

    public ValueTask AddNatAsync(string name, string internalPrefix, CancellationToken cancellationToken = default) =>
        RunNoResultAsync(L3WindowsPowerShellScript.AddNat(name, internalPrefix), cancellationToken);

    public ValueTask RemoveNatAsync(string name, CancellationToken cancellationToken = default) =>
        RunNoResultAsync(L3WindowsPowerShellScript.RemoveNat(name), cancellationToken);

    private async ValueTask RunNoResultAsync(string script, CancellationToken cancellationToken)
    {
        _ = await RunAsync(script, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Runs one script and returns stdout; the result is discarded for mutation scripts.</summary>
    private async ValueTask<string> RunAsync(string script, CancellationToken cancellationToken)
    {
        L3CommandResult result = await _runner.RunAsync(_powershellPath, L3WindowsPowerShellScript.BuildArguments(script), cancellationToken).ConfigureAwait(false);
        if (!result.Succeeded) throw new L3GatewayException("Windows network operation failed: " + Describe(result));
        return result.StandardOutput;
    }

    private static string Describe(L3CommandResult result)
    {
        string text = (result.StandardError + " " + result.StandardOutput).Trim();
        if (text.Length > MaxErrorText) text = text[..MaxErrorText];
        return $"exit {result.ExitCode}: {text}";
    }

    private static List<T> ParseArray<T>(string stdout, Func<JsonElement, T> map)
    {
        var list = new List<T>();
        if (string.IsNullOrWhiteSpace(stdout)) return list;
        try
        {
            using JsonDocument document = JsonDocument.Parse(stdout);
            JsonElement root = document.RootElement;
            if (root.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in root.EnumerateArray()) list.Add(map(item));
            }
            else if (root.ValueKind == JsonValueKind.Object)
            {
                list.Add(map(root));
            }
            else if (root.ValueKind != JsonValueKind.Null)
            {
                throw new L3GatewayException("Windows network cmdlet returned unexpected JSON output.");
            }
            return list;
        }
        catch (JsonException ex)
        {
            throw new L3GatewayException("Windows network cmdlet returned malformed JSON: " + ex.Message, ex);
        }
    }

    private static bool TryGet(JsonElement element, string name, out JsonElement value)
    {
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = property.Value;
                return true;
            }
        }
        value = default;
        return false;
    }

    private static string? OptionalString(JsonElement element, string name)
    {
        if (!TryGet(element, name, out JsonElement value) || value.ValueKind == JsonValueKind.Null) return null;
        return value.ValueKind == JsonValueKind.String ? value.GetString() : value.ToString();
    }

    private static string RequiredString(JsonElement element, string name)
    {
        string? value = OptionalString(element, name);
        if (string.IsNullOrEmpty(value)) throw new L3GatewayException($"Windows network cmdlet JSON is missing '{name}'.");
        return value;
    }

    private static uint RequiredUInt32(JsonElement element, string name)
    {
        string text = RequiredString(element, name);
        if (!uint.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out uint value)) throw new L3GatewayException($"Windows network cmdlet JSON field '{name}' is not a UInt32: '{text}'.");
        return value;
    }

    private static ulong RequiredUInt64(JsonElement element, string name)
    {
        string text = RequiredString(element, name);
        if (!ulong.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong value)) throw new L3GatewayException($"Windows network cmdlet JSON field '{name}' is not a UInt64: '{text}'.");
        return value;
    }

    private static int RequiredInt32(JsonElement element, string name)
    {
        string text = RequiredString(element, name);
        if (!int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int value)) throw new L3GatewayException($"Windows network cmdlet JSON field '{name}' is not an Int32: '{text}'.");
        return value;
    }

    private static IPAddress RequiredIp(JsonElement element, string name)
    {
        string text = RequiredString(element, name);
        if (!IPAddress.TryParse(text, out IPAddress? address)) throw new L3GatewayException($"Windows network cmdlet JSON field '{name}' is not an IP address: '{text}'.");
        return address;
    }

    private static IPAddress? OptionalIp(JsonElement element, string name)
    {
        string? text = OptionalString(element, name);
        if (string.IsNullOrEmpty(text)) return null;
        return IPAddress.TryParse(text, out IPAddress? address) ? address : null;
    }

    private static Guid ParseGuid(JsonElement element, string name)
    {
        string text = RequiredString(element, name);
        if (!Guid.TryParse(text, out Guid value)) throw new L3GatewayException($"Windows network cmdlet JSON field '{name}' is not a GUID: '{text}'.");
        return value;
    }
}