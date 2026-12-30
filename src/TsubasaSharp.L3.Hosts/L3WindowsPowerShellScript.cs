using System.Globalization;
using System.Text;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Builds the fixed PowerShell command texts used by <see cref="L3WindowsPowerShellSystem"/>. Every script has
/// $ErrorActionPreference='Stop' and emits UTF-8 JSON on stdout; mutations add no implicit scope beyond the explicit
/// interface index/prefix arguments and always target ActiveStore so nothing is persisted across reboots.
/// </summary>
internal static class L3WindowsPowerShellScript
{
    private const string Preamble =
        "$ErrorActionPreference = 'Stop'\n" +
        "$ProgressPreference = 'SilentlyContinue'\n" +
        "$WarningPreference = 'SilentlyContinue'\n" +
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n";

    internal static string Quote(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";

    internal static string Num(long value) => value.ToString(CultureInfo.InvariantCulture);

    /// <summary>Builds the argument vector for powershell.exe with a UTF-16LE Base64 -EncodedCommand payload.</summary>
    internal static IReadOnlyList<string> BuildArguments(string script)
    {
        ArgumentNullException.ThrowIfNull(script);
        return ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand",
            Convert.ToBase64String(Encoding.Unicode.GetBytes(script))];
    }

    internal static string Decode(string encoded) => Encoding.Unicode.GetString(Convert.FromBase64String(encoded));

    internal static string Family(bool ipv6) => ipv6 ? "IPv6" : "IPv4";

    internal static string GetAdapters() => Preamble + """
$r = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{
        Name = [string]$_.Name
        InterfaceIndex = [uint32]$_.InterfaceIndex
        NetLuid = [uint64]$_.NetLuid
        InterfaceDescription = [string]$_.InterfaceDescription
        Status = [string]$_.Status
        InterfaceGuid = [string]$_.InterfaceGuid
    }
})
if ($null -eq $r) { $r = @() }
[Console]::Out.Write((ConvertTo-Json -InputObject $r -Compress -Depth 5))
""";

    internal static string GetIpInterfaces() => Preamble + """
$r = @(Get-NetIPInterface -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{
        InterfaceIndex = [uint32]$_.InterfaceIndex
        InterfaceAlias = [string]$_.InterfaceAlias
        AddressFamily = [string]$_.AddressFamily
        ConnectionState = [string]$_.ConnectionState
        Forwarding = [string]$_.Forwarding
        Dhcp = [string]$_.Dhcp
        RouterDiscovery = [string]$_.RouterDiscovery
        ManagedAddressConfiguration = [string]$_.ManagedAddressConfiguration
        OtherStatefulConfiguration = [string]$_.OtherStatefulConfiguration
        NlMtu = [uint32]$_.NlMtu
    }
})
if ($null -eq $r) { $r = @() }
[Console]::Out.Write((ConvertTo-Json -InputObject $r -Compress -Depth 5))
""";

    internal static string GetAddresses() => Preamble + """
$r = @(Get-NetIPAddress -PolicyStore ActiveStore -AddressFamily IPv4,IPv6 -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{
        InterfaceIndex = [uint32]$_.InterfaceIndex
        InterfaceAlias = [string]$_.InterfaceAlias
        IPAddress = [string]$_.IPAddress
        PrefixLength = [int]$_.PrefixLength
        AddressFamily = [string]$_.AddressFamily
    }
})
if ($null -eq $r) { $r = @() }
[Console]::Out.Write((ConvertTo-Json -InputObject $r -Compress -Depth 5))
""";

    internal static string GetRoutes(bool ipv6) => Preamble + $$"""
$r = @(Get-NetRoute -AddressFamily {{Family(ipv6)}} -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{
        AddressFamily = [string]$_.AddressFamily
        DestinationPrefix = [string]$_.DestinationPrefix
        InterfaceIndex = [uint32]$_.InterfaceIndex
        InterfaceAlias = [string]$_.InterfaceAlias
        NextHop = [string]$_.NextHop
        RouteMetric = [int]$_.RouteMetric
        Protocol = [string]$_.Protocol
        State = [string]$_.State
    }
})
if ($null -eq $r) { $r = @() }
[Console]::Out.Write((ConvertTo-Json -InputObject $r -Compress -Depth 5))
""";

    internal static string GetNats() => Preamble + """
$r = @(Get-NetNat -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{
        Name = [string]$_.Name
        InternalIPInterfaceAddressPrefix = [string]$_.InternalIPInterfaceAddressPrefix
        ExternalIPInterfaceAddressPrefix = [string]$_.ExternalIPInterfaceAddressPrefix
    }
})
if ($null -eq $r) { $r = @() }
[Console]::Out.Write((ConvertTo-Json -InputObject $r -Compress -Depth 5))
""";

    internal static string GetNatSessions() => Preamble + """
$r = @(Get-NetNatSession -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{
        NatName = [string]$_.NatName
        InternalSourceIPAddress = [string]$_.InternalSourceIPAddress
        ExternalSourceIPAddress = [string]$_.ExternalSourceIPAddress
        Protocol = [string]$_.Protocol
        InternalSourcePort = [string]$_.InternalSourcePort
        ExternalSourcePort = [string]$_.ExternalSourcePort
    }
})
if ($null -eq $r) { $r = @() }
[Console]::Out.Write((ConvertTo-Json -InputObject $r -Compress -Depth 5))
""";

    internal static string SetForwarding(uint interfaceIndex, bool ipv6, bool enabled) =>
        Preamble + $"Set-NetIPInterface -InterfaceIndex {Num(interfaceIndex)} -AddressFamily {Family(ipv6)} -Forwarding {(enabled ? "Enabled" : "Disabled")} -PolicyStore ActiveStore -ErrorAction Stop\n";

    internal static string SetMtu(uint interfaceIndex, bool ipv6, uint mtu) =>
        Preamble + $"Set-NetIPInterface -InterfaceIndex {Num(interfaceIndex)} -AddressFamily {Family(ipv6)} -NlMtuBytes {Num(mtu)} -PolicyStore ActiveStore -ErrorAction Stop\n";

    internal static string DisableAutoconfig(uint interfaceIndex, bool ipv6) => ipv6
        ? Preamble + $"Set-NetIPInterface -InterfaceIndex {Num(interfaceIndex)} -AddressFamily IPv6 -RouterDiscovery Disabled -ManagedAddressConfiguration Disabled -OtherStatefulConfiguration Disabled -PolicyStore ActiveStore -ErrorAction Stop\n"
        : Preamble + $"Set-NetIPInterface -InterfaceIndex {Num(interfaceIndex)} -AddressFamily IPv4 -Dhcp Disabled -PolicyStore ActiveStore -ErrorAction Stop\n";

    internal static string AddAddress(uint interfaceIndex, string address, int prefixLength) =>
        Preamble + $"New-NetIPAddress -InterfaceIndex {Num(interfaceIndex)} -IPAddress {Quote(address)} -PrefixLength {Num(prefixLength)} -PolicyStore ActiveStore -ErrorAction Stop | Out-Null\n";

    internal static string AddRoute(uint interfaceIndex, string destinationPrefix, string nextHop, int metric) =>
        Preamble + $"New-NetRoute -DestinationPrefix {Quote(destinationPrefix)} -InterfaceIndex {Num(interfaceIndex)} -NextHop {Quote(nextHop)} -RouteMetric {Num(metric)} -PolicyStore ActiveStore -ErrorAction Stop | Out-Null\n";

    internal static string RemoveRoute(uint interfaceIndex, string destinationPrefix, string nextHop) =>
        Preamble + $"Remove-NetRoute -DestinationPrefix {Quote(destinationPrefix)} -InterfaceIndex {Num(interfaceIndex)} -NextHop {Quote(nextHop)} -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop\n";

    internal static string AddNat(string name, string internalPrefix) =>
        Preamble + $"New-NetNat -Name {Quote(name)} -InternalIPInterfaceAddressPrefix {Quote(internalPrefix)} -ErrorAction Stop | Out-Null\n";

    internal static string RemoveNat(string name) =>
        Preamble + $"Remove-NetNat -Name {Quote(name)} -Confirm:$false -ErrorAction Stop\n";
}
