using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace Lingran.SystemDns.Host;

/// <summary>Reads the static DNS server list that Windows stores for one interface.</summary>
public interface IWindowsDnsStaticStore
{
    /// <summary>Returns the raw NameServer value, or null when the interface uses DHCP/automatic DNS.</summary>
    string? ReadStaticNameServers(string interfaceGuid, bool ipv6);
}

/// <summary>Live HKLM reader for the per-interface Tcpip/Tcpip6 NameServer value.</summary>
public sealed class WindowsRegistryDnsStaticStore : IWindowsDnsStaticStore
{
    /// <inheritdoc />
    public string? ReadStaticNameServers(string interfaceGuid, bool ipv6)
    {
        if (!OperatingSystem.IsWindows())
            throw new SystemDnsBackendException(SystemDnsBackendError.Unsupported, "Windows registry DNS settings are available only on Windows.");
        if (!Guid.TryParse(interfaceGuid, out Guid guid))
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The Windows interface identifier is not a valid GUID.");
        string subKey = (ipv6 ? @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\" : @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\")
            + guid.ToString("B", CultureInfo.InvariantCulture);
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(subKey, writable: false);
            if (key is null)
                return null;
            return key.GetValue("NameServer", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The Windows DNS interface settings could not be read.", ex);
        }
    }
}

/// <summary>
/// Windows system DNS backend. An optional explicit interface name or the active IPv4 default-route
/// interface is resolved through PowerShell; snapshots capture IPv4 and IPv6 static/DHCP state through
/// the registry, while netsh performs and Windows notifies the changes. Every command uses a validated
/// argument vector without a shell.
/// </summary>
public sealed class WindowsSystemDnsBackend : ISystemDnsBackend
{
    private static readonly JsonSerializerOptions s_payloadOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false,
    };

    private static readonly JsonSerializerOptions s_powerShellOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = true,
    };

    private readonly ISystemDnsProcessExecutor _executor;
    private readonly IWindowsDnsStaticStore _store;
    private readonly string? _interfaceName;
    private readonly string _ipv4;
    private readonly string _ipv6;

    /// <summary>Creates a Windows backend using the supplied executor and static-DNS reader.</summary>
    public WindowsSystemDnsBackend(
        ISystemDnsProcessExecutor executor,
        string? interfaceName = null,
        IWindowsDnsStaticStore? store = null,
        string ipv4 = "127.0.0.1",
        string ipv6 = "::1")
    {
        ArgumentNullException.ThrowIfNull(executor);
        if (interfaceName is not null && !IsValidInterfaceName(interfaceName))
            throw new ArgumentException("The Windows interface name must be a bounded single argument without control characters.", nameof(interfaceName));
        _executor = executor;
        _store = store ?? new WindowsRegistryDnsStaticStore();
        _interfaceName = interfaceName;
        _ipv4 = ipv4;
        _ipv6 = ipv6;
    }

    /// <inheritdoc />
    public SystemDnsPlatform Platform => SystemDnsPlatform.Windows;

    /// <inheritdoc />
    public string BackendId => "windows.netsh.dns:" + (_interfaceName ?? "default-route");

    /// <inheritdoc />
    public string TargetDescription => _interfaceName is null ? "the active default-route interface" : "interface '" + _interfaceName + "'";

    /// <summary>Checks that an explicit interface name is a safe single netsh/PowerShell argument.</summary>
    public static bool IsValidInterfaceName(string? name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 256) return false;
        if (name[0] == '-' || char.IsWhiteSpace(name[0]) || char.IsWhiteSpace(name[^1])) return false;
        foreach (char c in name)
        {
            if (char.IsControl(c)) return false;
        }
        return true;
    }

    /// <inheritdoc />
    public async ValueTask<SystemDnsCapturedState> CaptureAsync(CancellationToken cancellationToken = default)
    {
        WindowsInterfaceIdentity identity = await ResolveInterfaceAsync(cancellationToken).ConfigureAwait(false);
        string[]? ipv4 = ReadFamily(identity.Guid, ipv6: false);
        string[]? ipv6 = ReadFamily(identity.Guid, ipv6: true);
        var payload = new WindowsDnsPayload(identity.Name, identity.Guid, ipv4, ipv6);
        bool alreadyDesired = ipv4 is not null && ipv4.Length == 1 && ipv4[0] == _ipv4
            && ipv6 is not null && ipv6.Length == 1 && ipv6[0] == _ipv6;
        return new SystemDnsCapturedState(BackendId, Platform, JsonSerializer.Serialize(payload, s_payloadOptions), alreadyDesired);
    }

    /// <inheritdoc />
    public async ValueTask ApplyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        WindowsDnsPayload payload = Decode(original);
        await SetFamilyAsync(payload.InterfaceName, ipv6: false, _ipv4, cancellationToken).ConfigureAwait(false);
        await SetFamilyAsync(payload.InterfaceName, ipv6: true, _ipv6, cancellationToken).ConfigureAwait(false);
        string[]? currentV4 = ReadFamily(payload.InterfaceGuid, ipv6: false);
        string[]? currentV6 = ReadFamily(payload.InterfaceGuid, ipv6: true);
        if (currentV4 is null || currentV4.Length != 1 || currentV4[0] != _ipv4
            || currentV6 is null || currentV6.Length != 1 || currentV6[0] != _ipv6)
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "Windows did not report the requested loopback DNS servers after apply.");
    }

    /// <inheritdoc />
    public async ValueTask RestoreAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        WindowsDnsPayload payload = Decode(original);
        await RestoreFamilyAsync(payload.InterfaceName, ipv6: false, payload.Ipv4Servers, cancellationToken).ConfigureAwait(false);
        await RestoreFamilyAsync(payload.InterfaceName, ipv6: true, payload.Ipv6Servers, cancellationToken).ConfigureAwait(false);
        string[]? currentV4 = ReadFamily(payload.InterfaceGuid, ipv6: false);
        string[]? currentV6 = ReadFamily(payload.InterfaceGuid, ipv6: true);
        if (!SequenceEquals(currentV4, payload.Ipv4Servers) || !SequenceEquals(currentV6, payload.Ipv6Servers))
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "Windows did not report the captured original DNS configuration after restore.");
    }

    /// <inheritdoc />
    public ValueTask<SystemDnsStateMatch> ClassifyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        WindowsDnsPayload payload = Decode(original);
        string[]? currentV4 = ReadFamily(payload.InterfaceGuid, ipv6: false);
        string[]? currentV6 = ReadFamily(payload.InterfaceGuid, ipv6: true);
        return ValueTask.FromResult(Classify(currentV4, currentV6, payload));
    }

    private SystemDnsStateMatch Classify(string[]? v4, string[]? v6, WindowsDnsPayload payload)
    {
        bool v4Original = SequenceEquals(v4, payload.Ipv4Servers);
        bool v6Original = SequenceEquals(v6, payload.Ipv6Servers);
        if (v4Original && v6Original)
            return SystemDnsStateMatch.Original;
        bool v4Desired = SequenceEquals(v4, [_ipv4]);
        bool v6Desired = SequenceEquals(v6, [_ipv6]);
        if (v4Desired && v6Desired)
            return SystemDnsStateMatch.Desired;
        if ((v4Original || v4Desired) && (v6Original || v6Desired))
            return SystemDnsStateMatch.Mixed;
        return SystemDnsStateMatch.Foreign;
    }

    private async ValueTask<WindowsInterfaceIdentity> ResolveInterfaceAsync(CancellationToken cancellationToken)
    {
        string script;
        if (_interfaceName is null)
        {
            script = "$ErrorActionPreference = 'Stop'; "
                + "$c = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null -and $_.NetAdapter.Status -eq 'Up' } "
                + "| Sort-Object @{Expression={$_.IPv4DefaultGateway.RouteMetric + $_.NetAdapter.ifMetric}} | Select-Object -First 1; "
                + "if (-not $c) { exit 3 }; "
                + "$a = Get-NetAdapter -InterfaceIndex $c.InterfaceIndex -ErrorAction Stop; "
                + "[pscustomobject]@{ Name = $c.InterfaceAlias; Guid = $a.InterfaceGuid.ToString() } | ConvertTo-Json -Compress";
        }
        else
        {
            string escaped = _interfaceName.Replace("'", "''", StringComparison.Ordinal);
            script = "$ErrorActionPreference = 'Stop'; "
                + "$a = Get-NetAdapter -Name '" + escaped + "' -ErrorAction Stop | Select-Object -First 1; "
                + "if (-not $a) { exit 4 }; "
                + "[pscustomobject]@{ Name = $a.Name; Guid = $a.InterfaceGuid.ToString() } | ConvertTo-Json -Compress";
        }

        SystemDnsProcessResult result = await _executor.ExecuteAsync(new SystemDnsCommand(
            "powershell.exe",
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]), cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, _interfaceName is null
                ? "No active Windows interface with an IPv4 default gateway was found."
                : "The specified Windows interface was not found or is not available.");
        WindowsInterfaceIdentity? identity;
        try
        {
            identity = JsonSerializer.Deserialize<WindowsInterfaceIdentity>(result.StandardOutput.Trim(), s_powerShellOptions);
        }
        catch (JsonException ex)
        {
            throw new SystemDnsBackendException(SystemDnsBackendError.MalformedOutput, "The Windows interface discovery command returned an unexpected result.", ex);
        }
        if (identity is null || !IsValidInterfaceName(identity.Name) || !Guid.TryParse(identity.Guid, out Guid guid))
            throw new SystemDnsBackendException(SystemDnsBackendError.MalformedOutput, "The Windows interface discovery result is missing a valid name or identifier.");
        if (_interfaceName is not null && !string.Equals(identity.Name, _interfaceName, StringComparison.OrdinalIgnoreCase))
            throw new SystemDnsBackendException(SystemDnsBackendError.MalformedOutput, "Windows resolved a different interface than the explicitly requested one.");
        return new WindowsInterfaceIdentity(identity.Name, guid.ToString("D", CultureInfo.InvariantCulture));
    }

    private async ValueTask SetFamilyAsync(string interfaceName, bool ipv6, string address, CancellationToken cancellationToken)
    {
        string family = ipv6 ? "ipv6" : "ipv4";
        SystemDnsProcessResult result = await _executor.ExecuteAsync(new SystemDnsCommand(
            "netsh",
            ["interface", family, "set", "dnsservers", "name=" + interfaceName, "source=static", "address=" + address, "register=primary", "validate=no"]),
            cancellationToken).ConfigureAwait(false);
        EnsureSuccess(result, "Windows " + family + " static DNS apply");
    }

    private async ValueTask RestoreFamilyAsync(string interfaceName, bool ipv6, string[]? servers, CancellationToken cancellationToken)
    {
        string family = ipv6 ? "ipv6" : "ipv4";
        if (servers is null)
        {
            SystemDnsProcessResult result = await _executor.ExecuteAsync(new SystemDnsCommand(
                "netsh",
                ["interface", family, "set", "dnsservers", "name=" + interfaceName, "source=dhcp"]),
                cancellationToken).ConfigureAwait(false);
            EnsureSuccess(result, "Windows " + family + " DNS restore to DHCP");
            return;
        }
        if (servers.Length == 0)
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured Windows DNS snapshot contains an empty static server list.");
        SystemDnsProcessResult primary = await _executor.ExecuteAsync(new SystemDnsCommand(
            "netsh",
            ["interface", family, "set", "dnsservers", "name=" + interfaceName, "source=static", "address=" + servers[0], "register=primary", "validate=no"]),
            cancellationToken).ConfigureAwait(false);
        EnsureSuccess(primary, "Windows " + family + " static DNS restore");
        for (int index = 1; index < servers.Length; index++)
        {
            SystemDnsProcessResult additional = await _executor.ExecuteAsync(new SystemDnsCommand(
                "netsh",
                ["interface", family, "add", "dnsservers", "name=" + interfaceName, "address=" + servers[index],
                    "index=" + (index + 1).ToString(CultureInfo.InvariantCulture), "validate=no"]),
                cancellationToken).ConfigureAwait(false);
            EnsureSuccess(additional, "Windows " + family + " static DNS restore");
        }
    }

    private string[]? ReadFamily(string interfaceGuid, bool ipv6)
    {
        string? raw = _store.ReadStaticNameServers(interfaceGuid, ipv6);
        if (string.IsNullOrWhiteSpace(raw))
            return null;
        string[] tokens = raw.Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (tokens.Length == 0)
            return null;
        var result = new string[tokens.Length];
        for (int index = 0; index < tokens.Length; index++)
        {
            if (!IPAddress.TryParse(tokens[index], out IPAddress? address)
                || (ipv6 && address.AddressFamily != AddressFamily.InterNetworkV6)
                || (!ipv6 && address.AddressFamily != AddressFamily.InterNetwork))
                throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "A captured Windows DNS server value is not a valid IP address for its address family.");
            result[index] = address.ToString();
        }
        return result;
    }

    private static WindowsDnsPayload Decode(SystemDnsCapturedState state)
    {
        if (state is null || state.Platform != SystemDnsPlatform.Windows)
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured state does not belong to the Windows backend.");
        WindowsDnsPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<WindowsDnsPayload>(state.Payload, s_payloadOptions);
        }
        catch (JsonException ex)
        {
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured Windows DNS state is not valid.", ex);
        }
        if (payload is null || !IsValidInterfaceName(payload.InterfaceName) || !Guid.TryParse(payload.InterfaceGuid, out _))
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured Windows DNS state is missing its interface identity.");
        ValidateServers(payload.Ipv4Servers, ipv6: false);
        ValidateServers(payload.Ipv6Servers, ipv6: true);
        return payload;
    }

    private static void ValidateServers(string[]? servers, bool ipv6)
    {
        if (servers is null)
            return;
        if (servers.Length == 0 || servers.Length > 32)
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured Windows DNS server list length is invalid.");
        foreach (string server in servers)
        {
            if (string.IsNullOrWhiteSpace(server) || !IPAddress.TryParse(server, out IPAddress? address)
                || (ipv6 && address.AddressFamily != AddressFamily.InterNetworkV6)
                || (!ipv6 && address.AddressFamily != AddressFamily.InterNetwork))
                throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured Windows DNS server list contains an invalid address.");
        }
    }

    private static bool SequenceEquals(string[]? left, string[]? right)
    {
        if (left is null || right is null)
            return left is null && right is null;
        if (left.Length != right.Length)
            return false;
        for (int index = 0; index < left.Length; index++)
        {
            if (!string.Equals(left[index], right[index], StringComparison.OrdinalIgnoreCase))
                return false;
        }
        return true;
    }

    private static void EnsureSuccess(SystemDnsProcessResult result, string what)
    {
        if (result.ExitCode == 0)
            return;
        string combined = result.StandardOutput + "\n" + result.StandardError;
        if (LooksLikePermissionFailure(combined))
            throw new SystemDnsBackendException(SystemDnsBackendError.PermissionDenied,
                what + " failed: administrator privileges are required to change Windows DNS settings.");
        throw new SystemDnsBackendException(SystemDnsBackendError.CommandFailed,
            what + " failed with exit code " + result.ExitCode.ToString(CultureInfo.InvariantCulture) + ".");
    }

    private static bool LooksLikePermissionFailure(string text)
    {
        string[] markers =
        [
            "access is denied", "requires elevation", "elevated", "administrator",
            "permission denied", "privilege", "0x80070005", "拒绝访问", "需要提升", "管理员",
        ];
        foreach (string marker in markers)
        {
            if (text.Contains(marker, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private sealed record WindowsInterfaceIdentity(string Name, string Guid);

    private sealed record WindowsDnsPayload(string InterfaceName, string InterfaceGuid, string[]? Ipv4Servers, string[]? Ipv6Servers);
}
