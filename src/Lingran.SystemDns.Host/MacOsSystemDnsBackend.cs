using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Lingran.SystemDns.Host;

/// <summary>
/// macOS network-service DNS backend built on networksetup. The network service is always explicit:
/// it must be an enabled service listed by <c>networksetup -listallnetworkservices</c> at capture time.
/// An empty original DNS list (DHCP-provided servers) is restored with the <c>Empty</c> keyword.
/// </summary>
public sealed class MacOsSystemDnsBackend : ISystemDnsBackend
{
    private static readonly JsonSerializerOptions s_payloadOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false,
    };

    private readonly ISystemDnsProcessExecutor _executor;
    private readonly string _service;
    private readonly string _ipv4;
    private readonly string _ipv6;

    /// <summary>Creates a macOS backend for one explicit, enabled network service name.</summary>
    public MacOsSystemDnsBackend(ISystemDnsProcessExecutor executor, string service, string ipv4 = "127.0.0.1", string ipv6 = "::1")
    {
        ArgumentNullException.ThrowIfNull(executor);
        if (!IsValidServiceName(service))
            throw new ArgumentException("A macOS network service name is required and must be a safe single argument.", nameof(service));
        _executor = executor;
        _service = service;
        _ipv4 = ipv4;
        _ipv6 = ipv6;
    }

    /// <inheritdoc />
    public SystemDnsPlatform Platform => SystemDnsPlatform.MacOs;

    /// <inheritdoc />
    public string BackendId => "macos.networksetup.dns:" + _service;

    /// <inheritdoc />
    public string TargetDescription => "network service '" + _service + "'";

    /// <summary>Checks that a network service name is a safe single networksetup argument.</summary>
    public static bool IsValidServiceName(string? service)
    {
        if (string.IsNullOrEmpty(service) || service.Length > 128) return false;
        if (service[0] == '-' || char.IsWhiteSpace(service[0]) || char.IsWhiteSpace(service[^1])) return false;
        foreach (char c in service)
        {
            if (char.IsControl(c)) return false;
        }
        return true;
    }

    /// <inheritdoc />
    public async ValueTask<SystemDnsCapturedState> CaptureAsync(CancellationToken cancellationToken = default)
    {
        await EnsureServiceEnabledAsync(cancellationToken).ConfigureAwait(false);
        string[] servers = await GetServersAsync(cancellationToken).ConfigureAwait(false);
        var payload = new MacOsDnsPayload(_service, servers);
        bool alreadyDesired = SequenceEquals(servers, [_ipv4, _ipv6]);
        return new SystemDnsCapturedState(BackendId, Platform, JsonSerializer.Serialize(payload, s_payloadOptions), alreadyDesired);
    }

    /// <inheritdoc />
    public async ValueTask ApplyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        _ = Decode(original);
        await SetServersAsync([_ipv4, _ipv6], cancellationToken).ConfigureAwait(false);
        string[] current = await GetServersAsync(cancellationToken).ConfigureAwait(false);
        if (!SequenceEquals(current, [_ipv4, _ipv6]))
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "macOS did not report the requested loopback DNS servers after apply.");
    }

    /// <inheritdoc />
    public async ValueTask RestoreAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        MacOsDnsPayload payload = Decode(original);
        await SetServersAsync(payload.Servers, cancellationToken).ConfigureAwait(false);
        string[] current = await GetServersAsync(cancellationToken).ConfigureAwait(false);
        if (!SequenceEquals(current, payload.Servers))
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "macOS did not report the captured original DNS configuration after restore.");
    }

    /// <inheritdoc />
    public async ValueTask<SystemDnsStateMatch> ClassifyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        MacOsDnsPayload payload = Decode(original);
        string[] current = await GetServersAsync(cancellationToken).ConfigureAwait(false);
        if (SequenceEquals(current, payload.Servers))
            return SystemDnsStateMatch.Original;
        if (SequenceEquals(current, [_ipv4, _ipv6]))
            return SystemDnsStateMatch.Desired;
        return SystemDnsStateMatch.Foreign;
    }

    private async ValueTask EnsureServiceEnabledAsync(CancellationToken cancellationToken)
    {
        SystemDnsProcessResult result = await _executor.ExecuteAsync(new SystemDnsCommand(
            "networksetup", ["-listallnetworkservices"]), cancellationToken).ConfigureAwait(false);
        EnsureSuccess(result, "macOS network service listing");
        bool found = false;
        bool disabled = false;
        foreach (string line in SplitLines(result.StandardOutput))
        {
            string trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith("An asterisk", StringComparison.Ordinal))
                continue;
            bool isDisabled = trimmed.StartsWith('*', StringComparison.Ordinal);
            string name = isDisabled ? trimmed[1..].TrimStart() : trimmed;
            if (!string.Equals(name, _service, StringComparison.Ordinal))
                continue;
            found = true;
            disabled = isDisabled;
            break;
        }
        if (!found)
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The macOS network service '" + _service + "' was not found; check the service name in System Settings > Network.");
        if (disabled)
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The macOS network service '" + _service + "' is disabled; enable it or select another service.");
    }

    private async ValueTask<string[]> GetServersAsync(CancellationToken cancellationToken)
    {
        SystemDnsProcessResult result = await _executor.ExecuteAsync(new SystemDnsCommand(
            "networksetup", ["-getdnsservers", _service]), cancellationToken).ConfigureAwait(false);
        EnsureSuccess(result, "macOS DNS read for network service '" + _service + "'");
        string output = result.StandardOutput;
        if (output.Contains("There aren't any DNS Servers set on", StringComparison.OrdinalIgnoreCase))
            return [];
        string[] lines = SplitLines(output);
        var servers = new List<string>(lines.Length);
        foreach (string line in lines)
        {
            string trimmed = line.Trim();
            if (trimmed.Length == 0) continue;
            if (!IPAddress.TryParse(trimmed, out IPAddress? address))
                throw new SystemDnsBackendException(SystemDnsBackendError.MalformedOutput, "macOS returned an unexpected DNS server list for network service '" + _service + "'.");
            servers.Add(address.ToString());
        }
        if (servers.Count > 32)
            throw new SystemDnsBackendException(SystemDnsBackendError.MalformedOutput, "macOS returned too many DNS servers for network service '" + _service + "'.");
        return servers.ToArray();
    }

    private async ValueTask SetServersAsync(string[] servers, CancellationToken cancellationToken)
    {
        var arguments = new List<string> { "-setdnsservers", _service };
        if (servers.Length == 0)
            arguments.Add("Empty");
        else
            arguments.AddRange(servers);
        SystemDnsProcessResult result = await _executor.ExecuteAsync(
            new SystemDnsCommand("networksetup", arguments), cancellationToken).ConfigureAwait(false);
        EnsureSuccess(result, "macOS DNS update for network service '" + _service + "'");
    }

    private static string[] SplitLines(string text) =>
        text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n').Split('\n');

    private MacOsDnsPayload Decode(SystemDnsCapturedState state)
    {
        if (state is null || state.Platform != SystemDnsPlatform.MacOs)
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured state does not belong to the macOS backend.");
        MacOsDnsPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<MacOsDnsPayload>(state.Payload, s_payloadOptions);
        }
        catch (JsonException ex)
        {
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured macOS DNS state is not valid.", ex);
        }
        if (payload is null || !string.Equals(payload.Service, _service, StringComparison.Ordinal))
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured macOS DNS state names a different network service.");
        if (payload.Servers is null || payload.Servers.Length > 32)
            throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured macOS DNS server list is invalid.");
        foreach (string server in payload.Servers)
        {
            if (string.IsNullOrWhiteSpace(server) || !IPAddress.TryParse(server, out IPAddress? address))
                throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured macOS DNS server list contains an invalid address.");
            if (!string.Equals(server, address.ToString(), StringComparison.Ordinal))
                throw new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The captured macOS DNS server list is not in canonical form.");
        }
        return payload;
    }

    private static bool SequenceEquals(string[] left, string[] right)
    {
        if (left.Length != right.Length) return false;
        for (int index = 0; index < left.Length; index++)
        {
            if (!string.Equals(left[index], right[index], StringComparison.OrdinalIgnoreCase)) return false;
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
                what + " failed: administrator authorization is required to change macOS DNS settings.");
        throw new SystemDnsBackendException(SystemDnsBackendError.CommandFailed,
            what + " failed with exit code " + result.ExitCode.ToString(CultureInfo.InvariantCulture) + ".");
    }

    private static bool LooksLikePermissionFailure(string text)
    {
        string[] markers =
        [
            "must be root", "must be run as root", "authorization denied", "not authorized",
            "requires admin", "requires administrator", "permission denied", "could not be authenticated",
        ];
        foreach (string marker in markers)
        {
            if (text.Contains(marker, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private sealed record MacOsDnsPayload(string Service, string[] Servers);
}
