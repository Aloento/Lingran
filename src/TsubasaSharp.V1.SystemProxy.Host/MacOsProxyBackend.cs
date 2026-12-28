using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using TsubasaSharp.V1.Entry.SystemProxy;

namespace TsubasaSharp.V1.SystemProxy.Host;

internal static class MacOsSettings
{
    internal static bool IsValidServiceName(string? service)
    {
        if (string.IsNullOrEmpty(service) || service.Length > 255) return false;
        if (service[0] == '-' || char.IsWhiteSpace(service[0]) || char.IsWhiteSpace(service[^1])) return false;
        foreach (char c in service)
        {
            if (char.IsControl(c)) return false;
        }
        return true;
    }

    internal static string[][] ExpectedCommands(string service, SystemProxyEndpoint endpoint)
    {
        string port = endpoint.Port.ToString(CultureInfo.InvariantCulture);
        return
        [
            ["-setwebproxy", service, endpoint.Host, port],
            ["-setsecurewebproxy", service, endpoint.Host, port],
            ["-setsocksfirewallproxy", service, endpoint.Host, port],
            ["-setproxybypassdomains", service, "localhost", "127.0.0.1", "::1"],
            ["-setwebproxystate", service, "on"],
            ["-setsecurewebproxystate", service, "on"],
            ["-setsocksfirewallproxystate", service, "on"],
        ];
    }
}

/// <summary>
/// macOS networksetup backend. It only invokes the injected executor with validated argument
/// vectors and remembers exact previous values encoded as canonical field values. The links
/// between network services and the active network path are a macOS decision; this backend does
/// not claim that a service change affects every interface.
/// </summary>
public sealed class MacOsProxyBackend : ISystemProxyBackend
{
    private const string WebEndpointField = "web.endpoint";
    private const string SecureWebEndpointField = "secureweb.endpoint";
    private const string SocksFirewallEndpointField = "socksfirewall.endpoint";
    private const string BypassDomainsField = "bypass.domains";
    private const string WebEnabledField = "web.enabled";
    private const string SecureWebEnabledField = "secureweb.enabled";
    private const string SocksFirewallEnabledField = "socksfirewall.enabled";
    private const int MaxBypassDomains = 256;

    private static readonly JsonSerializerOptions s_jsonOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false,
    };

    private readonly ISystemProxyProcessExecutor _executor;
    private readonly string _service;

    /// <summary>Creates a macOS backend for one exact network service name.</summary>
    public MacOsProxyBackend(ISystemProxyProcessExecutor executor, string networkService)
    {
        ArgumentNullException.ThrowIfNull(executor);
        if (!MacOsSettings.IsValidServiceName(networkService))
            throw new ArgumentException("The networksetup network service name is not a valid single argument.", nameof(networkService));
        _executor = executor;
        _service = networkService;
    }

    /// <inheritdoc />
    public SystemProxyPlatform Platform => SystemProxyPlatform.MacOs;

    /// <inheritdoc />
    public string BackendId => "macos.networksetup:" + _service;

    private string FieldArea => "networksetup:" + _service;

    private enum ProxyKind
    {
        Web,
        SecureWeb,
        SocksFirewall,
    }

    private sealed record EndpointPayload(string? Host, int? Port);

    /// <inheritdoc />
    public SystemProxyChangeSet CreateChangeSet(SystemProxyPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (plan.Platform != Platform)
            throw new SystemProxyBackendException(SystemProxyBackendError.Unsupported, "The plan platform does not match this macOS backend.");
        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);
        if (!validation.IsValid) throw new SystemProxyPlanRejectedException(validation);
        if (!string.Equals(validation.NetworkService, _service, StringComparison.Ordinal))
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "The plan names a different macOS network service.");
        string endpoint = EncodeEndpoint(plan.Endpoint.Host, plan.Endpoint.Port);
        string bypass = JsonSerializer.Serialize(new[] { "localhost", "127.0.0.1", "::1" });
        SystemProxyFieldMutation[] mutations =
        [
            Mutation(WebEndpointField, endpoint),
            Mutation(SecureWebEndpointField, endpoint),
            Mutation(SocksFirewallEndpointField, endpoint),
            Mutation(BypassDomainsField, bypass),
            Mutation(WebEnabledField, "on"),
            Mutation(SecureWebEnabledField, "on"),
            Mutation(SocksFirewallEnabledField, "on"),
        ];
        return new SystemProxyChangeSet(Platform, BackendId, SystemProxyPlanIntent.Enable, plan.Endpoint, validation.Notes, mutations);
    }

    /// <inheritdoc />
    public async ValueTask<SystemProxySettingValue?> ReadAsync(SystemProxyFieldKey key, CancellationToken cancellationToken = default)
    {
        ValidateFieldKey(key);
        if (key.Name == BypassDomainsField)
            return SystemProxySettingValue.FromString(await ReadBypassAsync(cancellationToken).ConfigureAwait(false));
        (ProxyKind kind, bool enabledField) = ResolveProxyField(key.Name);
        ProxySnapshot snapshot = await ReadProxyAsync(kind, cancellationToken).ConfigureAwait(false);
        return enabledField
            ? SystemProxySettingValue.FromString(snapshot.Enabled ? "on" : "off")
            : SystemProxySettingValue.FromString(EncodeEndpoint(snapshot.Server, snapshot.Port));
    }

    /// <inheritdoc />
    public async ValueTask WriteAsync(SystemProxyFieldKey key, SystemProxySettingValue? value, CancellationToken cancellationToken = default)
    {
        ValidateFieldKey(key);
        if (value is null || value.Kind != SystemProxyValueKind.String || value.StringValue is null)
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "A macOS proxy field requires a string value.");
        SystemProxyCommand command;
        if (key.Name == BypassDomainsField)
        {
            string[] domains = ParseBypass(value.StringValue);
            if (domains.Length == 0)
            {
                command = new SystemProxyCommand("networksetup", ["-setproxybypassdomains", _service, "Empty"]);
            }
            else
            {
                string[] args = new string[domains.Length + 2];
                args[0] = "-setproxybypassdomains";
                args[1] = _service;
                domains.CopyTo(args, 2);
                command = new SystemProxyCommand("networksetup", args);
            }
        }
        else
        {
            (ProxyKind kind, bool enabledField) = ResolveProxyField(key.Name);
            if (enabledField)
            {
                if (value.StringValue is not ("on" or "off"))
                    throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "A networksetup state value must be on or off.");
                command = new SystemProxyCommand("networksetup", [StateCommand(kind, set: true), _service, value.StringValue]);
            }
            else
            {
                EndpointPayload payload = ParseEndpoint(value.StringValue);
                command = new SystemProxyCommand("networksetup",
                    [ProxyCommand(kind, set: true), _service, payload.Host!, payload.Port!.Value.ToString(CultureInfo.InvariantCulture)]);
            }
        }
        SystemProxyProcessResult result = await _executor.ExecuteAsync(command, cancellationToken).ConfigureAwait(false);
        EnsureSuccess(result, "networksetup write");
    }

    private SystemProxyFieldMutation Mutation(string name, string value) =>
        new(new SystemProxyFieldKey(FieldArea, name), SystemProxySettingValue.FromString(value));

    private void ValidateFieldKey(SystemProxyFieldKey key)
    {
        if (!string.Equals(key.Area, FieldArea, StringComparison.Ordinal) || !IsKnownField(key.Name))
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "The field is not one of the seven fields for this macOS network service.");
    }

    private static bool IsKnownField(string name) => name is WebEndpointField or SecureWebEndpointField
        or SocksFirewallEndpointField or BypassDomainsField
        or WebEnabledField or SecureWebEnabledField or SocksFirewallEnabledField;

    private static (ProxyKind Kind, bool EnabledField) ResolveProxyField(string name) => name switch
    {
        WebEndpointField => (ProxyKind.Web, false),
        SecureWebEndpointField => (ProxyKind.SecureWeb, false),
        SocksFirewallEndpointField => (ProxyKind.SocksFirewall, false),
        WebEnabledField => (ProxyKind.Web, true),
        SecureWebEnabledField => (ProxyKind.SecureWeb, true),
        SocksFirewallEnabledField => (ProxyKind.SocksFirewall, true),
        _ => throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "The field is not a macOS proxy endpoint or state field."),
    };

    private static string ProxyCommand(ProxyKind kind, bool set) => (kind, set) switch
    {
        (ProxyKind.Web, true) => "-setwebproxy",
        (ProxyKind.Web, false) => "-getwebproxy",
        (ProxyKind.SecureWeb, true) => "-setsecurewebproxy",
        (ProxyKind.SecureWeb, false) => "-getsecurewebproxy",
        (ProxyKind.SocksFirewall, true) => "-setsocksfirewallproxy",
        _ => "-getsocksfirewallproxy",
    };

    private static string StateCommand(ProxyKind kind, bool set) => (kind, set) switch
    {
        (ProxyKind.Web, true) => "-setwebproxystate",
        (ProxyKind.SecureWeb, true) => "-setsecurewebproxystate",
        (ProxyKind.SocksFirewall, true) => "-setsocksfirewallproxystate",
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    private sealed record ProxySnapshot(bool Enabled, string Server, int Port);

    private async ValueTask<ProxySnapshot> ReadProxyAsync(ProxyKind kind, CancellationToken cancellationToken)
    {
        SystemProxyProcessResult result = await _executor.ExecuteAsync(Command(ProxyCommand(kind, set: false), _service), cancellationToken).ConfigureAwait(false);
        EnsureSuccess(result, "networksetup read");
        return ParseProxyOutput(result.StandardOutput);
    }

    private static ProxySnapshot ParseProxyOutput(string output)
    {
        bool hasEnabled = false, hasServer = false, hasPort = false;
        bool enabled = false;
        string? server = null;
        int port = 0;
        foreach (string rawLine in output.Split('\n'))
        {
            string line = rawLine.TrimEnd('\r');
            if (line.Trim().Length == 0) continue;
            int colon = line.IndexOf(':');
            if (colon < 0) throw Malformed("networksetup returned an unrecognized proxy description.");
            string name = line[..colon].Trim();
            string text = line[(colon + 1)..].Trim();
            switch (name)
            {
                case "Enabled":
                    if (hasEnabled || text is not ("Yes" or "No")) throw Malformed("networksetup returned an invalid Enabled value.");
                    enabled = text == "Yes";
                    hasEnabled = true;
                    break;
                case "Server":
                    if (hasServer || !SystemProxyPlanValidator.IsSafeText(text, true, SystemProxyPlanValidator.MaxValueLength))
                        throw Malformed("networksetup returned an invalid Server value.");
                    server = text;
                    hasServer = true;
                    break;
                case "Port":
                    if (hasPort || !int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out port) || port is < 0 or > 65535)
                        throw Malformed("networksetup returned an invalid Port value.");
                    hasPort = true;
                    break;
                case "Authenticated Proxy Enabled":
                    break;
                default:
                    throw Malformed("networksetup returned an unknown proxy field.");
            }
        }
        if (!hasEnabled || !hasServer || !hasPort || server is null)
            throw Malformed("networksetup output did not contain Enabled, Server and Port.");
        return new ProxySnapshot(enabled, server, port);
    }

    private async ValueTask<string> ReadBypassAsync(CancellationToken cancellationToken)
    {
        SystemProxyProcessResult result = await _executor.ExecuteAsync(Command("-getproxybypassdomains", _service), cancellationToken).ConfigureAwait(false);
        EnsureSuccess(result, "networksetup bypass read");
        string text = result.StandardOutput.Trim();
        if (text.Length == 0 || text.Contains("aren't any bypass domains", StringComparison.OrdinalIgnoreCase))
            return "[]";
        var domains = new List<string>();
        foreach (string rawLine in text.Split('\n'))
        {
            string domain = rawLine.Trim();
            if (domain.Length == 0) continue;
            if (!SystemProxyPlanValidator.IsSafeText(domain, false, SystemProxyPlanValidator.MaxValueLength) || domain == "Empty")
                throw Malformed("networksetup returned an invalid bypass domain list.");
            domains.Add(domain);
            if (domains.Count > MaxBypassDomains)
                throw Malformed("networksetup returned too many bypass domains to snapshot safely.");
        }
        return JsonSerializer.Serialize(domains.ToArray());
    }

    private static string EncodeEndpoint(string host, int port) =>
        JsonSerializer.Serialize(new EndpointPayload(host, port));

    private static EndpointPayload ParseEndpoint(string text)
    {
        EndpointPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<EndpointPayload>(text, s_jsonOptions);
        }
        catch (JsonException)
        {
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "The stored macOS endpoint value is not valid JSON.");
        }
        if (payload is null || payload.Host is null || payload.Port is null
            || payload.Port is < 0 or > 65535
            || !SystemProxyPlanValidator.IsSafeText(payload.Host, false, SystemProxyPlanValidator.MaxValueLength))
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "The stored macOS endpoint value is not a valid host and port pair.");
        return payload;
    }

    private static string[] ParseBypass(string text)
    {
        string[]? domains;
        try
        {
            domains = JsonSerializer.Deserialize<string[]>(text, s_jsonOptions);
        }
        catch (JsonException)
        {
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "The stored macOS bypass list is not valid JSON.");
        }
        if (domains is null || domains.Length > MaxBypassDomains)
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "The stored macOS bypass list is invalid.");
        foreach (string domain in domains)
        {
            if (!SystemProxyPlanValidator.IsSafeText(domain, false, SystemProxyPlanValidator.MaxValueLength) || domain == "Empty")
                throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "A stored macOS bypass domain is not a safe single argument.");
        }
        return domains;
    }

    private static SystemProxyCommand Command(string verb, string service) =>
        new("networksetup", [verb, service]);

    private static void EnsureSuccess(SystemProxyProcessResult result, string what)
    {
        if (result.ExitCode != 0)
            throw new SystemProxyBackendException(SystemProxyBackendError.CommandFailed,
                what + " failed with exit code " + result.ExitCode.ToString(CultureInfo.InvariantCulture) + ".");
    }

    private static SystemProxyBackendException Malformed(string message) =>
        new(SystemProxyBackendError.MalformedOutput, message);
}
