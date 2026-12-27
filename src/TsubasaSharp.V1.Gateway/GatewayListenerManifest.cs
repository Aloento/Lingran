using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace TsubasaSharp.V1.Gateway;

/// <summary>The listener manifest is invalid. Messages identify only the field, never a value.</summary>
public sealed class GatewayListenerSchemaException : FormatException
{
    public GatewayListenerSchemaException(string message) : base(message)
    {
    }
}

public enum GatewayListenerNetwork
{
    Tcp,
    Udp,
}

public enum GatewayListenerProtocol
{
    Http1,
    Http2,
    Http3,
    Ts1Quic,
    FastTcp,
}

public enum GatewayListenerReachability
{
    Loopback,
    Private,
    PortForwarded,
    Public,
}

public sealed record GatewayListenerTls(string Certificate, IReadOnlyList<string> ServerNames);

/// <summary>
/// One declared server listener. BindAddress null means all addresses on InterfaceName; both null is not
/// allowed. The public endpoint is never inferred from the local bind. This is a declaration only: it
/// opens no socket and has no effect until an owner installs it.
/// </summary>
public sealed record GatewayListenerSpec(
    string Id,
    IPAddress? BindAddress,
    string? InterfaceName,
    int Port,
    GatewayListenerNetwork Network,
    IReadOnlyList<GatewayListenerProtocol> Protocols,
    IReadOnlyList<string> Carriers,
    IReadOnlyList<string> PublicHostNames,
    GatewayListenerTls Tls,
    GatewayListenerReachability Reachability,
    bool Enabled);

/// <summary>
/// The single validated source for server listener declarations. Both the firewall planner and later
/// socket/ACME adapters consume this model; neither should accept a second, hand-written port list.
/// </summary>
public sealed record GatewayListenerManifest(Uri? PublicEndpoint, IReadOnlyList<GatewayListenerSpec> Listeners)
{
    public const int MaximumListeners = 256;
    public const int MaximumValuesPerListener = 32;
    private const int MaximumJsonCharacters = 1_048_576;

    public static GatewayListenerManifest Parse(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            throw new GatewayListenerSchemaException("the listener manifest is empty.");
        }
        if (json.Length > MaximumJsonCharacters)
        {
            throw new GatewayListenerSchemaException("the listener manifest is too large.");
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 32,
            });
        }
        catch (JsonException)
        {
            throw new GatewayListenerSchemaException("the listener manifest is not valid JSON.");
        }

        using (document)
        {
            JsonElement root = document.RootElement;
            RequireKind(root, JsonValueKind.Object, "manifest");
            CheckObject(root, "manifest", "public_endpoint", "listeners");

            Uri? publicEndpoint = null;
            if (root.TryGetProperty("public_endpoint", out JsonElement endpoint))
            {
                publicEndpoint = ParsePublicEndpoint(endpoint);
            }

            JsonElement listenersElement = RequireProperty(root, "listeners", "manifest");
            if (listenersElement.ValueKind != JsonValueKind.Array)
            {
                throw Error("manifest.listeners must be an array.");
            }
            int count = listenersElement.GetArrayLength();
            if (count > MaximumListeners)
            {
                throw Error("manifest.listeners exceeds the supported count.");
            }

            var listeners = new List<GatewayListenerSpec>(count);
            int index = 0;
            foreach (JsonElement element in listenersElement.EnumerateArray())
            {
                listeners.Add(ParseListener(element, index));
                index++;
            }

            var manifest = new GatewayListenerManifest(publicEndpoint, listeners.ToArray());
            manifest.Validate();
            return manifest;
        }
    }

    /// <summary>Revalidates a manifest assembled in code with the same rules used by Parse.</summary>
    public void Validate()
    {
        if (PublicEndpoint is not null)
        {
            if (!PublicEndpoint.IsAbsoluteUri || PublicEndpoint.Scheme != Uri.UriSchemeHttps)
            {
                throw Error("manifest.public_endpoint must be an absolute https endpoint.");
            }
            if (string.IsNullOrEmpty(PublicEndpoint.Host) ||
                !string.IsNullOrEmpty(PublicEndpoint.UserInfo) ||
                !string.IsNullOrEmpty(PublicEndpoint.Query) ||
                !string.IsNullOrEmpty(PublicEndpoint.Fragment))
            {
                throw Error("manifest.public_endpoint must be a plain https endpoint without credentials, query, or fragment.");
            }
            _ = ValidateHostName(PublicEndpoint.Host, "manifest.public_endpoint.host");
        }

        if (Listeners is null)
        {
            throw Error("manifest.listeners must be an array.");
        }
        if (Listeners.Count > MaximumListeners)
        {
            throw Error("manifest.listeners exceeds the supported count.");
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < Listeners.Count; i++)
        {
            ValidateListener(Listeners[i], i);
            if (!ids.Add(Listeners[i].Id))
            {
                throw Error("manifest.listeners contains a duplicate id.");
            }
        }

        for (int a = 0; a < Listeners.Count; a++)
        {
            for (int b = a + 1; b < Listeners.Count; b++)
            {
                GatewayListenerSpec first = Listeners[a];
                GatewayListenerSpec second = Listeners[b];
                if (first.Port != second.Port || first.Network != second.Network) continue;
                if (!InterfacesOverlap(first.InterfaceName, second.InterfaceName)) continue;
                if (!FamiliesOverlap(first.BindAddress, second.BindAddress)) continue;
                if (!AddressesOverlap(first.BindAddress, second.BindAddress)) continue;
                throw Error("manifest.listeners contains overlapping listeners for the same port, transport, address family, and interface.");
            }
        }
    }

    private static GatewayListenerSpec ParseListener(JsonElement element, int index)
    {
        string path = "manifest.listeners[" + index.ToString(System.Globalization.CultureInfo.InvariantCulture) + "]";
        RequireKind(element, JsonValueKind.Object, path);
        CheckObject(element, path,
            "id", "bind", "interface", "port", "network", "protocols", "carriers",
            "public_hostnames", "tls", "reachability", "enabled");

        string id = RequiredString(element, "id", path);
        IPAddress? bind = null;
        if (element.TryGetProperty("bind", out JsonElement bindElement))
        {
            bind = ParseBindAddress(TakeString(bindElement, path + ".bind"), path + ".bind");
        }

        string? interfaceName = null;
        if (element.TryGetProperty("interface", out JsonElement interfaceElement))
        {
            interfaceName = TakeString(interfaceElement, path + ".interface");
        }

        JsonElement portElement = RequireProperty(element, "port", path);
        if (portElement.ValueKind != JsonValueKind.Number || !portElement.TryGetInt32(out int port))
        {
            throw Error(path + ".port must be an integer.");
        }

        GatewayListenerNetwork network = ParseNetwork(RequiredString(element, "network", path), path + ".network");

        JsonElement protocolsElement = RequireProperty(element, "protocols", path);
        if (protocolsElement.ValueKind != JsonValueKind.Array)
        {
            throw Error(path + ".protocols must be an array.");
        }
        var protocols = new List<GatewayListenerProtocol>();
        foreach (JsonElement item in protocolsElement.EnumerateArray())
        {
            string token = TakeString(item, path + ".protocols[]");
            protocols.Add(ParseProtocol(token, path + ".protocols[]"));
            if (protocols.Count > MaximumValuesPerListener) throw Error(path + ".protocols exceeds the supported count.");
        }

        var carriers = new List<string>();
        JsonElement carriersElement = RequireProperty(element, "carriers", path);
        if (carriersElement.ValueKind != JsonValueKind.Array)
        {
            throw Error(path + ".carriers must be an array.");
        }
        foreach (JsonElement item in carriersElement.EnumerateArray())
        {
            string carrier = TakeString(item, path + ".carriers[]");
            ValidateCarrier(carrier, path + ".carriers[]");
            carriers.Add(carrier);
            if (carriers.Count > MaximumValuesPerListener) throw Error(path + ".carriers exceeds the supported count.");
        }

        var publicHostNames = new List<string>();
        JsonElement hostElement = RequireProperty(element, "public_hostnames", path);
        if (hostElement.ValueKind != JsonValueKind.Array)
        {
            throw Error(path + ".public_hostnames must be an array.");
        }
        foreach (JsonElement item in hostElement.EnumerateArray())
        {
            string host = TakeString(item, path + ".public_hostnames[]");
            publicHostNames.Add(ValidateHostName(host, path + ".public_hostnames[]"));
            if (publicHostNames.Count > MaximumValuesPerListener) throw Error(path + ".public_hostnames exceeds the supported count.");
        }

        JsonElement tlsElement = RequireProperty(element, "tls", path);
        RequireKind(tlsElement, JsonValueKind.Object, path + ".tls");
        CheckObject(tlsElement, path + ".tls", "certificate", "server_names");
        string certificate = RequiredString(tlsElement, "certificate", path + ".tls");
        JsonElement namesElement = RequireProperty(tlsElement, "server_names", path + ".tls");
        if (namesElement.ValueKind != JsonValueKind.Array)
        {
            throw Error(path + ".tls.server_names must be an array.");
        }
        var serverNames = new List<string>();
        foreach (JsonElement item in namesElement.EnumerateArray())
        {
            serverNames.Add(ValidateHostName(TakeString(item, path + ".tls.server_names[]"), path + ".tls.server_names[]"));
            if (serverNames.Count > MaximumValuesPerListener) throw Error(path + ".tls.server_names exceeds the supported count.");
        }
        var tls = new GatewayListenerTls(certificate, serverNames.ToArray());

        GatewayListenerReachability reachability = ParseReachability(RequiredString(element, "reachability", path), path + ".reachability");

        JsonElement enabledElement = RequireProperty(element, "enabled", path);
        if (enabledElement.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw Error(path + ".enabled must be a boolean.");
        }
        bool enabled = enabledElement.GetBoolean();

        return new GatewayListenerSpec(id, bind, interfaceName, port, network, protocols.ToArray(), carriers.ToArray(),
            publicHostNames.ToArray(), tls, reachability, enabled);
    }

    private static void ValidateListener(GatewayListenerSpec spec, int index)
    {
        string path = "manifest.listeners[" + index.ToString(System.Globalization.CultureInfo.InvariantCulture) + "]";
        if (spec is null) throw Error(path + " must be an object.");
        ValidateId(spec.Id, path + ".id");
        if (spec.Port is < 1 or > 65535) throw Error(path + ".port must be between 1 and 65535.");

        if (spec.BindAddress is not null) ValidateBindAddress(spec.BindAddress, path + ".bind");
        if (spec.InterfaceName is not null) ValidateInterface(spec.InterfaceName, path + ".interface");
        if (spec.BindAddress is null && spec.InterfaceName is null)
        {
            throw Error(path + " must declare bind or interface.");
        }

        switch (spec.Network)
        {
            case GatewayListenerNetwork.Tcp:
            case GatewayListenerNetwork.Udp:
                break;
            default:
                throw Error(path + ".network is not supported.");
        }
        switch (spec.Reachability)
        {
            case GatewayListenerReachability.Loopback:
            case GatewayListenerReachability.Private:
            case GatewayListenerReachability.PortForwarded:
            case GatewayListenerReachability.Public:
                break;
            default:
                throw Error(path + ".reachability is not supported.");
        }

        if (spec.Protocols is null || spec.Protocols.Count == 0) throw Error(path + ".protocols must not be empty.");
        if (spec.Protocols.Count > MaximumValuesPerListener) throw Error(path + ".protocols exceeds the supported count.");
        var protocols = new HashSet<GatewayListenerProtocol>();
        foreach (GatewayListenerProtocol protocol in spec.Protocols)
        {
            if (!IsKnown(protocol) || !ProtocolFitsNetwork(protocol, spec.Network))
            {
                throw Error(path + ".protocols contains a protocol not supported by this transport.");
            }
            if (!protocols.Add(protocol)) throw Error(path + ".protocols contains a duplicate protocol.");
        }

        if (spec.Carriers is null || spec.Carriers.Count == 0) throw Error(path + ".carriers must not be empty.");
        if (spec.Carriers.Count > MaximumValuesPerListener) throw Error(path + ".carriers exceeds the supported count.");
        var carriers = new HashSet<string>(StringComparer.Ordinal);
        foreach (string carrier in spec.Carriers)
        {
            if (carrier is null) throw Error(path + ".carriers must contain strings.");
            ValidateCarrier(carrier, path + ".carriers[]");
            if (!carriers.Add(carrier)) throw Error(path + ".carriers contains a duplicate carrier.");
        }

        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (spec.PublicHostNames is null) throw Error(path + ".public_hostnames must be an array.");
        if (spec.PublicHostNames.Count > MaximumValuesPerListener) throw Error(path + ".public_hostnames exceeds the supported count.");
        foreach (string host in spec.PublicHostNames)
        {
            if (host is null) throw Error(path + ".public_hostnames must contain strings.");
            _ = ValidateHostName(host, path + ".public_hostnames[]");
            if (!hosts.Add(host.TrimEnd('.'))) throw Error(path + ".public_hostnames contains a duplicate hostname.");
        }
        if (hosts.Count == 0 && spec.Reachability != GatewayListenerReachability.Loopback)
        {
            throw Error(path + ".public_hostnames is required for a reachable listener.");
        }

        if (spec.Tls is null) throw Error(path + ".tls is required.");
        if (string.IsNullOrWhiteSpace(spec.Tls.Certificate) || spec.Tls.Certificate.Length > 256 ||
            spec.Tls.Certificate.Any(char.IsControl))
        {
            throw Error(path + ".tls.certificate is not a valid certificate profile identifier.");
        }
        if (spec.Tls.ServerNames is null || spec.Tls.ServerNames.Count == 0)
        {
            throw Error(path + ".tls.server_names must not be empty.");
        }
        if (spec.Tls.ServerNames.Count > MaximumValuesPerListener) throw Error(path + ".tls.server_names exceeds the supported count.");
        var serverNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string name in spec.Tls.ServerNames)
        {
            if (name is null) throw Error(path + ".tls.server_names must contain strings.");
            string normalized = ValidateHostName(name, path + ".tls.server_names[]");
            if (!serverNames.Add(normalized)) throw Error(path + ".tls.server_names contains a duplicate hostname.");
            if (!hosts.Contains(normalized)) throw Error(path + ".tls.server_names must also be declared in public_hostnames.");
        }
    }

    private static bool IsKnown(GatewayListenerProtocol protocol) => protocol is
        GatewayListenerProtocol.Http1 or GatewayListenerProtocol.Http2 or GatewayListenerProtocol.Http3 or
        GatewayListenerProtocol.Ts1Quic or GatewayListenerProtocol.FastTcp;

    private static bool ProtocolFitsNetwork(GatewayListenerProtocol protocol, GatewayListenerNetwork network) => network switch
    {
        GatewayListenerNetwork.Tcp => protocol is GatewayListenerProtocol.Http1 or GatewayListenerProtocol.Http2 or GatewayListenerProtocol.FastTcp,
        GatewayListenerNetwork.Udp => protocol is GatewayListenerProtocol.Http3 or GatewayListenerProtocol.Ts1Quic,
        _ => false,
    };

    private static GatewayListenerNetwork ParseNetwork(string text, string path) => text switch
    {
        "tcp" => GatewayListenerNetwork.Tcp,
        "udp" => GatewayListenerNetwork.Udp,
        _ => throw Error(path + " must be tcp or udp."),
    };

    private static GatewayListenerProtocol ParseProtocol(string text, string path) => text switch
    {
        "h1" => GatewayListenerProtocol.Http1,
        "h2" => GatewayListenerProtocol.Http2,
        "h3" => GatewayListenerProtocol.Http3,
        "ts1-quic" => GatewayListenerProtocol.Ts1Quic,
        "fasttcp" => GatewayListenerProtocol.FastTcp,
        _ => throw Error(path + " contains an unsupported protocol name."),
    };

    private static GatewayListenerReachability ParseReachability(string text, string path) => text switch
    {
        "loopback" => GatewayListenerReachability.Loopback,
        "private" => GatewayListenerReachability.Private,
        "port_forwarded" => GatewayListenerReachability.PortForwarded,
        "public" => GatewayListenerReachability.Public,
        _ => throw Error(path + " contains an unsupported reachability value."),
    };

    private static Uri ParsePublicEndpoint(JsonElement element)
    {
        string text = TakeString(element, "manifest.public_endpoint");
        if (!Uri.TryCreate(text, UriKind.Absolute, out Uri? uri) || uri.Scheme != Uri.UriSchemeHttps ||
            string.IsNullOrEmpty(uri.Host) || uri.HostNameType == UriHostNameType.Unknown ||
            !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw Error("manifest.public_endpoint must be a plain absolute https endpoint without credentials, query, or fragment.");
        }
        return uri;
    }

    private static IPAddress ParseBindAddress(string text, string path)
    {
        if (text.Contains('%')) throw Error(path + " must not carry an IPv6 scope identifier; declare interface instead.");
        if (!IPAddress.TryParse(text, out IPAddress? address) || address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            throw Error(path + " must be an IPv4 or IPv6 address.");
        }
        try { ValidateBindAddress(address, path); }
        catch (GatewayListenerSchemaException) { throw; }
        return address;
    }

    internal static void ValidateBindAddress(IPAddress address, string path)
    {
        if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            throw Error(path + " must be an IPv4 or IPv6 address.");
        }
        if (address.IsIPv4MappedToIPv6) throw Error(path + " must not be an IPv4-mapped IPv6 address.");
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
        {
            throw Error(path + " must not carry an IPv6 scope identifier; declare interface instead.");
        }
        if (IPAddress.IsLoopback(address)) return;
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return;
        byte[] bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            if (bytes[0] >= 224) throw Error(path + " must not be multicast or broadcast.");
        }
        else
        {
            if (bytes[0] == 0xff) throw Error(path + " must not be multicast.");
        }
    }

    internal static void ValidateId(string id, string path)
    {
        if (string.IsNullOrEmpty(id) || id.Length > 64) throw Error(path + " must be a non-empty identifier of at most 64 characters.");
        char first = id[0];
        if (!((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')))
        {
            throw Error(path + " must start with a lowercase ASCII letter or digit.");
        }
        foreach (char c in id)
        {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c is '-' or '_' or '.'))
            {
                throw Error(path + " contains unsupported characters.");
            }
        }
    }

    private static void ValidateCarrier(string carrier, string path)
    {
        if (string.IsNullOrEmpty(carrier) || carrier.Length > 64) throw Error(path + " must be a non-empty carrier identifier of at most 64 characters.");
        char first = carrier[0];
        if (!((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')))
        {
            throw Error(path + " must start with a lowercase ASCII letter or digit.");
        }
        foreach (char c in carrier)
        {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c is '-' or '_' or '.'))
            {
                throw Error(path + " contains unsupported characters.");
            }
        }
    }

    internal static void ValidateInterface(string name, string path)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 15 || name.Any(char.IsControl) || name.Contains('/') || name.Contains('\0'))
        {
            throw Error(path + " must be an interface name of at most 15 characters without control characters or slashes.");
        }
    }

    private static string ValidateHostName(string host, string path)
    {
        if (string.IsNullOrEmpty(host) || host.Length > 254) throw Error(path + " must be a non-empty hostname.");
        if (host.Contains(' ') || host.Any(char.IsControl)) throw Error(path + " must be a DNS hostname.");
        string normalized = host.EndsWith('.', StringComparison.Ordinal) ? host[..^1] : host;
        if (normalized.Length == 0 || normalized.Length > 253 || normalized.StartsWith('.') || normalized.EndsWith('.') ||
            normalized.Contains("..", StringComparison.Ordinal) || IPAddress.TryParse(normalized, out _))
        {
            throw Error(path + " must be a DNS hostname, not an IP literal.");
        }
        string lower = normalized.ToLowerInvariant();
        foreach (string label in lower.Split('.'))
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-')
            {
                throw Error(path + " is not a valid DNS hostname.");
            }
            foreach (char c in label)
            {
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
                {
                    throw Error(path + " is not a valid DNS hostname.");
                }
            }
        }
        return lower;
    }

    private static bool InterfacesOverlap(string? first, string? second) =>
        first is null || second is null || string.Equals(first, second, StringComparison.Ordinal);

    private static bool FamiliesOverlap(IPAddress? first, IPAddress? second) =>
        first is null || second is null || first.AddressFamily == second.AddressFamily;

    private static bool AddressesOverlap(IPAddress? first, IPAddress? second)
    {
        if (first is null || second is null) return true;
        if (first.AddressFamily != second.AddressFamily) return false;
        if (first.Equals(second)) return true;
        bool firstAny = first.Equals(first.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any);
        bool secondAny = second.Equals(second.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any);
        return firstAny || secondAny;
    }

    private static JsonElement RequireProperty(JsonElement element, string name, string path)
    {
        if (!element.TryGetProperty(name, out JsonElement value)) throw Error(path + "." + name + " is required.");
        return value;
    }

    private static string RequiredString(JsonElement element, string name, string path) =>
        TakeString(RequireProperty(element, name, path), path + "." + name);

    private static string TakeString(JsonElement element, string path)
    {
        if (element.ValueKind != JsonValueKind.String) throw Error(path + " must be a string.");
        string? text = element.GetString();
        if (text is null) throw Error(path + " must be a string.");
        return text;
    }

    private static void RequireKind(JsonElement element, JsonValueKind kind, string path)
    {
        if (element.ValueKind != kind) throw Error(path + " has the wrong JSON type.");
    }

    private static void CheckObject(JsonElement element, string path, params string[] allowed)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (!seen.Add(property.Name)) throw Error(path + " contains a duplicate field.");
            if (Array.IndexOf(allowed, property.Name) < 0) throw Error(path + " contains an unsupported field.");
        }
    }

    private static GatewayListenerSchemaException Error(string message) => new(message);
}
