using System.Globalization;

namespace TsubasaSharp.Client.Core;

/// <summary>One unresolved, ordered client endpoint. Hosts are never DNS-resolved by the parser.</summary>
public readonly record struct EndpointSpec(string Host, int Port)
{
    public override string ToString() => (Host.Contains(':', StringComparison.Ordinal) ? "[" + Host + "]" : Host)
        + ":" + Port.ToString(CultureInfo.InvariantCulture);
}

/// <summary>
/// Pure syntax shared by the CLI, profile validation and server setup. No DNS or socket I/O occurs here.
/// Client endpoints are comma-separated HOST:PORT entries and remain ordered. Listen endpoints are
/// HOST:PORT or HOST:FIRST-LAST, where FIRST &lt;= LAST and the inclusive range has at most <see cref="MaxListenPorts"/> ports.
/// </summary>
public static class EndpointSpecs
{
    public const int MaxListenPorts = 1024;
    public const int MaxClientEndpoints = 16;

    public static bool TryParseClientEndpoints(string? value, out EndpointSpec[] endpoints, out string error)
    {
        endpoints = Array.Empty<EndpointSpec>();
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(value)) { error = "expected at least one HOST:PORT"; return false; }
        string[] parts = value.Split(',');
        if (parts.Length == 0 || parts.Length > MaxClientEndpoints) { error = $"expected 1..{MaxClientEndpoints} comma-separated HOST:PORT endpoints"; return false; }
        var parsed = new EndpointSpec[parts.Length];
        for (int i = 0; i < parts.Length; i++)
        {
            string part = parts[i].Trim();
            if (!TryParseEndpoint(part, out parsed[i])) { error = $"expected HOST:PORT, got '{parts[i]}'"; return false; }
        }
        endpoints = parsed;
        return true;
    }

    public static bool TryParseEndpoint(string? value, out EndpointSpec endpoint)
    {
        endpoint = default;
        if (string.IsNullOrEmpty(value) || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))) return false;
        string host;
        string portText;
        if (value[0] == '[')
        {
            int close = value.IndexOf(']');
            if (close <= 1 || close + 1 >= value.Length || value[close + 1] != ':') return false;
            host = value[1..close];
            portText = value[(close + 2)..];
            if (host.Length == 0 || !host.Contains(':', StringComparison.Ordinal)) return false;
        }
        else
        {
            int colon = value.LastIndexOf(':');
            if (colon <= 0 || colon == value.Length - 1) return false;
            host = value[..colon];
            portText = value[(colon + 1)..];
            if (host.Contains(':', StringComparison.Ordinal) || host.Contains(']', StringComparison.Ordinal) || host[0] == '[') return false;
        }
        if (host == "*" || host.Any(c => c == '/' || c == '\\' || c == '[' || c == ']')) return false;
        if (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 1 or > 65535) return false;
        endpoint = new EndpointSpec(host, port);
        return true;
    }

    public static bool TryParseListen(string? value, out string host, out int firstPort, out int lastPort, out string error)
    {
        host = string.Empty;
        firstPort = 0;
        lastPort = 0;
        error = string.Empty;
        if (string.IsNullOrEmpty(value) || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
        { error = "listen must be HOST:PORT or HOST:FIRST-LAST"; return false; }
        string portsText;
        if (value[0] == '[')
        {
            int close = value.IndexOf(']');
            if (close <= 1 || close + 1 >= value.Length || value[close + 1] != ':') { error = "listen must be HOST:PORT or HOST:FIRST-LAST; bracket IPv6 literals."; return false; }
            host = value[1..close];
            portsText = value[(close + 2)..];
            if (!host.Contains(':', StringComparison.Ordinal)) { error = "bracket IPv6 listen hosts only."; return false; }
        }
        else
        {
            int colon = value.LastIndexOf(':');
            if (colon <= 0 || colon == value.Length - 1) { error = "listen must be HOST:PORT or HOST:FIRST-LAST."; return false; }
            host = value[..colon];
            portsText = value[(colon + 1)..];
            if (host.Contains(':', StringComparison.Ordinal)) { error = "listen: bracket IPv6 hosts, e.g. [::1]:40000-40031."; return false; }
        }
        if (host.Length == 0 || host.Any(c => c == '[' || c == ']' || c == '/' || c == '\\')) { error = "listen host must be an IP literal, '*' or 'localhost'."; return false; }
        int dash = portsText.IndexOf('-');
        string firstText = dash < 0 ? portsText : portsText[..dash];
        string lastText = dash < 0 ? portsText : portsText[(dash + 1)..];
        if (dash >= 0 && lastText.Contains('-', StringComparison.Ordinal)) { error = "listen port range must be FIRST-LAST."; return false; }
        if (!int.TryParse(firstText, NumberStyles.None, CultureInfo.InvariantCulture, out firstPort) || firstPort is < 1 or > 65535 ||
            !int.TryParse(lastText, NumberStyles.None, CultureInfo.InvariantCulture, out lastPort) || lastPort is < 1 or > 65535 || lastPort < firstPort)
        { error = $"listen port must be in 1..65535 and range First-Last must satisfy First <= Last, got '{value}'."; return false; }
        if (lastPort - firstPort + 1 > MaxListenPorts) { error = $"listen range may contain at most {MaxListenPorts} ports."; return false; }
        return true;
    }
}

/// <summary>
/// Ordered active-egress policy. Exactly one endpoint is active. A failure prefers later endpoints
/// in list order and wraps to earlier ones only after exhausting later candidates. Once established
/// on a backup, earlier endpoints are probed in original order for reversion. No results from
/// different servers are ever aggregated or load-balanced.
/// </summary>
public static class OrderedEndpointFailover
{
    public static int[] FailoverOrder(int count, int failedIndex)
    {
        if (count < 1 || failedIndex < 0 || failedIndex >= count) throw new ArgumentOutOfRangeException(nameof(failedIndex));
        var order = new int[count - 1];
        int at = 0;
        for (int index = failedIndex + 1; index < count; index++) order[at++] = index;
        for (int index = 0; index < failedIndex; index++) order[at++] = index;
        return order;
    }

    public static int[] RecoveryOrder(int activeIndex)
    {
        if (activeIndex < 0) throw new ArgumentOutOfRangeException(nameof(activeIndex));
        var order = new int[activeIndex];
        for (int index = 0; index < activeIndex; index++) order[index] = index;
        return order;
    }
}
