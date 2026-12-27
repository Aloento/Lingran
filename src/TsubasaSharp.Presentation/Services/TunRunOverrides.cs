using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.Presentation;

/// <summary>IPv6 behavior requested for one desktop TUN launch.</summary>
public enum TunIpv6Preference
{
    Auto,
    Off,
    Require,
}

/// <summary>
/// Runtime-only TUN options. They are passed to one launch, are never written to a profile or
/// capture preferences, and reset when the workspace is recreated. ViaPassword is a secret and is
/// redacted by record printing; it is handed to the child only through TSUBASA_VIA_PASSWORD.
/// </summary>
public sealed record TunRunOverrides
{
    public static TunRunOverrides Default { get; } = new();
    public TunIpv6Preference Ipv6 { get; init; } = TunIpv6Preference.Auto;
    public bool? CongestionControl { get; init; }
    public string? ViaHost { get; init; }
    public int? ViaPort { get; init; }
    public string? ViaPassword { get; init; }

    /// <summary>Validates structural invariants without resolving DNS or touching a network.</summary>
    public void Validate()
    {
        if (!Enum.IsDefined(Ipv6))
            throw new ArgumentException("The TUN IPv6 preference is not valid.", nameof(Ipv6));
        string? host = string.IsNullOrWhiteSpace(ViaHost) ? null : ViaHost.Trim();
        bool hasPort = ViaPort.HasValue;
        if (host is null && (hasPort || !string.IsNullOrEmpty(ViaPassword)))
            throw new ArgumentException("Via requires both a host and a port.", nameof(ViaHost));
        if (host is not null && !hasPort)
            throw new ArgumentException("Via requires both a host and a port.", nameof(ViaPort));
        if (host is null) return;
        if (ViaPort is not (>= 1 and <= 65535))
            throw new ArgumentException("The Via port must be between 1 and 65535.", nameof(ViaPort));
        bool hasWhitespace = host.Any(char.IsWhiteSpace);
        bool hasForbiddenDelimiter = host.IndexOfAny(['[', ']', '/']) >= 0;
        bool hasColon = host.Contains(':', StringComparison.Ordinal);
        if (hasWhitespace || hasForbiddenDelimiter || hasColon && !IPAddress.TryParse(host, out _) || Uri.CheckHostName(host) == UriHostNameType.Unknown)
            throw new ArgumentException("Enter a Via hostname or IP literal without brackets or a port.", nameof(ViaHost));
    }

    /// <summary>Formats HOST:PORT for the CLI, bracketing an IPv6 literal without changing DNS names.</summary>
    public string? FormatViaEndpoint()
    {
        Validate();
        if (string.IsNullOrWhiteSpace(ViaHost)) return null;
        string host = ViaHost.Trim();
        return IPAddress.TryParse(host, out IPAddress? address) && address.AddressFamily == AddressFamily.InterNetworkV6
            ? "[" + host + "]:" + ViaPort!.Value.ToString(CultureInfo.InvariantCulture)
            : host + ":" + ViaPort!.Value.ToString(CultureInfo.InvariantCulture);
    }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Ipv6 = ").Append(Ipv6);
        builder.Append(", CongestionControl = ").Append(CongestionControl);
        builder.Append(", ViaHost = ").Append(ViaHost);
        builder.Append(", ViaPort = ").Append(ViaPort);
        builder.Append(", ViaPassword = ").Append(ViaPassword is null ? "<null>" : "[REDACTED]");
        return true;
    }
}
