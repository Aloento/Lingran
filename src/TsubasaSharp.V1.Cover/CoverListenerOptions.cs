using System.Net;

namespace TsubasaSharp.V1.Cover;

/// <summary>
/// One explicitly configured public HTTPS listener. Every enabled listener serves the same cover
/// mode on its own address and port. Disabled listeners are retained for configuration inspection
/// but are never bound. Use <see cref="CoverServerOptions.Listeners"/> to opt into multiple
/// listeners; the legacy single-listener properties remain the default for one listener.
/// </summary>
public sealed class CoverListenerOptions
{
    /// <summary>Stable operator-facing identifier, unique within the listener array.</summary>
    public string Id { get; init; } = string.Empty;

    /// <summary>Any local IPv4 or IPv6 address, including loopback, a specific interface or the unspecified address.</summary>
    public IPAddress ListenAddress { get; init; } = IPAddress.Any;

    /// <summary>Any TCP port from 1 to 65535, or 0 to ask the OS for an ephemeral port. Port 443 is not required.</summary>
    public int ListenPort { get; init; } = 443;

    public bool Enabled { get; init; } = true;

    public bool EnableHttp1 { get; init; } = true;

    public bool EnableHttp2 { get; init; } = true;

    /// <summary>
    /// Public DNS names declared for this listener's reachability and certificate planning. These
    /// names are descriptive metadata: requests are never routed or authorized by the Host header.
    /// </summary>
    public IReadOnlyList<string> PublicHostNames { get; init; } = [];
}
