using System.Net;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Exit;

namespace TsubasaSharp.V1.ServerHost;

/// <summary>
/// Default-deny UDP exit policy derived from a validated server config allowlist. A UDP exit request is admitted
/// only when both its numeric IP address is inside a canonical CIDR prefix and its port is explicitly listed in the
/// independent <c>udpExit.allow</c> list. TCP allow rules are never consulted. This class performs no I/O and never
/// resolves names.
/// </summary>
internal sealed class HttpLaneUdpExitAllowlistAuthorizer : IUdpExitAuthorizer
{
    private readonly HttpLaneTcpExitAllowlistAuthorizer _numericRules;

    public HttpLaneUdpExitAllowlistAuthorizer(IEnumerable<HttpLaneAllowRuleConfig> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        _numericRules = new HttpLaneTcpExitAllowlistAuthorizer(rules);
    }

    /// <summary>True only for an exact numeric prefix-and-port match; anything else is denied.</summary>
    public bool IsAllowed(IPAddress address, int port) => _numericRules.IsAllowed(address, port);

    public ValueTask<bool> AuthorizeAsync(
        UdpExitAuthorizationContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(
            IsAllowed(context.Request.DestinationAddress, context.Request.DestinationPort));
    }
}
