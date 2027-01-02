using System.Net;
using Lingran.Config;
using Lingran.Exit;

namespace Lingran.ServerHost;

/// <summary>
/// Default-deny UDP exit policy derived from the validated server config allow-list. A UDP exit request is
/// admitted only when its numeric IP address is inside a canonical CIDR prefix and its port is explicitly listed;
/// the same numeric rules govern TCP and UDP exits. This class performs no I/O and never resolves names.
/// </summary>
internal sealed class UdpExitAllowlistAuthorizer : IUdpExitAuthorizer
{
    private readonly TcpExitAllowlistAuthorizer _numericRules;

    public UdpExitAllowlistAuthorizer(IEnumerable<ExitAllowRuleConfig> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        _numericRules = new TcpExitAllowlistAuthorizer(rules);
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
