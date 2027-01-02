using System.Net;
using Lingran.Config;
using Lingran.Exit;

namespace Lingran.ServerHost;

/// <summary>
/// Default-deny UDP and ICMP exit policy derived from the validated server config allow-list. A UDP exit request is
/// admitted only when its numeric IP address is inside a canonical CIDR prefix and its port is explicitly listed.
/// An ICMP echo request has no port, so it is admitted only when its numeric destination is inside a canonical
/// CIDR prefix in the same allow-list. This class performs no I/O and never resolves names.
/// </summary>
internal sealed class UdpExitAllowlistAuthorizer : IUdpExitAuthorizer, IIcmpExitAuthorizer
{
    private readonly TcpExitAllowlistAuthorizer _numericRules;

    public UdpExitAllowlistAuthorizer(IEnumerable<ExitAllowRuleConfig> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        _numericRules = new TcpExitAllowlistAuthorizer(rules);
    }

    /// <summary>True only for an exact numeric prefix-and-port match; anything else is denied.</summary>
    public bool IsAllowed(IPAddress address, int port) => _numericRules.IsAllowed(address, port);

    /// <summary>True only when the numeric destination is inside a configured CIDR prefix.</summary>
    public bool IsAddressAllowed(IPAddress address) => _numericRules.IsAddressAllowed(address);

    public ValueTask<bool> AuthorizeAsync(
        UdpExitAuthorizationContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(
            IsAllowed(context.Request.DestinationAddress, context.Request.DestinationPort));
    }

    public ValueTask<bool> AuthorizeAsync(
        IcmpExitAuthorizationContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(IsAddressAllowed(context.Request.DestinationAddress));
    }
}
