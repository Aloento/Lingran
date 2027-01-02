using System.Net;
using Lingran.Config;
using Lingran.Exit;

namespace Lingran.ServerHost;

/// <summary>
/// Default-deny exit policy derived from a validated server config allowlist. A TCP exit request is admitted only
/// when both its numeric IP address is inside a canonical CIDR prefix and its port is explicitly listed.
/// This class performs no I/O and never resolves names.
/// </summary>
internal sealed class TcpExitAllowlistAuthorizer : ITcpExitAuthorizer
{
    private readonly AllowRule[] _rules;

    public TcpExitAllowlistAuthorizer(IEnumerable<ExitAllowRuleConfig> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var parsed = new List<AllowRule>();
        foreach (var rule in rules)
        {
            ArgumentNullException.ThrowIfNull(rule);
            var slash = rule.Cidr.IndexOf('/');
            if (slash <= 0
                || !IPAddress.TryParse(rule.Cidr[..slash], out var network)
                || !int.TryParse(rule.Cidr[(slash + 1)..], System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out var prefixLength)
                || prefixLength <= 0
                || prefixLength > (network.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32))
            {
                throw new ArgumentException("An exit allow rule has an invalid CIDR prefix.", nameof(rules));
            }

            var ports = new HashSet<int>(rule.Ports);
            if (ports.Count == 0 || ports.Any(port => port is < 1 or > 65535))
                throw new ArgumentException("An exit allow rule has no valid ports.", nameof(rules));
            parsed.Add(new AllowRule(network.GetAddressBytes(), prefixLength, ports));
        }

        _rules = parsed.ToArray();
    }

    /// <summary>True only for an exact numeric prefix-and-port match; anything else is denied.</summary>
    public bool IsAllowed(IPAddress address, int port)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (port is < 1 or > 65535) return false;
        var candidate = address.GetAddressBytes();
        foreach (var rule in _rules)
        {
            if (rule.Network.Length == candidate.Length
                && rule.Ports.Contains(port)
                && PrefixMatches(rule.Network, rule.PrefixLength, candidate))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>True only when the numeric address is inside one of the configured canonical CIDR prefixes.</summary>
    public bool IsAddressAllowed(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var candidate = address.GetAddressBytes();
        foreach (var rule in _rules)
        {
            if (rule.Network.Length == candidate.Length
                && PrefixMatches(rule.Network, rule.PrefixLength, candidate))
            {
                return true;
            }
        }

        return false;
    }

    public ValueTask<bool> AuthorizeAsync(
        TcpExitAuthorizationContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(IsAllowed(context.Request.DestinationAddress, context.Request.DestinationPort));
    }

    private static bool PrefixMatches(byte[] network, int prefixLength, byte[] candidate)
    {
        var fullBytes = prefixLength / 8;
        for (var index = 0; index < fullBytes; index++)
        {
            if (network[index] != candidate[index]) return false;
        }

        var remainingBits = prefixLength % 8;
        if (remainingBits == 0) return true;
        var mask = (byte)(0xFF << (8 - remainingBits));
        return (network[fullBytes] & mask) == (candidate[fullBytes] & mask);
    }

    private sealed record AllowRule(byte[] Network, int PrefixLength, HashSet<int> Ports);
}
