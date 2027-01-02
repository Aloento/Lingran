using System.Net;
using Lingran.Config;
using Lingran.Exit;
namespace Lingran.ServerHost;
/// <summary>
/// Default-deny ICMP echo exit policy derived from the server destination allow-list. ICMP has no
/// destination port, so a rule admits echo requests to any host inside its CIDR prefix.
/// </summary>
internal sealed class IcmpExitAllowlistAuthorizer : IIcmpExitAuthorizer
{
    private readonly AllowRule[] _rules;
    public IcmpExitAllowlistAuthorizer(IEnumerable<ExitAllowRuleConfig> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var parsed = new List<AllowRule>();
        foreach (ExitAllowRuleConfig rule in rules)
        {
            ArgumentNullException.ThrowIfNull(rule);
            int slash = rule.Cidr.IndexOf('/');
            if (slash <= 0
                || !IPAddress.TryParse(rule.Cidr[..slash], out IPAddress? network)
                || !int.TryParse(rule.Cidr[(slash + 1)..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int prefixLength)
                || prefixLength <= 0
                || prefixLength > (network.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32))
            {
                throw new ArgumentException("An exit allow rule has an invalid CIDR prefix.", nameof(rules));
            }
            parsed.Add(new AllowRule(network.GetAddressBytes(), prefixLength));
        }
        _rules = parsed.ToArray();
    }
    public bool IsAllowed(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        byte[] candidate = address.GetAddressBytes();
        foreach (AllowRule rule in _rules)
        {
            if (rule.Network.Length == candidate.Length && PrefixMatches(rule.Network, rule.PrefixLength, candidate))
                return true;
        }
        return false;
    }
    public ValueTask<bool> AuthorizeAsync(IcmpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(IsAllowed(context.Request.DestinationAddress));
    }
    private static bool PrefixMatches(byte[] network, int prefixLength, byte[] candidate)
    {
        int fullBytes = prefixLength / 8;
        for (int index = 0; index < fullBytes; index++)
        {
            if (network[index] != candidate[index]) return false;
        }
        int remainingBits = prefixLength % 8;
        if (remainingBits == 0) return true;
        byte mask = (byte)(0xFF << (8 - remainingBits));
        return (network[fullBytes] & mask) == (candidate[fullBytes] & mask);
    }
    private sealed record AllowRule(byte[] Network, int PrefixLength);
}