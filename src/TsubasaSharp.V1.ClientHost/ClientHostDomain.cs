using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.Dns;
using TsubasaSharp.V1.Dns.Host;

namespace TsubasaSharp.V1.ClientHost;

/// <summary>Outcome of an explicit domain resolution attempt by a client host resolver.</summary>
public enum ClientHostDomainResolutionStatus
{
    /// <summary>The resolver completed; the returned addresses may be empty (no usable answer).</summary>
    Resolved,
    /// <summary>The resolver failed and returned no trustworthy addresses.</summary>
    Failed,
    /// <summary>The resolver gave up because its deadline expired.</summary>
    TimedOut,
}

/// <summary>
/// A bounded, address-ordered result from a <see cref="IClientHostDomainResolver"/>. Only a Resolved result
/// carries addresses, and the client host still evaluates policy against every address before use.
/// </summary>
public sealed class ClientHostDomainResolution
{
    private ClientHostDomainResolution(ClientHostDomainResolutionStatus status, IReadOnlyList<IPAddress> addresses)
    {
        Status = status;
        Addresses = addresses;
    }

    /// <summary>Whether resolution completed, failed, or timed out.</summary>
    public ClientHostDomainResolutionStatus Status { get; }

    /// <summary>Resolved addresses in resolver order; empty for Failed and TimedOut results.</summary>
    public IReadOnlyList<IPAddress> Addresses { get; }

    /// <summary>Creates a successful result carrying the supplied addresses in order, without duplicates.</summary>
    public static ClientHostDomainResolution Resolved(IEnumerable<IPAddress> addresses)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        var copy = new List<IPAddress>();
        var seen = new HashSet<IPAddress>();
        foreach (IPAddress address in addresses)
        {
            if (address is null)
                throw new ArgumentException("A resolved address cannot be null.", nameof(addresses));
            if (seen.Add(address))
                copy.Add(address);
        }
        return new ClientHostDomainResolution(ClientHostDomainResolutionStatus.Resolved, copy.ToArray());
    }

    /// <summary>Creates a failed result with no addresses.</summary>
    public static ClientHostDomainResolution Failed() =>
        new(ClientHostDomainResolutionStatus.Failed, Array.Empty<IPAddress>());

    /// <summary>Creates a timed-out result with no addresses.</summary>
    public static ClientHostDomainResolution TimedOut() =>
        new(ClientHostDomainResolutionStatus.TimedOut, Array.Empty<IPAddress>());
}

/// <summary>
/// Optional, explicitly configured resolver for domain targets on TCP CONNECT and SOCKS5 UDP ASSOCIATE entries. Implementations must
/// use only their caller-supplied configuration: never an implicit operating-system lookup, another resolver,
/// or a direct connect. They return all addresses they can obtain so IP policy can see each real address;
/// the client host alone decides whether resolution and any address are permitted.
/// </summary>
public interface IClientHostDomainResolver
{
    /// <summary>Resolves <paramref name="domain"/> without applying routing policy or dialling the destination.</summary>
    ValueTask<ClientHostDomainResolution> ResolveAsync(string domain, CancellationToken cancellationToken = default);
}

/// <summary>
/// Adapter over an explicitly constructed <see cref="DnsHost"/>. It uses the host's in-process resolver path,
/// so the same configured router, isolated pools, cache and upstream safety checks apply as listener traffic.
/// It queries A and AAAA through the same host and never retries another pool, transport or resolver. Ordinary
/// failures return a Failed result. The adapter does not own or dispose the host, which remains caller-owned.
/// Fake-IP enabled hosts are rejected by the underlying in-process resolver.
/// </summary>
public sealed class DnsHostDomainResolver : IClientHostDomainResolver
{
    private static readonly DnsRecordType[] AddressTypes = [DnsRecordType.A, DnsRecordType.AAAA];
    private readonly DnsHost _host;

    public DnsHostDomainResolver(DnsHost host)
    {
        ArgumentNullException.ThrowIfNull(host);
        _host = host;
    }

    /// <inheritdoc />
    public async ValueTask<ClientHostDomainResolution> ResolveAsync(string domain, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domain);
        if (domain.Length == 0
            || domain.Contains('\\', StringComparison.Ordinal)
            || !DnsName.TryParse(domain, out DnsName? name)
            || name is null
            || name.IsRoot)
        {
            return ClientHostDomainResolution.Failed();
        }

        var addresses = new List<IPAddress>();
        var seen = new HashSet<IPAddress>();
        foreach (DnsRecordType type in AddressTypes)
        {
            DnsMessage query = DnsQueryFactory.CreateQuery(name, type);
            DnsMessage? response;
            try
            {
                response = await _host.ResolveInProcessAsync(query, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return ClientHostDomainResolution.Failed();
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception)
            {
                return ClientHostDomainResolution.Failed();
            }

            if (!TryAppendAddresses(query, response, type, addresses, seen))
                return ClientHostDomainResolution.Failed();
        }

        return ClientHostDomainResolution.Resolved(addresses);
    }

    private static bool TryAppendAddresses(
        DnsMessage query, DnsMessage? response, DnsRecordType type, List<IPAddress> addresses, HashSet<IPAddress> seen)
    {
        if (response is null
            || !response.IsResponse
            || response.Id != query.Id
            || response.Opcode != query.Opcode
            || response.Rcode != DnsRcode.NoError
            || response.Truncated
            || response.Questions.Count != 1
            || !response.Questions[0].Matches(query.Questions[0]))
        {
            return false;
        }

        DnsMessage filtered;
        try
        {
            filtered = DnsResponseFilter.Filter(query, response);
        }
        catch (Exception)
        {
            return false;
        }

        foreach (DnsRecord record in filtered.Answers)
        {
            if (record.Type != type || record.Class != DnsClass.IN)
                continue;
            if (!record.TryGetAddress(out IPAddress? address) || address is null)
                return false;
            bool familyMatches = type == DnsRecordType.A
                ? address.AddressFamily == AddressFamily.InterNetwork
                : address.AddressFamily == AddressFamily.InterNetworkV6;
            if (!familyMatches)
                return false;
            if (seen.Add(address))
                addresses.Add(address);
        }

        return true;
    }
}
