namespace TsubasaSharp.V1.Dns;

/// <summary>A DNS query pipeline. A null result means the packet must be dropped (for example, a response sent as a query).</summary>
public interface IDnsResolver
{
    ValueTask<DnsMessage?> ResolveAsync(DnsMessage query, CancellationToken cancellationToken = default);
}
