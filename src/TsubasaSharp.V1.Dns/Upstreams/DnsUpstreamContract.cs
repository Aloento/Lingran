namespace TsubasaSharp.V1.Dns;

/// <summary>Why an encrypted upstream query failed.</summary>
public enum DnsUpstreamFailure
{
    /// <summary>No trusted bootstrap address was available, or the bootstrap source failed.</summary>
    Bootstrap,
    Connection,
    Tls,
    Timeout,
    HttpStatus,
    MediaType,
    ResponseTooLarge,
    Protocol,
    Io,
}

/// <summary>A failure while resolving through an upstream. Callers must not treat this as a reason to use plaintext DNS or another pool.</summary>
public sealed class DnsUpstreamException : Exception
{
    public DnsUpstreamException(DnsUpstreamFailure failure, string message, Exception? innerException = null, int? httpStatusCode = null)
        : base(message, innerException)
    {
        Failure = failure;
        HttpStatusCode = httpStatusCode;
    }

    public DnsUpstreamFailure Failure { get; }

    public int? HttpStatusCode { get; }
}

/// <summary>A recursive upstream. Implementations must validate the transaction ID and question of every response.</summary>
public interface IDnsUpstream
{
    ValueTask<DnsMessage> QueryAsync(DnsMessage query, CancellationToken cancellationToken = default);
}

/// <summary>Checks that a response belongs to the exact query that was sent.</summary>
public static class DnsResponseValidator
{
    public static void Validate(DnsMessage query, DnsMessage response)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(response);
        if (!query.IsQuery)
        {
            throw new ArgumentException("The query passed to an upstream must have QR=0.", nameof(query));
        }

        if (query.Questions.Count != 1)
        {
            throw new ArgumentException("The query passed to an upstream must have exactly one question.", nameof(query));
        }

        if (!response.IsResponse)
        {
            throw Protocol("The upstream packet is not a response (QR=0).");
        }

        if (response.Id != query.Id)
        {
            throw Protocol("The upstream response transaction ID does not match the query.");
        }

        if (response.Opcode != query.Opcode)
        {
            throw Protocol("The upstream response opcode does not match the query.");
        }

        if (response.Questions.Count != 1 || !response.Questions[0].Matches(query.Questions[0]))
        {
            throw Protocol("The upstream response question does not match the query.");
        }

        if (response.Truncated)
        {
            throw Protocol("The upstream returned a truncated response on a stream transport.");
        }
    }

    private static DnsUpstreamException Protocol(string message) => new(DnsUpstreamFailure.Protocol, message);
}
