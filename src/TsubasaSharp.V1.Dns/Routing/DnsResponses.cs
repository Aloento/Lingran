namespace TsubasaSharp.V1.Dns;

/// <summary>Builders for DNS replies generated locally by the resolver.</summary>
public static class DnsResponses
{
    /// <summary>Builds a reply that echoes the transaction ID, opcode, RD flag, questions and (if present) EDNS payload size.</summary>
    public static DnsMessage Create(DnsMessage query, DnsRcode rcode, bool authoritative = false, bool recursionAvailable = true)
    {
        ArgumentNullException.ThrowIfNull(query);
        var response = new DnsMessage
        {
            Id = query.Id,
            IsResponse = true,
            Opcode = query.Opcode,
            AuthoritativeAnswer = authoritative,
            RecursionDesired = query.RecursionDesired,
            RecursionAvailable = recursionAvailable,
            Rcode = rcode,
        };
        response.Questions.AddRange(query.Questions);
        if (query.Edns is { } edns)
        {
            DnsEdns responseEdns = new(edns.UdpPayloadSize, edns.DnssecOk, flags: 0, version: 0);
            if ((int)rcode > 15)
            {
                responseEdns = new DnsEdns(edns.UdpPayloadSize, edns.DnssecOk, flags: 0, version: 0)
                {
                    ExtendedRcode = (byte)((int)rcode >> 4),
                };
            }
            response.Edns = responseEdns;
        }

        return response;
    }

    public static DnsMessage Error(DnsMessage query, DnsRcode rcode) => Create(query, rcode);

    /// <summary>Checks whether an incoming message is a standard single-question query with a supported EDNS version. Returns null when valid.</summary>
    public static DnsMessage? ValidateQuery(DnsMessage query)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (query.IsResponse)
        {
            return null;
        }

        if (query.Opcode != 0)
        {
            return Error(query, DnsRcode.NotImplemented);
        }

        if (query.Questions.Count != 1)
        {
            return Error(query, DnsRcode.FormatError);
        }

        if (query.Edns is { Version: > 0 })
        {
            return Error(query, DnsRcode.BadVersion);
        }

        return null;
    }
}
