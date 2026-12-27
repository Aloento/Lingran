namespace TsubasaSharp.V1.Dns;

/// <summary>
/// Reduces an upstream reply to the records that belong to the query: the CNAME chain to the
/// requested name, matching answers and an enclosing SOA. Unrelated records are dropped so a
/// compromised upstream cannot inject cache entries for other names.
/// </summary>
public static class DnsResponseFilter
{
    public const int MaxCnameChain = 16;

    public static DnsMessage Filter(DnsMessage query, DnsMessage response)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(response);
        if (query.Questions.Count != 1)
        {
            throw new ArgumentException("The query must contain exactly one question.", nameof(query));
        }

        DnsQuestion question = query.Questions[0];
        var result = new DnsMessage
        {
            Id = 0,
            IsResponse = true,
            Opcode = response.Opcode,
            AuthoritativeAnswer = response.AuthoritativeAnswer,
            Truncated = response.Truncated,
            RecursionDesired = response.RecursionDesired,
            RecursionAvailable = response.RecursionAvailable,
            ZeroFlag = response.ZeroFlag,
            AuthenticData = response.AuthenticData,
            CheckingDisabled = response.CheckingDisabled,
            Rcode = response.Rcode,
            Edns = response.Edns is null ? null : new DnsEdns(response.Edns.UdpPayloadSize, response.Edns.DnssecOk, response.Edns.Flags, response.Edns.Version, response.Edns.Options)
            {
                ExtendedRcode = response.Edns.ExtendedRcode,
            },
        };
        result.Questions.Add(question);

        DnsName current = question.Name;
        for (int depth = 0; depth <= MaxCnameChain; depth++)
        {
            bool foundAddressRecords = false;
            foreach (DnsRecord record in response.Answers)
            {
                if (record.Type == question.Type && record.Class == question.Class && record.Name.Equals(current))
                {
                    result.Answers.Add(record);
                    foundAddressRecords = true;
                }
            }

            if (foundAddressRecords || question.Type == DnsRecordType.CNAME)
            {
                break;
            }

            DnsRecord? cname = null;
            foreach (DnsRecord record in response.Answers)
            {
                if (record.Type == DnsRecordType.CNAME && record.Class == question.Class && record.Name.Equals(current))
                {
                    cname = record;
                    break;
                }
            }

            if (cname is null || depth == MaxCnameChain || !cname.TryGetSingleName(out DnsName? target) || target is null)
            {
                break;
            }

            result.Answers.Add(cname);
            current = target;
        }

        foreach (DnsRecord record in response.Authority)
        {
            if (record.Type == DnsRecordType.SOA && record.Class == question.Class && question.Name.IsSubdomainOf(record.Name))
            {
                result.Authority.Add(record);
                break;
            }
        }

        // Additional records are intentionally dropped: glue and unsolicited additional data
        // cannot be attributed to this question. EDNS lives in DnsMessage.Edns and is preserved.
        return result;
    }
}
