using System.Security.Cryptography;

namespace TsubasaSharp.V1.Dns;

/// <summary>Builds recursive queries with unpredictable transaction IDs.</summary>
public static class DnsQueryFactory
{
    public static ushort CreateTransactionId() => checked((ushort)RandomNumberGenerator.GetInt32(0, 65536));

    public static DnsMessage CreateQuery(
        DnsQuestion question,
        ushort? transactionId = null,
        bool recursionDesired = true,
        DnsEdns? edns = null)
    {
        ArgumentNullException.ThrowIfNull(question);
        var query = new DnsMessage
        {
            Id = transactionId ?? CreateTransactionId(),
            IsResponse = false,
            Opcode = 0,
            RecursionDesired = recursionDesired,
            Edns = edns,
        };
        query.Questions.Add(question);
        return query;
    }

    public static DnsMessage CreateQuery(
        DnsName name,
        DnsRecordType type,
        DnsClass @class = DnsClass.IN,
        ushort? transactionId = null,
        bool recursionDesired = true,
        DnsEdns? edns = null)
    {
        ArgumentNullException.ThrowIfNull(name);
        return CreateQuery(new DnsQuestion(name, type, @class), transactionId, recursionDesired, edns);
    }
}
