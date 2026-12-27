using System.Net;

namespace TsubasaSharp.Dns.Tests;

internal static class DnsTestData
{
    public static DnsMessage Query(string name = "example.test", DnsType type = DnsType.A, ushort id = 0x1234, bool edns = false) =>
        DnsMessage.CreateQuery(name, type, DnsClass.IN, id, recursionDesired: true, ednsUdpSize: edns ? (ushort)1232 : null);

    public static DnsMessage AResponse(DnsMessage query, uint ttl, params string[] addresses)
    {
        string owner = query.Questions[0].Name;
        var answers = new DnsResourceRecord[addresses.Length];
        for (int i = 0; i < addresses.Length; i++)
            answers[i] = DnsResourceRecord.A(owner, ttl, IPAddress.Parse(addresses[i]));
        return DnsMessage.CreateResponse(query, DnsRCode.NoError, answers);
    }

    public static DnsMessage CnameLoopResponse(DnsMessage query)
    {
        string name = query.Questions[0].Name;
        return DnsMessage.CreateResponse(query, DnsRCode.NoError, [
            DnsResourceRecord.Cname(name, 30, "loop-b.example.test."),
            DnsResourceRecord.Cname("loop-b.example.test.", 30, name),
        ]);
    }
}
