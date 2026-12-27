namespace TsubasaSharp.V1.Dns;

/// <summary>
/// A complete DNS message. OPT is kept out of <see cref="Additional"/> in <see cref="Edns"/>.
/// Rcode holds all 12 bits; values above 15 require EDNS to encode.
/// </summary>
public sealed class DnsMessage
{
    public ushort Id { get; set; }

    public bool IsResponse { get; set; }

    /// <summary>4-bit OPCODE (QUERY = 0).</summary>
    public byte Opcode { get; set; }

    public bool AuthoritativeAnswer { get; set; }

    public bool Truncated { get; set; }

    public bool RecursionDesired { get; set; }

    public bool RecursionAvailable { get; set; }

    /// <summary>The reserved header Z bit (bit 6), preserved for round-tripping.</summary>
    public bool ZeroFlag { get; set; }

    public bool AuthenticData { get; set; }

    public bool CheckingDisabled { get; set; }

    public DnsRcode Rcode { get; set; }

    public List<DnsQuestion> Questions { get; init; } = [];

    public List<DnsRecord> Answers { get; init; } = [];

    public List<DnsRecord> Authority { get; init; } = [];

    public List<DnsRecord> Additional { get; init; } = [];

    public DnsEdns? Edns { get; set; }

    public bool IsQuery => !IsResponse;
}
