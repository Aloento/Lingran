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

    /// <summary>Creates an independent copy. Records are immutable; the section lists and EDNS are copied.</summary>
    public DnsMessage Clone()
    {
        var copy = new DnsMessage
        {
            Id = Id,
            IsResponse = IsResponse,
            Opcode = Opcode,
            AuthoritativeAnswer = AuthoritativeAnswer,
            Truncated = Truncated,
            RecursionDesired = RecursionDesired,
            RecursionAvailable = RecursionAvailable,
            ZeroFlag = ZeroFlag,
            AuthenticData = AuthenticData,
            CheckingDisabled = CheckingDisabled,
            Rcode = Rcode,
            Edns = Edns is null ? null : new DnsEdns(Edns.UdpPayloadSize, Edns.DnssecOk, Edns.Flags, Edns.Version, Edns.Options)
            {
                ExtendedRcode = Edns.ExtendedRcode,
            },
        };
        copy.Questions.AddRange(Questions);
        copy.Answers.AddRange(Answers);
        copy.Authority.AddRange(Authority);
        copy.Additional.AddRange(Additional);
        return copy;
    }
}
