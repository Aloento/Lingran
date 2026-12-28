namespace TsubasaSharp.V1.Dns;

/// <summary>Common DNS record types; unknown numeric values are preserved.</summary>
public enum DnsRecordType : ushort
{
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    PTR = 12,
    MX = 15,
    TXT = 16,
    AAAA = 28,
    SRV = 33,
    DNAME = 39,
    OPT = 41,
    SVCB = 64,
    HTTPS = 65,
    ANY = 255,
}

/// <summary>DNS class; unknown numeric values are preserved.</summary>
public enum DnsClass : ushort
{
    IN = 1,
    CH = 3,
    HS = 4,
    ANY = 255,
}
