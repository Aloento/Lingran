namespace TsubasaSharp.V1.Dns;

/// <summary>DNS response codes. Values up to 12 bits are valid on the wire.</summary>
public enum DnsRcode : ushort
{
    NoError = 0,
    FormatError = 1,
    ServerFailure = 2,
    NameError = 3,
    NotImplemented = 4,
    Refused = 5,
    BadVersion = 16,
}
