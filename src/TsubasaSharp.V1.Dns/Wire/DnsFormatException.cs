namespace TsubasaSharp.V1.Dns;

/// <summary>Thrown when DNS wire data is malformed or truncated.</summary>
public sealed class DnsFormatException : Exception
{
    public DnsFormatException(string message)
        : base(message)
    {
    }

    public DnsFormatException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
