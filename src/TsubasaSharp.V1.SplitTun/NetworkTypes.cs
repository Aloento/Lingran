namespace TsubasaSharp.V1.SplitTun;

/// <summary>Transport protocol facts supplied by the caller. Unknown means the fact was not available.</summary>
public enum TransportProtocol
{
    Unknown = 0,
    Tcp = 1,
    Udp = 2,
    Icmp = 3,
    Icmpv6 = 4,
    Other = 5,
}

/// <summary>Raised when a configuration is syntactically valid but contradicts a safety invariant.</summary>
public sealed class SplitTunConfigurationException : Exception
{
    public SplitTunConfigurationException(string message) : base(message) { }
    public SplitTunConfigurationException(string message, Exception innerException) : base(message, innerException) { }
}

/// <summary>Normalization and validation for destination domain names used in explanations and Fake-IP mappings.</summary>
public static class DomainName
{
    public static string Normalize(string domain)
    {
        ArgumentNullException.ThrowIfNull(domain);
        string value = domain.Trim();
        if (value.Length == 0)
        {
            throw new ArgumentException("Domain name must not be empty.", nameof(domain));
        }
        value = value.TrimEnd('.').ToLowerInvariant();
        if (value.Length is 0 or > 253)
        {
            throw new ArgumentException("Domain name length is outside the DNS limits.", nameof(domain));
        }
        foreach (char c in value)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c) || c is '/' or '\\' or ':' or '@' or '?' or '#' or '[' or ']')
            {
                throw new ArgumentException("Domain name contains a character that is not valid in a host name.", nameof(domain));
            }
        }
        foreach (string label in value.Split('.'))
        {
            if (label.Length is 0 or > 63)
            {
                throw new ArgumentException("Domain name contains an empty or oversized label.", nameof(domain));
            }
        }
        return value;
    }
}
