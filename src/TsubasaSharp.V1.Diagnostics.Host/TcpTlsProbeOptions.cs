using System.Net;

namespace TsubasaSharp.V1.Diagnostics.Host;

/// <summary>Explicit, finite target and hard budgets for the TCP/TLS host probe.</summary>
public sealed record TcpTlsProbeOptions
{
    public const int HardMaxAddresses = 16;
    public const int DefaultMaxAddresses = 4;
    public static readonly TimeSpan HardMaxStageTimeout = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan HardMaxTotalTimeout = TimeSpan.FromSeconds(120);

    /// <summary>One ASCII DNS hostname; IP literals, wildcards and URL syntax are rejected.</summary>
    public required string Host { get; init; }

    public required int Port { get; init; }

    /// <summary>Upper bound on the resolved addresses considered and attempted.</summary>
    public int MaxAddresses { get; init; } = DefaultMaxAddresses;

    public TimeSpan ResolveTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(8);

    /// <summary>Bound over resolution and every connect/handshake attempt together.</summary>
    public TimeSpan TotalTimeout { get; init; } = TimeSpan.FromSeconds(15);

    internal void Validate()
    {
        ValidateHost(Host);
        if (Port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(Port), Port, "Port must be between 1 and 65535.");
        if (MaxAddresses is < 1 or > HardMaxAddresses)
            throw new ArgumentOutOfRangeException(nameof(MaxAddresses), MaxAddresses, $"MaxAddresses must be between 1 and {HardMaxAddresses}.");
        ValidateTimeout(ResolveTimeout, nameof(ResolveTimeout), HardMaxStageTimeout);
        ValidateTimeout(ConnectTimeout, nameof(ConnectTimeout), HardMaxStageTimeout);
        ValidateTimeout(HandshakeTimeout, nameof(HandshakeTimeout), HardMaxStageTimeout);
        ValidateTimeout(TotalTimeout, nameof(TotalTimeout), HardMaxTotalTimeout);
    }

    private static void ValidateHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
            throw new ArgumentException("A single DNS hostname is required.", nameof(Host));
        if (host.Length > 253 || IPAddress.TryParse(host, out _))
            throw new ArgumentException("Host must be one ASCII DNS hostname, not an IP literal or URL.", nameof(Host));
        foreach (var label in host.Split('.'))
        {
            if (label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-')
                throw new ArgumentException("Host must contain valid DNS labels (1-63 characters, no leading or trailing hyphen).", nameof(Host));
            foreach (var ch in label)
            {
                if (!(char.IsAsciiLetterOrDigit(ch) || ch == '-'))
                    throw new ArgumentException("Host must be an ASCII DNS hostname without scheme, port, path or wildcard.", nameof(Host));
            }
        }
    }

    internal static void ValidateTimeout(TimeSpan value, string parameterName, TimeSpan maximum)
    {
        if (value < TimeSpan.FromMilliseconds(1) || value > maximum)
            throw new ArgumentOutOfRangeException(parameterName, value, $"{parameterName} must be at least 1 ms and at most {maximum.TotalSeconds:0} seconds.");
    }
}
