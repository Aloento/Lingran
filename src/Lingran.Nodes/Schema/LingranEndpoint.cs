namespace Lingran.Nodes;

/// <summary>The transport-neutral address of a Lingran node. Host names are normalized to lower-case ASCII.</summary>
public sealed record LingranEndpoint
{
    /// <summary>Creates a validated endpoint; <paramref name="serverName"/> is an optional TLS SNI override.</summary>
    public LingranEndpoint(string host, int port, string? serverName = null)
    {
        Host = LingranValidation.NormalizeHost(host, "$.endpoint.host");
        Port = LingranValidation.NormalizePort(port, "$.endpoint.port");
        ServerName = serverName is null ? null : LingranValidation.NormalizeHost(serverName, "$.endpoint.serverName");
    }

    /// <summary>Normalized host name or canonical IP literal.</summary>
    public string Host { get; }

    /// <summary>TCP or UDP port in the range 1 through 65535.</summary>
    public int Port { get; }

    /// <summary>Optional TLS server name used to authenticate the endpoint.</summary>
    public string? ServerName { get; }
}
