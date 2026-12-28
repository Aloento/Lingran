namespace TsubasaSharp.V1.Nodes;

/// <summary>The transport-neutral address of a TS1 node. Host names are normalized to lower-case ASCII.</summary>
public sealed record Ts1Endpoint
{
    /// <summary>Creates a validated endpoint; <paramref name="serverName"/> is an optional TLS SNI override.</summary>
    public Ts1Endpoint(string host, int port, string? serverName = null)
    {
        Host = Ts1Validation.NormalizeHost(host, "$.endpoint.host");
        Port = Ts1Validation.NormalizePort(port, "$.endpoint.port");
        ServerName = serverName is null ? null : Ts1Validation.NormalizeHost(serverName, "$.endpoint.serverName");
    }

    /// <summary>Normalized host name or canonical IP literal.</summary>
    public string Host { get; }

    /// <summary>TCP or UDP port in the range 1 through 65535.</summary>
    public int Port { get; }

    /// <summary>Optional TLS server name used to authenticate the endpoint.</summary>
    public string? ServerName { get; }
}
