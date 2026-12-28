namespace TsubasaSharp.V1.H3Bridge;

/// <summary>Configures the loopback h2c bearer introspection endpoint.</summary>
public sealed class BearerIntrospectionServerOptions
{
    /// <summary>TCP port on IPv4 loopback. The default zero selects an ephemeral port.</summary>
    public int Port { get; init; }

    /// <summary>Exact request path, default <c>/introspect</c>. It must start with <c>/</c> and contain only ASCII letters, digits, <c>/</c>, <c>-</c>, <c>.</c>, <c>_</c> or <c>~</c>.</summary>
    public string Path { get; init; } = "/introspect";

    /// <summary>Maximum number of simultaneously accepted HTTP/2 connections. Defaults to 32.</summary>
    public int MaxConcurrentConnections { get; init; } = 32;

    /// <summary>Maximum number of concurrent HTTP/2 streams per connection. Defaults to 64.</summary>
    public int MaxConcurrentStreams { get; init; } = 64;

    /// <summary>Maximum time allowed to receive request headers. Defaults to five seconds.</summary>
    public TimeSpan RequestHeadersTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Idle HTTP/2 connection keep-alive timeout. Defaults to thirty seconds.</summary>
    public TimeSpan KeepAliveTimeout { get; init; } = TimeSpan.FromSeconds(30);
}
