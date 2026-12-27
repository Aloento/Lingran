namespace TsubasaSharp.Telemetry.Management;

/// <summary>Transport settings for <see cref="ManagementHost"/>; the defaults follow the local control-plane conventions.</summary>
public sealed class ManagementHostOptions
{
    /// <summary>
    /// Where to listen: a loopback TCP address (<c>127.0.0.1:PORT</c>, <c>[::1]:PORT</c>,
    /// <c>localhost:PORT</c>; port 0 chooses a free port) or <c>unix:PATH</c>. Default <c>127.0.0.1:0</c>.
    /// </summary>
    public string Address { get; init; } = "127.0.0.1:0";

    /// <summary>Time allowed for the request line and headers to arrive; default 5 seconds.</summary>
    public TimeSpan ReadHeaderTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Time allowed to read the declared request body; default 10 seconds.</summary>
    public TimeSpan ReadTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Time allowed to write the response; default 20 seconds.</summary>
    public TimeSpan WriteTimeout { get; init; } = TimeSpan.FromSeconds(20);

    /// <summary>Retained for parity with the upstream servers' idle timeout; each connection serves one request and closes.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>How long a stop waits for connections to finish before closing them; default 2 seconds.</summary>
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Largest accepted request line plus header block in bytes; default 64 KiB.</summary>
    public int MaxHeaderBytes { get; init; } = 64 * 1024;

    /// <summary>Largest accepted request body in bytes; default 1 MiB. The router's lower limit, if any, also applies.</summary>
    public int MaxBodyBytes { get; init; } = 1 << 20;

    /// <summary>Connections served at once; further connections wait in the listen backlog; default 64.</summary>
    public int MaxConcurrentConnections { get; init; } = 64;

    /// <summary>
    /// When true, an existing non-live Unix socket path is removed before binding; a live socket is never
    /// removed. Default false refuses any existing path.
    /// </summary>
    public bool ReplaceStaleSocket { get; init; }
}
