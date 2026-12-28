namespace TsubasaSharp.V1.H3Bridge;

/// <summary>Configuration for <see cref="FabricListener"/>. The listener always binds IPv4 loopback only.</summary>
public sealed class FabricListenerOptions
{
    /// <summary>Loopback TCP port; zero selects an ephemeral port. Defaults to zero.</summary>
    public int Port { get; init; }

    /// <summary>Maximum accepted connections, including those still sending OPEN. Defaults to 64.</summary>
    public int MaxConcurrentLanes { get; init; } = 64;

    /// <summary>How long a new connection may take to deliver a complete OPEN frame. Defaults to three seconds.</summary>
    public TimeSpan OpenTimeout { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>TCP listen backlog. Defaults to 128.</summary>
    public int Backlog { get; init; } = 128;
}
