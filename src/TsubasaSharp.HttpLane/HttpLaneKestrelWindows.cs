using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace TsubasaSharp.HttpLane;

/// <summary>HTTP/2 receive-window defaults for a host that serves HTTP lanes from Kestrel.</summary>
public static class HttpLaneKestrelWindows
{
    /// <summary>Per-stream receive window: 16 MiB, enough for one 1 Gbit/s stream at roughly 120 ms RTT.</summary>
    public const int DefaultInitialStreamWindowSize = 16 * 1024 * 1024;

    /// <summary>Connection receive window: 64 MiB, covering up to four configured lanes at the stream target.</summary>
    public const int DefaultInitialConnectionWindowSize = 64 * 1024 * 1024;

    /// <summary>Smallest Kestrel HTTP/2 receive window accepted by this helper.</summary>
    public const int MinimumWindowSize = 65_535;

    /// <summary>
    /// Sets Kestrel's HTTP/2 stream and connection receive windows. Call this from the host's ConfigureKestrel callback
    /// before starting the server; a request handler cannot change receive windows after the connection starts.
    /// This only tunes flow-control capacity: it does not change authentication, TLS admission, frame limits or queue bounds.
    /// </summary>
    /// <param name="options">The host Kestrel options.</param>
    /// <param name="initialStreamWindowSize">Per-stream window, default 16 MiB.</param>
    /// <param name="initialConnectionWindowSize">Connection window, default 64 MiB; must be at least the stream window.</param>
    public static void UseHttpLaneHttp2Windows(
        this KestrelServerOptions options,
        int initialStreamWindowSize = DefaultInitialStreamWindowSize,
        int initialConnectionWindowSize = DefaultInitialConnectionWindowSize)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (initialStreamWindowSize < MinimumWindowSize)
        {
            throw new ArgumentOutOfRangeException(nameof(initialStreamWindowSize), "Kestrel HTTP/2 stream windows must be at least 65,535 bytes.");
        }

        if (initialConnectionWindowSize < MinimumWindowSize)
        {
            throw new ArgumentOutOfRangeException(nameof(initialConnectionWindowSize), "Kestrel HTTP/2 connection windows must be at least 65,535 bytes.");
        }

        if (initialConnectionWindowSize < initialStreamWindowSize)
        {
            throw new ArgumentOutOfRangeException(nameof(initialConnectionWindowSize), "The connection window must be at least as large as the stream window.");
        }

        options.Limits.Http2.InitialStreamWindowSize = initialStreamWindowSize;
        options.Limits.Http2.InitialConnectionWindowSize = initialConnectionWindowSize;
    }
}
