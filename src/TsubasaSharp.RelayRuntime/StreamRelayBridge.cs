using TsubasaSharp.RelayPaths;
using TsubasaSharp.UpstreamStreams;

namespace TsubasaSharp.RelayRuntime;

/// <summary>
/// Facade joining an existing <see cref='StreamConnection'/> to a <see cref='RelayPathSession'/>.
/// StreamConnection bytes stay the inner reliable-stream packets; this bridge wraps them in
/// latest relay STREAM bodies, attaches link fields, seals them on the selected path, and hands
/// authenticated incoming STREAM payloads to StreamConnection.ReceivePacket.
/// </summary>
public sealed class StreamRelayBridge : IDisposable
{
    private readonly RelayPathSession _paths;
    private readonly Func<TimeSpan>? _clock;
    private TimeSpan _now;
    private bool _disposed;

    public StreamRelayBridge(RelayPathSession paths, StreamConnectionOptions? streamOptions = null, Func<TimeSpan>? clock = null)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _paths = paths;
        _clock = clock;
        bool client = paths.Options.Role == RelayRuntimeRole.Client;
        if (streamOptions is null && MaxStreamPacketBytes < 128)
            throw new InvalidOperationException("MaxDatagramBytes is too small for StreamConnection's minimum 128-byte inner packet.");
        StreamConnectionOptions effective = streamOptions ?? new StreamConnectionOptions
        {
            IsClient = client,
            Reads312 = paths.Options.UseShortStreamFrames,
            Reads310 = paths.Options.UseShortStreamFrames,
            MaxPacketSize = Math.Min(StreamProtocol.DefaultMaxPacketSize, MaxStreamPacketBytes),
            NowMilliseconds = _clock is null ? null : () => (long)_clock().TotalMilliseconds,
        };
        if (streamOptions is not null && streamOptions.IsClient != client)
            throw new ArgumentException("StreamConnectionOptions.IsClient must match the client/server role of RelayRuntimeOptions.", nameof(streamOptions));
        if (streamOptions is { } configured && configured.MaxPacketSize > MaxStreamPacketBytes)
            throw new ArgumentException($"MaxPacketSize must not exceed the runtime's {MaxStreamPacketBytes}-byte inner STREAM budget.", nameof(streamOptions));
        Connection = new StreamConnection(effective, SendInnerPacket);
    }

    public RelayPathSession Paths => _paths;
    public StreamConnection Connection { get; }

    /// <summary>Largest inner StreamConnection packet body that fits a datagram without fields.</summary>
    public int MaxStreamPacketBytes => Math.Max(0, _paths.Options.MaxDatagramBytes - _paths.Cipher.HeaderLength - RelaySessionCipher.TagLength - RelayOuterFrameCodec.StreamHeaderLength);

    private void SendInnerPacket(ReadOnlyMemory<byte> packet)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        TimeSpan now = _clock?.Invoke() ?? _now;
        if (!_paths.SendStreamPacket(packet.Span, now))
            throw new InvalidOperationException("No live relay path is available for the stream packet.");
    }

    public StreamChannel Open(string address) => Connection.Open(address);

    public ValueTask<StreamChannel> AcceptAsync(CancellationToken cancellationToken = default)
        => Connection.AcceptAsync(cancellationToken);

    /// <summary>Opens incoming wire, updates relay paths/fields, and feeds a resulting inner STREAM packet to StreamConnection.</summary>
    public RelayReceiveResult Receive(ReadOnlySpan<byte> wire, RelayEndpoint remote, RelayEndpoint local, TimeSpan now, int sourceSocket = 0)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _now = now;
        RelayReceiveResult result = _paths.Receive(wire, remote, local, now, sourceSocket);
        if (result.StreamPayload is { } payload) Connection.ReceivePacket(payload);
        return result;
    }

    /// <summary>Advanced both layers at the same deterministic time; inner sends use this time through the clock.</summary>
    public RelayTickResult Tick(TimeSpan now)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _now = now;
        Connection.Tick();
        return _paths.Tick(now);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Connection.Close();
    }
}
