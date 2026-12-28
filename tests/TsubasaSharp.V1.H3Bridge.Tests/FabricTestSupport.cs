using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;

namespace TsubasaSharp.V1.H3Bridge.Tests;

internal readonly record struct FabricWireFrame(byte Version, byte Type, byte[] Payload);

internal static class FabricTestWire
{
    public const byte Open = 1;
    public const byte Data = 2;
    public const byte Close = 3;
    public const byte Hello = 4;
    public const byte Challenge = 5;
    public const string LaneId = "0123456789abcdef0123456789abcdef";
    public const string Subject = "example-subject";
    public const string TokenId = "example-token-record";

    public static byte[] OpenJson(
        string laneId = LaneId,
        string subject = Subject,
        string tokenId = TokenId,
        int maxDatagramPayload = 256)
    {
        return JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object?>
        {
            ["version"] = 1,
            ["laneId"] = laneId,
            ["subject"] = subject,
            ["tokenId"] = tokenId,
            ["maxDatagramPayload"] = maxDatagramPayload,
        });
    }

    public static byte[] Header(byte type, uint length, byte version = FabricProtocol.Version, byte reserved = 0)
    {
        byte[] header = new byte[FabricProtocol.FrameHeaderSize];
        header[0] = version;
        header[1] = type;
        header[2] = reserved;
        header[3] = reserved;
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(4), length);
        return header;
    }

    public static byte[] Frame(byte type, ReadOnlySpan<byte> payload, byte version = FabricProtocol.Version, byte reserved = 0)
    {
        byte[] frame = new byte[FabricProtocol.FrameHeaderSize + payload.Length];
        Header(type, (uint)payload.Length, version, reserved).CopyTo(frame, 0);
        payload.CopyTo(frame.AsSpan(FabricProtocol.FrameHeaderSize));
        return frame;
    }

    public static async Task WriteRawAsync(Stream stream, ReadOnlyMemory<byte> bytes, CancellationToken cancellationToken = default)
    {
        await stream.WriteAsync(bytes, cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }

    public static async Task WriteFrameAsync(Stream stream, byte type, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        await WriteRawAsync(stream, Frame(type, payload.Span), cancellationToken);
    }

    public static async Task<FabricWireFrame?> ReadFrameAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        byte[] header = new byte[FabricProtocol.FrameHeaderSize];
        int first = await stream.ReadAsync(header.AsMemory(0, 1), cancellationToken);
        if (first == 0)
        {
            return null;
        }

        await ReadRemainingAsync(stream, header.AsMemory(1), cancellationToken, "header");
        uint length = BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(4));
        if (length > 4096)
        {
            throw new InvalidOperationException($"Unexpected wire frame length {length}.");
        }

        byte[] payload = new byte[length];
        if (length > 0)
        {
            await ReadRemainingAsync(stream, payload, cancellationToken, "payload");
        }

        return new FabricWireFrame(header[0], header[1], payload);
    }

    public static async Task<bool> IsClosedAsync(Stream stream, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);
        byte[] probe = new byte[1];
        try
        {
            int bytes = await stream.ReadAsync(probe, timeoutCts.Token);
            return bytes == 0;
        }
        catch (IOException)
        {
            return true;
        }
        catch (SocketException)
        {
            return true;
        }
        catch (ObjectDisposedException)
        {
            return true;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
    }

    private static async Task ReadRemainingAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken, string part)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int bytes = await stream.ReadAsync(buffer[read..], cancellationToken);
            if (bytes == 0)
            {
                throw new InvalidOperationException($"The peer closed while reading a frame {part}.");
            }

            read += bytes;
        }
    }
}

internal sealed class FabricTestPeer : IAsyncDisposable
{
    private readonly TcpClient _client;
    private int _disposed;

    private FabricTestPeer(TcpClient client)
    {
        _client = client;
        Stream = client.GetStream();
    }

    public NetworkStream Stream { get; }

    public static async Task<FabricTestPeer> ConnectAsync(int port, CancellationToken cancellationToken = default)
    {
        var client = new TcpClient { NoDelay = true };
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, port, cancellationToken);
            return new FabricTestPeer(client);
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    public Task WriteOpenAsync(CancellationToken cancellationToken = default)
        => FabricTestWire.WriteFrameAsync(Stream, FabricTestWire.Open, FabricTestWire.OpenJson(), cancellationToken);

    public Task WriteOpenAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        => FabricTestWire.WriteFrameAsync(Stream, FabricTestWire.Open, payload, cancellationToken);

    public Task WriteFrameAsync(byte type, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        => FabricTestWire.WriteFrameAsync(Stream, type, payload, cancellationToken);

    public Task WriteRawAsync(ReadOnlyMemory<byte> bytes, CancellationToken cancellationToken = default)
        => FabricTestWire.WriteRawAsync(Stream, bytes, cancellationToken);

    public Task<FabricWireFrame?> ReadFrameAsync(CancellationToken cancellationToken = default)
        => FabricTestWire.ReadFrameAsync(Stream, cancellationToken);

    public Task<bool> IsClosedAsync(TimeSpan timeout, CancellationToken cancellationToken = default)
        => FabricTestWire.IsClosedAsync(Stream, timeout, cancellationToken);

    public bool IsClosedByPeer
    {
        get
        {
            try
            {
                Socket socket = _client.Client;
                return socket.Poll(0, SelectMode.SelectRead) && socket.Available == 0;
            }
            catch (SocketException)
            {
                return true;
            }
            catch (ObjectDisposedException)
            {
                return true;
            }
        }
    }

    public void ShutdownSend()
    {
        try
        {
            _client.Client.Shutdown(SocketShutdown.Send);
        }
        catch (SocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            await Stream.DisposeAsync();
        }
        finally
        {
            _client.Dispose();
        }
    }
}

internal sealed class OneLaneHandler(Func<OpenedLane, CancellationToken, Task> body) : IFabricLaneHandler
{
    private readonly TaskCompletionSource<OpenedLane> _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _completed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _count;
    private Exception? _failure;

    public Task<OpenedLane> Entered => _entered.Task;

    public Task Completed => _completed.Task;

    public int Count => Volatile.Read(ref _count);

    public Exception? Failure => Volatile.Read(ref _failure);

    public void ThrowIfFailed()
    {
        Exception? failure = Failure;
        if (failure is not null)
        {
            ExceptionDispatchInfo.Capture(failure).Throw();
        }
    }

    public async ValueTask HandleLaneAsync(OpenedLane lane, CancellationToken cancellationToken)
    {
        int count = Interlocked.Increment(ref _count);
        if (count == 1)
        {
            _entered.TrySetResult(lane);
        }

        try
        {
            await body(lane, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            Interlocked.CompareExchange(ref _failure, exception, null);
        }
        finally
        {
            if (count == 1)
            {
                _completed.TrySetResult();
            }
        }
    }
}
