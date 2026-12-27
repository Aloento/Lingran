using System.Net.Sockets;

namespace TsubasaSharp.V1.Entry;

/// <summary>
/// Reads protocol framing from a socket without losing bytes that arrived in the same read as the
/// last handshake field. The same reader then hands any pipelined client bytes to the relay.
/// </summary>
internal sealed class EntryBufferedReader
{
    private readonly Socket _socket;
    private readonly byte[] _buffer;
    private int _offset;
    private int _count;
    private int _pushback = -1;

    public EntryBufferedReader(Socket socket, int capacity)
    {
        _socket = socket;
        _buffer = new byte[capacity];
    }

    /// <summary>Reads available buffered bytes or receives more. Returns 0 at end of stream.</summary>
    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        if (destination.IsEmpty)
            return 0;

        if (_pushback >= 0)
        {
            destination.Span[0] = (byte)_pushback;
            _pushback = -1;
            return 1;
        }

        if (_count > 0)
        {
            int copied = Math.Min(_count, destination.Length);
            _buffer.AsSpan(_offset, copied).CopyTo(destination.Span);
            _offset += copied;
            _count -= copied;
            return copied;
        }

        return await _socket.ReceiveAsync(destination, SocketFlags.None, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads exactly the requested span; false means the peer closed before sending any byte.</summary>
    public async ValueTask<bool> ReadExactAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        int total = 0;
        while (total < destination.Length)
        {
            int read = await ReadAsync(destination[total..], cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                if (total == 0)
                    return false;
                throw new EndOfStreamException("The connection closed in the middle of a message.");
            }

            total += read;
        }

        return true;
    }

    /// <summary>Reads one byte, or returns -1 at end of stream.</summary>
    public async ValueTask<int> ReadByteAsync(CancellationToken cancellationToken)
    {
        if (_pushback >= 0)
        {
            int pushed = _pushback;
            _pushback = -1;
            return pushed;
        }

        if (_count == 0)
        {
            int read = await _socket.ReceiveAsync(_buffer, SocketFlags.None, cancellationToken).ConfigureAwait(false);
            if (read == 0)
                return -1;
            _offset = 0;
            _count = read;
        }

        int result = _buffer[_offset++];
        _count--;
        return result;
    }

    /// <summary>Returns one already-consumed snapshot byte to the front of the reader.</summary>
    public void PushBack(byte value)
    {
        if (_pushback >= 0)
            throw new InvalidOperationException("Only one byte of pushback is supported.");
        _pushback = value;
    }
}
