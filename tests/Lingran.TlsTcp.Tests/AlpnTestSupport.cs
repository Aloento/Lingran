using System.Text;

namespace Lingran.TlsTcp.Tests;

/// <summary>Wraps a transport and records bytes written by the client so tests can inspect the plaintext ClientHello.</summary>
internal sealed class RecordingClientStream : Stream
{
    private readonly Stream _inner;
    private readonly MemoryStream _recorded = new();
    private readonly object _gate = new();

    public RecordingClientStream(Stream inner) => _inner = inner;

    public byte[] RecordedBytes
    {
        get
        {
            lock (_gate)
                return _recorded.ToArray();
        }
    }

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => _inner.CanWrite;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => _inner.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
    public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
    public override int Read(Span<byte> buffer) => _inner.Read(buffer);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => _inner.ReadAsync(buffer, cancellationToken);
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => _inner.ReadAsync(buffer, offset, count, cancellationToken);

    public override void Write(byte[] buffer, int offset, int count)
    {
        lock (_gate) _recorded.Write(buffer, offset, count);
        _inner.Write(buffer, offset, count);
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        lock (_gate) _recorded.Write(buffer);
        _inner.Write(buffer);
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        lock (_gate) _recorded.Write(buffer.Span);
        return _inner.WriteAsync(buffer, cancellationToken);
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        lock (_gate) _recorded.Write(buffer, offset, count);
        return _inner.WriteAsync(buffer, offset, count, cancellationToken);
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}

/// <summary>Extracts the ALPN protocol list from the first plaintext TLS ClientHello in recorded client bytes.</summary>
internal static class ClientHelloAlpnReader
{
    public static string[] Read(byte[] recorded)
    {
        using var handshake = new MemoryStream();
        int position = 0;
        while (position + 5 <= recorded.Length)
        {
            if (recorded[position] != 22)
                break;
            int recordLength = (recorded[position + 3] << 8) | recorded[position + 4];
            if (position + 5 + recordLength > recorded.Length)
                break;
            handshake.Write(recorded, position + 5, recordLength);
            position += 5 + recordLength;
        }

        byte[] data = handshake.ToArray();
        if (data.Length < 4 || data[0] != 1)
            throw new InvalidDataException("The recorded bytes do not begin with a TLS ClientHello handshake message.");
        int bodyLength = (data[1] << 16) | (data[2] << 8) | data[3];
        if (4 + bodyLength > data.Length)
            throw new InvalidDataException("The recorded ClientHello is truncated.");
        ReadOnlySpan<byte> body = data.AsSpan(4, bodyLength);
        int offset = 2 + 32;
        int sessionIdLength = body[offset++];
        offset += sessionIdLength;
        int cipherSuitesLength = (body[offset] << 8) | body[offset + 1];
        offset += 2 + cipherSuitesLength;
        int compressionLength = body[offset++];
        offset += compressionLength;
        if (offset + 2 > body.Length)
            return [];
        int extensionsLength = (body[offset] << 8) | body[offset + 1];
        offset += 2;
        int end = Math.Min(body.Length, offset + extensionsLength);
        while (offset + 4 <= end)
        {
            int extensionType = (body[offset] << 8) | body[offset + 1];
            int extensionLength = (body[offset + 2] << 8) | body[offset + 3];
            offset += 4;
            if (offset + extensionLength > end)
                break;
            if (extensionType == 16)
            {
                ReadOnlySpan<byte> extension = body.Slice(offset, extensionLength);
                var protocols = new List<string>();
                int index = 2;
                while (index < extension.Length)
                {
                    int protocolLength = extension[index++];
                    if (index + protocolLength > extension.Length)
                        break;
                    protocols.Add(Encoding.ASCII.GetString(extension.Slice(index, protocolLength)));
                    index += protocolLength;
                }
                return protocols.ToArray();
            }
            offset += extensionLength;
        }
        return [];
    }
}
