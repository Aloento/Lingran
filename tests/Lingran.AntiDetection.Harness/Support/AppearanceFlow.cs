using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using Lingran.FastTcp;
using Lingran.FastTcp.Appearance;

namespace Lingran.AntiDetection.Harness;

/// <summary>Minimal client-side pseudo-TCP shim over the in-memory FastTcpAppearanceServer engine (no raw packet device).</summary>
internal sealed class AppearanceFlow : IAsyncDisposable
{
    private readonly FastTcpAppearanceServer _server;
    private readonly Channel<byte[]> _serverPackets = Channel.CreateUnbounded<byte[]>();
    private readonly Channel<byte[]> _received = Channel.CreateUnbounded<byte[]>();
    private readonly CancellationTokenSource _lifetime = new();
    private readonly object _gate = new();
    private readonly AppearanceStream _stream;
    private readonly ushort _clientPort;
    private readonly int _maxWriteSegment;
    private Task _receiveTask = Task.CompletedTask;
    private uint _clientNext;
    private uint _serverNext;
    private byte[]? _readChunk;
    private int _readOffset;
    private Exception? _failure;
    private bool _finSent;
    private int _disposed;
    private long _segmentsWritten;

    private AppearanceFlow(FastTcpAppearanceServerOptions options, ushort clientPort, int maxWriteSegment)
    {
        _clientPort = clientPort;
        _maxWriteSegment = maxWriteSegment;
        ClientEndPoint = new IPEndPoint(IPAddress.Parse("10.77.0.1"), clientPort);
        ServerEndPoint = options.ListenEndPoint;
        _server = new FastTcpAppearanceServer(options, packet => _serverPackets.Writer.TryWrite(packet));
        _stream = new AppearanceStream(this);
    }

    public static AppearanceFlow Create(IPEndPoint serverEndPoint, IFastTcpCoverBackend backend, byte[] admissionKey, ushort clientPort, int maxWriteSegment = 1400)
    {
        FastTcpAppearanceServerOptions options = FastTcpAppearancePublicProfile.CreateServerOptions(
            serverEndPoint, admissionKey, backend, osTemplate: FastTcpAppearanceOsTemplate.Linux);
        return new AppearanceFlow(options, clientPort, maxWriteSegment);
    }

    public Stream Stream => _stream;
    public FastTcpAppearanceServer Server => _server;
    public IPEndPoint ClientEndPoint { get; }
    public IPEndPoint ServerEndPoint { get; }
    public long SegmentsWritten => Interlocked.Read(ref _segmentsWritten);

    public async Task ConnectAsync(CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        uint clientIsn = 0x5A000000u + (uint)RandomNumberGenerator.GetInt32(1, 1_000_000);
        byte[] syn = FastTcpAppearanceCodec.BuildPacket(ClientEndPoint, ServerEndPoint, clientIsn, 0,
            FastTcpFlags.Syn, default, FastTcpAppearanceCodec.DefaultWindow, FastTcpAppearanceCodec.BuildSynOptions());
        _server.ProcessIncomingPacket(syn);
        byte[] synAckRaw = await _serverPackets.Reader.ReadAsync(timeout.Token).ConfigureAwait(false);
        if (!FastTcpAppearanceCodec.TryParse(synAckRaw, out FastTcpPacket synAck, out FastTcpParseError parseError)
            || !synAck.HasFlag(FastTcpFlags.Syn) || !synAck.HasFlag(FastTcpFlags.Ack))
            throw new IOException("FastTCP appearance server did not return SYN-ACK (" + parseError + ").");
        _clientNext = unchecked(clientIsn + 1);
        _serverNext = unchecked(synAck.SequenceNumber + 1);
        SendAck();
        _receiveTask = Task.Run(ReceiveLoopAsync);
    }

    private async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int length = Math.Min(_maxWriteSegment, buffer.Length - offset);
            byte[] payload = buffer.Slice(offset, length).ToArray();
            lock (_gate)
            {
                byte[] packet = FastTcpAppearanceCodec.BuildData(ClientEndPoint, ServerEndPoint, _clientNext, _serverNext, payload);
                _clientNext = unchecked(_clientNext + (uint)payload.Length);
                _server.ProcessIncomingPacket(packet);
            }
            Interlocked.Increment(ref _segmentsWritten);
            offset += length;
        }
        await Task.CompletedTask.ConfigureAwait(false);
    }

    private async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        if (buffer.Length == 0) return 0;
        if (_readChunk is not null && _readOffset < _readChunk.Length)
        {
            int available = Math.Min(buffer.Length, _readChunk.Length - _readOffset);
            _readChunk.AsSpan(_readOffset, available).CopyTo(buffer.Span);
            _readOffset += available;
            if (_readOffset >= _readChunk.Length) { _readChunk = null; _readOffset = 0; }
            return available;
        }
        while (true)
        {
            if (_failure is not null) throw new IOException("pseudo-TCP flow failed", _failure);
            bool more;
            try { more = await _received.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false); }
            catch (ChannelClosedException) { more = false; }
            if (!more)
            {
                if (_failure is not null) throw new IOException("pseudo-TCP flow failed", _failure);
                return 0;
            }
            if (!_received.Reader.TryRead(out byte[]? chunk) || chunk is null) continue;
            _readChunk = chunk;
            _readOffset = 0;
            int n = Math.Min(buffer.Length, chunk.Length);
            chunk.AsSpan(0, n).CopyTo(buffer.Span);
            _readOffset = n;
            if (_readOffset >= chunk.Length) { _readChunk = null; _readOffset = 0; }
            return n;
        }
    }

    private async Task ReceiveLoopAsync()
    {
        try
        {
            await foreach (byte[] raw in _serverPackets.Reader.ReadAllAsync(_lifetime.Token).ConfigureAwait(false))
            {
                if (!FastTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out _)) continue;
                if (packet.HasFlag(FastTcpFlags.Rst))
                {
                    _failure = new IOException("peer sent RST");
                    _received.Writer.TryComplete();
                    return;
                }
                if (packet.HasFlag(FastTcpFlags.Ack) && packet.Payload.Length > 0)
                {
                    bool advanced = false;
                    lock (_gate)
                    {
                        if (packet.SequenceNumber == _serverNext)
                        {
                            _serverNext = unchecked(_serverNext + (uint)packet.Payload.Length);
                            advanced = true;
                        }
                    }
                    if (advanced) _received.Writer.TryWrite(packet.Payload.ToArray());
                    SendAck();
                }
                if (packet.HasFlag(FastTcpFlags.Fin))
                {
                    lock (_gate)
                    {
                        if (packet.SequenceNumber == _serverNext) _serverNext = unchecked(_serverNext + 1);
                    }
                    SendAck();
                    _received.Writer.TryComplete();
                    return;
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception exception)
        {
            _failure ??= exception;
            _received.Writer.TryComplete();
        }
    }

    private void SendAck()
    {
        lock (_gate)
        {
            if (_serverNext == 0 || Volatile.Read(ref _disposed) != 0) return;
            byte[] ack = FastTcpAppearanceCodec.BuildPacket(ClientEndPoint, ServerEndPoint, _clientNext, _serverNext,
                FastTcpFlags.Ack, default, FastTcpAppearanceCodec.DefaultWindow);
            _server.ProcessIncomingPacket(ack);
        }
    }

    private void SendFin()
    {
        lock (_gate)
        {
            if (_finSent || _serverNext == 0) return;
            _finSent = true;
            byte[] fin = FastTcpAppearanceCodec.BuildPacket(ClientEndPoint, ServerEndPoint, _clientNext, _serverNext,
                FastTcpFlags.Fin | FastTcpFlags.Ack, default, FastTcpAppearanceCodec.DefaultWindow);
            _server.ProcessIncomingPacket(fin);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { SendFin(); } catch (Exception) { }
        try { _lifetime.Cancel(); } catch (ObjectDisposedException) { }
        try { await _receiveTask.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
        await _server.DisposeAsync().ConfigureAwait(false);
        _received.Writer.TryComplete();
        _lifetime.Dispose();
    }

    private sealed class AppearanceStream(AppearanceFlow flow) : Stream
    {
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).GetAwaiter().GetResult();
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => flow.ReadAsync(buffer, cancellationToken);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            => flow.WriteAsync(buffer, cancellationToken);
        protected override void Dispose(bool disposing)
        {
            if (disposing) flow.DisposeAsync().AsTask().GetAwaiter().GetResult();
            base.Dispose(disposing);
        }
        public override ValueTask DisposeAsync() => flow.DisposeAsync();
    }
}
