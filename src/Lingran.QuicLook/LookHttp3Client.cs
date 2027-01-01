using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Text;
using System.Threading.Channels;
using Lingran.QuicLook.Probe;

namespace Lingran.QuicLook;

public sealed record LookHttp3ResponseHeaders(int StatusCode, IReadOnlyList<KeyValuePair<string, string>> Fields)
{
    public string? GetFirst(string name)
    {
        foreach (var field in Fields)
        {
            if (string.Equals(field.Key, name, StringComparison.OrdinalIgnoreCase)) return field.Value;
        }
        return null;
    }
}

internal static class Http3Protocol
{
    internal const ulong DataFrameType = 0x00;
    internal const ulong HeadersFrameType = 0x01;
    internal const ulong CancelPushFrameType = 0x03;
    internal const ulong SettingsFrameType = 0x04;
    internal const ulong PushPromiseFrameType = 0x05;
    internal const ulong GoAwayFrameType = 0x07;
    internal const ulong MaxPushIdFrameType = 0x0d;
    internal const ulong DuplicatePushFrameType = 0x0e;
    internal const ulong ControlStreamType = 0x00;
    internal const ulong PushStreamType = 0x01;
    internal const ulong QpackEncoderStreamType = 0x02;
    internal const ulong QpackDecoderStreamType = 0x03;
    internal const ulong SettingQpackMaxTableCapacity = 0x01;
    internal const ulong SettingMaxFieldSectionSize = 0x06;
    internal const ulong SettingQpackBlockedStreams = 0x07;
    internal const int MaximumFieldSectionSize = 65536;

    internal static void ValidateFieldSectionSize(IReadOnlyList<KeyValuePair<string, string>> fields, int limit, string context)
    {
        long size = 0;
        foreach (var field in fields)
        {
            size += Encoding.UTF8.GetByteCount(field.Key) + Encoding.UTF8.GetByteCount(field.Value) + 32;
            if (size > limit)
                throw new Http3Exception(Http3ErrorCode.ExcessiveLoad, "HTTP/3 " + context + " field section exceeds the 65536-byte limit.");
        }
    }

    internal static byte[] BuildFrame(ulong type, ReadOnlySpan<byte> payload)
    {
        byte[] typeBytes = QuicVarInt.Encode(type);
        byte[] lengthBytes = QuicVarInt.Encode((ulong)payload.Length);
        byte[] frame = new byte[typeBytes.Length + lengthBytes.Length + payload.Length];
        typeBytes.CopyTo(frame, 0);
        lengthBytes.CopyTo(frame, typeBytes.Length);
        payload.CopyTo(frame.AsSpan(typeBytes.Length + lengthBytes.Length));
        return frame;
    }

    internal static long RemainingLength(long total, long read) => total - read;

    internal static async ValueTask<int> ReadByteOrEofAsync(LookQuicStream stream, CancellationToken cancellationToken)
    {
        byte[] one = new byte[1];
        int read = await stream.ReadAsync(one, cancellationToken).ConfigureAwait(false);
        return read == 0 ? -1 : one[0];
    }

    internal static async ValueTask<ulong?> ReadVarIntAsync(LookQuicStream stream, CancellationToken cancellationToken)
    {
        int first = await ReadByteOrEofAsync(stream, cancellationToken).ConfigureAwait(false);
        if (first < 0) return null;
        int length = 1 << (first >> 6);
        ulong value = (ulong)(first & 0x3f);
        for (int i = 1; i < length; i++)
        {
            int next = await ReadByteOrEofAsync(stream, cancellationToken).ConfigureAwait(false);
            if (next < 0) throw new EndOfStreamException("Truncated HTTP/3 variable-length integer.");
            value = (value << 8) | (ulong)(byte)next;
        }
        return value;
    }

    internal static async ValueTask<byte[]> ReadExactAsync(LookQuicStream stream, int length, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[length];
        int offset = 0;
        while (offset < length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, length - offset), cancellationToken).ConfigureAwait(false);
            if (read == 0) throw new EndOfStreamException("HTTP/3 frame payload was truncated by stream EOF.");
            offset += read;
        }
        return buffer;
    }

    internal static async ValueTask SkipAsync(LookQuicStream stream, ulong length, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[4096];
        ulong remaining = length;
        while (remaining > 0)
        {
            int take = (int)Math.Min(remaining, (ulong)buffer.Length);
            int read = await stream.ReadAsync(buffer.AsMemory(0, take), cancellationToken).ConfigureAwait(false);
            if (read == 0) throw new EndOfStreamException("HTTP/3 frame payload was truncated by stream EOF.");
            remaining -= (ulong)read;
        }
    }

    internal static async ValueTask<(ulong Type, ulong Length)?> ReadFrameHeaderAsync(LookQuicStream stream, CancellationToken cancellationToken)
    {
        ulong? type = await ReadVarIntAsync(stream, cancellationToken).ConfigureAwait(false);
        if (type is null) return null;
        ulong? length = await ReadVarIntAsync(stream, cancellationToken).ConfigureAwait(false);
        if (length is null) throw new EndOfStreamException("Truncated HTTP/3 frame length.");
        if (length.Value > (1UL << 40)) throw new QuicProtocolException("HTTP/3 frame length is unreasonable.");
        return (type.Value, length.Value);
    }

    internal static byte[] BuildSettingsFrame(IReadOnlyList<(ulong Id, ulong Value)> settings)
    {
        using var payload = new MemoryStream();
        foreach ((ulong id, ulong value) in settings)
        {
            byte[] idBytes = QuicVarInt.Encode(id);
            byte[] valueBytes = QuicVarInt.Encode(value);
            payload.Write(idBytes); payload.Write(valueBytes);
        }
        return BuildFrame(SettingsFrameType, payload.ToArray());
    }

    internal static byte[] EncodeVarInt(ulong value) => QuicVarInt.Encode(value);
}

public sealed class LookHttp3Request : IAsyncDisposable, IDisposable
{
    private readonly LookHttp3Client _client;
    private readonly LookQuicStream _stream;
    private readonly CancellationTokenSource _lifetime;
    private readonly TaskCompletionSource<LookHttp3ResponseHeaders> _headers = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Channel<byte[]> _data = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(16)
    {
        SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait, AllowSynchronousContinuations = false,
    });
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly SemaphoreSlim _readLock = new(1, 1);
    private readonly Task _readerTask;
    private byte[]? _leftover;
    private int _leftoverOffset;
    private bool _requestWritesCompleted;
    private bool _responseCompleted;
    private bool _disposed;

    internal LookHttp3Request(LookHttp3Client client, LookQuicStream stream, CancellationTokenSource lifetime)
    {
        _client = client;
        _stream = stream;
        _lifetime = lifetime;
        _readerTask = Task.Run(ReadResponseLoopAsync);
    }

    public LookQuicStream Stream => _stream;
    public ulong StreamId => _stream.Id;
    public Task<LookHttp3ResponseHeaders> ResponseHeaders => _headers.Task;

    public async ValueTask WriteDataAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        if (data.Length == 0) return;
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_requestWritesCompleted) throw new IOException("HTTP/3 request body has already completed.");
            byte[] frame = Http3Protocol.BuildFrame(Http3Protocol.DataFrameType, data.Span);
            await _stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
        }
        finally { _writeLock.Release(); }
    }

    public async ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_disposed || _requestWritesCompleted) return;
            _requestWritesCompleted = true;
            _stream.CompleteWrites();
        }
        finally { _writeLock.Release(); }
    }

    public async ValueTask<int> ReadDataAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        if (destination.Length == 0) return 0;
        await _readLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (true)
            {
                if (_leftover is not null && _leftoverOffset < _leftover.Length)
                {
                    int count = Math.Min(destination.Length, _leftover.Length - _leftoverOffset);
                    _leftover.AsSpan(_leftoverOffset, count).CopyTo(destination.Span);
                    _leftoverOffset += count;
                    if (_leftoverOffset == _leftover.Length) { _leftover = null; _leftoverOffset = 0; }
                    return count;
                }
                if (_data.Reader.TryRead(out byte[]? chunk))
                {
                    _leftover = chunk;
                    _leftoverOffset = 0;
                    continue;
                }
                bool hasMore;
                try { hasMore = await _data.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false); }
                catch (ChannelClosedException exception) when (exception.InnerException is not null) { throw exception.InnerException; }
                if (!hasMore)
                {
                    await _data.Reader.Completion.ConfigureAwait(false);
                    return 0;
                }
            }
        }
        finally { _readLock.Release(); }
    }

    public void Abort(ulong errorCode = 0x010c)
    {
        if (_disposed) return;
        try { _stream.Abort(errorCode); } catch (Exception) { }
        try { _lifetime.Cancel(); } catch (Exception) { }
        _headers.TrySetException(new IOException("HTTP/3 request was aborted."));
        _data.Writer.TryComplete(new IOException("HTTP/3 request was aborted."));
    }

    internal void Fail(Exception error)
    {
        _headers.TrySetException(error);
        _data.Writer.TryComplete(error);
    }

    internal void FailGoAway(ulong goAwayId)
    {
        // RFC 9114 section 5.2: requests with stream IDs at or above the GOAWAY ID were not processed
        // and the client may safely retry them. Fail locally and reset the request stream.
        var error = new IOException("HTTP/3 server sent GOAWAY (stream ID " + goAwayId + "); request on stream " + _stream.Id + " was not processed.");
        _headers.TrySetException(error);
        _data.Writer.TryComplete(error);
        try { _stream.Abort(0x010c); } catch (Exception) { }
        try { _lifetime.Cancel(); } catch (Exception) { }
    }

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        if (!_responseCompleted || !_requestWritesCompleted)
        {
            try { _stream.Abort(0x010c); } catch (Exception) { }
        }
        try { _lifetime.Cancel(); } catch (Exception) { }
        try { _headers.TrySetException(new ObjectDisposedException(nameof(LookHttp3Request))); } catch (Exception) { }
        _data.Writer.TryComplete(new ObjectDisposedException(nameof(LookHttp3Request)));
        try { await _readerTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception) { }
        _client.UnregisterRequest(this);
        try { await _stream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        _writeLock.Dispose();
        _readLock.Dispose();
        _lifetime.Dispose();
    }

    private async Task ReadResponseLoopAsync()
    {
        CancellationToken cancellationToken = _lifetime.Token;
        try
        {
            bool receivedHeaders = false;
            while (true)
            {
                var header = await Http3Protocol.ReadFrameHeaderAsync(_stream, cancellationToken).ConfigureAwait(false);
                if (header is null) break;
                (ulong type, ulong length) = header.Value;
                if (!receivedHeaders)
                {
                    if (type != Http3Protocol.HeadersFrameType)
                        throw new Http3Exception(Http3ErrorCode.FrameUnexpected, "HTTP/3 response did not begin with a HEADERS frame.");
                    if (length > Http3Protocol.MaximumFieldSectionSize)
                        throw new Http3Exception(Http3ErrorCode.ExcessiveLoad, "HTTP/3 response header section exceeds 65536 bytes.");
                    byte[] payload = await Http3Protocol.ReadExactAsync(_stream, (int)length, cancellationToken).ConfigureAwait(false);
                    List<KeyValuePair<string, string>> fields = QpackCodec.DecodeFieldSection(payload);
                    Http3Protocol.ValidateFieldSectionSize(fields, Http3Protocol.MaximumFieldSectionSize, "response");
                    string? statusText = null;
                    foreach (var field in fields) if (field.Key == ":status") statusText = field.Value;
                    if (statusText is null || statusText.Length != 3 || !int.TryParse(statusText, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int status) || status < 100 || status > 599)
                        throw new Http3Exception(Http3ErrorCode.MessageError, "HTTP/3 response has no valid :status pseudo-header.");
                    if (status < 200) continue;
                    receivedHeaders = true;
                    _headers.TrySetResult(new LookHttp3ResponseHeaders(status, fields));
                    continue;
                }
                if (type == Http3Protocol.DataFrameType)
                {
                    ulong remaining = length;
                    while (remaining > 0)
                    {
                        int chunkSize = (int)Math.Min(remaining, 32 * 1024UL);
                        byte[] chunk = await Http3Protocol.ReadExactAsync(_stream, chunkSize, cancellationToken).ConfigureAwait(false);
                        await _data.Writer.WriteAsync(chunk, cancellationToken).ConfigureAwait(false);
                        remaining -= (ulong)chunkSize;
                    }
                    continue;
                }
                if (type == Http3Protocol.HeadersFrameType)
                {
                    if (length > Http3Protocol.MaximumFieldSectionSize)
                        throw new Http3Exception(Http3ErrorCode.ExcessiveLoad, "HTTP/3 trailer section exceeds 65536 bytes.");
                    byte[] payload = await Http3Protocol.ReadExactAsync(_stream, (int)length, cancellationToken).ConfigureAwait(false);
                    List<KeyValuePair<string, string>> trailers = QpackCodec.DecodeFieldSection(payload);
                    Http3Protocol.ValidateFieldSectionSize(trailers, Http3Protocol.MaximumFieldSectionSize, "trailer");
                    continue;
                }
                if (type is Http3Protocol.SettingsFrameType or Http3Protocol.GoAwayFrameType or Http3Protocol.CancelPushFrameType
                    or Http3Protocol.MaxPushIdFrameType or Http3Protocol.DuplicatePushFrameType)
                    throw new Http3Exception(Http3ErrorCode.FrameUnexpected, "HTTP/3 control frame " + type + " is not allowed on a request stream.");
                if (type == Http3Protocol.PushPromiseFrameType)
                    throw new Http3Exception(Http3ErrorCode.IdError, "Server sent PUSH_PROMISE without an authorized push ID.");
                await Http3Protocol.SkipAsync(_stream, length, cancellationToken).ConfigureAwait(false);
            }
            if (!receivedHeaders) throw new IOException("HTTP/3 response ended before a final HEADERS frame.");
            _responseCompleted = true;
            _data.Writer.TryComplete();
        }
        catch (OperationCanceledException) when (_disposed) { _data.Writer.TryComplete(); }
        catch (Http3Exception error)
        {
            _client.FailFatal(error.ErrorCode, error.Message, error);
            _headers.TrySetException(error);
            _data.Writer.TryComplete(error);
        }
        catch (Exception exception)
        {
            Exception error = _client.FatalError is Http3Exception fatal
                ? fatal
                : exception as IOException ?? new IOException("HTTP/3 response stream failed: " + exception.Message, exception);
            _headers.TrySetException(error);
            _data.Writer.TryComplete(error);
        }
    }
}

public sealed class LookHttp3Client : IAsyncDisposable, IDisposable
{
    private readonly LookQuicConnection _connection;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly SemaphoreSlim _controlWriteLock = new(1, 1);
    private readonly object _gate = new();
    private readonly HashSet<LookHttp3Request> _requests = new();
    private readonly TaskCompletionSource<Http3Settings> _settingsTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Task? _serverStreamTask;
    private Task? _serverBidiTask;
    private readonly HashSet<Task> _serverStreamHandlerTasks = new();
    private LookQuicStream? _controlStream;
    private LookQuicStream? _qpackEncoderStream;
    private LookQuicStream? _qpackDecoderStream;
    private Http3Settings? _serverSettings;
    private ulong? _serverGoAwayId;
    private bool _closed;
    private bool _serverControlClaimed;
    private bool _serverQpackEncoderClaimed;
    private bool _serverQpackDecoderClaimed;
    private Http3Exception? _fatalError;

    private LookHttp3Client(LookQuicConnection connection)
    {
        _connection = connection;
    }

    public LookQuicConnection Connection => _connection;
    public Http3Settings? ServerSettings { get { lock (_gate) return _serverSettings; } }
    public Task<Http3Settings> ServerSettingsTask => _settingsTcs.Task;
    public ulong? ServerGoAwayId { get { lock (_gate) return _serverGoAwayId; } }
    public Exception? FatalError { get { lock (_gate) return _fatalError; } }
    internal Func<CancellationToken, ValueTask>? AfterRequestHeadersWrittenForTests { get; set; }

    public static async Task<LookHttp3Client> ConnectAsync(
        IPAddress address, int port, LookCertificateValidationOptions validationOptions,
        LookQuicConnectionOptions? quicOptions = null, CancellationToken cancellationToken = default)
    {
        LookQuicConnection connection = await LookQuicConnection.ConnectAsync(address, port, validationOptions, quicOptions, cancellationToken).ConfigureAwait(false);
        var client = new LookHttp3Client(connection);
        try
        {
            await client.InitializeAsync(cancellationToken).ConfigureAwait(false);
            return client;
        }
        catch
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async Task InitializeAsync(CancellationToken cancellationToken)
    {
        LookQuicStream control = await _connection.OpenUnidirectionalStreamAsync(cancellationToken).ConfigureAwait(false);
        _controlStream = control;
        byte[] settings = Http3Protocol.BuildSettingsFrame([
            (Http3Protocol.SettingQpackMaxTableCapacity, 0),
            (Http3Protocol.SettingMaxFieldSectionSize, 65536),
            (Http3Protocol.SettingQpackBlockedStreams, 0),
        ]);
        byte[] controlPrefix = Http3Protocol.EncodeVarInt(Http3Protocol.ControlStreamType);
        byte[] controlBytes = new byte[controlPrefix.Length + settings.Length];
        controlPrefix.CopyTo(controlBytes, 0);
        settings.CopyTo(controlBytes, controlPrefix.Length);
        await control.WriteAsync(controlBytes, cancellationToken).ConfigureAwait(false);
        try
        {
            LookQuicStream encoder = await _connection.OpenUnidirectionalStreamAsync(cancellationToken).ConfigureAwait(false);
            _qpackEncoderStream = encoder;
            await encoder.WriteAsync(Http3Protocol.EncodeVarInt(Http3Protocol.QpackEncoderStreamType), cancellationToken).ConfigureAwait(false);
            LookQuicStream decoder = await _connection.OpenUnidirectionalStreamAsync(cancellationToken).ConfigureAwait(false);
            _qpackDecoderStream = decoder;
            await decoder.WriteAsync(Http3Protocol.EncodeVarInt(Http3Protocol.QpackDecoderStreamType), cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception) { /* QPACK uni streams are optional when the dynamic table capacity is zero. */ }
        _serverStreamTask = Task.Run(ServerStreamLoopAsync);
        _serverBidiTask = Task.Run(ServerBidiLoopAsync);
        using var settingsTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        settingsTimeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            await _settingsTcs.Task.WaitAsync(settingsTimeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new IOException("HTTP/3 server did not send its SETTINGS frame within 5 seconds.");
        }
    }

    public async ValueTask<LookHttp3Request> OpenRequestAsync(
        string method, string authority, string path,
        IEnumerable<KeyValuePair<string, string>>? headers = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(method);
        ArgumentException.ThrowIfNullOrWhiteSpace(authority);
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!path.StartsWith('/')) throw new ArgumentException("HTTP/3 path must start with '/'.", nameof(path));
        ulong? goAwayIdAtStart;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_closed, this);
            if (_fatalError is not null) throw new Http3Exception(_fatalError.ErrorCode, "HTTP/3 client is faulted: " + _fatalError.Message, _fatalError);
            goAwayIdAtStart = _serverGoAwayId;
        }
        var fields = new List<KeyValuePair<string, string>>(4)
        {
            new(":method", method),
            new(":scheme", "https"),
            new(":authority", authority),
            new(":path", path),
        };
        if (headers is not null)
        {
            foreach (var header in headers)
            {
                if (string.IsNullOrWhiteSpace(header.Key) || header.Key.StartsWith(':')) throw new ArgumentException("Request headers must not be empty or pseudo-headers.", nameof(headers));
                fields.Add(new KeyValuePair<string, string>(header.Key.ToLowerInvariant(), header.Value));
            }
        }
        byte[] fieldSection = QpackCodec.EncodeFieldSection(fields);
        lock (_gate)
        {
            if (_serverSettings?.Get(Http3Protocol.SettingMaxFieldSectionSize) is ulong peerLimit && peerLimit < int.MaxValue
                && (ulong)fieldSection.Length > peerLimit)
                throw new Http3Exception(Http3ErrorCode.MessageError, "HTTP/3 request header section exceeds the server's advertised SETTINGS_MAX_FIELD_SECTION_SIZE.");
        }
        byte[] headerFrame = Http3Protocol.BuildFrame(Http3Protocol.HeadersFrameType, fieldSection);
        LookQuicStream? stream;
        if (goAwayIdAtStart is ulong goAwayLimit)
        {
            // RFC 9114 section 5.2: streams below the GOAWAY ID may still be initiated; streams at or
            // above it are forbidden, so the connection refuses to consume a stream ID at the limit.
            stream = await _connection.OpenBidirectionalStreamBelowAsync(goAwayLimit, cancellationToken).ConfigureAwait(false);
            if (stream is null)
                throw new IOException("HTTP/3 server sent GOAWAY (stream ID " + goAwayLimit + "); no client-initiated bidirectional stream ID below that limit remains.");
        }
        else
        {
            stream = await _connection.OpenBidirectionalStreamAsync(cancellationToken).ConfigureAwait(false);
        }
        LookHttp3Request? request = null;
        try
        {
            var requestLifetime = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
            request = new LookHttp3Request(this, stream, requestLifetime);
            Http3Exception? fatalWhileRegistering = null;
            bool closedWhileRegistering = false;
            ulong? goAwayWhileRegistering = null;
            // Register before writing the HEADERS frame. A server may detect and report a
            // connection-level error as soon as those bytes arrive; registering afterwards
            // could miss FailFatal's snapshot and leave the returned request waiting forever.
            lock (_gate)
            {
                if (_fatalError is not null) fatalWhileRegistering = _fatalError;
                else if (_closed) closedWhileRegistering = true;
                else if (_serverGoAwayId is ulong goAwayId && stream.Id >= goAwayId) goAwayWhileRegistering = goAwayId;
                else _requests.Add(request);
            }
            if (fatalWhileRegistering is not null)
            {
                request.Abort();
                throw new Http3Exception(fatalWhileRegistering.ErrorCode, "HTTP/3 client is faulted: " + fatalWhileRegistering.Message, fatalWhileRegistering);
            }
            if (closedWhileRegistering)
            {
                request.Abort();
                throw new ObjectDisposedException(nameof(LookHttp3Client));
            }
            if (goAwayWhileRegistering is ulong rejectedGoAwayId)
            {
                request.Abort();
                throw new IOException("HTTP/3 server sent GOAWAY (stream ID " + rejectedGoAwayId + "); request stream " + stream.Id + " is at or above that limit.");
            }
            await stream.WriteAsync(headerFrame, cancellationToken).ConfigureAwait(false);
            if (AfterRequestHeadersWrittenForTests is { } hook)
                await hook(cancellationToken).ConfigureAwait(false);
            return request;
        }
        catch
        {
            if (request is not null) await request.DisposeAsync().ConfigureAwait(false);
            else await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal void UnregisterRequest(LookHttp3Request request)
    {
        lock (_gate) _requests.Remove(request);
    }

    private async Task ServerStreamLoopAsync()
    {
        CancellationToken cancellationToken = _lifetime.Token;
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                LookQuicStream stream;
                try { stream = await _connection.IncomingUnidirectionalStreams.ReadAsync(cancellationToken).ConfigureAwait(false); }
                catch (ChannelClosedException) { break; }
                Task? handlerTask = null;
                lock (_gate)
                {
                    handlerTask = Task.Run(async () =>
                    {
                        try { await HandleServerUniStreamAsync(stream, cancellationToken).ConfigureAwait(false); }
                        finally { lock (_gate) _serverStreamHandlerTasks.Remove(handlerTask!); }
                    });
                    _serverStreamHandlerTasks.Add(handlerTask);
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task HandleServerUniStreamAsync(LookQuicStream stream, CancellationToken cancellationToken)
    {
        bool critical = false;
        try
        {
            ulong? streamType = await Http3Protocol.ReadVarIntAsync(stream, cancellationToken).ConfigureAwait(false);
            if (streamType is null) return;
            switch (streamType.Value)
            {
                case Http3Protocol.ControlStreamType:
                    if (!ClaimServerCriticalStream(0))
                    {
                        FailFatal(Http3ErrorCode.StreamCreationError, "Server opened more than one HTTP/3 control stream.");
                        return;
                    }
                    critical = true;
                    await ReadServerControlStreamAsync(stream, cancellationToken).ConfigureAwait(false);
                    throw new Http3Exception(Http3ErrorCode.ClosedCriticalStream, "Server HTTP/3 control stream was closed.");
                case Http3Protocol.QpackEncoderStreamType:
                    if (!ClaimServerCriticalStream(1))
                    {
                        FailFatal(Http3ErrorCode.StreamCreationError, "Server opened more than one HTTP/3 QPACK encoder stream.");
                        return;
                    }
                    critical = true;
                    await DrainCriticalServerStreamAsync(stream, "QPACK encoder", cancellationToken).ConfigureAwait(false);
                    break;
                case Http3Protocol.QpackDecoderStreamType:
                    if (!ClaimServerCriticalStream(2))
                    {
                        FailFatal(Http3ErrorCode.StreamCreationError, "Server opened more than one HTTP/3 QPACK decoder stream.");
                        return;
                    }
                    critical = true;
                    await DrainCriticalServerStreamAsync(stream, "QPACK decoder", cancellationToken).ConfigureAwait(false);
                    break;
                case Http3Protocol.PushStreamType:
                    // RFC 9114 section 4.6: no MAX_PUSH_ID was sent, so any server push stream is H3_ID_ERROR.
                    FailFatal(Http3ErrorCode.IdError, "Server opened an HTTP/3 push stream without an authorized push ID.");
                    return;
                default:
                    await DrainUnknownServerStreamAsync(stream, cancellationToken).ConfigureAwait(false);
                    return;
            }
        }
        catch (OperationCanceledException) { }
        catch (Http3Exception exception)
        {
            FailFatal(exception.ErrorCode, exception.Message, exception);
        }
        catch (Exception exception) when (critical)
        {
            FailFatal(Http3ErrorCode.ClosedCriticalStream, "Server HTTP/3 critical stream failed before the connection was closed: " + exception.Message, exception);
        }
        catch (Exception exception) when (exception is IOException or QuicStreamException)
        {
            // Unknown unidirectional stream types may be reset or truncated without affecting HTTP/3.
        }
        catch (Exception exception)
        {
            FailFatal(Http3ErrorCode.GeneralProtocolError, "Server HTTP/3 unidirectional stream failed: " + exception.Message, exception);
        }
        finally
        {
            try { await stream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private static async Task DrainCriticalServerStreamAsync(LookQuicStream stream, string name, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[4096];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
                throw new Http3Exception(Http3ErrorCode.ClosedCriticalStream, "Server HTTP/3 " + name + " stream was closed.");
        }
    }

    private static async Task DrainUnknownServerStreamAsync(LookQuicStream stream, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[4096];
        try
        {
            while (true)
            {
                int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read == 0) return;
            }
        }
        catch (Exception exception) when (exception is IOException or QuicStreamException)
        {
        }
    }

    private bool ClaimServerCriticalStream(int kind)
    {
        lock (_gate)
        {
            if (_closed || _fatalError is not null) return false;
            switch (kind)
            {
                case 0:
                    if (_serverControlClaimed) return false;
                    _serverControlClaimed = true;
                    return true;
                case 1:
                    if (_serverQpackEncoderClaimed) return false;
                    _serverQpackEncoderClaimed = true;
                    return true;
                default:
                    if (_serverQpackDecoderClaimed) return false;
                    _serverQpackDecoderClaimed = true;
                    return true;
            }
        }
    }

    private async Task ServerBidiLoopAsync()
    {
        try
        {
            LookQuicStream stream = await _connection.IncomingBidirectionalStreams.ReadAsync(_lifetime.Token).ConfigureAwait(false);
            try { stream.Abort(Http3ErrorCode.StreamCreationError); } catch (Exception) { }
            FailFatal(Http3ErrorCode.StreamCreationError, "Server opened a bidirectional stream; RFC 9114 section 6.1 forbids server-initiated bidirectional streams.");
            try { await stream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        catch (OperationCanceledException) { }
        catch (ChannelClosedException) { }
    }

    internal void FailFatal(ulong errorCode, string message, Exception? innerException = null)
    {
        var error = new Http3Exception(errorCode, message, innerException);
        LookHttp3Request[] requests;
        lock (_gate)
        {
            if (_closed || _fatalError is not null) return;
            _fatalError = error;
            requests = _requests.ToArray();
            // Close the connection before releasing the gate or faulting requests so observers
            // of FatalError or ResponseHeaders never see a live connection. Lock order is
            // client _gate -> connection _gate; the connection never calls back into the HTTP/3
            // client under its lock, and its wakeups use asynchronous continuations, so this
            // nesting cannot deadlock (CloseAsync likewise never awaits while holding _gate).
            _connection.AbortApplication(errorCode, message, error);
        }
        _settingsTcs.TrySetException(error);
        foreach (LookHttp3Request request in requests) request.Fail(error);
        try { _lifetime.Cancel(); } catch (Exception) { }
    }

    private async Task ReadServerControlStreamAsync(LookQuicStream stream, CancellationToken cancellationToken)
    {
        bool receivedSettings = false;
        while (true)
        {
            var header = await Http3Protocol.ReadFrameHeaderAsync(stream, cancellationToken).ConfigureAwait(false);
            if (header is null)
                throw new Http3Exception(Http3ErrorCode.ClosedCriticalStream, "Server HTTP/3 control stream was closed.");
            (ulong type, ulong length) = header.Value;
            if (!receivedSettings && type != Http3Protocol.SettingsFrameType)
                throw new Http3Exception(Http3ErrorCode.MissingSettings, "Server HTTP/3 control stream did not begin with SETTINGS.");
            if (type == Http3Protocol.SettingsFrameType)
            {
                if (receivedSettings) throw new Http3Exception(Http3ErrorCode.FrameUnexpected, "Duplicate HTTP/3 SETTINGS frame from server.");
                if (length > 1024 * 1024) throw new Http3Exception(Http3ErrorCode.ExcessiveLoad, "HTTP/3 SETTINGS frame is too large.");
                byte[] payload = await Http3Protocol.ReadExactAsync(stream, (int)length, cancellationToken).ConfigureAwait(false);
                var settings = ParseSettings(payload);
                lock (_gate) _serverSettings = settings;
                receivedSettings = true;
                _settingsTcs.TrySetResult(settings);
                continue;
            }
            if (type == Http3Protocol.GoAwayFrameType)
            {
                if (length > 8) throw new Http3Exception(Http3ErrorCode.FrameError, "Invalid HTTP/3 GOAWAY frame length.");
                byte[] payload = await Http3Protocol.ReadExactAsync(stream, (int)length, cancellationToken).ConfigureAwait(false);
                if (!TryReadSingleVarInt(payload, out ulong goAwayId)) throw new Http3Exception(Http3ErrorCode.FrameError, "Malformed HTTP/3 GOAWAY frame.");
                if ((goAwayId & 0x3UL) != 0) throw new Http3Exception(Http3ErrorCode.IdError, "Server HTTP/3 GOAWAY contains an invalid stream ID.");
                LookHttp3Request[] rejected;
                lock (_gate)
                {
                    if (_serverGoAwayId is ulong previous && goAwayId > previous)
                        throw new Http3Exception(Http3ErrorCode.IdError, "Server increased its HTTP/3 GOAWAY stream ID.");
                    _serverGoAwayId = goAwayId;
                    rejected = _requests.Where(request => request.StreamId >= goAwayId).ToArray();
                    foreach (LookHttp3Request request in rejected) _requests.Remove(request);
                }
                // Fail requests the server explicitly declined to process. Requests below the GOAWAY
                // ID remain in flight and are allowed to complete normally.
                foreach (LookHttp3Request request in rejected) request.FailGoAway(goAwayId);
                continue;
            }
            if (type is Http3Protocol.DataFrameType or Http3Protocol.HeadersFrameType or Http3Protocol.PushPromiseFrameType)
                throw new Http3Exception(Http3ErrorCode.FrameUnexpected, "HTTP/3 request/push frame " + type + " is not allowed on the control stream.");
            await Http3Protocol.SkipAsync(stream, length, cancellationToken).ConfigureAwait(false);
        }
    }

    private static Http3Settings ParseSettings(ReadOnlySpan<byte> payload)
    {
        var values = new Dictionary<ulong, ulong>();
        int offset = 0;
        while (offset < payload.Length)
        {
            (ulong id, int afterId) = QuicVarInt.Read(payload, offset);
            if (id is 0x02UL or 0x03UL or 0x04UL or 0x05UL)
                throw new Http3Exception(Http3ErrorCode.SettingsError, "Server used reserved HTTP/2 setting ID " + id + ".");
            if (values.ContainsKey(id)) throw new Http3Exception(Http3ErrorCode.SettingsError, "Duplicate HTTP/3 setting " + id + ".");
            (ulong value, int afterValue) = QuicVarInt.Read(payload, afterId);
            values.Add(id, value);
            offset = afterValue;
        }
        return new Http3Settings(values);
    }

    private static bool TryReadSingleVarInt(ReadOnlySpan<byte> payload, out ulong value)
    {
        try
        {
            (value, int next) = QuicVarInt.Read(payload, 0);
            return next == payload.Length;
        }
        catch (InvalidDataException) { value = 0; return false; }
    }

    public async ValueTask CloseAsync()
    {
        LookHttp3Request[] requests;
        lock (_gate)
        {
            if (_closed) { requests = []; }
            else { _closed = true; requests = _requests.ToArray(); _requests.Clear(); }
        }
        try { _lifetime.Cancel(); } catch (Exception) { }
        foreach (LookHttp3Request request in requests) { try { await request.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
        foreach (LookQuicStream? localStream in new[] { _controlStream, _qpackEncoderStream, _qpackDecoderStream })
        {
            if (localStream is not null) { try { await localStream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
        }
        _controlStream = null; _qpackEncoderStream = null; _qpackDecoderStream = null;
        await _connection.CloseAsync(0x0100, "HTTP/3 client closing").ConfigureAwait(false);
        if (_serverStreamTask is not null)
        {
            try { await _serverStreamTask.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
        }
        if (_serverBidiTask is not null)
        {
            try { await _serverBidiTask.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
        }
        Task[] handlerTasks;
        lock (_gate) handlerTasks = _serverStreamHandlerTasks.ToArray();
        if (handlerTasks.Length > 0)
        {
            try { await Task.WhenAll(handlerTasks).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception) { }
        }
        _settingsTcs.TrySetException(new ObjectDisposedException(nameof(LookHttp3Client)));
        _controlWriteLock.Dispose();
    }

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

    public async ValueTask DisposeAsync()
    {
        await CloseAsync().ConfigureAwait(false);
        _lifetime.Dispose();
    }
}

public sealed class Http3Settings
{
    private readonly IReadOnlyDictionary<ulong, ulong> _values;
    internal Http3Settings(IReadOnlyDictionary<ulong, ulong> values) => _values = values;
    public IReadOnlyDictionary<ulong, ulong> Values => _values;
    public ulong? Get(ulong settingId) => _values.TryGetValue(settingId, out ulong value) ? value : null;
}
