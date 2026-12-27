using System.Net;
using System.Net.Http.Headers;

namespace TsubasaSharp.V1.Nodes;

/// <summary>
/// The default HTTPS-only subscription transport. It issues one GET per call, disables cookies and automatic
/// redirects/decompression, and never forwards credentials, tokens, or other account state.
/// </summary>
public sealed class HttpSubscriptionTransport : ISubscriptionTransport, IDisposable
{
    private readonly HttpClient _httpClient;
    private int _disposed;

    /// <summary>
    /// Creates a transport with a default <see cref="SocketsHttpHandler"/> that never follows redirects automatically.
    /// An injected handler is owned by the transport and must itself have automatic redirects disabled for the
    /// reader's redirect limit to be authoritative.
    /// </summary>
    public HttpSubscriptionTransport(HttpMessageHandler? handler = null)
    {
        handler ??= new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
        };
        _httpClient = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
    }

    /// <inheritdoc />
    public async ValueTask<SubscriptionTransportResponse> SendAsync(
        SubscriptionTransportRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        using var message = new HttpRequestMessage(HttpMethod.Get, request.RequestUri);
        if (request.IfNoneMatch is not null)
        {
            message.Headers.TryAddWithoutValidation("If-None-Match", request.IfNoneMatch);
        }

        if (request.IfModifiedSince is { } ifModifiedSinceValue)
        {
            message.Headers.IfModifiedSince = ifModifiedSinceValue;
        }

        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(Ts1Formats.SubscriptionMediaType));

        HttpResponseMessage response = await _httpClient
            .SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        try
        {
            int status = (int)response.StatusCode;
            string? eTag = response.Headers.ETag?.ToString();
            DateTimeOffset? lastModified = response.Content.Headers.LastModified;
            string? contentType = response.Content.Headers.ContentType?.ToString();
            Uri? location = response.Headers.Location;

            if (status == 200)
            {
                Stream body = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
                return new SubscriptionTransportResponse(
                    status, new ResponseOwningStream(body, response), eTag, lastModified, contentType, location);
            }

            response.Dispose();
            return new SubscriptionTransportResponse(status, null, eTag, lastModified, contentType, location);
        }
        catch
        {
            response.Dispose();
            throw;
        }
    }

    /// <summary>Disposes the underlying handler and HTTP client. Safe to call more than once.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _httpClient.Dispose();
    }

    private sealed class ResponseOwningStream : Stream
    {
        private readonly Stream _inner;
        private readonly HttpResponseMessage _response;
        private int _disposed;

        public ResponseOwningStream(Stream inner, HttpResponseMessage response)
        {
            _inner = inner;
            _response = response;
        }

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override int Read(Span<byte> buffer) => _inner.Read(buffer);
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _inner.ReadAsync(buffer, offset, count, cancellationToken);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(buffer, cancellationToken);
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                try
                {
                    _inner.Dispose();
                }
                finally
                {
                    _response.Dispose();
                }
            }

            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try
            {
                await _inner.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                _response.Dispose();
            }
        }
    }
}
