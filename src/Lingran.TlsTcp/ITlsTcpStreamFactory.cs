using System.Security.Cryptography.X509Certificates;

namespace Lingran.TlsTcp;

/// <summary>Inputs for the client side of the TLS 1.3 TLS-TCP handshake. Roots are explicit caller-supplied trust anchors.</summary>
public sealed class TlsTcpClientAuthenticationOptions
{
    public required string TargetHost { get; init; }
    public required IReadOnlyList<X509Certificate2> TrustRoots { get; init; }
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>Inputs for the server side of the TLS 1.3 TLS-TCP handshake.</summary>
public sealed class TlsTcpServerAuthenticationOptions
{
    public required X509Certificate2 ServerCertificate { get; init; }
    public required IReadOnlyList<X509Certificate2> IntermediateCertificates { get; init; }
    /// <summary>Optional platform context; portable backends may ignore it and use the leaf plus chain.</summary>
    public System.Net.Security.SslStreamCertificateContext? ServerCertificateContext { get; init; }
    /// <summary>
    /// Ordered ALPN protocol identifiers offered to clients (server preference order). The default is the single
    /// standard HTTPS protocol "h2" used by TLS-TCP clients. Hosts that transparently fall back unauthenticated
    /// connections to a real HTTPS cover listener advertise the same list as that listener (for example "h2" and
    /// "http/1.1") so browser and ordinary HTTP probes see an ordinary HTTPS server.
    /// </summary>
    public IReadOnlyList<string> ApplicationProtocols { get; init; } = [TlsTcpProtocol.Alpn];
    /// <summary>
    /// When true a client that offers no ALPN extension may finish the handshake with no selected protocol (the
    /// same fallback to HTTP/1.1 a real HTTPS listener performs). A client that offers ALPN with no overlap always
    /// receives the standard no_application_protocol alert.
    /// </summary>
    public bool AllowNoApplicationProtocol { get; init; }
}

/// <summary>
/// Optional server-side wrapper returned by <see cref="ITlsTcpStreamFactory"/> implementations so the TLS-TCP
/// engine can learn which ALPN protocol was actually negotiated without depending on a backend stream type.
/// </summary>
public interface ITlsTcpNegotiatedProtocolProvider
{
    /// <summary>The negotiated ALPN protocol, or empty when both peers completed the handshake without ALPN.</summary>
    string NegotiatedApplicationProtocol { get; }
    /// <summary>The underlying backend stream that owns the TLS record layer.</summary>
    Stream InnerStream { get; }
}

/// <summary>Full-duplex pass-through wrapper that carries the negotiated ALPN protocol beside a backend stream.</summary>
public sealed class TlsTcpNegotiatedStream : Stream, ITlsTcpNegotiatedProtocolProvider
{
    private readonly Stream _inner;

    public TlsTcpNegotiatedStream(Stream inner, string negotiatedApplicationProtocol)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentNullException.ThrowIfNull(negotiatedApplicationProtocol);
        _inner = inner;
        NegotiatedApplicationProtocol = negotiatedApplicationProtocol;
    }

    public string NegotiatedApplicationProtocol { get; }
    public Stream InnerStream => _inner;
    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => _inner.CanSeek;
    public override bool CanWrite => _inner.CanWrite;
    public override bool CanTimeout => _inner.CanTimeout;
    public override long Length => _inner.Length;
    public override long Position { get => _inner.Position; set => _inner.Position = value; }
    public override int ReadTimeout { get => _inner.ReadTimeout; set => _inner.ReadTimeout = value; }
    public override int WriteTimeout { get => _inner.WriteTimeout; set => _inner.WriteTimeout = value; }
    public override void Flush() => _inner.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
    public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
    public override int Read(Span<byte> buffer) => _inner.Read(buffer);
    public override int ReadByte() => _inner.ReadByte();
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => _inner.ReadAsync(buffer, offset, count, cancellationToken);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => _inner.ReadAsync(buffer, cancellationToken);
    public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
    public override void SetLength(long value) => _inner.SetLength(value);
    public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
    public override void Write(ReadOnlySpan<byte> buffer) => _inner.Write(buffer);
    public override void WriteByte(byte value) => _inner.WriteByte(value);
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => _inner.WriteAsync(buffer, offset, count, cancellationToken);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        => _inner.WriteAsync(buffer, cancellationToken);
    public override IAsyncResult BeginRead(byte[] buffer, int offset, int count, AsyncCallback? callback, object? state)
        => _inner.BeginRead(buffer, offset, count, callback, state);
    public override int EndRead(IAsyncResult asyncResult) => _inner.EndRead(asyncResult);
    public override IAsyncResult BeginWrite(byte[] buffer, int offset, int count, AsyncCallback? callback, object? state)
        => _inner.BeginWrite(buffer, offset, count, callback, state);
    public override void EndWrite(IAsyncResult asyncResult) => _inner.EndWrite(asyncResult);
    public override void Close() => _inner.Close();
    protected override void Dispose(bool disposing)
    {
        if (disposing) _inner.Dispose();
        base.Dispose(disposing);
    }
    public override ValueTask DisposeAsync() => _inner.DisposeAsync();
}

/// <summary>Helpers shared by the TLS-TCP engine and stream factories.</summary>
public static class TlsTcpStreamNegotiation
{
    /// <summary>Validates an ordered server ALPN list (1..16 unique identifiers of 1..255 printable ASCII bytes).</summary>
    public static IReadOnlyList<string> ValidateServerApplicationProtocols(IReadOnlyList<string>? protocols)
    {
        if (protocols is null || protocols.Count == 0)
            throw new ArgumentException("At least one server ALPN protocol identifier is required.", nameof(protocols));
        if (protocols.Count > 16)
            throw new ArgumentException("At most 16 server ALPN protocol identifiers are supported.", nameof(protocols));
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string protocol in protocols)
        {
            if (string.IsNullOrEmpty(protocol) || protocol.Length > 255 || !seen.Add(protocol)
                || protocol.Any(static value => value is < (char)0x20 or > (char)0x7E))
                throw new ArgumentException("Server ALPN protocol identifiers must be unique printable ASCII strings.", nameof(protocols));
        }
        return protocols;
    }

    /// <summary>Returns the negotiated ALPN protocol of a server-side stream, or empty when none was selected.</summary>
    public static string NegotiatedApplicationProtocol(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (stream is ITlsTcpNegotiatedProtocolProvider provider) return provider.NegotiatedApplicationProtocol;
        if (stream is System.Net.Security.SslStream ssl)
        {
            ReadOnlySpan<byte> protocol = ssl.NegotiatedApplicationProtocol.Protocol.Span;
            return protocol.IsEmpty ? string.Empty : System.Text.Encoding.ASCII.GetString(protocol);
        }
        return string.Empty;
    }
}

/// <summary>
/// Pluggable TLS 1.3 stream backend for TLS-TCP. Implementations wrap an already connected TCP stream and must:
/// (1) negotiate TLS 1.3 only and reject any lower version; (2) negotiate ALPN exactly <see cref="TlsTcpProtocol.Alpn"/>
/// and fail otherwise; (3) disable 0-RTT, renegotiation and session downgrade; (4) on the client validate the presented
/// chain against only the supplied trust roots at the supplied time, the exact target host name and serverAuth EKU.
/// The returned stream is bidirectional and owns the transport. Failures throw <see cref="TlsTcpAuthenticationException"/>
/// for TLS/ALPN/certificate rejection; network I/O errors may surface as IOException.
/// </summary>
public interface ITlsTcpStreamFactory
{
    ValueTask<Stream> AuthenticateAsClientAsync(Stream transport, TlsTcpClientAuthenticationOptions options, CancellationToken cancellationToken);
    ValueTask<Stream> AuthenticateAsServerAsync(Stream transport, TlsTcpServerAuthenticationOptions options, CancellationToken cancellationToken);
}
