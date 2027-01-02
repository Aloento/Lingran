using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using Lingran.Auth;

namespace Lingran.StreamCore.Security.Tests;

internal sealed class ManualTimeProvider : TimeProvider
{
    private long _utcTicks;

    public ManualTimeProvider(DateTimeOffset start) => _utcTicks = start.UtcTicks;

    public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _utcTicks), TimeSpan.Zero);

    public void Advance(TimeSpan delta) => Interlocked.Add(ref _utcTicks, delta.Ticks);
}

internal sealed class TestCertificateAuthority : IDisposable
{
    private readonly ECDsa _key;
    private readonly X509Certificate2 _rootWithKey;

    private TestCertificateAuthority(ECDsa key, X509Certificate2 rootWithKey, X509Certificate2 root)
    {
        _key = key;
        _rootWithKey = rootWithKey;
        Root = root;
    }

    public X509Certificate2 Root { get; }

    public static TestCertificateAuthority Create(string commonName = "StreamCore TLS Test Root")
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=" + commonName, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        X509Certificate2 rootWithKey = request.CreateSelfSigned(now.AddDays(-30), now.AddDays(365));
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));
        return new TestCertificateAuthority(key, rootWithKey, root);
    }

    public X509Certificate2 Issue(
        string hostname,
        string? enhancedKeyUsageOid = StreamCoreTlsProtocol.ServerAuthOid,
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notAfter = null)
        => IssueCore(hostname, enhancedKeyUsageOid is null ? null : [enhancedKeyUsageOid], notBefore, notAfter);

    public X509Certificate2 IssueWithUsages(string hostname, params string[] enhancedKeyUsageOids)
        => IssueCore(hostname, enhancedKeyUsageOids, notBefore: null, notAfter: null);

    private X509Certificate2 IssueCore(
        string hostname,
        IReadOnlyList<string>? enhancedKeyUsageOids,
        DateTimeOffset? notBefore,
        DateTimeOffset? notAfter)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        DateTimeOffset start = notBefore ?? now.AddMinutes(-5);
        DateTimeOffset end = notAfter ?? now.AddDays(30);
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=" + hostname, leafKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(hostname);
        request.CertificateExtensions.Add(names.Build());
        if (enhancedKeyUsageOids is not null)
        {
            var usages = new OidCollection();
            foreach (string oid in enhancedKeyUsageOids)
                usages.Add(new Oid(oid));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, false));
        }
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 leafPublic = request.Create(_rootWithKey, start, end, serial);
        using X509Certificate2 leafWithKey = leafPublic.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        CryptographicOperations.ZeroMemory(pfx);
        return leaf;
    }

    public void Dispose()
    {
        _rootWithKey.Dispose();
        Root.Dispose();
        _key.Dispose();
    }
}

internal sealed class TlsCertificateBundle : IDisposable
{
    private readonly TestCertificateAuthority _authority;

    private TlsCertificateBundle(TestCertificateAuthority authority, X509Certificate2 leaf, string hostname)
    {
        _authority = authority;
        Leaf = leaf;
        Hostname = hostname;
    }

    public X509Certificate2 Root => _authority.Root;
    public X509Certificate2 Leaf { get; }
    public string Hostname { get; }

    public static TlsCertificateBundle Create(string hostname = "localhost")
    {
        TestCertificateAuthority authority = TestCertificateAuthority.Create();
        return new TlsCertificateBundle(authority, authority.Issue(hostname), hostname);
    }

    public X509Certificate2Collection Roots() => [Root];

    public void Dispose()
    {
        Leaf.Dispose();
        _authority.Dispose();
    }
}

internal sealed class InMemoryDuplexStream : Stream
{
    private readonly ChannelReader<byte[]> _inbound;
    private readonly ChannelWriter<byte[]> _inboundWriter;
    private readonly ChannelWriter<byte[]> _outboundWriter;
    private readonly int _chunkSize;
    private byte[]? _pending;
    private int _pendingOffset;
    private int _disposed;
    private int _writeCompleted;

    internal InMemoryDuplexStream(
        ChannelReader<byte[]> inbound,
        ChannelWriter<byte[]> inboundWriter,
        ChannelWriter<byte[]> outboundWriter,
        int chunkSize)
    {
        _inbound = inbound;
        _inboundWriter = inboundWriter;
        _outboundWriter = outboundWriter;
        _chunkSize = chunkSize;
    }

    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public void CompleteWriting()
    {
        if (Interlocked.Exchange(ref _writeCompleted, 1) == 0)
            _outboundWriter.TryComplete();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (buffer.Length == 0) return 0;
        while (_pending is null || _pendingOffset >= _pending.Length)
        {
            if (!await _inbound.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                return 0;
            if (!_inbound.TryRead(out _pending))
                continue;
            _pendingOffset = 0;
            if (_pending.Length == 0) _pending = null;
        }
        int count = Math.Min(buffer.Length, _pending.Length - _pendingOffset);
        _pending.AsSpan(_pendingOffset, count).CopyTo(buffer.Span);
        _pendingOffset += count;
        if (_pendingOffset >= _pending.Length) _pending = null;
        return count;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count)
        => ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public override int Read(Span<byte> buffer)
    {
        byte[] temporary = new byte[buffer.Length];
        int read = ReadAsync(temporary, CancellationToken.None).AsTask().GetAwaiter().GetResult();
        temporary.AsSpan(0, read).CopyTo(buffer);
        return read;
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Volatile.Read(ref _writeCompleted) != 0)
            throw new IOException("The write side of the in-memory stream has been completed.");
        if (buffer.IsEmpty) return;
        int chunkSize = _chunkSize > 0 ? _chunkSize : buffer.Length;
        for (int offset = 0; offset < buffer.Length; offset += chunkSize)
        {
            int length = Math.Min(chunkSize, buffer.Length - offset);
            byte[] copy = buffer.Slice(offset, length).ToArray();
            try
            {
                await _outboundWriter.WriteAsync(copy, cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException) when (Volatile.Read(ref _disposed) != 0)
            {
                throw new ObjectDisposedException(nameof(InMemoryDuplexStream));
            }
            catch (ChannelClosedException)
            {
                throw new IOException("The peer closed the in-memory stream.");
            }
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Write(byte[] buffer, int offset, int count)
        => WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public override void Write(ReadOnlySpan<byte> buffer)
        => WriteAsync(buffer.ToArray(), CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _inboundWriter.TryComplete();
            _outboundWriter.TryComplete();
        }
        base.Dispose(disposing);
    }
}

internal sealed class InMemoryDuplexStreamPair
{
    private InMemoryDuplexStreamPair(InMemoryDuplexStream left, InMemoryDuplexStream right)
    {
        Left = left;
        Right = right;
    }

    public InMemoryDuplexStream Left { get; }
    public InMemoryDuplexStream Right { get; }

    public static InMemoryDuplexStreamPair Create(int leftChunkSize = 0, int rightChunkSize = 0)
    {
        Channel<byte[]> leftToRight = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = true,
            AllowSynchronousContinuations = false,
        });
        Channel<byte[]> rightToLeft = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = true,
            AllowSynchronousContinuations = false,
        });
        return new InMemoryDuplexStreamPair(
            new InMemoryDuplexStream(leftToRight.Reader, leftToRight.Writer, rightToLeft.Writer, leftChunkSize),
            new InMemoryDuplexStream(rightToLeft.Reader, rightToLeft.Writer, leftToRight.Writer, rightChunkSize));
    }
}

internal sealed class InMemoryTlsCarrier : IStreamCoreTlsCarrier
{
    private readonly InMemoryDuplexStream _duplexStream;
    private readonly Stream _stream;
    private int _completeWritingCalls;
    private int _disposeCalls;

    public InMemoryTlsCarrier(InMemoryDuplexStream duplexStream, Stream? stream = null)
    {
        _duplexStream = duplexStream;
        _stream = stream ?? duplexStream;
    }

    public Stream Stream => _stream;
    public int CompleteWritingCalls => Volatile.Read(ref _completeWritingCalls);
    public int DisposeCalls => Volatile.Read(ref _disposeCalls);

    public Task CompleteWritingAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _completeWritingCalls);
        _duplexStream.CompleteWriting();
        return Task.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Increment(ref _disposeCalls);
        _duplexStream.Dispose();
        return ValueTask.CompletedTask;
    }
}

internal static class TlsTestPair
{
    public static (InMemoryTlsCarrier Client, InMemoryTlsCarrier Server) Create(int clientChunkSize = 0, int serverChunkSize = 0)
    {
        InMemoryDuplexStreamPair pair = InMemoryDuplexStreamPair.Create(clientChunkSize, serverChunkSize);
        return (new InMemoryTlsCarrier(pair.Left), new InMemoryTlsCarrier(pair.Right));
    }
}

internal static class Tls13TestPlatform
{
    public static string? GetSkipReason()
    {
        if (OperatingSystem.IsWindows())
        {
            if (Environment.OSVersion.Version.Build < 22000)
            {
                return "Positive TLS 1.3 tests require a TLS 1.3-capable SslStream provider. Windows 10 Schannel (build < 22000) has no TLS 1.3 implementation and fails with SEC_E_ALGORITHM_MISMATCH. Run these tests on Linux/OpenSSL or Windows 11+.";
            }
            return null;
        }
        if (OperatingSystem.IsMacOS() && Environment.Version.Major < 12)
            return "The .NET 11 macOS SecureTransport SslStream supports up to TLS 1.2; run on Linux/OpenSSL or .NET 12+ with Network.framework.";
        return null;
    }
}

[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
internal sealed class Tls13PlatformFactAttribute : FactAttribute
{
    public Tls13PlatformFactAttribute()
    {
        Skip = Tls13TestPlatform.GetSkipReason();
    }
}

[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
internal sealed class Windows10SchannelFactAttribute : FactAttribute
{
    public Windows10SchannelFactAttribute()
    {
        if (!(OperatingSystem.IsWindows() && Environment.OSVersion.Version.Build < 22000))
            Skip = "Runs only on Windows 10 Schannel hosts (build < 22000) where TLS 1.3 is unavailable.";
    }
}

[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
internal sealed class StreamCoreEngineLoopbackFactAttribute : FactAttribute
{
    public const string EnableEnvironmentVariable = "LINGRAN_STREAMCORE_ENGINE_LOOPBACK";

    public StreamCoreEngineLoopbackFactAttribute()
    {
        // StreamCoreV1 Auto selects the certified portable TLS 1.3 backend on Windows 10, so this real
        // UDP engine loopback runs on every supported platform. It is never silently skipped by OS build.
        if (string.Equals(Environment.GetEnvironmentVariable(EnableEnvironmentVariable), "0", StringComparison.Ordinal))
        {
            Skip = "Real StreamCore engine loopback test disabled by " + EnableEnvironmentVariable + "=0.";
        }
    }
}

internal sealed class CountingDatagramTransport : IStreamCoreDatagramTransport
{
    private int _disposeCalls;

    public int DisposeCalls => Volatile.Read(ref _disposeCalls);

    public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        => new(Task.FromException<int>(new NotSupportedException("The counting transport is not a data path.")));

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        => new(Task.FromException(new NotSupportedException("The counting transport is not a data path.")));

    public ValueTask DisposeAsync()
    {
        Interlocked.Increment(ref _disposeCalls);
        return ValueTask.CompletedTask;
    }
}

internal static class TestTokens
{
    public static (BearerTokenService Service, InMemoryBearerTokenStore Store) CreateService(TimeProvider? timeProvider = null)
    {
        InMemoryBearerTokenStore store = new();
        return (new BearerTokenService(store, timeProvider), store);
    }

    public static async Task<(string Token, IssuedBearerToken Issued)> IssueAsync(BearerTokenService service, string label = "streamcore-test-device", TimeSpan? lifetime = null)
    {
        IssuedBearerToken issued = await service.IssueAsync(label, lifetime);
        try
        {
            return (issued.RevealSecret(), issued);
        }
        catch
        {
            issued.Dispose();
            throw;
        }
    }
}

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
