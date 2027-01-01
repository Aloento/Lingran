using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lingran.TlsPortable;

namespace Lingran.TlsPortable.Tests;

internal static class TestConstants
{
    public const string Alpn = "ts1-tls-tcp/1";
    public const string Host = "localhost";
    public const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    public const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(15);
}

internal sealed class ManualTimeProvider : TimeProvider
{
    private long _utcTicks;

    public ManualTimeProvider(DateTimeOffset start) => _utcTicks = start.UtcTicks;

    public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _utcTicks), TimeSpan.Zero);

    public void Advance(TimeSpan delta) => Interlocked.Add(ref _utcTicks, delta.Ticks);
}

/// <summary>In-process PKI: root CA -> intermediate CA -> leaves, all generated fresh with ephemeral keys.</summary>
public sealed class TestPki : IDisposable
{
    private readonly List<X509Certificate2> _owned = [];
    private readonly ECDsa _rootKey;
    private readonly ECDsa _intermediateKey;
    private readonly X509Certificate2 _rootWithKey;

    public TestPki()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=Portable TLS Test Root", _rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 1, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        _rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-2), now.AddDays(365));
        Root = LoadPublic(_rootWithKey);

        _intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var intermediateRequest = new CertificateRequest("CN=Portable TLS Test Intermediate", _intermediateKey, HashAlgorithmName.SHA256);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        intermediateRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        intermediateRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, false));
        using (X509Certificate2 intermediatePublic = intermediateRequest.Create(
            _rootWithKey, now.AddDays(-1), now.AddDays(180), NewSerialNumber()))
        using (X509Certificate2 intermediateWithKey = intermediatePublic.CopyWithPrivateKey(_intermediateKey))
        {
            _intermediateWithKey = LoadExportable(intermediateWithKey);
            _owned.Add(_intermediateWithKey);
        }
        Intermediate = LoadPublic(_intermediateWithKey);

        LeafRsa = CreateLeaf("localhost", ["localhost", "server.test"], ["127.0.0.1"], [TestConstants.ServerAuthOid],
            X509KeyUsageFlags.DigitalSignature, now.AddHours(-1), now.AddDays(30), useRsa: true);
        LeafEcdsa = CreateLeaf("localhost", ["localhost"], ["127.0.0.1"], [TestConstants.ServerAuthOid],
            X509KeyUsageFlags.DigitalSignature, now.AddHours(-1), now.AddDays(30));
        ExpiredLeaf = CreateLeaf("localhost", ["localhost"], [], [TestConstants.ServerAuthOid],
            X509KeyUsageFlags.DigitalSignature, now.AddDays(-10), now.AddDays(-1));
        NotYetValidLeaf = CreateLeaf("localhost", ["localhost"], [], [TestConstants.ServerAuthOid],
            X509KeyUsageFlags.DigitalSignature, now.AddDays(1), now.AddDays(10));
        WrongEkuLeaf = CreateLeaf("localhost", ["localhost"], [], [TestConstants.ClientAuthOid],
            X509KeyUsageFlags.DigitalSignature, now.AddHours(-1), now.AddDays(30));
        MissingEkuLeaf = CreateLeaf("localhost", ["localhost"], [], ekuOids: null,
            X509KeyUsageFlags.DigitalSignature, now.AddHours(-1), now.AddDays(30));
        WrongKeyUsageLeaf = CreateLeaf("localhost", ["localhost"], [], [TestConstants.ServerAuthOid],
            X509KeyUsageFlags.KeyEncipherment, now.AddHours(-1), now.AddDays(30), useRsa: true);
        MissingKeyUsageLeaf = CreateLeaf("localhost", ["localhost"], [], [TestConstants.ServerAuthOid],
            keyUsage: null, now.AddHours(-1), now.AddDays(30));
        WrongHostLeaf = CreateLeaf("other.test", ["other.test"], [], [TestConstants.ServerAuthOid],
            X509KeyUsageFlags.DigitalSignature, now.AddHours(-1), now.AddDays(30));
        WildcardLeaf = CreateLeaf("*.wild.example", ["*.wild.example"], [], [TestConstants.ServerAuthOid],
            X509KeyUsageFlags.DigitalSignature, now.AddHours(-1), now.AddDays(30));
        CnOnlyLeaf = CreateLeaf("cn-only.example", [], [], [TestConstants.ServerAuthOid],
            X509KeyUsageFlags.DigitalSignature, now.AddHours(-1), now.AddDays(30));
    }

    private readonly X509Certificate2 _intermediateWithKey;

    public X509Certificate2 Root { get; }
    public X509Certificate2 Intermediate { get; }
    public X509Certificate2 LeafRsa { get; }
    public X509Certificate2 LeafEcdsa { get; }
    public X509Certificate2 ExpiredLeaf { get; }
    public X509Certificate2 NotYetValidLeaf { get; }
    public X509Certificate2 WrongEkuLeaf { get; }
    public X509Certificate2 MissingEkuLeaf { get; }
    public X509Certificate2 WrongKeyUsageLeaf { get; }
    public X509Certificate2 MissingKeyUsageLeaf { get; }
    public X509Certificate2 WrongHostLeaf { get; }
    public X509Certificate2 WildcardLeaf { get; }
    public X509Certificate2 CnOnlyLeaf { get; }

    public X509Certificate2[] Intermediates => [Intermediate];

    public PortableTls13ServerOptions ServerOptions(
        X509Certificate2? leaf = null,
        IReadOnlyList<X509Certificate2>? intermediates = null,
        string alpn = TestConstants.Alpn,
        TimeSpan? timeout = null)
        => new()
        {
            ServerCertificate = leaf ?? LeafRsa,
            IntermediateCertificates = intermediates ?? Intermediates,
            AlpnProtocol = alpn,
            HandshakeTimeout = timeout ?? TestConstants.DefaultTimeout,
        };

    public PortableTls13ClientOptions ClientOptions(
        string targetHost = TestConstants.Host,
        IReadOnlyList<X509Certificate2>? roots = null,
        string alpn = TestConstants.Alpn,
        TimeProvider? timeProvider = null,
        TimeSpan? timeout = null)
        => new()
        {
            TargetHost = targetHost,
            TrustRoots = roots ?? [Root],
            AlpnProtocol = alpn,
            TimeProvider = timeProvider ?? TimeProvider.System,
            HandshakeTimeout = timeout ?? TestConstants.DefaultTimeout,
        };

    private X509Certificate2 CreateLeaf(
        string commonName,
        string[] dnsNames,
        string[] ipAddresses,
        string[]? ekuOids,
        X509KeyUsageFlags? keyUsage,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        bool useRsa = false)
    {
        using AsymmetricAlgorithm key = useRsa
            ? RSA.Create(2048)
            : ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = key is RSA rsa
            ? new CertificateRequest("CN=" + commonName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=" + commonName, (ECDsa)key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        if (keyUsage is { } usage)
            request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, true));
        if (dnsNames.Length > 0 || ipAddresses.Length > 0)
        {
            var names = new SubjectAlternativeNameBuilder();
            foreach (string dnsName in dnsNames)
                names.AddDnsName(dnsName);
            foreach (string ipAddress in ipAddresses)
                names.AddIpAddress(IPAddress.Parse(ipAddress));
            request.CertificateExtensions.Add(names.Build());
        }
        if (ekuOids is not null)
        {
            var usages = new OidCollection();
            foreach (string oid in ekuOids)
                usages.Add(new Oid(oid));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, false));
        }
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        X509SignatureGenerator signatureGenerator = X509SignatureGenerator.CreateForECDsa(_intermediateKey);
        X509Certificate2 certificate;
        using (X509Certificate2 publicOnly = request.Create(_intermediateWithKey.SubjectName, signatureGenerator, notBefore, notAfter, NewSerialNumber()))
        using (X509Certificate2 withKey = key is RSA rsaKey
            ? publicOnly.CopyWithPrivateKey(rsaKey)
            : publicOnly.CopyWithPrivateKey((ECDsa)key))
        {
            certificate = LoadExportable(withKey);
        }
        _owned.Add(certificate);
        return certificate;
    }

    private static byte[] NewSerialNumber()
    {
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        if (serial.All(value => value == 0))
            serial[0] = 1;
        return serial;
    }

    private static X509Certificate2 LoadPublic(X509Certificate2 certificateWithKey)
        => X509CertificateLoader.LoadCertificate(certificateWithKey.Export(X509ContentType.Cert));

    private static X509Certificate2 LoadExportable(X509Certificate2 certificateWithKey)
    {
        byte[] pfx = certificateWithKey.Export(X509ContentType.Pkcs12);
        try
        {
            return X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
        }
    }

    public void Dispose()
    {
        foreach (X509Certificate2 certificate in _owned)
            certificate.Dispose();
        _rootWithKey.Dispose();
        _rootKey.Dispose();
        _intermediateKey.Dispose();
    }
}

internal sealed class LoopbackPair : IDisposable
{
    private LoopbackPair(TcpClient client, TcpClient server)
    {
        Client = client;
        Server = server;
        ClientStream = client.GetStream();
        ServerStream = server.GetStream();
    }

    public TcpClient Client { get; }
    public TcpClient Server { get; }
    public NetworkStream ClientStream { get; }
    public NetworkStream ServerStream { get; }

    public static async Task<LoopbackPair> CreateAsync()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Task<TcpClient> acceptTask = listener.AcceptTcpClientAsync();
            var client = new TcpClient { NoDelay = true };
            await client.ConnectAsync(IPAddress.Loopback, port).ConfigureAwait(false);
            TcpClient server = await acceptTask.ConfigureAwait(false);
            server.NoDelay = true;
            return new LoopbackPair(client, server);
        }
        finally
        {
            listener.Stop();
        }
    }

    public void Dispose()
    {
        Client.Dispose();
        Server.Dispose();
    }
}

/// <summary>Wraps a stream and records whether the TLS layer disposed it.</summary>
internal sealed class TrackingStream : Stream
{
    private readonly Stream _inner;
    private int _disposeCount;

    public TrackingStream(Stream inner) => _inner = inner;

    public int DisposeCount => Volatile.Read(ref _disposeCount);
    public bool IsDisposed => DisposeCount > 0;

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => _inner.CanWrite;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
    public override int Read(Span<byte> buffer) => _inner.Read(buffer);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => _inner.ReadAsync(buffer, cancellationToken);
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => _inner.ReadAsync(buffer, offset, count, cancellationToken);
    public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
    public override void Write(ReadOnlySpan<byte> buffer) => _inner.Write(buffer);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        => _inner.WriteAsync(buffer, cancellationToken);
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => _inner.WriteAsync(buffer, offset, count, cancellationToken);
    public override void Flush() => _inner.Flush();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Increment(ref _disposeCount) == 1)
            _inner.Dispose();
        base.Dispose(disposing);
    }
}

/// <summary>Wraps a transport and records bytes written by the client (plaintext handshake flight).</summary>
internal sealed class RecordingStream : Stream
{
    private readonly Stream _inner;
    private readonly MemoryStream _recorded = new();

    public RecordingStream(Stream inner) => _inner = inner;

    public byte[] RecordedBytes => _recorded.ToArray();

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => _inner.CanWrite;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
    public override int Read(Span<byte> buffer) => _inner.Read(buffer);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => _inner.ReadAsync(buffer, cancellationToken);
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => _inner.ReadAsync(buffer, offset, count, cancellationToken);

    public override void Write(byte[] buffer, int offset, int count)
    {
        _recorded.Write(buffer, offset, count);
        _inner.Write(buffer, offset, count);
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        _recorded.Write(buffer);
        _inner.Write(buffer);
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        _recorded.Write(buffer.Span);
        return _inner.WriteAsync(buffer, cancellationToken);
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        _recorded.Write(buffer, offset, count);
        return _inner.WriteAsync(buffer, offset, count, cancellationToken);
    }

    public override void Flush() => _inner.Flush();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}

internal static class TestHelpers
{
    public static async Task<(Stream Client, Stream Server)> HandshakeAsync(
        Stream clientTransport,
        Stream serverTransport,
        PortableTls13ClientOptions clientOptions,
        PortableTls13ServerOptions serverOptions,
        CancellationToken cancellationToken = default)
    {
        Task<Stream> clientTask = PortableTls13.ConnectAsync(clientTransport, clientOptions, cancellationToken);
        Task<Stream> serverTask = PortableTls13.AcceptAsync(serverTransport, serverOptions, cancellationToken);
        await Task.WhenAll(clientTask, serverTask).WaitAsync(TestConstants.DefaultTimeout).ConfigureAwait(false);
        return (await clientTask.ConfigureAwait(false), await serverTask.ConfigureAwait(false));
    }

    public static async Task<(Stream Client, Stream Server)> HandshakeLoopbackAsync(
        LoopbackPair pair,
        TestPki pki,
        X509Certificate2? leaf = null,
        IReadOnlyList<X509Certificate2>? intermediates = null,
        string targetHost = TestConstants.Host)
    {
        return await HandshakeAsync(
            pair.ClientStream,
            pair.ServerStream,
            pki.ClientOptions(targetHost: targetHost),
            pki.ServerOptions(leaf: leaf, intermediates: intermediates)).ConfigureAwait(false);
    }

    public static async Task<Exception?> CaptureExceptionAsync(Func<Task> action, TimeSpan? timeout = null)
    {
        try
        {
            await action().WaitAsync(timeout ?? TestConstants.DefaultTimeout).ConfigureAwait(false);
            return null;
        }
        catch (Exception exception)
        {
            return exception;
        }
    }

    public static async Task<Exception?> CaptureExceptionAsync<T>(Func<Task<T>> action, TimeSpan? timeout = null)
    {
        try
        {
            await action().WaitAsync(timeout ?? TestConstants.DefaultTimeout).ConfigureAwait(false);
            return null;
        }
        catch (Exception exception)
        {
            return exception;
        }
    }

    public static void AssertAuthenticationFailure(Exception? exception, string? messageContains = null)
    {
        Assert.NotNull(exception);
        var authenticationException = Assert.IsType<System.Security.Authentication.AuthenticationException>(exception);
        if (messageContains is not null)
            Assert.Contains(messageContains, authenticationException.Message, StringComparison.OrdinalIgnoreCase);
    }

    public static async Task ReadExactlyAsync(Stream stream, byte[] buffer, int offset, int count)
    {
        while (count > 0)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, count)).ConfigureAwait(false);
            if (read == 0)
                throw new EndOfStreamException("The stream ended before the expected number of bytes arrived.");
            offset += read;
            count -= read;
        }
    }

    public static async Task WriteAllAsync(Stream stream, byte[] buffer, int chunkSize = 16384)
    {
        for (int offset = 0; offset < buffer.Length; offset += chunkSize)
        {
            int count = Math.Min(chunkSize, buffer.Length - offset);
            await stream.WriteAsync(buffer.AsMemory(offset, count)).ConfigureAwait(false);
        }
    }

    public static byte[] DeterministicBytes(int length, int seed)
    {
        var data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }
}
