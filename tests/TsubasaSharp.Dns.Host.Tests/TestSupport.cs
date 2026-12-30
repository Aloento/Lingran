using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace TsubasaSharp.Dns.Host.Tests;

internal sealed class ManualTimeProvider : TimeProvider
{
    private DateTimeOffset _now;

    public ManualTimeProvider(DateTimeOffset? start = null) => _now = start ?? new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan delta) => _now += delta;
}

internal static class TestDns
{
    public const ushort DefaultId = 0x4242;

    public static DnsMessage Query(
        string name,
        DnsRecordType type = DnsRecordType.A,
        ushort id = DefaultId,
        DnsClass @class = DnsClass.IN,
        bool recursionDesired = true,
        DnsEdns? edns = null)
    {
        return DnsQueryFactory.CreateQuery(DnsName.Parse(name), type, @class, id, recursionDesired, edns);
    }

    public static DnsMessage Reply(DnsMessage query, DnsRcode rcode = DnsRcode.NoError)
    {
        DnsMessage response = DnsResponses.Create(query, rcode);
        response.RecursionAvailable = true;
        return response;
    }

    public static DnsMessage AnswerA(DnsMessage query, string address, uint ttl = 60)
    {
        DnsMessage response = Reply(query);
        response.Answers.Add(DnsRecord.CreateA(query.Questions[0].Name, IPAddress.Parse(address), ttl));
        return response;
    }

    public static DnsName ReverseName(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        var labels = new List<string>();
        if (bytes.Length == 4)
        {
            for (int i = 3; i >= 0; i--) labels.Add(bytes[i].ToString(System.Globalization.CultureInfo.InvariantCulture));
            return DnsName.Parse(string.Join('.', labels) + ".in-addr.arpa");
        }

        for (int i = bytes.Length - 1; i >= 0; i--)
        {
            labels.Add((bytes[i] & 0x0F).ToString("x", System.Globalization.CultureInfo.InvariantCulture));
            labels.Add((bytes[i] >> 4).ToString("x", System.Globalization.CultureInfo.InvariantCulture));
        }
        return DnsName.Parse(string.Join('.', labels) + ".ip6.arpa");
    }
}

internal sealed class FakeUpstream : IDnsUpstream
{
    private readonly Func<DnsMessage, CancellationToken, ValueTask<DnsMessage>> _handler;
    private int _calls;

    public FakeUpstream(Func<DnsMessage, CancellationToken, ValueTask<DnsMessage>> handler) => _handler = handler;

    public int Calls => Volatile.Read(ref _calls);

    public ConcurrentQueue<DnsMessage> ObservedQueries { get; } = new();

    public static FakeUpstream AnswerA(string address, uint ttl = 60) =>
        new((query, _) => ValueTask.FromResult(TestDns.AnswerA(query, address, ttl)));

    public static FakeUpstream Fail(DnsUpstreamFailure failure = DnsUpstreamFailure.Connection) =>
        new((_, _) => throw new DnsUpstreamException(failure, "Synthetic upstream failure for a hermetic test."));

    public ValueTask<DnsMessage> QueryAsync(DnsMessage query, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _calls);
        ObservedQueries.Enqueue(query.Clone());
        return _handler(query, cancellationToken);
    }
}

/// <summary>Test-only certificates generated in memory. No private key is written to disk or committed.</summary>
internal sealed class TlsTestMaterial
{
    private const string TestPassword = "in-memory-test-only";
    private static readonly string[] GoodNames = ["dot.test.invalid", "doh.test.invalid"];
    private static readonly IPAddress[] LoopbackAddresses = [IPAddress.Loopback, IPAddress.IPv6Loopback];
    private static readonly Lazy<TlsTestMaterial> LazyInstance = new(static () => new TlsTestMaterial());

    private TlsTestMaterial()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using RSA trustedKey = RSA.Create(2048);
        using RSA untrustedKey = RSA.Create(2048);
        using X509Certificate2 trustedIssuer = CreateRoot("Tsubasa V1 Test Trusted Root", trustedKey);
        using X509Certificate2 untrustedIssuer = CreateRoot("Tsubasa V1 Test Untrusted Root", untrustedKey);
        TrustedRoot = X509CertificateLoader.LoadCertificate(trustedIssuer.RawData);
        UntrustedRoot = X509CertificateLoader.LoadCertificate(untrustedIssuer.RawData);
        Valid = CreateLeaf("good.test.invalid", GoodNames, LoopbackAddresses, trustedIssuer, now.AddDays(-1), now.AddDays(30));
        WrongHostname = CreateLeaf("wrong.test.invalid", ["wrong.test.invalid"], [], trustedIssuer, now.AddDays(-1), now.AddDays(30));
        Expired = CreateLeaf("expired.test.invalid", GoodNames, LoopbackAddresses, trustedIssuer, now.AddDays(-5), now.AddDays(-1));
        SignedByUntrustedRoot = CreateLeaf("untrusted.test.invalid", GoodNames, LoopbackAddresses, untrustedIssuer, now.AddDays(-1), now.AddDays(30));
    }

    public static TlsTestMaterial Instance => LazyInstance.Value;

    public X509Certificate2 TrustedRoot { get; }
    public X509Certificate2 UntrustedRoot { get; }
    public X509Certificate2 Valid { get; }
    public X509Certificate2 WrongHostname { get; }
    public X509Certificate2 Expired { get; }
    public X509Certificate2 SignedByUntrustedRoot { get; }

    public DnsUpstreamOptions TrustedOptions(int timeoutMilliseconds = 5000) => new()
    {
        Timeout = TimeSpan.FromMilliseconds(timeoutMilliseconds),
        TrustRoots = new X509Certificate2Collection(TrustedRoot),
    };

    private static X509Certificate2 CreateRoot(string commonName, RSA key)
    {
        var request = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddYears(10));
    }

    private static X509Certificate2 CreateLeaf(
        string commonName,
        string[] dnsNames,
        IPAddress[] addresses,
        X509Certificate2 issuer,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using RSA key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        var alternativeNames = new SubjectAlternativeNameBuilder();
        foreach (string name in dnsNames) alternativeNames.AddDnsName(name);
        foreach (IPAddress address in addresses) alternativeNames.AddIpAddress(address);
        request.CertificateExtensions.Add(alternativeNames.Build());
        byte[] serial = RandomNumberGenerator.GetBytes(8);
        serial[0] &= 0x7F;
        if (serial.All(static value => value == 0)) serial[^1] = 1;
        using X509Certificate2 issued = request.Create(issuer, notBefore, notAfter, serial);
        using X509Certificate2 withKey = issued.CopyWithPrivateKey(key);
        byte[] pfx = withKey.Export(X509ContentType.Pfx, TestPassword);
        // macOS rejects EphemeralKeySet; Windows Schannel cannot use ephemeral server credentials.
        // Without PersistKeySet, the transient key-store entry is tied to the certificate object
        // and removed when it is disposed.
        X509KeyStorageFlags flags = X509KeyStorageFlags.Exportable |
            (OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet :
             OperatingSystem.IsLinux() ? X509KeyStorageFlags.EphemeralKeySet :
             X509KeyStorageFlags.DefaultKeySet);
        return X509CertificateLoader.LoadPkcs12(pfx, TestPassword, flags);
    }
}

internal sealed class DohReply
{
    public int StatusCode { get; init; } = 200;
    public string? ContentType { get; init; } = "application/dns-message";
    public byte[] Body { get; init; } = [];
    public string ExtraHeaders { get; init; } = string.Empty;
    public bool Chunked { get; init; }
    public bool OmitContentLength { get; init; }
}

internal abstract class LocalTlsServerBase : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly X509Certificate2 _certificate;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly ConcurrentDictionary<Task, byte> _connections = new();

    protected LocalTlsServerBase(X509Certificate2 certificate)
    {
        _certificate = certificate;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync, CancellationToken.None);
    }

    public int Port { get; }

    public ConcurrentQueue<Exception> ServerErrors { get; } = new();

    public string ServerErrorText => string.Join(" | ", ServerErrors.Select(static error => error.ToString()));

    protected X509Certificate2 Certificate => _certificate;

    protected CancellationToken StopToken => _cts.Token;

    protected abstract Task HandleConnectionAsync(SslStream stream, CancellationToken cancellationToken);

    protected async Task<SslStream> AuthenticateAsync(Stream stream, CancellationToken cancellationToken, bool http11)
    {
        var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
        var options = new SslServerAuthenticationOptions
        {
            // Record the server name the client put on the wire via SNI while still selecting the test certificate.
            ServerCertificateSelectionCallback = (_, hostName) =>
            {
                Volatile.Write(ref _lastSniHostName, hostName);
                return _certificate;
            },
            EnabledSslProtocols = SslProtocols.None,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        };
        if (http11) options.ApplicationProtocols = [SslApplicationProtocol.Http11];
        await ssl.AuthenticateAsServerAsync(options, cancellationToken).ConfigureAwait(false);
        return ssl;
    }

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                Task connection = Task.Run(() => GuardConnectionAsync(client), CancellationToken.None);
                _connections.TryAdd(connection, 0);
                _ = connection.ContinueWith(static (task, state) => ((ConcurrentDictionary<Task, byte>)state!).TryRemove(task, out _), _connections, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
        {
        }
    }

    private async Task GuardConnectionAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                using NetworkStream network = client.GetStream();
                await using SslStream ssl = await AuthenticateAsync(network, _cts.Token, IsHttp).ConfigureAwait(false);
                await HandleConnectionAsync(ssl, _cts.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                ServerErrors.Enqueue(ex);
            }
        }
    }

    private string? _lastSniHostName;

    /// <summary>The SNI host name presented by the most recent client handshake, or null when none was sent.</summary>
    public string? LastSniHostName => Volatile.Read(ref _lastSniHostName);

    protected virtual bool IsHttp => false;

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _listener.Stop();
        try { await _acceptLoop.ConfigureAwait(false); } catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException) { }
        Task[] connections = _connections.Keys.ToArray();
        try { await Task.WhenAll(connections).ConfigureAwait(false); } catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException or ObjectDisposedException or AuthenticationException) { }
        _cts.Dispose();
    }
}

internal sealed class LocalDotServer : LocalTlsServerBase
{
    private readonly Func<DnsMessage, CancellationToken, ValueTask<DnsMessage>> _handler;

    public LocalDotServer(X509Certificate2 certificate, Func<DnsMessage, CancellationToken, ValueTask<DnsMessage>> handler) : base(certificate) => _handler = handler;

    public LocalDotServer(X509Certificate2 certificate) : this(certificate, (query, _) => ValueTask.FromResult(TestDns.AnswerA(query, "203.0.113.53"))) { }

    protected override async Task HandleConnectionAsync(SslStream stream, CancellationToken cancellationToken)
    {
        byte[] lengthBytes = new byte[2];
        while (true)
        {
            try
            {
                await stream.ReadExactlyAsync(lengthBytes, cancellationToken).ConfigureAwait(false);
            }
            catch (EndOfStreamException)
            {
                break;
            }
            int length = BinaryPrimitives.ReadUInt16BigEndian(lengthBytes);
            if (length < 12) break;
            byte[] request = new byte[length];
            await stream.ReadExactlyAsync(request, cancellationToken).ConfigureAwait(false);
            DnsMessage query = DnsWireCodec.Decode(request);
            DnsMessage response = await _handler(query, cancellationToken).ConfigureAwait(false);
            byte[] wire = DnsWireCodec.Encode(response);
            byte[] frame = new byte[2 + wire.Length];
            BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)wire.Length);
            Buffer.BlockCopy(wire, 0, frame, 2, wire.Length);
            await stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}

internal sealed class LocalDohServer : LocalTlsServerBase
{
    private readonly Func<DnsMessage, CancellationToken, Task<DohReply>> _handler;
    private string? _lastRequestHead;
    private int _requestCount;

    public LocalDohServer(X509Certificate2 certificate, Func<DnsMessage, CancellationToken, Task<DohReply>> handler) : base(certificate) => _handler = handler;

    public LocalDohServer(X509Certificate2 certificate) : this(certificate, (query, _) => Task.FromResult(new DohReply { Body = DnsWireCodec.Encode(TestDns.AnswerA(query, "203.0.113.80")) })) { }

    public string? LastRequestHead => Volatile.Read(ref _lastRequestHead);

    public int RequestCount => Volatile.Read(ref _requestCount);

    protected override bool IsHttp => true;

    protected override async Task HandleConnectionAsync(SslStream stream, CancellationToken cancellationToken)
    {
        string head = await ReadHeadAsync(stream, cancellationToken).ConfigureAwait(false);
        string[] lines = head.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        int contentLength = -1;
        foreach (string line in lines.Skip(1))
        {
            int colon = line.IndexOf(':');
            if (colon > 0 && line[..colon].Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                contentLength = int.Parse(line[(colon + 1)..].Trim(), System.Globalization.CultureInfo.InvariantCulture);
            }
        }
        if (contentLength < 0) throw new IOException("Test DoH request is missing Content-Length.");
        byte[] body = new byte[contentLength];
        await stream.ReadExactlyAsync(body, cancellationToken).ConfigureAwait(false);
        Volatile.Write(ref _lastRequestHead, head);
        Interlocked.Increment(ref _requestCount);
        DnsMessage query = DnsWireCodec.Decode(body);
        DohReply reply = await _handler(query, cancellationToken).ConfigureAwait(false);
        await using var output = new MemoryStream();
        byte[] headerPrefix = Encoding.ASCII.GetBytes($"HTTP/1.1 {reply.StatusCode} Test\r\n");
        output.Write(headerPrefix);
        if (reply.ContentType is not null)
        {
            byte[] contentType = Encoding.ASCII.GetBytes($"Content-Type: {reply.ContentType}\r\n");
            output.Write(contentType);
        }
        if (reply.Chunked)
        {
            byte[] transfer = Encoding.ASCII.GetBytes("Transfer-Encoding: chunked\r\n");
            output.Write(transfer);
        }
        else if (!reply.OmitContentLength)
        {
            byte[] length = Encoding.ASCII.GetBytes($"Content-Length: {reply.Body.Length}\r\n");
            output.Write(length);
        }
        if (reply.ExtraHeaders.Length > 0)
        {
            output.Write(Encoding.ASCII.GetBytes(reply.ExtraHeaders));
        }
        output.Write("Connection: close\r\n\r\n"u8);
        if (reply.Chunked)
        {
            for (int offset = 0; offset < reply.Body.Length; offset += 17)
            {
                int count = Math.Min(17, reply.Body.Length - offset);
                output.Write(Encoding.ASCII.GetBytes($"{count:X}\r\n"));
                output.Write(reply.Body, offset, count);
                output.Write("\r\n"u8);
            }
            output.Write("0\r\n\r\n"u8);
        }
        else
        {
            output.Write(reply.Body);
        }
        await stream.WriteAsync(output.ToArray(), cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<string> ReadHeadAsync(SslStream stream, CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        byte[] single = new byte[1];
        while (buffer.Length < 64 * 1024)
        {
            int read = await stream.ReadAsync(single.AsMemory(), cancellationToken).ConfigureAwait(false);
            if (read == 0) throw new EndOfStreamException();
            buffer.WriteByte(single[0]);
            byte[] bytes = buffer.GetBuffer();
            int length = (int)buffer.Length;
            if (length >= 4 && bytes[length - 4] == '\r' && bytes[length - 3] == '\n' && bytes[length - 2] == '\r' && bytes[length - 1] == '\n')
            {
                return Encoding.ASCII.GetString(bytes, 0, length);
            }
        }
        throw new IOException("Test DoH request headers too large.");
    }
}

internal static class LoopbackPort
{
    public static int GetUnusedDualLoopbackPort()
    {
        // These tests need a loopback port that is free for both UDP and TCP. Asking only
        // for a free TCP port is insufficient on Windows: an ephemeral/reserved port can
        // reject the paired UDP bind with WSAEACCES. Hold a UDP socket while probing that
        // same port with TCP, and retry the pair when the OS excludes it.
        for (int attempt = 0; attempt < 64; attempt++)
        {
            using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
            try
            {
                using var listener = new TcpListener(IPAddress.Loopback, port);
                listener.Start();
                listener.Stop();
                return port;
            }
            catch (SocketException)
            {
            }
        }
        throw new InvalidOperationException("No loopback port available for both UDP and TCP was found.");
    }
}
