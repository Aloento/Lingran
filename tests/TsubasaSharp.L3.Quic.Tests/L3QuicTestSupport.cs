using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.MsQuic.Hosting;

namespace TsubasaSharp.L3.Quic.Tests;

[AttributeUsage(AttributeTargets.Method)]
internal sealed class L3QuicFactAttribute : FactAttribute
{
    public const string EnableEnvironmentVariable = "TSUBASHARP_MSQUIC_INTEGRATION";

    public L3QuicFactAttribute()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable(EnableEnvironmentVariable), "1", StringComparison.Ordinal))
        {
            Skip = "Native QUIC-L3/1 MsQuic loopback test. Set " + EnableEnvironmentVariable +
                   "=1 and build with -p:MsQuicNativeDll=<staged MsQuic 2.6.5 OpenSSL library>.";
        }
    }
}

[CollectionDefinition("Direct MsQuic QUIC-L3/1 loopback", DisableParallelization = true)]
public sealed class L3QuicCollection
{
    public const string Name = "Direct MsQuic QUIC-L3/1 loopback";
}

/// <summary>Synthetic test CA/leaf generated per harness. Not a production trust anchor.</summary>
internal sealed class SyntheticCertificate : IDisposable
{
    public required X509Certificate2 Root { get; init; }
    public required X509Certificate2 Leaf { get; init; }
    public required string Hostname { get; init; }

    public static SyntheticCertificate Create(string hostname, string commonName = "QUIC-L3/1 Synthetic Root")
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=" + commonName, rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(14));
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));

        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=" + hostname, leafKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(hostname);
        leafRequest.CertificateExtensions.Add(san.Build());
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 leafPublic = leafRequest.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(2), serial);
        using X509Certificate2 leafWithKey = leafPublic.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        CryptographicOperations.ZeroMemory(pfx);
        return new SyntheticCertificate { Root = root, Leaf = leaf, Hostname = hostname };
    }

    public void Dispose()
    {
        Leaf.Dispose();
        Root.Dispose();
    }
}

internal static class L3TestPackets
{
    public const string PublicV4 = "8.8.8.8";
    public const string PublicV6 = "2606:4700:4700::1111";

    public static byte[] Ipv4Tcp(string source, string destination, ReadOnlySpan<byte> tcpHeaderAndPayload)
        => Ipv4(source, destination, 6, tcpHeaderAndPayload);

    public static byte[] Ipv6Udp(string source, string destination, ReadOnlySpan<byte> udpHeaderAndPayload)
        => Ipv6(source, destination, 17, udpHeaderAndPayload);

    public static byte[] Ipv4(string source, string destination, byte protocol, ReadOnlySpan<byte> payload, byte ttl = 64, ushort identification = 0x1234, ushort flagsAndOffset = 0x4000)
    {
        byte[] packet = new byte[20 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), checked((ushort)packet.Length));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), identification);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), flagsAndOffset);
        packet[8] = ttl;
        packet[9] = protocol;
        IPAddress.Parse(source).GetAddressBytes().CopyTo(packet, 12);
        IPAddress.Parse(destination).GetAddressBytes().CopyTo(packet, 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), L3IpPacket.ComputeIpv4HeaderChecksum(packet.AsSpan(0, 20)));
        payload.CopyTo(packet.AsSpan(20));
        return packet;
    }

    public static byte[] Ipv6(string source, string destination, byte nextHeader, ReadOnlySpan<byte> payload, byte hopLimit = 64)
    {
        byte[] packet = new byte[40 + payload.Length];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), checked((ushort)payload.Length));
        packet[6] = nextHeader;
        packet[7] = hopLimit;
        IPAddress.Parse(source).GetAddressBytes().CopyTo(packet, 8);
        IPAddress.Parse(destination).GetAddressBytes().CopyTo(packet, 24);
        payload.CopyTo(packet.AsSpan(40));
        return packet;
    }

    public static byte[] Ipv4IcmpEcho(string source, string destination, int payloadLength, ushort identifier = 0x1234, ushort sequence = 1, bool reply = false)
    {
        byte[] icmp = new byte[8 + payloadLength];
        icmp[0] = (byte)(reply ? 0 : 8);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4, 2), identifier);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6, 2), sequence);
        FillPayload(icmp.AsSpan(8));
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), Checksum(icmp));
        return Ipv4(source, destination, 1, icmp);
    }

    public static byte[] Ipv6IcmpEcho(string source, string destination, int payloadLength, ushort identifier = 0x1234, ushort sequence = 1, bool reply = false)
    {
        byte[] icmp = new byte[8 + payloadLength];
        icmp[0] = (byte)(reply ? 129 : 128);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4, 2), identifier);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6, 2), sequence);
        FillPayload(icmp.AsSpan(8));
        byte[] sourceBytes = IPAddress.Parse(source).GetAddressBytes();
        byte[] destinationBytes = IPAddress.Parse(destination).GetAddressBytes();
        byte[] pseudo = new byte[40 + icmp.Length];
        sourceBytes.CopyTo(pseudo, 0);
        destinationBytes.CopyTo(pseudo, 16);
        BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(32, 4), checked((uint)icmp.Length));
        pseudo[39] = 58;
        icmp.CopyTo(pseudo, 40);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), Checksum(pseudo));
        return Ipv6(source, destination, 58, icmp);
    }

    public static byte[] Ipv4IcmpError(string source, string destination, byte type, byte code, ReadOnlySpan<byte> quoted, ushort nextHopMtu = 0)
    {
        byte[] icmp = new byte[8 + quoted.Length];
        icmp[0] = type;
        icmp[1] = code;
        if (nextHopMtu != 0) BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6, 2), nextHopMtu);
        quoted.CopyTo(icmp.AsSpan(8));
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), Checksum(icmp));
        return Ipv4(source, destination, 1, icmp);
    }

    public static byte[] Ipv6IcmpError(string source, string destination, byte type, byte code, ReadOnlySpan<byte> quoted)
    {
        byte[] icmp = new byte[8 + quoted.Length];
        icmp[0] = type;
        icmp[1] = code;
        quoted.CopyTo(icmp.AsSpan(8));
        return Ipv6(source, destination, 58, icmp);
    }

    private static void FillPayload(Span<byte> payload)
    {
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)((i * 37 + 11) % 251);
    }

    private static ushort Checksum(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        for (int i = 0; i + 1 < bytes.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(i, 2));
        if ((bytes.Length & 1) != 0) sum += (uint)bytes[^1] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    public static async Task<byte[]> ReadWithTimeoutAsync(L3MemoryTun tun, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        return await tun.ReadOutboundAsync(cts.Token);
    }

    public static async Task<bool> WaitUntilAsync(Func<bool> condition, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (Environment.TickCount64 < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (condition()) return true;
            await Task.Delay(10, cancellationToken);
        }
        return condition();
    }
}

internal sealed class L3ServerSpec
{
    public L3LeaseOptions LeaseOptions { get; init; } = L3LeaseOptions.CreateDefault();
    public L3PolicyTable Policy { get; init; } = DefaultPolicy();
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    public int MaxConcurrentConnections { get; init; }
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan AuthenticationTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan OfferToConfirmTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(3);
    public TimeSpan ReassemblyTimeout { get; init; } = TimeSpan.FromMilliseconds(500);
    public int PerSessionQueueCapacity { get; init; } = 64;
    public int ReceivedDatagramQueueCapacity { get; init; } = 32;
    public int TunWriteQueueCapacity { get; init; } = 512;
    public int TunWriteByteBudget { get; init; } = 768 * 1024;
    /// <summary>Optional TUN factory; the server takes ownership and disposes the created device.</summary>
    public Func<IL3TunDevice>? TunFactory { get; init; }
    /// <summary>Optional platform lease-cleanup hook used with TunFactory.</summary>
    public IL3LeaseCleaner? LeaseCleaner { get; init; }
    /// <summary>Test-only barrier invoked by the server after writing CONFIRMED.</summary>
    internal Func<Task>? AfterConfirmedWritten { get; init; }
    /// <summary>Test-only barrier invoked by the client after submitting a RENEW and before awaiting its send completion.</summary>
    internal Func<Task>? AfterRenewWriteSubmitted { get; init; }
    /// <summary>Test-only barrier invoked by the client after scheduling the renewal delay and before awaiting it.</summary>
    internal Func<Task>? AfterRenewDelayScheduled { get; init; }

    public static L3PolicyTable DefaultPolicy() => L3PolicyTable.Create(
    [
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(L3TestPackets.PublicV4), 32), L3TransportProtocols.Tcp | L3TransportProtocols.Udp, L3PortRange.Any),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(L3TestPackets.PublicV4), 32), L3TransportProtocols.Icmp),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(L3TestPackets.PublicV6), 128), L3TransportProtocols.Tcp | L3TransportProtocols.Udp, L3PortRange.Any),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(L3TestPackets.PublicV6), 128), L3TransportProtocols.Icmpv6),
    ]);
}

internal sealed class L3ServerHarness : IAsyncDisposable
{
    public const string Hostname = "l3.test";
    public required SyntheticCertificate Certificates { get; init; }
    public required InMemoryBearerTokenStore Store { get; init; }
    public required BearerTokenService Tokens { get; init; }
    public required IssuedBearerToken Issued { get; init; }
    public required L3QuicServer Server { get; init; }
    public required L3ServerSpec Spec { get; init; }

    public string Token => Issued.RevealSecret();

    public static async Task<L3ServerHarness> StartAsync(L3ServerSpec? spec = null, TimeSpan? tokenLifetime = null, CancellationToken cancellationToken = default)
    {
        spec ??= new L3ServerSpec();
        SyntheticCertificate certificates = SyntheticCertificate.Create(Hostname);
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        IssuedBearerToken issued = await tokens.IssueAsync("l3-quic-integration", tokenLifetime ?? TimeSpan.FromHours(1), cancellationToken).ConfigureAwait(false);
        try
        {
            MsQuicHostRuntime.EnsureSupported();
            var serverOptions = new L3QuicServerOptions
            {
                ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                ServerCertificate = certificates.Leaf,
                Authenticator = tokens,
                Policy = spec.Policy,
                LeaseOptions = spec.LeaseOptions,
                Clock = spec.Clock,
                MaxConcurrentConnections = spec.MaxConcurrentConnections,
                HandshakeTimeout = spec.HandshakeTimeout,
                AuthenticationTimeout = spec.AuthenticationTimeout,
                OfferToConfirmTimeout = spec.OfferToConfirmTimeout,
                IdleTimeout = spec.IdleTimeout,
                ShutdownTimeout = spec.ShutdownTimeout,
                ReassemblyTimeout = spec.ReassemblyTimeout,
                PerSessionQueueCapacity = spec.PerSessionQueueCapacity,
                ReceivedDatagramQueueCapacity = spec.ReceivedDatagramQueueCapacity,
                TunWriteQueueCapacity = spec.TunWriteQueueCapacity,
                TunWriteByteBudget = spec.TunWriteByteBudget,
                AfterConfirmedWritten = spec.AfterConfirmedWritten,
            };
            L3QuicServer server = spec.TunFactory is { } tunFactory
                ? await L3QuicServer.StartWithTunAsync(serverOptions, tunFactory(), spec.LeaseCleaner, cancellationToken).ConfigureAwait(false)
                : await L3QuicServer.StartAsync(serverOptions, cancellationToken).ConfigureAwait(false);
            return new L3ServerHarness { Certificates = certificates, Store = store, Tokens = tokens, Issued = issued, Server = server, Spec = spec };
        }
        catch
        {
            issued.Dispose();
            certificates.Dispose();
            throw;
        }
    }

    public L3QuicClientOptions ClientOptions(
        string? token = null,
        byte offeredFamilies = L3AddressFamilies.All,
        ushort requestedMtu = L3Protocol.DefaultMtu,
        string? serverName = null,
        IReadOnlyList<X509Certificate2>? trustRoots = null,
        TimeProvider? clock = null) => new()
    {
        RemoteEndPoint = Server.LocalEndPoint,
        ServerName = serverName ?? Hostname,
        TrustRoots = trustRoots ?? [Certificates.Root],
        BearerToken = token ?? Token,
        OfferedFamilies = offeredFamilies,
        RequestedMtu = requestedMtu,
        Clock = clock ?? Spec.Clock,
        HandshakeTimeout = TimeSpan.FromSeconds(5),
        AuthenticationTimeout = TimeSpan.FromSeconds(5),
        ControlTimeout = TimeSpan.FromSeconds(5),
        ShutdownTimeout = TimeSpan.FromSeconds(2),
        IdleTimeout = TimeSpan.FromSeconds(30),
        PerSessionQueueCapacity = Spec.PerSessionQueueCapacity,
        ReceivedDatagramQueueCapacity = Spec.ReceivedDatagramQueueCapacity,
        AfterRenewWriteSubmitted = Spec.AfterRenewWriteSubmitted,
        AfterRenewDelayScheduled = Spec.AfterRenewDelayScheduled,
    };

    public async Task<(L3QuicClientSession Session, L3MemoryTun Tun)> ConnectAsync(
        string? token = null,
        byte offeredFamilies = L3AddressFamilies.All,
        ushort requestedMtu = L3Protocol.DefaultMtu,
        CancellationToken cancellationToken = default)
    {
        var tun = new L3MemoryTun("client-tun", requestedMtu);
        var session = new L3QuicClientSession(ClientOptions(token, offeredFamilies, requestedMtu), tun);
        try
        {
            await session.StartAsync(cancellationToken).ConfigureAwait(false);
            return (session, tun);
        }
        catch
        {
            await session.DisposeAsync().ConfigureAwait(false);
            await tun.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public Task<RawL3Client> ConnectRawAsync(
        string? serverName = null,
        string alpn = L3Protocol.Alpn,
        bool enableDatagrams = true,
        CancellationToken cancellationToken = default) =>
        RawL3Client.ConnectAsync(Server.LocalEndPoint, serverName ?? Hostname, Certificates.Root, alpn, enableDatagrams, cancellationToken);

    public async ValueTask DisposeAsync()
    {
        try
        {
            await Server.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            Issued.Dispose();
            Certificates.Dispose();
        }
    }
}

internal sealed class RawL3Client : IAsyncDisposable
{
    private RawL3Client(MsQuicConnection connection) => Connection = connection;

    public MsQuicConnection Connection { get; }
    public string NegotiatedAlpn => Connection.NegotiatedApplicationProtocol.ToString();

    public static async Task<RawL3Client> ConnectAsync(
        IPEndPoint endpoint,
        string serverName,
        X509Certificate2 root,
        string alpn = L3Protocol.Alpn,
        bool enableDatagrams = true,
        CancellationToken cancellationToken = default)
    {
        var validator = new MsQuicStrictCertificateValidator([root], serverName, TimeProvider.System);
        var options = new MsQuicClientConnectionOptions
        {
            RemoteEndPoint = endpoint,
            MaxInboundBidirectionalStreams = 0,
            MaxInboundUnidirectionalStreams = 0,
            EnableDatagrams = enableDatagrams,
            ReceivedDatagramQueueCapacity = 32,
            IdleTimeout = TimeSpan.FromSeconds(30),
            HandshakeTimeout = TimeSpan.FromSeconds(5),
            CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic,
            DefaultStreamErrorCode = L3CloseCodes.ProtocolViolation,
            DefaultCloseErrorCode = L3CloseCodes.ClientShutdown,
            StreamDisposeTimeout = TimeSpan.FromSeconds(1),
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = serverName,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol(alpn)],
                RemoteCertificateValidationCallback = validator.Callback,
            },
        };
        MsQuicConnection connection = await MsQuicConnection.ConnectAsync(options, cancellationToken).ConfigureAwait(false);
        return new RawL3Client(connection);
    }

    public async Task<MsQuicStream> OpenBidiAsync(CancellationToken cancellationToken = default) =>
        await Connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, cancellationToken).ConfigureAwait(false);

    public async Task<MsQuicStream> AdmitAsync(string token, CancellationToken cancellationToken = default)
    {
        MsQuicStream stream = await OpenBidiAsync(cancellationToken).ConfigureAwait(false);
        Assert.Equal(L3Protocol.AdmissionStreamId, stream.Id);
        await MsQuicHostProtocol.WriteAdmissionRequestAsync(stream, token, cancellationToken).ConfigureAwait(false);
        byte response = await MsQuicHostProtocol.ReadAdmissionResponseAsync(stream, cancellationToken).ConfigureAwait(false);
        Assert.Equal(MsQuicHostProtocol.Accepted, response);
        stream.CompleteWrites();
        return stream;
    }

    public async Task<MsQuicStream> OpenControlAsync(CancellationToken cancellationToken = default)
    {
        MsQuicStream stream = await OpenBidiAsync(cancellationToken).ConfigureAwait(false);
        Assert.Equal(L3Protocol.ControlStreamId, stream.Id);
        return stream;
    }

    public static async Task WriteControlAsync(MsQuicStream stream, L3ControlMessage message, CancellationToken cancellationToken = default)
    {
        byte[] frame = L3ControlCodec.Encode(message);
        await stream.WriteAsync(frame, completeWrites: false, cancellationToken).ConfigureAwait(false);
    }

    public static async Task<L3ControlMessage> ReadControlAsync(MsQuicStream stream, CancellationToken cancellationToken = default)
    {
        byte[] header = new byte[4];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(2, 2));
        if (length > 64) throw new InvalidDataException("Test raw control frame length exceeds 64.");
        byte[] frame = new byte[4 + length];
        header.CopyTo(frame, 0);
        await stream.ReadExactlyAsync(frame.AsMemory(4), cancellationToken).ConfigureAwait(false);
        if (!L3ControlCodec.TryDecode(frame, out L3ControlMessage? message, out L3ProtocolError error))
            throw new InvalidDataException("Raw control frame failed strict decode: " + error);
        return message!;
    }

    public async Task<(MsQuicStream Admission, MsQuicStream Control, L3Offer Offer)> HandshakeAsync(
        string token, byte families = L3AddressFamilies.All, ushort mtu = L3Protocol.DefaultMtu, CancellationToken cancellationToken = default)
    {
        MsQuicStream admission = await AdmitAsync(token, cancellationToken).ConfigureAwait(false);
        MsQuicStream control = await OpenControlAsync(cancellationToken).ConfigureAwait(false);
        await WriteControlAsync(control, new L3Hello(families, mtu), cancellationToken).ConfigureAwait(false);
        L3Offer offer = Assert.IsType<L3Offer>(await ReadControlAsync(control, cancellationToken).ConfigureAwait(false));
        await WriteControlAsync(control, new L3Confirm(offer.LeaseId), cancellationToken).ConfigureAwait(false);
        L3Confirmed confirmed = Assert.IsType<L3Confirmed>(await ReadControlAsync(control, cancellationToken).ConfigureAwait(false));
        Assert.Equal(offer.LeaseId, confirmed.LeaseId);
        return (admission, control, offer);
    }

    public async Task<MsQuicException> WaitClosedAsync(TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(5));
        return await Connection.Closed.WaitAsync(cts.Token).ConfigureAwait(false);
    }

    public async Task<MsQuicException?> TryWaitClosedAsync(TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        try { return await Connection.Closed.WaitAsync(cts.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) { return null; }
    }

    public ValueTask DisposeAsync() => Connection.DisposeAsync();
}
