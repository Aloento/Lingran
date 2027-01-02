using System.Security.Cryptography.X509Certificates;
using System.Text;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace Lingran.TlsPortable.Tests;

public sealed class PortableTls13HandshakeTests : IClassFixture<TestPki>
{
    private readonly TestPki _pki;

    public PortableTls13HandshakeTests(TestPki pki) => _pki = pki;

    [Fact]
    public async Task Handshake_RsaCertificate_NegotiatesTls13ExactAlpnAndSupportedCipher()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream client, Stream server) = await TestHelpers.HandshakeLoopbackAsync(pair, _pki);
        try
        {
            var clientStream = Assert.IsType<PortableTls13Stream>(client);
            var serverStream = Assert.IsType<PortableTls13Stream>(server);

            foreach (PortableTls13Stream stream in new[] { clientStream, serverStream })
            {
                Assert.Equal(new Version(1, 3), stream.NegotiatedTlsVersion);
                Assert.Equal(TestConstants.Alpn, stream.NegotiatedApplicationProtocol);
                Assert.Contains(stream.NegotiatedCipherSuite, new[]
                {
                    "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
                });
                Assert.True(stream.LeavesTransportOpen);
                Assert.True(stream.CanRead);
                Assert.True(stream.CanWrite);
                Assert.False(stream.CanSeek);
                Assert.Throws<NotSupportedException>(() => _ = stream.Length);
                Assert.Throws<NotSupportedException>(() => _ = stream.Position);
                Assert.Throws<NotSupportedException>(() => stream.Position = 0);
                Assert.Throws<NotSupportedException>(() => stream.Seek(0, SeekOrigin.Begin));
                Assert.Throws<NotSupportedException>(() => stream.SetLength(0));
            }

            byte[] payload = Encoding.UTF8.GetBytes("portable tls 1.3 over tcp loopback");
            await clientStream.WriteAsync(payload);
            await clientStream.FlushAsync();
            byte[] received = new byte[payload.Length];
            await TestHelpers.ReadExactlyAsync(serverStream, received, 0, received.Length);
            Assert.Equal(payload, received);
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Handshake_EcdsaCertificate_NegotiatesTls13AndExchangesData()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream client, Stream server) = await TestHelpers.HandshakeLoopbackAsync(pair, _pki, leaf: _pki.LeafEcdsa);
        try
        {
            byte[] payload = Encoding.UTF8.GetBytes("ecdsa signed tls 1.3");
            await server.WriteAsync(payload);
            byte[] received = new byte[payload.Length];
            await TestHelpers.ReadExactlyAsync(client, received, 0, received.Length);
            Assert.Equal(payload, received);
            Assert.Equal(new Version(1, 3), ((PortableTls13Stream)client).NegotiatedTlsVersion);
            Assert.Equal(TestConstants.Alpn, ((PortableTls13Stream)client).NegotiatedApplicationProtocol);
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Handshake_WithIpAddressTarget_ValidatesIpSubjectAlternativeName()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
            pair.ClientStream,
            pair.ServerStream,
            _pki.ClientOptions(targetHost: "127.0.0.1"),
            _pki.ServerOptions());
        try
        {
            byte[] payload = Encoding.UTF8.GetBytes("ip sans");
            await client.WriteAsync(payload);
            byte[] received = new byte[payload.Length];
            await TestHelpers.ReadExactlyAsync(server, received, 0, received.Length);
            Assert.Equal(payload, received);
            Assert.Equal(new Version(1, 3), ((PortableTls13Stream)client).NegotiatedTlsVersion);
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task RawBouncyCastleTls13Client_InteroperatesWithPortableServer_AndReceivesNoSessionTicket()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var crypto = new BcTlsCrypto();
        Certificate chain = RawPeerHelpers.CreateChain(crypto, _pki.LeafRsa, _pki.Intermediates);
        var rawClient = new RawTls13Client(crypto, TestConstants.Alpn);

        Task<int> rawClientTask = Task.Run(() =>
        {
            var protocol = new TlsClientProtocol(pair.ClientStream);
            protocol.Connect(rawClient);
            byte[] ping = Encoding.UTF8.GetBytes("ping");
            protocol.WriteApplicationData(ping, 0, ping.Length);
            byte[] reply = new byte[4];
            int offset = 0;
            while (offset < reply.Length)
            {
                int read = protocol.ReadApplicationData(reply, offset, reply.Length - offset);
                if (read <= 0)
                    throw new EndOfStreamException();
                offset += read;
            }
            Assert.Equal("pong", Encoding.UTF8.GetString(reply));
            int ticketsAfterFirstRead = rawClient.NewSessionTicketCount;
            protocol.Close();
            return ticketsAfterFirstRead;
        });

        Task<Stream> serverTask = PortableTls13.AcceptAsync(pair.ServerStream, _pki.ServerOptions());
        try
        {
            Stream server = await serverTask.WaitAsync(TestConstants.DefaultTimeout);
            try
            {
                byte[] ping = new byte[4];
                await TestHelpers.ReadExactlyAsync(server, ping, 0, ping.Length);
                Assert.Equal("ping", Encoding.UTF8.GetString(ping));
                byte[] pong = Encoding.UTF8.GetBytes("pong");
                await server.WriteAsync(pong);
                await server.FlushAsync();
                await rawClientTask.WaitAsync(TestConstants.DefaultTimeout);
                Assert.Equal(0, await rawClientTask);
                var negotiated = Assert.IsType<PortableTls13Stream>(server);
                Assert.Equal(new Version(1, 3), negotiated.NegotiatedTlsVersion);
                Assert.Equal(TestConstants.Alpn, negotiated.NegotiatedApplicationProtocol);
            }
            finally
            {
                await server.DisposeAsync();
            }
        }
        finally
        {
            await TestHelpers.CaptureExceptionAsync(() => rawClientTask);
        }
    }

    [Fact]
    public async Task ClientHello_IsTls13Only_RequiresExactAlpn_AndOffersNoEarlyDataOrPsk()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var recording = new RecordingStream(pair.ClientStream);
        (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
            recording, pair.ServerStream, _pki.ClientOptions(), _pki.ServerOptions());
        await client.DisposeAsync();
        await server.DisposeAsync();

        ClientHelloInfo hello = ClientHelloInspector.ParseFirstClientHello(recording.RecordedBytes);
        Assert.Equal(0x0303, hello.LegacyVersion);
        Assert.Equal(new ushort[] { 0x1301, 0x1302, 0x1303 }, hello.CipherSuites);
        Assert.Equal(new ushort[] { 0x0304 }, hello.SupportedVersions());
        Assert.Equal(0x0304, Assert.Single(hello.SupportedVersions()));

        byte[][] alpnProtocols = hello.AlpnProtocols();
        Assert.Single(alpnProtocols);
        Assert.Equal(Encoding.ASCII.GetBytes(TestConstants.Alpn), alpnProtocols[0]);
        Assert.Equal("h2", TestConstants.Alpn);
        Assert.DoesNotContain(alpnProtocols, protocol => Encoding.ASCII.GetString(protocol).StartsWith("ts1-", StringComparison.Ordinal));

        var serverNames = hello.ServerNames();
        var serverName = Assert.Single(serverNames);
        Assert.Equal((byte)0, serverName.NameType);
        Assert.Equal(TestConstants.Host, Encoding.ASCII.GetString(serverName.Name));

        Assert.True(hello.Extensions.ContainsKey(10), "supported_groups");
        Assert.True(hello.Extensions.ContainsKey(13), "signature_algorithms");
        Assert.True(hello.Extensions.ContainsKey(51), "key_share");
        Assert.True(hello.Extensions.ContainsKey(43), "supported_versions");
        Assert.True(hello.Extensions.ContainsKey(16), "application_layer_protocol_negotiation");
        Assert.False(hello.Extensions.ContainsKey(41), "pre_shared_key must not be offered");
        Assert.False(hello.Extensions.ContainsKey(42), "early_data must not be offered");
        Assert.False(hello.Extensions.ContainsKey(45), "psk_key_exchange_modes must not be offered");
        Assert.False(hello.Extensions.ContainsKey(35), "session_ticket must not be offered");
        Assert.False(hello.Extensions.ContainsKey(5), "status_request must not be offered");
    }
}
