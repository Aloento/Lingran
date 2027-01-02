using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Lingran.TlsPortable.Tests;

/// <summary>Offline ALPN list, omission and negotiation-policy checks for the portable TLS 1.3 backend.</summary>
public sealed class PortableTls13AlpnListTests : IClassFixture<TestPki>
{
    private readonly TestPki _pki;

    public PortableTls13AlpnListTests(TestPki pki) => _pki = pki;

    private PortableTls13ServerOptions ServerOptions(string[] protocols, bool allowNone = false) => new()
    {
        ServerCertificate = _pki.LeafRsa,
        IntermediateCertificates = _pki.Intermediates,
        AlpnProtocols = protocols,
        AllowNoApplicationProtocol = allowNone,
        HandshakeTimeout = TestConstants.DefaultTimeout,
    };

    private PortableTls13ClientOptions ClientOptions(string[]? protocols, bool omit = false) => new()
    {
        TargetHost = TestConstants.Host,
        TrustRoots = [_pki.Root],
        AlpnProtocols = protocols ?? [],
        OmitApplicationProtocol = omit,
        HandshakeTimeout = TestConstants.DefaultTimeout,
    };

    [Theory]
    [InlineData("http/1.1,h2", "h2")]
    [InlineData("http/1.1", "http/1.1")]
    [InlineData("h2", "h2")]
    public async Task Server_prefers_its_own_ALPN_order_and_negotiates_a_common_protocol(string offered, string expected)
    {
        string[] clientProtocols = offered.Split(',');
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
            pair.ClientStream, pair.ServerStream,
            ClientOptions(clientProtocols),
            ServerOptions(["h2", "http/1.1"]));
        try
        {
            Assert.Equal(expected, Assert.IsType<PortableTls13Stream>(client).NegotiatedApplicationProtocol);
            Assert.Equal(expected, Assert.IsType<PortableTls13Stream>(server).NegotiatedApplicationProtocol);
            byte[] payload = [0x41, 0x42, 0x43];
            await client.WriteAsync(payload);
            byte[] received = new byte[payload.Length];
            await TestHelpers.ReadExactlyAsync(server, received, 0, received.Length);
            Assert.Equal(payload, received);
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Client_omitting_ALPN_is_accepted_without_a_protocol_only_when_the_server_allows_it()
    {
        using LoopbackPair allowed = await LoopbackPair.CreateAsync();
        (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
            allowed.ClientStream, allowed.ServerStream,
            ClientOptions(null, omit: true),
            ServerOptions(["h2", "http/1.1"], allowNone: true));
        try
        {
            Assert.Equal(string.Empty, Assert.IsType<PortableTls13Stream>(client).NegotiatedApplicationProtocol);
            Assert.Equal(string.Empty, Assert.IsType<PortableTls13Stream>(server).NegotiatedApplicationProtocol);
            byte[] payload = [0x31, 0x32];
            await client.WriteAsync(payload);
            byte[] received = new byte[payload.Length];
            await TestHelpers.ReadExactlyAsync(server, received, 0, received.Length);
            Assert.Equal(payload, received);
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }

        using LoopbackPair rejected = await LoopbackPair.CreateAsync();
        Exception? error = await TestHelpers.CaptureExceptionAsync(() => TestHelpers.HandshakeAsync(
            rejected.ClientStream, rejected.ServerStream,
            ClientOptions(null, omit: true),
            ServerOptions(["h2", "http/1.1"])));
        Assert.NotNull(error);
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("http/1.1,ftp")]
    public async Task Client_with_no_overlapping_ALPN_is_rejected(string offered)
    {
        string[] clientProtocols = offered.Split(',');
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        Exception? error = await TestHelpers.CaptureExceptionAsync(() => TestHelpers.HandshakeAsync(
            pair.ClientStream, pair.ServerStream,
            ClientOptions(clientProtocols),
            ServerOptions(["h2"])));
        Assert.NotNull(error);
    }

    [Fact]
    public async Task Explicit_ALPN_list_supersedes_single_protocol_and_empty_list_sends_none()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
            pair.ClientStream, pair.ServerStream,
            new PortableTls13ClientOptions
            {
                TargetHost = TestConstants.Host,
                TrustRoots = [_pki.Root],
                AlpnProtocol = "http/1.1",
                AlpnProtocols = ["h2"],
                HandshakeTimeout = TestConstants.DefaultTimeout,
            },
            ServerOptions(["h2", "http/1.1"]));
        try
        {
            Assert.Equal("h2", Assert.IsType<PortableTls13Stream>(client).NegotiatedApplicationProtocol);
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Omit_ALPN_cannot_be_combined_with_an_offered_protocol()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        await Assert.ThrowsAsync<ArgumentException>(() => PortableTls13.ConnectAsync(pair.ClientStream, new PortableTls13ClientOptions
        {
            TargetHost = TestConstants.Host,
            TrustRoots = [_pki.Root],
            AlpnProtocol = "h2",
            OmitApplicationProtocol = true,
        }));
        await Assert.ThrowsAsync<ArgumentException>(() => PortableTls13.ConnectAsync(pair.ClientStream, new PortableTls13ClientOptions
        {
            TargetHost = TestConstants.Host,
            TrustRoots = [_pki.Root],
            AlpnProtocols = ["h2"],
            OmitApplicationProtocol = true,
        }));
    }

    [Theory]
    [InlineData("")]
    [InlineData("h2,h2")]
    [InlineData("h\u00e9")]
    public async Task Invalid_configured_ALPN_lists_are_rejected_before_handshake(string protocols)
    {
        string[] configured = protocols.Split(',');
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        await Assert.ThrowsAsync<ArgumentException>(() => PortableTls13.AcceptAsync(pair.ServerStream, ServerOptions(configured)));
    }
}