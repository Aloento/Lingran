using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Lingran.Auth;

namespace Lingran.StreamCore.Security.Tests;

public sealed class TlsOptionsValidationTests
{
    private static readonly string Token = new('A', 43);

    private static StreamCoreTlsClientOptions ValidClientOptions(TestCertificateAuthority authority) => new()
    {
        TargetHost = "localhost",
        TrustRoots = [authority.Root],
        BearerToken = Token,
    };

    [Fact]
    public void Protocol_constants_fix_ALPN_and_TLS_version()
    {
        Assert.Equal("h3", StreamCoreTlsProtocol.AlpnText);
        Assert.Equal(StreamCoreTlsProtocol.AlpnText, StreamCoreTlsProtocol.Alpn.ToString());
        Assert.DoesNotContain("ts1-", StreamCoreTlsProtocol.AlpnText, StringComparison.Ordinal);
        Assert.Equal(System.Security.Authentication.SslProtocols.Tls13, StreamCoreTlsProtocol.RequiredTlsProtocol);
        Assert.Equal("1.3.6.1.5.5.7.3.1", StreamCoreTlsProtocol.ServerAuthOid);
    }

    [Fact]
    public void Client_defaults_are_strict_explicit_and_ten_second_deadlines()
    {
        StreamCoreTlsClientOptions options = new();
        Assert.Equal(string.Empty, options.TargetHost);
        Assert.Empty(options.TrustRoots);
        Assert.Equal(string.Empty, options.BearerToken);
        Assert.Null(options.ProtocolConfig);
        Assert.Null(options.HandshakeOptions);
        Assert.Equal(TimeSpan.FromSeconds(10), options.HandshakeTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), options.AdmissionTimeout);
        Assert.Same(TimeProvider.System, options.TimeProvider);
        Assert.Equal(StreamCoreTlsBackend.Auto, options.TlsBackend);
    }

    [Fact]
    public void Backend_defaults_to_Auto_and_malformed_values_fail_closed_before_network_activity()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        StreamCoreTlsClientOptions client = ValidClientOptions(authority);
        Assert.Equal(StreamCoreTlsBackend.Auto, client.TlsBackend);
        var malformed = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost", TrustRoots = [authority.Root], BearerToken = Token,
            TlsBackend = (StreamCoreTlsBackend)99,
        };
        Assert.Throws<ArgumentOutOfRangeException>(() => malformed.Validate());

        var server = new StreamCoreTlsServerOptions
        {
            ServerCertificate = authority.Issue("localhost"),
            Authenticator = TestTokens.CreateService().Service,
            TlsBackend = (StreamCoreTlsBackend)(-1),
        };
        Assert.Throws<ArgumentOutOfRangeException>(() => server.Validate());
    }

    [Theory]
    [InlineData(StreamCoreTlsBackend.Auto)]
    [InlineData(StreamCoreTlsBackend.Platform)]
    [InlineData(StreamCoreTlsBackend.Portable)]
    public void Explicit_backend_values_validate(StreamCoreTlsBackend backend)
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        var client = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost", TrustRoots = [authority.Root], BearerToken = Token, TlsBackend = backend,
        };
        client.Validate();
        var server = new StreamCoreTlsServerOptions
        {
            ServerCertificate = authority.Issue("localhost"),
            Authenticator = TestTokens.CreateService().Service,
            TlsBackend = backend,
        };
        server.Validate();
    }

    [Fact]
    public void Server_rejects_null_intermediate_certificates()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        var server = new StreamCoreTlsServerOptions
        {
            ServerCertificate = authority.Issue("localhost"),
            Authenticator = TestTokens.CreateService().Service,
            ServerIntermediateCertificates = [null!],
        };
        Assert.Throws<ArgumentException>(() => server.Validate());
    }

    [Fact]
    public void Server_defaults_require_explicit_certificate_and_authenticator()
    {
        StreamCoreTlsServerOptions options = new();
        Assert.Null(options.ServerCertificate);
        Assert.Null(options.ServerCertificateContext);
        Assert.Null(options.Authenticator);
        Assert.Null(options.TokenAuthenticator);
        Assert.Null(options.ProtocolConfig);
        Assert.Equal(TimeSpan.FromSeconds(10), options.HandshakeTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), options.AdmissionTimeout);
        Assert.Equal(StreamCoreTlsBackend.Auto, options.TlsBackend);
        Assert.Null(options.ServerIntermediateCertificates);
    }

    [Fact]
    public void Valid_client_options_validate()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        ValidClientOptions(authority).Validate();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("local host")]
    [InlineData("local\thost")]
    [InlineData("local\rhost")]
    public void Client_rejects_missing_or_malformed_target_host(string host)
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        var options = new StreamCoreTlsClientOptions { TargetHost = host, TrustRoots = [authority.Root], BearerToken = Token };
        Assert.Throws<ArgumentException>(() => options.Validate());
    }

    [Fact]
    public void Client_rejects_missing_null_or_empty_trust_roots()
    {
        Assert.Throws<ArgumentException>(() => new StreamCoreTlsClientOptions { TargetHost = "localhost", TrustRoots = null!, BearerToken = Token }.Validate());
        Assert.Throws<ArgumentException>(() => new StreamCoreTlsClientOptions { TargetHost = "localhost", TrustRoots = [], BearerToken = Token }.Validate());
    }

    [Theory]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public void Client_rejects_noncanonical_bearer_tokens_before_any_network_activity(string token)
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        var options = new StreamCoreTlsClientOptions { TargetHost = "localhost", TrustRoots = [authority.Root], BearerToken = token };
        Assert.Throws<ArgumentException>(() => options.Validate());
    }

    [Fact]
    public void Client_rejects_null_time_provider()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        var options = new StreamCoreTlsClientOptions { TargetHost = "localhost", TrustRoots = [authority.Root], BearerToken = Token, TimeProvider = null! };
        Assert.Throws<ArgumentException>(() => options.Validate());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(86401)]
    public void Timeouts_must_be_positive_and_at_most_one_day(int seconds)
    {
        TimeSpan timeout = TimeSpan.FromSeconds(seconds);
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsOptionsValidation.ValidateTimeout(timeout, "timeout"));
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreTlsClientOptions { TargetHost = "localhost", TrustRoots = [authority.Root], BearerToken = Token, HandshakeTimeout = timeout }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreTlsClientOptions { TargetHost = "localhost", TrustRoots = [authority.Root], BearerToken = Token, AdmissionTimeout = timeout }.Validate());
    }

    [Fact]
    public async Task Server_requires_certificate_with_private_key_and_an_authenticator()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (BearerTokenService service, _) = TestTokens.CreateService();
        X509Certificate2 publicOnly = X509CertificateLoader.LoadCertificate(bundle.Leaf.Export(X509ContentType.Cert));
        try
        {
            Assert.Throws<ArgumentException>(() => new StreamCoreTlsServerOptions { ServerCertificate = null, Authenticator = service }.Validate());
            Assert.Throws<ArgumentException>(() => new StreamCoreTlsServerOptions { ServerCertificate = publicOnly, Authenticator = service }.Validate());
            Assert.Throws<ArgumentException>(() => new StreamCoreTlsServerOptions { ServerCertificate = bundle.Leaf }.Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreTlsServerOptions { ServerCertificate = bundle.Leaf, Authenticator = service, HandshakeTimeout = TimeSpan.Zero }.Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreTlsServerOptions { ServerCertificate = bundle.Leaf, Authenticator = service, AdmissionTimeout = TimeSpan.FromDays(2) }.Validate());
            new StreamCoreTlsServerOptions { ServerCertificate = bundle.Leaf, Authenticator = service }.Validate();
            new StreamCoreTlsServerOptions { ServerCertificate = bundle.Leaf, TokenAuthenticator = (_, _) => ValueTask.FromResult(default(BearerTokenAuthenticationResult)) }.Validate();
        }
        finally
        {
            publicOnly.Dispose();
        }
    }

    [Fact]
    public async Task Custom_token_authenticator_takes_precedence_over_BearerTokenService()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (BearerTokenService service, _) = TestTokens.CreateService();
        var (token, issued) = await TestTokens.IssueAsync(service);
        using (issued)
        {
            int serviceCalls = 0;
            Func<string, CancellationToken, ValueTask<BearerTokenAuthenticationResult>> custom = (presented, _) =>
            {
                Assert.Equal(token, presented);
                return ValueTask.FromResult(default(BearerTokenAuthenticationResult));
            };
            var options = new StreamCoreTlsServerOptions { ServerCertificate = bundle.Leaf, Authenticator = service, TokenAuthenticator = custom };
            Func<string, CancellationToken, ValueTask<BearerTokenAuthenticationResult>> resolved = options.ResolveAuthenticator();
            BearerTokenAuthenticationResult result = await resolved(token, CancellationToken.None);
            Assert.False(result.Succeeded);
            Assert.Equal(0, serviceCalls);
        }
    }

    [Fact]
    public async Task CreateClientAsync_validates_options_before_taking_ownership_of_the_socket()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        await Assert.ThrowsAsync<ArgumentException>(() => StreamCoreTlsSecurity.CreateClientAsync(socket, new StreamCoreTlsClientOptions()));
        Assert.False(socket.SafeHandle.IsClosed);
        await Assert.ThrowsAsync<ArgumentNullException>(() => StreamCoreTlsSecurity.CreateClientAsync((Socket)null!, new StreamCoreTlsClientOptions()));
        Assert.False(socket.SafeHandle.IsClosed);
    }

    [Fact]
    public async Task CreateClientAsync_pre_cancelled_token_disposes_the_socket_after_options_validation()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        var options = new StreamCoreTlsClientOptions { TargetHost = "localhost", TrustRoots = bundle.Roots(), BearerToken = Token };
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StreamCoreTlsSecurity.CreateClientAsync(socket, options, cts.Token));
        Assert.True(socket.SafeHandle.IsClosed);
    }

    [Fact]
    public async Task CreateServerAsync_validates_options_before_owning_and_disposes_the_transport_on_pre_cancelled_token()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (BearerTokenService service, _) = TestTokens.CreateService();
        var context = new StreamCoreSessionContext(StreamCoreSessionId.CreateRandom(), StreamCoreRole.Responder);
        var validOptions = new StreamCoreTlsServerOptions { ServerCertificate = bundle.Leaf, Authenticator = service };
        var transport = new CountingDatagramTransport();

        await Assert.ThrowsAsync<ArgumentException>(() => StreamCoreTlsSecurity.CreateServerAsync(transport, context, new StreamCoreTlsServerOptions()));
        Assert.Equal(0, transport.DisposeCalls);

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StreamCoreTlsSecurity.CreateServerAsync(transport, context, validOptions, cts.Token));
        Assert.Equal(1, transport.DisposeCalls);
    }

    [Fact]
    public async Task CreateServerAsync_validates_arguments_before_taking_ownership()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() => StreamCoreTlsSecurity.CreateServerAsync(null!, default, new StreamCoreTlsServerOptions()));
    }
}
