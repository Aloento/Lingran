using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lingran.Auth;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.MsQuic.Hosting;

namespace Lingran.QuicStreams.Tests;

public sealed class QuicStreamProtocolTests
{
    [Fact]
    public void Wire_constants_and_defaults_match_the_profile()
    {
        Assert.Equal("ts1-quic-stream/1", QuicStreamProtocol.AlpnText);
        Assert.Equal("ts1-quic-stream/1", QuicStreamProtocol.Alpn.ToString());
        Assert.Equal(0, QuicStreamProtocol.AdmissionStreamId);
        Assert.Equal(66, QuicStreamProtocol.ServerMaxInboundBidirectionalStreams);
        Assert.Equal(0, QuicStreamProtocol.ClientMaxInboundBidirectionalStreams);
        Assert.Equal(0, QuicStreamProtocol.MaxInboundUnidirectionalStreams);
        Assert.Equal(16 * 1024 * 1024, QuicStreamProtocol.DefaultStreamReceiveWindowBytes);
        Assert.Equal(64 * 1024 * 1024, QuicStreamProtocol.DefaultConnectionFlowControlWindowBytes);
        Assert.Equal(64 * 1024, QuicStreamProtocol.DefaultStreamReceiveBufferBytes);
        Assert.Equal(256L * 1024 * 1024, QuicStreamProtocol.DefaultReceiveWindowBudgetBytes);
        Assert.Equal(64, QuicStreamProtocol.DefaultMaxConcurrentFlowsPerConnection);
        Assert.Equal(64, QuicStreamProtocol.DefaultMaxConcurrentFlows);
        Assert.Equal(4, QuicStreamProtocol.DefaultMaxConcurrentSessions);
        Assert.Equal(3, QuicStreamProtocol.DefaultMaxMalformedOpenHeaders);
        Assert.Equal(16 * 1024, QuicStreamProtocol.DefaultStreamBufferSize);
        Assert.Equal(0x2001, QuicStreamProtocol.ClientAbortCode);
        Assert.Equal(0x2002, QuicStreamProtocol.ExitIoErrorCode);
        Assert.Equal(0x2003, QuicStreamProtocol.FlowOpenMalformedCode);
        Assert.Equal(0x2004, QuicStreamProtocol.FlowOpenTimeoutCode);
        Assert.Equal(0x2005, QuicStreamProtocol.FlowOpenRejectedCode);
        Assert.Equal(0x1001, QuicStreamProtocol.AuthenticationRejectedCloseCode);
        Assert.Equal(0x1002, QuicStreamProtocol.CapacityExceededCloseCode);
        Assert.Equal(0x1003, QuicStreamProtocol.ProtocolViolationCloseCode);
        Assert.Equal(0x1004, QuicStreamProtocol.ServerShutdownCloseCode);
        Assert.Equal(0x1005, QuicStreamProtocol.HandlerFailureCloseCode);
        Assert.Equal(0x178, QuicStreamProtocol.NoApplicationProtocolTransportErrorCode);
        Assert.Equal(256, QuicStreamProtocol.MaximumConcurrentFlowsPerConnection);
        Assert.Equal(16 * 1024, QuicStreamProtocol.MinimumStreamBufferSize);
        Assert.Equal(66, QuicStreamProtocol.GetServerMaxInboundBidirectionalStreams(1));
        Assert.Equal(66, QuicStreamProtocol.GetServerMaxInboundBidirectionalStreams(64));
        Assert.Equal(67, QuicStreamProtocol.GetServerMaxInboundBidirectionalStreams(65));
        Assert.Equal(258, QuicStreamProtocol.GetServerMaxInboundBidirectionalStreams(256));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.GetServerMaxInboundBidirectionalStreams(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.GetServerMaxInboundBidirectionalStreams(257));
    }

    [Fact]
    public void Default_server_and_client_options_match_spec_timeouts()
    {
        using var certificates = SyntheticCertFixture.Create("localhost");
        var server = new QuicStreamServerOptions
        {
            ServerCertificate = certificates.Leaf,
            Authenticator = new BearerTokenService(new InMemoryBearerTokenStore()),
        };
        server.Validate();
        Assert.Equal(TimeSpan.FromSeconds(10), server.HandshakeTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), server.AuthenticationTimeout);
        Assert.Equal(TimeSpan.FromSeconds(5), server.HeaderReadTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), server.ConnectTimeout);
        Assert.Equal(TimeSpan.FromSeconds(5), server.CleanupTimeout);
        Assert.Equal(TimeSpan.FromSeconds(120), server.IdleTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), server.ShutdownTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), server.AuthenticationTimeout);
        Assert.Same(DenyAllTcpExitAuthorizer.Instance, server.Authorizer);
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr, server.CongestionControlAlgorithm);
        var cubicServer = server with { CongestionControlAlgorithm = Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic };
        cubicServer.Validate();
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic, cubicServer.CongestionControlAlgorithm);

        var client = new QuicStreamClientOptions();
        client.Validate();
        Assert.Empty(client.TrustRoots);
        Assert.Equal(TimeSpan.FromSeconds(10), client.HandshakeTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), client.AuthenticationTimeout);
        Assert.Equal(TimeSpan.FromSeconds(120), client.IdleTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), client.ShutdownTimeout);
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr, client.CongestionControlAlgorithm);
        var cubicClient = new QuicStreamClientOptions { CongestionControlAlgorithm = Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic };
        cubicClient.Validate();
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic, cubicClient.CongestionControlAlgorithm);
        Assert.Same(TimeProvider.System, client.TimeProvider);
    }

    [Fact]
    public void Default_receive_settings_and_budget_invariant_are_enforced()
    {
        QuicStreamProtocol.ValidateReceiveSettings(16 << 20, 64 << 10, 64 << 20, 4, 256L << 20);
        QuicStreamProtocol.ValidateReceiveSettings(32 << 20, 1 << 20, 128 << 20, 2, 256L << 20);
        QuicStreamProtocol.ValidateReceiveSettings(1 << 20, 4 << 10, 1 << 20, 1, 64L << 20);
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.ValidateReceiveSettings(16 << 20, 64 << 10, 64 << 20, 5, 256L << 20));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.ValidateReceiveSettings(16 << 20, 64 << 10, 128 << 20, 3, 256L << 20));

        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.ValidateReceiveSettings(512 << 10, 64 << 10, 64 << 20, 4, 256L << 20));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.ValidateReceiveSettings(128 << 20, 64 << 10, 128 << 20, 2, 256L << 20));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.ValidateReceiveSettings(12 << 20, 64 << 10, 64 << 20, 4, 256L << 20));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.ValidateReceiveSettings(16 << 20, 2 << 10, 64 << 20, 4, 256L << 20));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.ValidateReceiveSettings(16 << 20, (1 << 20) + 1, 64 << 20, 4, 256L << 20));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.ValidateReceiveSettings(32 << 20, 64 << 10, 16 << 20, 4, 256L << 20));
        QuicStreamProtocol.ValidateReceiveSettings(16 << 20, 64 << 10, 128 << 20, 2, 256L << 20);
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.ValidateReceiveSettings(16 << 20, 64 << 10, 512 << 20, 2, 1024L << 20));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.ValidateReceiveSettings(16 << 20, 64 << 10, 64 << 20, 0, 256L << 20));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicStreamProtocol.ValidateReceiveSettings(16 << 20, 64 << 10, 64 << 20, 33, 256L << 20));
    }

    [Fact]
    public void Server_options_reject_invalid_bounds_missing_dependencies_and_fail_closed_receive_budget()
    {
        using var certificates = SyntheticCertFixture.Create("localhost");
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore());
        static QuicStreamServerOptions Base(SyntheticCertFixture certs, BearerTokenService auth) =>
            new() { ServerCertificate = certs.Leaf, Authenticator = auth };

        Base(certificates, tokens).Validate();
        Assert.Throws<ArgumentException>(() => new QuicStreamServerOptions { Authenticator = tokens }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamServerOptions
        {
            ServerCertificate = certificates.Leaf,
            Authenticator = null,
        }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamServerOptions
        {
            ServerCertificate = certificates.Leaf,
            Authenticator = tokens,
            Authorizer = null!,
        }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamServerOptions
        {
            ServerCertificate = certificates.Leaf,
            Authenticator = tokens,
            Connector = null!,
        }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { MaxConcurrentSessions = 5 }).Validate());
        var raisedBudget = Base(certificates, tokens) with { MaxConcurrentSessions = 5, ReceiveWindowBudgetBytes = 320L << 20 };
        raisedBudget.Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { MaxConcurrentSessions = 0 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { MaxConcurrentSessions = 33 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { StreamReceiveWindowBytes = 16 << 20, ConnectionFlowControlWindowBytes = 8 << 20, ReceiveWindowBudgetBytes = 256L << 20 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { ConnectionFlowControlWindowBytes = 256 << 20 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { MaxConcurrentFlowsPerConnection = 0 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { MaxConcurrentFlowsPerConnection = 257 }).Validate());
        (Base(certificates, tokens) with { MaxConcurrentFlowsPerConnection = 256 }).Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { MaxConcurrentFlows = 0 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { MaxMalformedOpenHeaders = 0 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { StreamBufferSize = (16 * 1024) - 1 }).Validate());
        (Base(certificates, tokens) with { StreamBufferSize = 16 * 1024 }).Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { StreamBufferSize = (1 << 20) + 1 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { HeaderReadTimeout = TimeSpan.Zero }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { AuthenticationTimeout = TimeSpan.FromDays(31) }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (Base(certificates, tokens) with { CongestionControlAlgorithm = (Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm)99 }).Validate());
        var bbr = Base(certificates, tokens) with { CongestionControlAlgorithm = Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr };
        bbr.Validate();

        var http3 = Base(certificates, tokens) with { Profile = QuicStreamProfile.Http3Exit };
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic, http3.CongestionControlAlgorithm);
        http3.Validate();
        Assert.Throws<ArgumentException>(() => (http3 with { CongestionControlAlgorithm = Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr }).Validate());
        Assert.Throws<ArgumentException>(() => (http3 with { StreamReceiveWindowBytes = 1 << 20 }).Validate());
        Assert.Throws<ArgumentException>(() => (http3 with { StreamReceiveBufferBytes = 1 << 20 }).Validate());
        Assert.Throws<ArgumentException>(() => (http3 with { ConnectionFlowControlWindowBytes = 32 << 20 }).Validate());
    }

    [Fact]
    public void Client_options_reject_invalid_receive_settings_timeouts_and_algorithms()
    {
        new QuicStreamClientOptions().Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions { StreamReceiveWindowBytes = 512 << 10 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions { StreamReceiveBufferBytes = 2 << 10 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions { ConnectionFlowControlWindowBytes = 8 << 20 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions { ConnectionFlowControlWindowBytes = 512 << 20, StreamReceiveWindowBytes = 16 << 20 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions { HandshakeTimeout = TimeSpan.Zero }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions { AuthenticationTimeout = TimeSpan.Zero }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions { IdleTimeout = TimeSpan.Zero }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions { ShutdownTimeout = TimeSpan.Zero }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions { CongestionControlAlgorithm = (Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm)99 }.Validate());
        new QuicStreamClientOptions { StreamReceiveWindowBytes = 1 << 20, StreamReceiveBufferBytes = 1 << 20, ConnectionFlowControlWindowBytes = 1 << 20 }.Validate();
    }

    [Fact]
    public void Client_u2look_options_require_http3_fixed_defaults_and_cubic()
    {
        new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, LookProfile = QuicStreamLookProfile.U2Look }.Validate();
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { LookProfile = QuicStreamLookProfile.U2Look }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, LookProfile = QuicStreamLookProfile.U2Look, StreamReceiveWindowBytes = 1 << 20 }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, LookProfile = QuicStreamLookProfile.U2Look, StreamReceiveBufferBytes = 1 << 20 }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, LookProfile = QuicStreamLookProfile.U2Look, ConnectionFlowControlWindowBytes = 1 << 20 }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, LookProfile = QuicStreamLookProfile.U2Look, CongestionControlAlgorithm = Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, LookProfile = (QuicStreamLookProfile)77 }.Validate());
        new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit }.Validate();
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic,
            new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit }.CongestionControlAlgorithm);
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, CongestionControlAlgorithm = Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, StreamReceiveWindowBytes = 1 << 20 }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, StreamReceiveBufferBytes = 1 << 20 }.Validate());
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, ConnectionFlowControlWindowBytes = 32 << 20 }.Validate());
    }

    [Fact]
    public void Server_connection_options_carry_exact_transport_parameters_and_no_datagrams()
    {
        using var certificates = SyntheticCertFixture.Create("localhost");
        var options = new QuicStreamServerOptions
        {
            ServerCertificate = certificates.Leaf,
            Authenticator = new BearerTokenService(new InMemoryBearerTokenStore()),
        };
        Meziantou.Framework.MsQuic.MsQuicServerConnectionOptions connection = QuicStreamSessionServer.CreateConnectionOptions(options);
        Assert.Equal(66, connection.MaxInboundBidirectionalStreams);
        Assert.Equal(0, connection.MaxInboundUnidirectionalStreams);
        Assert.False(connection.EnableDatagrams);
        Assert.Equal(TimeSpan.FromSeconds(120), connection.IdleTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), connection.HandshakeTimeout);
        Assert.Equal(16 * 1024 * 1024, connection.StreamReceiveWindowBytes);
        Assert.Equal(64 * 1024 * 1024, connection.ConnectionFlowControlWindowBytes);
        Assert.Equal(64 * 1024, connection.StreamReceiveBufferBytes);
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr, connection.CongestionControlAlgorithm);
        Assert.Equal(0x2002, connection.DefaultStreamErrorCode);
        Assert.Equal(0x1005, connection.DefaultCloseErrorCode);
        Assert.Equal(SslProtocols.Tls13, connection.ServerAuthenticationOptions.EnabledSslProtocols);
        Assert.Equal(["ts1-quic-stream/1"], connection.ServerAuthenticationOptions.ApplicationProtocols!.Select(static p => p.ToString()).ToArray());
        Assert.Same(certificates.Leaf, connection.ServerAuthenticationOptions.ServerCertificate);

        var maximum = options with { MaxConcurrentFlowsPerConnection = 256 };
        Meziantou.Framework.MsQuic.MsQuicServerConnectionOptions maximumConnection =
            QuicStreamSessionServer.CreateConnectionOptions(maximum);
        Assert.Equal(258, maximumConnection.MaxInboundBidirectionalStreams);
        Assert.Equal(0, maximumConnection.MaxInboundUnidirectionalStreams);

        var aboveMinimum = options with { MaxConcurrentFlowsPerConnection = 65 };
        Assert.Equal(67, QuicStreamSessionServer.CreateConnectionOptions(aboveMinimum).MaxInboundBidirectionalStreams);

        Meziantou.Framework.MsQuic.MsQuicServerConnectionOptions cubicConnection =
            QuicStreamSessionServer.CreateConnectionOptions(options with { CongestionControlAlgorithm = Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic });
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Cubic, cubicConnection.CongestionControlAlgorithm);
    }

    [Fact]
    public void Server_options_accept_a_certificate_source_and_expose_a_stable_fingerprint()
    {
        using var certificates = SyntheticCertFixture.Create("localhost");
        var options = new QuicStreamServerOptions
        {
            CertificateSource = _ => ValueTask.FromResult(new QuicStreamServerCertificate(certificates.Leaf)),
            Authenticator = new BearerTokenService(new InMemoryBearerTokenStore()),
        };
        options.Validate();

        Assert.Throws<ArgumentException>(() => new QuicStreamServerOptions
        {
            Authenticator = new BearerTokenService(new InMemoryBearerTokenStore()),
        }.Validate());

        var selection = new QuicStreamServerCertificate(certificates.Leaf);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(certificates.Leaf.RawData)), selection.Fingerprint);
        Meziantou.Framework.MsQuic.MsQuicServerConnectionOptions connection =
            QuicStreamSessionServer.CreateConnectionOptions(options, selection.Certificate, selection.CertificateContext);
        Assert.Same(selection.Certificate, connection.ServerAuthenticationOptions.ServerCertificate);
        Assert.Equal(66, connection.MaxInboundBidirectionalStreams);
        Assert.Equal([QuicStreamProtocol.AlpnText], connection.ServerAuthenticationOptions.ApplicationProtocols!.Select(static p => p.ToString()).ToArray());

        using var publicOnly = X509CertificateLoader.LoadCertificate(certificates.Leaf.Export(X509ContentType.Cert));
        Assert.Throws<ArgumentException>(() => new QuicStreamServerCertificate(publicOnly));
    }

    [Fact]
    public void Client_connection_options_carry_zero_inbound_streams_no_datagrams_and_the_single_alpn()
    {
        var options = new QuicStreamClientOptions
        {
            TrustRoots = [],
            StreamReceiveWindowBytes = 32 << 20,
            StreamReceiveBufferBytes = 128 << 10,
            ConnectionFlowControlWindowBytes = 128 << 20,
            CongestionControlAlgorithm = Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr,
        };
        var validator = new MsQuicStrictCertificateValidator([], "thin.test", TimeProvider.System);
        var remote = new IPEndPoint(IPAddress.Loopback, 4443);
        Meziantou.Framework.MsQuic.MsQuicClientConnectionOptions connection =
            QuicStreamExitSession.CreateClientConnectionOptions(remote, "thin.test", options, validator);
        Assert.Same(remote, connection.RemoteEndPoint);
        Assert.Equal(0, connection.MaxInboundBidirectionalStreams);
        Assert.Equal(0, connection.MaxInboundUnidirectionalStreams);
        Assert.False(connection.EnableDatagrams);
        Assert.Equal(TimeSpan.FromSeconds(120), connection.IdleTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), connection.HandshakeTimeout);
        Assert.Equal(32 << 20, connection.StreamReceiveWindowBytes);
        Assert.Equal(128 << 10, connection.StreamReceiveBufferBytes);
        Assert.Equal(128 << 20, connection.ConnectionFlowControlWindowBytes);
        Assert.Equal(Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm.Bbr, connection.CongestionControlAlgorithm);
        Assert.Equal(0x2001, connection.DefaultStreamErrorCode);
        Assert.Equal(0, connection.DefaultCloseErrorCode);
        Assert.Equal(SslProtocols.Tls13, connection.ClientAuthenticationOptions.EnabledSslProtocols);
        Assert.Equal("thin.test", connection.ClientAuthenticationOptions.TargetHost);
        Assert.Equal(["ts1-quic-stream/1"], connection.ClientAuthenticationOptions.ApplicationProtocols!.Select(static p => p.ToString()).ToArray());
        Assert.NotNull(connection.ClientAuthenticationOptions.RemoteCertificateValidationCallback);
    }

    [Fact]
    public async Task Admission_preamble_and_tcp_exit_headers_reuse_existing_wire_vectors()
    {
        var store = new InMemoryBearerTokenStore();
        var service = new BearerTokenService(store);
        using IssuedBearerToken issued = await service.IssueAsync("wire-vector");
        string token = issued.RevealSecret();
        byte[] admission = MsQuicHostProtocol.EncodeAdmission(token);
        Assert.Equal(51, admission.Length);
        Assert.Equal((byte)'T', admission[0]);
        Assert.Equal((byte)'S', admission[1]);
        Assert.Equal((byte)'1', admission[2]);
        Assert.Equal((byte)'Q', admission[3]);
        Assert.Equal(1, admission[4]);
        Assert.Equal(0, admission[5]);
        Assert.Equal(43, (admission[6] << 8) | admission[7]);
        Assert.Equal(token, System.Text.Encoding.ASCII.GetString(admission, 8, 43));

        byte[] ipv4 = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Parse("127.0.0.1"), 80));
        Assert.Equal(new byte[] { 1, 1, 4, 0, 80, 127, 0, 0, 1 }, ipv4);
        byte[] ipv6 = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Parse("2001:db8::1"), 8443));
        Assert.Equal(21, ipv6.Length);
        Assert.Equal(new byte[] { 1, 1, 6, 0x20, 0xFB }, ipv6[..5]);
        Assert.Equal(2, TcpExitProtocol.ResponseLength);
        for (byte status = 0; status <= 7; status++)
        {
            byte[] response = TcpExitProtocol.EncodeResponse((TcpExitStatus)status);
            Assert.Equal(new byte[] { 1, status }, response);
        }
    }

    [Fact]
    public void Client_carrier_kinds_are_append_only_and_quic_stream_keeps_default_ordinal()
    {
        Assert.Equal([ClientCarrierKind.QuicStream, ClientCarrierKind.StreamCore, ClientCarrierKind.TlsTcp], Enum.GetValues<ClientCarrierKind>());
        Assert.Equal(0, (int)ClientCarrierKind.QuicStream);
        Assert.Equal(1, (int)ClientCarrierKind.StreamCore);
        Assert.Equal(2, (int)ClientCarrierKind.TlsTcp);
        Assert.Equal(ClientCarrierKind.QuicStream, default);
        Assert.Equal("ts1-quic-stream/1", QuicStreamProtocol.AlpnText);
    }

    [Fact]
    public void Quic_stream_client_options_reject_the_streamcore_v1_profile_fail_closed()
    {
        var options = new QuicStreamClientOptions { Profile = Lingran.Config.QuicStreamProfile.StreamCoreV1 };
        ArgumentException exception = Assert.Throws<ArgumentException>(options.Validate);
        Assert.Contains("StreamCoreClientHostComposer", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Composer_validates_trust_roots_endpoints_credentials_and_counts_without_network_io()
    {
        using var certificates = SyntheticCertFixture.Create("thin.test");
        var token = SyntheticToken(7);
        ClientHostNode node = ThinQuicTestData.Node(ThinQuicTestData.NodeA, new Uri("https://127.0.0.1:443/"), "thin.test");
        ClientHostPlan plan = ThinQuicTestData.Plan(node);
        ClientHostSecrets secrets = ThinQuicTestData.CreateSecrets((ThinQuicTestData.NodeA, token, null));

        var withRoot = new QuicStreamClientOptions { TrustRoots = [certificates.Root] };
        IReadOnlyList<QuicStreamNodeBinding> bindings = QuicStreamClientHostComposer.Bind(plan, secrets, withRoot);
        QuicStreamNodeBinding binding = Assert.Single(bindings);
        Assert.Equal(ThinQuicTestData.NodeA, binding.NodeId);
        Assert.Equal(ClientRuntimeState.Idle, binding.Session.State);
        Assert.Equal(ClientCarrierKind.QuicStream, binding.Session.CarrierKind);
        Assert.Same(binding.Session, binding.Exit.DirectTcpExit);

        MsQuicHostBindingException noRoots = Assert.Throws<MsQuicHostBindingException>(() =>
            QuicStreamClientHostComposer.Bind(plan, secrets, new QuicStreamClientOptions()));
        Assert.Equal(MsQuicHostBindingErrorCodes.TrustRootsInvalid, noRoots.Code);

        const string plaintext = "http://127.0.0.1:443/";
        Assert.Equal(MsQuicHostBindingErrorCodes.EndpointNotHttps,
            Assert.Throws<MsQuicHostBindingException>(() => QuicStreamClientHostComposer.Bind(
                ThinQuicTestData.Plan(ThinQuicTestData.Node(ThinQuicTestData.NodeA, new Uri(plaintext), "thin.test")), secrets, withRoot)).Code);

        ClientHostSecrets otherSecrets = ThinQuicTestData.CreateSecrets(("someone-else", token, null));
        Assert.Equal(MsQuicHostBindingErrorCodes.CredentialMissing,
            Assert.Throws<MsQuicHostBindingException>(() => QuicStreamClientHostComposer.Bind(plan, otherSecrets, withRoot)).Code);

        ClientHostSecrets expired = ThinQuicTestData.CreateSecrets((ThinQuicTestData.NodeA, token, DateTimeOffset.UtcNow.AddMinutes(-1)));
        Assert.Equal(MsQuicHostBindingErrorCodes.CredentialExpired,
            Assert.Throws<MsQuicHostBindingException>(() => QuicStreamClientHostComposer.Bind(plan, expired, withRoot)).Code);

        ClientHostSecrets both = ThinQuicTestData.CreateSecrets(
            (ThinQuicTestData.NodeA, token, null), ("edge-b", token, null));
        Assert.Equal(MsQuicHostBindingErrorCodes.SecretCountMismatch,
            Assert.Throws<MsQuicHostBindingException>(() => QuicStreamClientHostComposer.Bind(plan, both, withRoot)).Code);

        ClientHostNode withQuery = ThinQuicTestData.Node(ThinQuicTestData.NodeA, new Uri("https://127.0.0.1:443/?x=1"), "thin.test");
        Assert.Equal(MsQuicHostBindingErrorCodes.EndpointQueryForbidden,
            Assert.Throws<MsQuicHostBindingException>(() => QuicStreamClientHostComposer.Bind(
                ThinQuicTestData.Plan(withQuery), secrets, withRoot)).Code);

        IReadOnlyList<ClientHostExit> exits = QuicStreamClientHostComposer.BindExits(plan, secrets, withRoot);
        ClientHostExit exit = Assert.Single(exits);
        Assert.IsType<QuicStreamExitSession>(exit.DirectTcpExit);
        Assert.Equal(ClientRuntimeState.Idle, exit.DirectTcpExit!.State);
    }

    [Fact]
    public void ClientHostExit_accepts_a_direct_exit_only_when_the_node_matches()
    {
        var matching = new FakeDirectExit { NodeId = "edge-a" };
        var exit = new ClientHostExit("edge-a", matching);
        Assert.Same(matching, exit.DirectTcpExit);

        var mismatched = new FakeDirectExit { NodeId = "edge-b" };
        Assert.Throws<ArgumentException>(() => new ClientHostExit("edge-a", mismatched));
        Assert.Throws<ArgumentNullException>(() => new ClientHostExit("edge-a", (IClientHostDirectTcpExit)null!));
    }

    private static string SyntheticToken(byte seed)
    {
        var bytes = new byte[32];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = (byte)(seed + i * 13);
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private sealed class FakeDirectExit : IClientHostDirectTcpExit
    {
        public string NodeId { get; init; } = "edge-a";
        public ClientCarrierKind CarrierKind => ClientCarrierKind.QuicStream;
        public ClientRuntimeState State => ClientRuntimeState.Connected;
        public ValueTask StartAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ValueTask CloseAsync() => ValueTask.CompletedTask;
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
