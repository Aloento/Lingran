using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Lingran.StreamCore.Security;
using Lingran.TlsPortable;
using Lingran.TlsTcp.Portable;

namespace Lingran.TlsTcp.Tests;

/// <summary>
/// Offline active-probe checks against a real TLS-TCP listener using the portable TLS 1.3 backend and loopback
/// TCP sockets. They record what an unauthenticated prober can observe.
/// </summary>
public sealed class TlsTcpActiveProbeTests
{
    private static async Task<TcpClient> ConnectTcpAsync(IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        var client = new TcpClient();
        try
        {
            await client.ConnectAsync(endpoint.Address, endpoint.Port, cancellationToken);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static async Task<Stream> ConnectTlsAsync(TcpClient tcp, SyntheticCertFixture cert, CancellationToken cancellationToken, string alpn = TlsTcpProtocol.Alpn)
    {
        return await PortableTls13.ConnectAsync(tcp.GetStream(), new PortableTls13ClientOptions
        {
            TargetHost = "localhost",
            TrustRoots = [cert.Root],
            AlpnProtocol = alpn,
            HandshakeTimeout = TimeSpan.FromSeconds(5),
            LeaveTransportOpen = false,
        }, cancellationToken);
    }

    private static async Task<int> TryReadAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        try
        {
            return await stream.ReadAsync(buffer, cancellationToken);
        }
        catch (IOException)
        {
            return -1;
        }
        catch (AuthenticationException)
        {
            return -1;
        }
    }

    private static async Task DisposeQuietlyAsync(Stream stream)
    {
        try { await stream.DisposeAsync(); } catch (Exception) { }
    }

    private static byte[] CurrentCarrierPreamble() => TlsTcpCarrierPreamble.Encode(RandomNumberGenerator.GetBytes(16));

    private static byte[] AdmissionFrame(string token) => [.. CurrentCarrierPreamble(), .. StreamCoreTlsAdmission.EncodeRequest(token)];

    [Fact]
    public async Task Plaintext_HTTP_probe_receives_no_HTTP_response_and_never_reaches_admission_or_exit()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using TcpClient tcp = await ConnectTcpAsync(server.EndPoint, timeout.Token);
        NetworkStream network = tcp.GetStream();
        byte[] request = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n");
        await network.WriteAsync(request, timeout.Token);
        await network.FlushAsync(timeout.Token);
        byte[] buffer = new byte[128];
        int read = await TryReadAsync(network, buffer, timeout.Token);
        string response = read > 0 ? Encoding.ASCII.GetString(buffer, 0, read) : string.Empty;
        Assert.DoesNotContain("HTTP/", response, StringComparison.OrdinalIgnoreCase);
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => server.Server.GetStats().HandshakeFailures >= 1, TimeSpan.FromSeconds(5)));
        TlsTcpServerStats stats = server.Server.GetStats();
        Assert.Equal(0, stats.AcceptedSessions);
        Assert.Equal(0, stats.AdmissionFailures);
        Assert.Equal(0, server.Connector.Calls);
        Assert.Equal(0, server.Authorizer.Calls);
    }

    [Fact]
    public async Task TLS12_only_probe_is_rejected_by_the_TLS13_listener_before_any_TlsTcp_admission()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using TcpClient tcp = await ConnectTcpAsync(server.EndPoint, timeout.Token);
        using var ssl = new SslStream(tcp.GetStream(), false, static (_, _, _, _) => true);
        Exception? error = await Record.ExceptionAsync(async () =>
        {
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                EnabledSslProtocols = SslProtocols.Tls12,
                ApplicationProtocols = [TlsTcpProtocol.ApplicationProtocol],
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowRenegotiation = false,
            }, timeout.Token);
        });
        Assert.NotNull(error);
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => server.Server.GetStats().HandshakeFailures >= 1, TimeSpan.FromSeconds(5)));
        TlsTcpServerStats stats = server.Server.GetStats();
        Assert.Equal(0, stats.AcceptedSessions);
        Assert.Equal(0, stats.AdmissionFailures);
        Assert.Equal(0, server.Connector.Calls);
    }

    [Theory]
    [InlineData("http/1.1")]
    [InlineData("ftp")]
    public async Task TLS13_client_offering_a_different_ALPN_is_rejected_before_TlsTcp_admission(string offeredAlpn)
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using TcpClient tcp = await ConnectTcpAsync(server.EndPoint, timeout.Token);
        Exception? error = await Record.ExceptionAsync(async () =>
        {
            await using Stream tls = await ConnectTlsAsync(tcp, cert, timeout.Token, alpn: offeredAlpn);
        });
        Assert.NotNull(error);
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => server.Server.GetStats().HandshakeFailures >= 1, TimeSpan.FromSeconds(5)));
        TlsTcpServerStats stats = server.Server.GetStats();
        Assert.Equal(0, stats.AcceptedSessions);
        Assert.Equal(0, stats.AdmissionFailures);
        Assert.Equal(0, server.Connector.Calls);
    }

    [Fact]
    public async Task Default_TLS13_client_offers_and_negotiates_only_standard_h2_alpn()
    {
        Assert.Equal("h2", TlsTcpProtocol.Alpn);
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        ITlsTcpStreamFactory factory = TlsTcpTestData.RealStreamFactory;
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, factory);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using TcpClient tcp = await ConnectTcpAsync(server.EndPoint, timeout.Token);
        var recording = new RecordingClientStream(tcp.GetStream());
        Stream tls = await factory.AuthenticateAsClientAsync(recording, new TlsTcpClientAuthenticationOptions
        {
            TargetHost = "localhost",
            TrustRoots = [cert.Root],
        }, timeout.Token);
        try
        {
            string negotiated = tls switch
            {
                SslStream ssl => ssl.NegotiatedApplicationProtocol.ToString(),
                PortableTls13Stream portable => portable.NegotiatedApplicationProtocol,
                _ => throw new InvalidOperationException("Unexpected TLS stream type " + tls.GetType().Name + "."),
            };
            Assert.Equal("h2", negotiated);
            string[] offered = ClientHelloAlpnReader.Read(recording.RecordedBytes);
            Assert.Equal(new[] { "h2" }, offered);
        }
        finally
        {
            await tls.DisposeAsync();
        }
    }

    [Fact]
    public async Task Malformed_preamble_admission_and_wrong_canonical_bearer_close_without_any_reply()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        using TcpClient malformedTcp = await ConnectTcpAsync(server.EndPoint, timeout.Token);
        Stream malformedTls = await ConnectTlsAsync(malformedTcp, cert, timeout.Token);
        byte[] malformed = [.. CurrentCarrierPreamble(), 0x4e, 0x4f, 0x50, 0x45, 0x01, 0x00, 0x00, 0x01, 0x41];
        await malformedTls.WriteAsync(malformed, timeout.Token);
        await malformedTls.FlushAsync(timeout.Token);
        byte[] reply = new byte[1];
        int malformedRead = await TryReadAsync(malformedTls, reply, timeout.Token);
        Assert.True(malformedRead <= 0, "Malformed StreamCore admission must not receive an acceptance or rejection byte.");
        await DisposeQuietlyAsync(malformedTls);

        using TcpClient wrongTcp = await ConnectTcpAsync(server.EndPoint, timeout.Token);
        Stream wrongTls = await ConnectTlsAsync(wrongTcp, cert, timeout.Token);
        byte[] request = AdmissionFrame(new string('A', 43));
        await wrongTls.WriteAsync(request, timeout.Token);
        await wrongTls.FlushAsync(timeout.Token);
        int afterRejection = await TryReadAsync(wrongTls, reply, timeout.Token);
        Assert.True(afterRejection <= 0, "A rejected TLS-TCP admission must close without further bytes.");
        await DisposeQuietlyAsync(wrongTls);

        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => server.Server.GetStats().AdmissionFailures >= 2, TimeSpan.FromSeconds(5)));
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => server.Server.GetStats().ActiveSessions == 0, TimeSpan.FromSeconds(5)));
        TlsTcpServerStats stats = server.Server.GetStats();
        Assert.Equal(0, stats.AcceptedSessions);
        Assert.Equal(0, stats.FlowsOpened);
        Assert.Equal(0, server.Connector.Calls);
        Assert.Equal(0, server.Authorizer.Calls);
    }

    [Fact]
    public async Task Replayed_admission_frame_after_acceptance_is_a_protocol_violation_not_a_second_session()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using TcpClient tcp = await ConnectTcpAsync(server.EndPoint, timeout.Token);
        Stream tls = await ConnectTlsAsync(tcp, cert, timeout.Token);
        byte[] request = StreamCoreTlsAdmission.EncodeRequest(server.Token);
        byte[] admissionWithPreamble = [.. CurrentCarrierPreamble(), .. request];
        await tls.WriteAsync(admissionWithPreamble, timeout.Token);
        await tls.FlushAsync(timeout.Token);
        byte[] accepted = await TlsTcpTestData.ReadExactlyAsync(tls, 1, timeout.Token);
        Assert.Equal(StreamCoreTlsAdmission.Accepted, accepted[0]);
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => server.Server.GetStats().AcceptedSessions == 1, TimeSpan.FromSeconds(5)));

        await tls.WriteAsync(admissionWithPreamble, timeout.Token);
        await tls.FlushAsync(timeout.Token);
        int read = await TryReadAsync(tls, new byte[1], timeout.Token);
        Assert.True(read <= 0, "A replayed StreamCore admission frame inside the mux must not receive further application bytes.");
        await DisposeQuietlyAsync(tls);
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => server.Server.GetStats().ProtocolViolations >= 1, TimeSpan.FromSeconds(5)));
        TlsTcpServerStats stats = server.Server.GetStats();
        Assert.Equal(1, stats.AcceptedSessions);
        Assert.Equal(0, stats.FlowsOpened);
        Assert.Equal(0, server.Connector.Calls);
        Assert.Equal(0, server.Authorizer.Calls);
    }

    [Fact]
    public async Task A_valid_bearer_can_admit_two_independent_TLS_connections_but_creates_no_shared_flow_state()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PortableTlsTcpStreamFactory.Instance);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using TcpClient firstTcp = await ConnectTcpAsync(server.EndPoint, timeout.Token);
        using TcpClient secondTcp = await ConnectTcpAsync(server.EndPoint, timeout.Token);
        Stream? first = null;
        Stream? second = null;
        try
        {
            first = await ConnectTlsAsync(firstTcp, cert, timeout.Token);
            second = await ConnectTlsAsync(secondTcp, cert, timeout.Token);
            byte[] request = StreamCoreTlsAdmission.EncodeRequest(server.Token);
            byte[] firstFrame = [.. CurrentCarrierPreamble(), .. request];
            byte[] secondFrame = [.. CurrentCarrierPreamble(), .. request];
            await first.WriteAsync(firstFrame, timeout.Token);
            await first.FlushAsync(timeout.Token);
            byte[] firstAccepted = await TlsTcpTestData.ReadExactlyAsync(first, 1, timeout.Token);
            Assert.Equal(StreamCoreTlsAdmission.Accepted, firstAccepted[0]);
            await second.WriteAsync(secondFrame, timeout.Token);
            await second.FlushAsync(timeout.Token);
            byte[] secondAccepted = await TlsTcpTestData.ReadExactlyAsync(second, 1, timeout.Token);
            Assert.Equal(StreamCoreTlsAdmission.Accepted, secondAccepted[0]);
            Assert.True(await TlsTcpTestData.WaitUntilAsync(() => server.Server.GetStats().AcceptedSessions == 2, TimeSpan.FromSeconds(5)));
            TlsTcpServerStats stats = server.Server.GetStats();
            Assert.Equal(0, stats.FlowsOpened);
            Assert.Equal(0, server.Connector.Calls);
            Assert.Equal(2, stats.ActiveSessions);
        }
        finally
        {
            if (first is not null) await DisposeQuietlyAsync(first);
            if (second is not null) await DisposeQuietlyAsync(second);
        }
        Assert.True(await TlsTcpTestData.WaitUntilAsync(() => server.Server.GetStats().ActiveSessions == 0, TimeSpan.FromSeconds(5)));
    }
}
