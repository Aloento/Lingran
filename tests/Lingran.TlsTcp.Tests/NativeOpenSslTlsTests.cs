using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.StreamCore.Security;
using Lingran.Nodes;

namespace Lingran.TlsTcp.Tests;

/// <summary>
/// Local PoC tests for the opt-in native OpenSSL 3 backend. They run only when LINGRAN_TLS_TCP_NATIVE_TLS_TEST=1 and
/// the OpenSSL library paths (LINGRAN_TLS_TCP_OPENSSL_SSL / LINGRAN_TLS_TCP_OPENSSL_CRYPTO on Windows, system libssl.so.3 on
/// Linux) are loadable; otherwise they are no-ops so normal suites stay platform-neutral.
/// </summary>
public sealed class NativeOpenSslTlsTests
{
    private static bool Enabled()
        => Environment.GetEnvironmentVariable("LINGRAN_TLS_TCP_NATIVE_TLS_TEST") == "1" && NativeOpenSsl.IsAvailable(out _);

    private static TlsTcpServerAuthenticationOptions ServerOptions(SyntheticCertFixture cert)
        => new() { ServerCertificate = cert.Leaf, IntermediateCertificates = [cert.Root] };

    private static TlsTcpClientAuthenticationOptions ClientOptions(SyntheticCertFixture cert, string? host = null)
        => new() { TargetHost = host ?? cert.Hostname, TrustRoots = [cert.Root] };

    [Fact]
    public async Task Native_openssl_stream_roundtrips_large_payload_and_rejects_wrong_hostname()
    {
        if (!Enabled()) return;
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            Task<Stream> serverHandshake = Task.Run(async () =>
            {
                // The returned stream owns the transport and socket; keep the accepted TcpClient alive until then.
                TcpClient accepted = await listener.AcceptTcpClientAsync();
                accepted.NoDelay = true;
                return await NativeOpenSslTcpStreamFactory.Instance.AuthenticateAsServerAsync(
                    accepted.GetStream(), ServerOptions(cert), CancellationToken.None);
            });
            using var clientTcp = new TcpClient();
            await clientTcp.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
            clientTcp.NoDelay = true;
            await using Stream client = await NativeOpenSslTcpStreamFactory.Instance.AuthenticateAsClientAsync(
                clientTcp.GetStream(), ClientOptions(cert), CancellationToken.None);
            await using Stream server = await serverHandshake;
            byte[] payload = TlsTcpTestData.Payload(300_123, 0x5A);
            Task echo = Task.Run(async () =>
            {
                byte[] buffer = new byte[16_395];
                int total = 0;
                while (total < payload.Length)
                {
                    int read = await server.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, payload.Length - total)));
                    if (read == 0) break;
                    await server.WriteAsync(buffer.AsMemory(0, read));
                    total += read;
                }
            });
            Task upload = Task.Run(async () =>
            {
                int offset = 0;
                while (offset < payload.Length)
                {
                    int take = Math.Min(16_395, payload.Length - offset);
                    await client.WriteAsync(payload.AsMemory(offset, take));
                    offset += take;
                }
            });
            byte[] received = new byte[payload.Length];
            int got = 0;
            while (got < received.Length)
            {
                int read = await client.ReadAsync(received.AsMemory(got, received.Length - got));
                Assert.True(read > 0, "native OpenSSL stream closed before the echoed payload completed");
                got += read;
            }
            await Task.WhenAll(upload, echo);
            Assert.Equal(payload, received);
        }
        finally { listener.Stop(); }

        // Wrong target host must be rejected by the same explicit-root validator as SslStream.
        listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            Task<Stream?> serverHandshake = Task.Run(async () =>
            {
                TcpClient accepted = await listener.AcceptTcpClientAsync();
                try { return await NativeOpenSslTcpStreamFactory.Instance.AuthenticateAsServerAsync(accepted.GetStream(), ServerOptions(cert), CancellationToken.None); }
                catch (Exception) { return null; }
            });
            using var clientTcp = new TcpClient();
            await clientTcp.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
            TlsTcpAuthenticationException error = await Assert.ThrowsAsync<TlsTcpAuthenticationException>(async () =>
                await NativeOpenSslTcpStreamFactory.Instance.AuthenticateAsClientAsync(clientTcp.GetStream(), ClientOptions(cert, "wrong.example"), CancellationToken.None));
            Assert.Equal("tls.certificate_rejected", error.Code);
            Stream? serverStream = await serverHandshake;
            if (serverStream is not null) await serverStream.DisposeAsync();
        }
        finally { listener.Stop(); }
    }

    [Fact]
    public async Task Native_openssl_TlsTcp_session_multiplexes_two_flows_and_rejects_bad_credentials()
    {
        if (!Enabled()) return;
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        ITlsTcpStreamFactory factory = NativeOpenSslTcpStreamFactory.Instance;
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, factory, flowWindow: 32 * 1024);
        var session = TlsTcpTestData.Session(server, cert, factory, flowWindow: 32 * 1024);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            await session.StartAsync(timeout.Token);
            Assert.Equal(ClientRuntimeState.Connected, session.State);
            Task[] flows = Enumerable.Range(0, 2).Select(async i =>
            {
                await using IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token);
                byte[] payload = TlsTcpTestData.Payload(220 * 1024 + i * 101, (byte)(10 + i));
                Task write = Task.Run(async () =>
                {
                    await TlsTcpTestData.WriteAllFlowAsync(flow, payload, timeout.Token);
                    await flow.CompleteWritesAsync(timeout.Token);
                }, timeout.Token);
                byte[] echoed = await TlsTcpTestData.ReadToEndFlowAsync(flow, timeout.Token);
                await write;
                Assert.Equal(payload, echoed);
            }).ToArray();
            await Task.WhenAll(flows);
            var badToken = new TlsTcpExitSession(TlsTcpTestData.NodeId, new Uri($"https://localhost:{server.EndPoint.Port}"), "localhost",
                LingranCredential.FromToken(TlsTcpTestData.NodeId, TlsTcpTestData.RandomInvalidToken()),
                TlsTcpTestData.ClientOptions(cert, factory));
            await badToken.StartAsync(timeout.Token);
            Assert.Equal(ClientRuntimeState.Faulted, badToken.State);
            await badToken.CloseAsync();
            await session.CloseAsync();
        }
        finally
        {
            await session.CloseAsync();
        }
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public async Task Native_openssl_multicarrier_session_starts_and_echoes_without_blocking_admission(int carriers)
    {
        if (!Enabled()) return;
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        ITlsTcpStreamFactory factory = NativeOpenSslTcpStreamFactory.Instance;
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, factory, flowWindow: 32 * 1024);
        var session = new TlsTcpExitSession(TlsTcpTestData.NodeId, new Uri($"https://localhost:{server.EndPoint.Port}"), "localhost",
            LingranCredential.FromToken(TlsTcpTestData.NodeId, server.Token), TlsTcpTestData.ClientOptions(cert, factory, flowWindow: 32 * 1024))
        {
            CarrierCountOverride = carriers,
        };
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            await session.StartAsync(timeout.Token);
            Assert.Equal(ClientRuntimeState.Connected, session.State);
            await using IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token);
            byte[] payload = TlsTcpTestData.Payload(300_123 + carriers * 17, (byte)(0x30 + carriers));
            Task write = Task.Run(async () =>
            {
                await TlsTcpTestData.WriteAllFlowAsync(flow, payload, timeout.Token);
                await flow.CompleteWritesAsync(timeout.Token);
            }, timeout.Token);
            byte[] echoed = await TlsTcpTestData.ReadToEndFlowAsync(flow, timeout.Token);
            await write;
            Assert.Equal(payload, echoed);
        }
        finally
        {
            await session.CloseAsync();
        }
    }
}
