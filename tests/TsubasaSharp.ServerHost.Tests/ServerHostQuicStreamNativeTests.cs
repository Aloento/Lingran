using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.Config;
using TsubasaSharp.Cover.Certificates;
using TsubasaSharp.Exit;
using TsubasaSharp.QuicStreams;

namespace TsubasaSharp.ServerHost.Tests;

[Collection(ThinQuicServerHostNativeCollection.Name)]
public sealed class ServerHostQuicStreamNativeTests
{
    private static readonly TimeSpan StartupTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(30);

    private static string CreateStoreDirectory(TestDirectory workspace)
    {
        var directory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(directory);
        return directory;
    }

    private static string Fingerprint(X509Certificate certificate)
        => Convert.ToHexStringLower(SHA256.HashData(certificate.GetRawCertData()));

    private static string Fingerprint(byte[] rawData)
        => Convert.ToHexStringLower(SHA256.HashData(rawData));

    private static async Task<MsQuicConnection> ConnectRawAsync(
        IPEndPoint endpoint, string serverName, Action<string> observedFingerprint, CancellationToken cancellationToken = default)
    {
        var options = new MsQuicClientConnectionOptions
        {
            RemoteEndPoint = endpoint,
            MaxInboundBidirectionalStreams = 0,
            MaxInboundUnidirectionalStreams = 0,
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            IdleTimeout = TimeSpan.FromSeconds(30),
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = serverName,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol(QuicStreamProtocol.AlpnText)],
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                {
                    Assert.NotNull(certificate);
                    observedFingerprint(Fingerprint(certificate));
                    return true;
                },
            },
        };
        return await MsQuicConnection.ConnectAsync(options, cancellationToken);
    }

    private static async Task AdmitAsync(MsQuicConnection connection, string token, CancellationToken cancellationToken = default)
    {
        await using MsQuicStream stream = await connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, cancellationToken);
        byte[] tokenBytes = Encoding.UTF8.GetBytes(token);
        Assert.InRange(tokenBytes.Length, 1, ushort.MaxValue);
        byte[] frame = new byte[8 + tokenBytes.Length];
        Encoding.ASCII.GetBytes("TS1Q", frame);
        frame[4] = 1;
        frame[5] = 0;
        frame[6] = (byte)(tokenBytes.Length >> 8);
        frame[7] = (byte)tokenBytes.Length;
        tokenBytes.CopyTo(frame, 8);
        await stream.WriteAsync(frame, completeWrites: false, cancellationToken);
        byte[] response = new byte[1];
        Assert.Equal(1, await stream.ReadAsync(response, cancellationToken));
        Assert.Equal(0, response[0]);
        stream.CompleteWrites();
    }

    private static int ParsePort(string output, string linePrefix)
    {
        string line = output.Split('\n')
            .Select(static text => text.TrimEnd('\r'))
            .First(text => text.StartsWith(linePrefix, StringComparison.Ordinal));
        string token = line.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .First(static part => part.StartsWith("port=", StringComparison.Ordinal));
        return int.Parse(token["port=".Length..], NumberStyles.None, CultureInfo.InvariantCulture);
    }

    [ThinQuicFact]
    public async Task Quic_stream_server_host_starts_from_config_and_releases_ports_and_certificate_on_dispose()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        var document = ServerHostQuicStreamConfigurationTests.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, port: 4443);
        var config = HostConfigJson.Parse(document);
        var initial = await ScriptedCertificates.CreateSelfSignedAsync();
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var options = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        };

        var created = await QuicStreamServerConfiguration.CreateAsync(config, options, CancellationToken.None);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        Assert.Equal(0, provider.Calls);

        QuicStreamServerHost host = await QuicStreamServerHost.StartAsync(config, created.Options!, options);
        Assert.Equal(1, provider.Calls);
        int coverPort;
        int quicPort;
        try
        {
            coverPort = host.Host.BoundPort;
            quicPort = host.TunnelEndpoint.Port;
            Assert.Equal(IPAddress.Loopback, host.TunnelEndpoint.Address);
            Assert.True(coverPort > 0);
            Assert.True(quicPort > 0);
            Assert.NotEqual(coverPort, quicPort);
            Assert.Equal(64 * 1024 * 1024, host.SuppliedOptions.ConnectionFlowControlWindowBytes);
        }
        finally
        {
            await host.DisposeAsync();
        }

        Assert.True(source.Disposed);
        HostProcess.WaitUntilPortCanBindAsync(coverPort);
        HostProcess.WaitUntilUdpPortCanBindAsync(quicPort);
        using var udpProbe = new UdpClient();
        udpProbe.Client.ExclusiveAddressUse = true;
        udpProbe.Client.Bind(new IPEndPoint(IPAddress.Loopback, quicPort));
    }

    [ThinQuicFact]
    public async Task Serve_from_config_starts_thin_quic_listener_beside_cover_and_stops_on_cancel()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        var path = HostConfigJson.Write(workspace, ServerHostQuicStreamConfigurationTests.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443, brandName: "Thin Serve Brand"), store, port: 4443));
        using var output = new CapturingTextWriter();
        using var error = new CapturingTextWriter();
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        Task<int> run = ServerHostCommandLine.RunAsync(
            ["serve", "--config", path, "--ephemeral-ports-for-testing"], output, error, cancellation.Token);
        try
        {
            await HostProcess.WaitUntilAsync(
                () =>
                {
                    string startup = output.Text;
                    return startup.Contains("serve: listening", StringComparison.Ordinal)
                        && startup.Contains("carrier: QUIC-STREAM/1", StringComparison.Ordinal)
                        && startup.Contains("quic-stream:", StringComparison.Ordinal)
                        && startup.Contains("mode: welcome", StringComparison.Ordinal);
                },
                StartupTimeout,
                "The thin QUIC serve startup summary was not printed. stderr: " + error.Text);

            string stdout = output.Text;
            Assert.Contains("serve: listening", stdout, StringComparison.Ordinal);
            Assert.Contains("carrier: QUIC-STREAM/1", stdout, StringComparison.Ordinal);
            string thinLine = stdout.Split('\n')
                .Select(static line => line.Trim())
                .First(static line => line.StartsWith("quic-stream:", StringComparison.Ordinal));
            Assert.Contains("address=127.0.0.1", thinLine, StringComparison.Ordinal);
            Assert.Contains("alpn=ts1-quic-stream/1", thinLine, StringComparison.Ordinal);
            Assert.Contains("tls=TLS 1.3", thinLine, StringComparison.Ordinal);
            Assert.Contains("mode: welcome", stdout, StringComparison.Ordinal);
            int quicPort = ParsePort(stdout, "quic-stream:");
            int coverPort = ParsePort(stdout, "listener:");
            Assert.True(quicPort > 0);
            Assert.True(coverPort > 0);
            Assert.DoesNotContain(store, stdout + error.Text, StringComparison.Ordinal);
            Assert.False(run.IsCompleted, "The serve command exited before cancellation. stderr: " + error.Text);

            cancellation.Cancel();
            int exit = await run.WaitAsync(StopTimeout);
            Assert.Equal(0, exit);
            Assert.Contains("serve: stopping", output.Text, StringComparison.Ordinal);
            Assert.Contains("serve: stopped", output.Text, StringComparison.Ordinal);
            Assert.Equal(string.Empty, error.Text);
            HostProcess.WaitUntilPortCanBindAsync(coverPort);
            HostProcess.WaitUntilUdpPortCanBindAsync(quicPort);
            using var udpProbe = new UdpClient();
            udpProbe.Client.ExclusiveAddressUse = true;
            udpProbe.Client.Bind(new IPEndPoint(IPAddress.Loopback, quicPort));
        }
        finally
        {
            if (!run.IsCompleted)
            {
                cancellation.Cancel();
                try { await run.WaitAsync(TimeSpan.FromSeconds(10)); }
                catch (Exception) { }
            }
        }
    }

    [ThinQuicFact]
    public async Task Cert_rotation_updates_new_quic_handshakes_keeps_old_connections_alive_and_retains_previous_on_failure()
    {
        using var workspace = new TestDirectory();
        var store = CreateStoreDirectory(workspace);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(store));
        using IssuedBearerToken issued = await tokens.IssueAsync("cert-rotation", TimeSpan.FromMinutes(10));
        var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;
        var echoTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient client = await echoListener.AcceptTcpClientAsync();
                NetworkStream stream = client.GetStream();
                byte[] buffer = new byte[4096];
                while (true)
                {
                    int read = await stream.ReadAsync(buffer);
                    if (read == 0) break;
                    await stream.WriteAsync(buffer.AsMemory(0, read));
                }
            }
            catch (Exception)
            {
            }
        });

        CertificateLoadResult initial = await ScriptedCertificates.CreateSelfSignedAsync();
        string initialFingerprint = Fingerprint(initial.Certificate!.RawData);
        CertificateLoadResult replacement = await ScriptedCertificates.CreateSelfSignedAsync();
        string replacementFingerprint = Fingerprint(replacement.Certificate!.RawData);
        Assert.NotEqual(initialFingerprint, replacementFingerprint);
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var hostOptions = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        };
        var document = ServerHostQuicStreamConfigurationTests.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, "127.0.0.1", 4443, echoPort);
        var config = HostConfigJson.Parse(document);
        var created = await QuicStreamServerConfiguration.CreateAsync(config, hostOptions, CancellationToken.None);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        QuicStreamServerHost host = await QuicStreamServerHost.StartAsync(config, created.Options!, hostOptions);
        try
        {
            Assert.Equal(initialFingerprint, host.CurrentCertificateFingerprint);
            string firstUdpFingerprint = string.Empty;
            await using MsQuicConnection existing = await ConnectRawAsync(
                host.TunnelEndpoint, HostConfigJson.Domain, fingerprint => firstUdpFingerprint = fingerprint);
            Assert.Equal(initialFingerprint, firstUdpFingerprint);
            Assert.Equal(QuicStreamProtocol.AlpnText, existing.NegotiatedApplicationProtocol.ToString());
            await AdmitAsync(existing, issued.RevealSecret());

            source.SetNext(replacement);
            CertificateStatus reloaded = await host.ReloadCertificateAsync();
            Assert.Null(reloaded.LastReloadError);
            Assert.Equal(replacementFingerprint, reloaded.Sha256Fingerprint);
            Assert.Equal(replacementFingerprint, host.CurrentCertificateFingerprint);

            // The connection established before rotation keeps its original certificate and still relays a flow.
            await using MsQuicStream flow = await existing.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional);
            await flow.WriteAsync(TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, echoPort)), completeWrites: false);
            byte[] status = new byte[2];
            int got = 0;
            while (got < status.Length)
            {
                int read = await flow.ReadAsync(status.AsMemory(got));
                Assert.True(read > 0);
                got += read;
            }
            Assert.Equal(new byte[] { 1, 0 }, status);
            byte[] payload = Encoding.ASCII.GetBytes("rotation-flow-ok");
            await flow.WriteAsync(payload, completeWrites: true);
            byte[] echoed = new byte[payload.Length];
            got = 0;
            while (got < echoed.Length)
            {
                int read = await flow.ReadAsync(echoed.AsMemory(got));
                if (read == 0) break;
                got += read;
            }
            Assert.Equal(payload, echoed.AsSpan(0, got).ToArray());
            await flow.DisposeAsync();

            string secondUdpFingerprint = string.Empty;
            await using (MsQuicConnection rotated = await ConnectRawAsync(
                host.TunnelEndpoint, HostConfigJson.Domain, fingerprint => secondUdpFingerprint = fingerprint))
            {
                Assert.Equal(replacementFingerprint, secondUdpFingerprint);
            }

            Assert.Equal(replacementFingerprint, host.Host.CertificateStatus.Sha256Fingerprint);
            // Windows 10 Schannel and .NET 11 macOS SslStream cannot assert a positive TLS 1.3 client handshake
            // (see Tls13Platform); actual TCP-vs-UDP handshake parity is asserted on TLS 1.3-capable platforms,
            // while the shared cover snapshot and MSQUIC certificate reload evidence are checked everywhere.
            if (Tls13Platform.CanAssertSslStreamTls13Client)
            {
                string tcpFingerprint = string.Empty;
                using (var tcp = new TcpClient())
                {
                    await tcp.ConnectAsync(IPAddress.Loopback, host.Host.BoundPort);
                    await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false,
                        (_, certificate, _, _) =>
                        {
                            Assert.NotNull(certificate);
                            tcpFingerprint = Fingerprint(certificate);
                            return true;
                        });
                    await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                    {
                        TargetHost = HostConfigJson.Domain,
                        EnabledSslProtocols = SslProtocols.Tls13,
                        ApplicationProtocols = [SslApplicationProtocol.Http11],
                    });
                }
                Assert.Equal(replacementFingerprint, tcpFingerprint);
            }

            source.SetNext(ScriptedCertificates.Failure());
            CertificateStatus failed = await host.ReloadCertificateAsync();
            Assert.NotNull(failed.LastReloadError);
            Assert.Equal(replacementFingerprint, failed.Sha256Fingerprint);
            Assert.Equal(replacementFingerprint, host.CurrentCertificateFingerprint);
            string afterFailureFingerprint = string.Empty;
            await using (MsQuicConnection afterFailure = await ConnectRawAsync(
                host.TunnelEndpoint, HostConfigJson.Domain, fingerprint => afterFailureFingerprint = fingerprint))
            {
                Assert.Equal(replacementFingerprint, afterFailureFingerprint);
            }
        }
        finally
        {
            await host.DisposeAsync();
            echoListener.Stop();
            try { await echoTask.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception) { }
        }
    }
}
