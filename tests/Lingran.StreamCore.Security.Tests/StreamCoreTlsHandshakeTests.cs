using System.Diagnostics;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Lingran.Auth;
using Lingran.TlsPortable;

namespace Lingran.StreamCore.Security.Tests;

public sealed class StreamCoreTlsHandshakeTests
{
    private static readonly string CanonicalUnissuedToken = new('A', 43);

    private static StreamCoreTlsClientOptions ClientOptions(TlsCertificateBundle bundle, string token, string targetHost = "localhost") => new()
    {
        TargetHost = targetHost,
        TrustRoots = bundle.Roots(),
        BearerToken = token,
    };

    private static StreamCoreTlsServerOptions ServerOptions(TlsCertificateBundle bundle, BearerTokenService service) => new()
    {
        ServerCertificate = bundle.Leaf,
        Authenticator = service,
    };

    private static async Task<(StreamCoreTlsSession Client, StreamCoreTlsSession Server)> ConnectAsync(
        TlsCertificateBundle bundle,
        string token,
        BearerTokenService service,
        int clientChunkSize = 0,
        int serverChunkSize = 0)
    {
        (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create(clientChunkSize, serverChunkSize);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, ClientOptions(bundle, token), timeout.Token);
        Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, ServerOptions(bundle, service), timeout.Token);
        StreamCoreTlsSession client = await clientTask.WaitAsync(timeout.Token);
        StreamCoreTlsSession server = await serverTask.WaitAsync(timeout.Token);
        return (client, server);
    }

    private static async Task<Exception?> CaptureSessionFailureAsync(Func<Task<StreamCoreTlsSession>> action)
    {
        try
        {
            StreamCoreTlsSession session = await action().WaitAsync(TimeSpan.FromSeconds(20)).ConfigureAwait(false);
            await session.DisposeAsync().ConfigureAwait(false);
            return null;
        }
        catch (Exception exception)
        {
            return exception;
        }
    }

    private static async Task<Exception?> CaptureFailureAsync(Func<Task> action)
    {
        try
        {
            await action().WaitAsync(TimeSpan.FromSeconds(20)).ConfigureAwait(false);
            return null;
        }
        catch (Exception exception)
        {
            return exception;
        }
    }

    private static async Task<byte[]> ReadExactAsync(StreamCoreTlsSession session, int length, CancellationToken cancellationToken = default)
    {
        byte[] buffer = new byte[length];
        int read = 0;
        while (read < length)
        {
            int count = await session.ReadAsync(buffer.AsMemory(read), cancellationToken);
            Assert.True(count > 0, $"Unexpected EOF after {read} of {length} bytes.");
            read += count;
        }
        return buffer;
    }

    private static async Task<byte[]> ReadExactAsync(Stream stream, int length, CancellationToken cancellationToken = default)
    {
        byte[] buffer = new byte[length];
        int read = 0;
        while (read < length)
        {
            int count = await stream.ReadAsync(buffer.AsMemory(read), cancellationToken);
            Assert.True(count > 0, $"Unexpected EOF after {read} of {length} bytes.");
            read += count;
        }
        return buffer;
    }

    private static async Task WriteInChunksAsync(StreamCoreTlsSession session, byte[] payload, int chunkSize, CancellationToken cancellationToken = default)
    {
        for (int offset = 0; offset < payload.Length; offset += chunkSize)
        {
            int length = Math.Min(chunkSize, payload.Length - offset);
            await session.WriteAsync(payload.AsMemory(offset, length), cancellationToken);
        }
    }

    private static byte[] Pattern(int length, int seed)
    {
        byte[] data = new byte[length];
        uint state = unchecked((uint)seed);
        for (int index = 0; index < data.Length; index++)
        {
            state = unchecked(state * 1664525u + 1013904223u);
            data[index] = (byte)(state >> 24);
        }
        return data;
    }

    [Fact]
    public async Task TLS13_handshake_negotiates_TLS13_and_required_ALPN_and_admits_token_inside_TLS()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (BearerTokenService service, _) = TestTokens.CreateService();
        var (token, issued) = await TestTokens.IssueAsync(service, "tls13-device");
        using (issued)
        {
            (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create(clientChunkSize: 1, serverChunkSize: 1);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, ClientOptions(bundle, token), timeout.Token);
            Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, ServerOptions(bundle, service), timeout.Token);
            StreamCoreTlsSession client = await clientTask.WaitAsync(timeout.Token);
            StreamCoreTlsSession server;
            try
            {
                server = await serverTask.WaitAsync(timeout.Token);
            }
            catch
            {
                await client.DisposeAsync();
                throw;
            }
            try
            {
                Assert.Equal(SslProtocols.Tls13, client.SslProtocol);
                Assert.Equal(SslProtocols.Tls13, server.SslProtocol);
                Assert.Equal(StreamCoreTlsProtocol.Alpn, client.NegotiatedApplicationProtocol);
                Assert.Equal(StreamCoreTlsProtocol.Alpn, server.NegotiatedApplicationProtocol);
                Assert.Equal("h3", client.NegotiatedApplicationProtocol.ToString());
                Assert.True(client.IsAuthenticated);
                Assert.True(server.IsAuthenticated);
                Assert.Null(client.Identity);
                BearerTokenIdentity? identity = server.Identity;
                Assert.NotNull(identity);
                Assert.Equal(issued.TokenId, identity.TokenId);
                Assert.Equal(issued.DeviceId, identity.DeviceId);
                Assert.Equal("tls13-device", identity.Label);
                Assert.False(client.IsWriteCompleted);
                Assert.False(server.IsWriteCompleted);
            }
            finally
            {
                await client.DisposeAsync();
                await server.DisposeAsync();
            }
            Assert.Equal(1, clientCarrier.DisposeCalls);
            Assert.Equal(1, serverCarrier.DisposeCalls);
        }
    }

    [Fact]
    public async Task TLS13_session_transfers_small_and_large_bidirectional_payloads_exactly_and_concurrent_writes_do_not_interleave()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (BearerTokenService service, _) = TestTokens.CreateService();
        var (token, issued) = await TestTokens.IssueAsync(service);
        using (issued)
        {
            (StreamCoreTlsSession client, StreamCoreTlsSession server) = await ConnectAsync(bundle, token, service);
            try
            {
                await client.WriteAsync(new byte[] { 0x01 });
                Assert.Equal(new byte[] { 0x01 }, await ReadExactAsync(server, 1));
                await server.WriteAsync(new byte[] { 0x02 });
                Assert.Equal(new byte[] { 0x02 }, await ReadExactAsync(client, 1));

                byte[] clientToServer = Pattern(256 * 1024, seed: 17);
                byte[] serverToClient = Pattern(192 * 1024 + 137, seed: 91);
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                Task writerClient = WriteInChunksAsync(client, clientToServer, 4093, timeout.Token);
                Task<byte[]> readerServer = ReadExactAsync(server, clientToServer.Length, timeout.Token);
                Task writerServer = WriteInChunksAsync(server, serverToClient, 8191, timeout.Token);
                Task<byte[]> readerClient = ReadExactAsync(client, serverToClient.Length, timeout.Token);
                await Task.WhenAll(writerClient, readerServer, writerServer, readerClient).WaitAsync(timeout.Token);
                Assert.Equal(clientToServer, await readerServer);
                Assert.Equal(serverToClient, await readerClient);

                // Parallel WriteAsync calls on one session are serialized as whole writes, not interleaved records.
                byte[][] concurrentWrites = [Enumerable.Repeat((byte)1, 1024).ToArray(), Enumerable.Repeat((byte)2, 1024).ToArray(), Enumerable.Repeat((byte)3, 1024).ToArray(), Enumerable.Repeat((byte)4, 1024).ToArray()];
                Task<byte[]> concurrentRead = ReadExactAsync(server, 4096, timeout.Token);
                await Task.WhenAll(concurrentWrites.Select(payload => client.WriteAsync(payload, timeout.Token).AsTask())).WaitAsync(timeout.Token);
                byte[] received = await concurrentRead;
                bool[] seen = new bool[5];
                for (int segment = 0; segment < 4; segment++)
                {
                    byte value = received[segment * 1024];
                    Assert.InRange(value, (byte)1, (byte)4);
                    Assert.False(seen[value], $"Write payload {value} arrived more than once.");
                    seen[value] = true;
                    for (int offset = 0; offset < 1024; offset++)
                        Assert.Equal(value, received[segment * 1024 + offset]);
                }
            }
            finally
            {
                await client.DisposeAsync();
                await server.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task TLS13_half_close_sends_close_notify_completes_carrier_write_and_keeps_read_side_usable()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (BearerTokenService service, _) = TestTokens.CreateService();
        var (token, issued) = await TestTokens.IssueAsync(service);
        using (issued)
        {
            (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
            Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, ClientOptions(bundle, token));
            Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, ServerOptions(bundle, service));
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            StreamCoreTlsSession client = await clientTask.WaitAsync(timeout.Token);
            StreamCoreTlsSession server = await serverTask.WaitAsync(timeout.Token);
            try
            {
                byte[] ping = "ping"u8.ToArray();
                await client.WriteAsync(ping);
                Assert.Equal(ping, await ReadExactAsync(server, ping.Length));

                await client.CompleteWritingAsync();
                Assert.True(client.IsWriteCompleted);
                Assert.Equal(1, clientCarrier.CompleteWritingCalls);
                await client.CompleteWritingAsync();
                Assert.Equal(1, clientCarrier.CompleteWritingCalls);

                byte[] eofProbe = new byte[8];
                int eof = await server.ReadAsync(eofProbe).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
                Assert.Equal(0, eof);
                Assert.True(server.IsAuthenticated);

                byte[] pong = "pong-after-client-close"u8.ToArray();
                await server.WriteAsync(pong);
                Assert.Equal(pong, await ReadExactAsync(client, pong.Length));
                await Assert.ThrowsAsync<InvalidOperationException>(() => client.WriteAsync(new byte[] { 1 }).AsTask());
                await client.FlushAsync();

                await server.CompleteWritingAsync();
                Assert.Equal(1, serverCarrier.CompleteWritingCalls);
                Assert.Equal(0, await client.ReadAsync(eofProbe).AsTask().WaitAsync(TimeSpan.FromSeconds(10)));
            }
            finally
            {
                await client.DisposeAsync();
                await server.DisposeAsync();
            }
            await client.DisposeAsync();
            await server.DisposeAsync();
            Assert.Equal(1, clientCarrier.DisposeCalls);
            Assert.Equal(1, serverCarrier.DisposeCalls);
            await Assert.ThrowsAsync<ObjectDisposedException>(() => client.ReadAsync(new byte[1]).AsTask());
            await Assert.ThrowsAsync<ObjectDisposedException>(() => client.WriteAsync(new byte[1]).AsTask());
            await Assert.ThrowsAsync<ObjectDisposedException>(() => server.CompleteWritingAsync());
        }
    }

    [Fact]
    public async Task TLS13_wrong_hostname_is_rejected_as_HostnameMismatch_before_admission()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create("localhost");
        var (token, issued) = await TestTokens.IssueAsync(TestTokens.CreateService().Service);
        using (issued)
        {
            (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
            int authenticatorCalls = 0;
            var serverOptions = new StreamCoreTlsServerOptions
            {
                ServerCertificate = bundle.Leaf,
                TokenAuthenticator = (_, _) =>
                {
                    Interlocked.Increment(ref authenticatorCalls);
                    return ValueTask.FromResult(default(BearerTokenAuthenticationResult));
                },
            };
            Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, ClientOptions(bundle, token, targetHost: "other.example"));
            Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, serverOptions);
            Exception? clientException = await CaptureSessionFailureAsync(() => clientTask);
            Exception? serverException = await CaptureSessionFailureAsync(() => serverTask);
            StreamCoreTlsException error = Assert.IsType<StreamCoreTlsException>(clientException);
            Assert.Equal(StreamCoreTlsFailureKind.HostnameMismatch, error.Kind);
            Assert.Contains("other.example", error.Message, StringComparison.Ordinal);
            Assert.NotNull(serverException);
            Assert.Equal(0, authenticatorCalls);
            Assert.Equal(1, clientCarrier.DisposeCalls);
            Assert.Equal(1, serverCarrier.DisposeCalls);
        }
    }

    [Fact]
    public async Task TLS13_certificate_from_an_unlisted_root_is_rejected_as_CertificateUntrusted_before_admission()
    {
        using TlsCertificateBundle serverBundle = TlsCertificateBundle.Create("localhost");
        using TestCertificateAuthority unrelatedAuthority = TestCertificateAuthority.Create("Unrelated Root");
        X509Certificate2Collection clientRoots = [unrelatedAuthority.Root];
        var (token, issued) = await TestTokens.IssueAsync(TestTokens.CreateService().Service);
        using (issued)
        {
            (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
            int authenticatorCalls = 0;
            var clientOptions = new StreamCoreTlsClientOptions { TargetHost = "localhost", TrustRoots = clientRoots, BearerToken = token };
            var serverOptions = new StreamCoreTlsServerOptions
            {
                ServerCertificate = serverBundle.Leaf,
                TokenAuthenticator = (_, _) =>
                {
                    Interlocked.Increment(ref authenticatorCalls);
                    return ValueTask.FromResult(default(BearerTokenAuthenticationResult));
                },
            };
            Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, clientOptions);
            Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, serverOptions);
            Exception? clientException = await CaptureSessionFailureAsync(() => clientTask);
            Exception? serverException = await CaptureSessionFailureAsync(() => serverTask);
            StreamCoreTlsException error = Assert.IsType<StreamCoreTlsException>(clientException);
            Assert.Equal(StreamCoreTlsFailureKind.CertificateUntrusted, error.Kind);
            Assert.NotNull(serverException);
            Assert.Equal(0, authenticatorCalls);
            Assert.Equal(1, clientCarrier.DisposeCalls);
            Assert.Equal(1, serverCarrier.DisposeCalls);
        }
    }

    [Fact]
    public async Task TLS13_portable_rejects_expired_and_missing_serverAuth_EKU_certificates_as_CertificateInvalid()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 expired = authority.Issue("localhost", notBefore: now.AddDays(-10), notAfter: now.AddDays(-1));
        using X509Certificate2 missingEku = authority.Issue("localhost", enhancedKeyUsageOid: null);
        (BearerTokenService service, _) = TestTokens.CreateService();
        var (token, issued) = await TestTokens.IssueAsync(service);
        using (issued)
        {
            foreach (X509Certificate2 leaf in new[] { expired, missingEku })
            {
                (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
                int authenticatorCalls = 0;
                var clientOptions = new StreamCoreTlsClientOptions
                {
                    TargetHost = "localhost",
                    TrustRoots = [authority.Root],
                    BearerToken = token,
                    TlsBackend = StreamCoreTlsBackend.Portable,
                };
                var serverOptions = new StreamCoreTlsServerOptions
                {
                    ServerCertificate = leaf,
                    TlsBackend = StreamCoreTlsBackend.Portable,
                    TokenAuthenticator = (_, _) =>
                    {
                        Interlocked.Increment(ref authenticatorCalls);
                        return ValueTask.FromResult(default(BearerTokenAuthenticationResult));
                    },
                };
                Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, clientOptions);
                Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, serverOptions);
                Exception? clientException = await CaptureSessionFailureAsync(() => clientTask);
                Exception? serverException = await CaptureSessionFailureAsync(() => serverTask);
                StreamCoreTlsException error = Assert.IsType<StreamCoreTlsException>(clientException);
                Assert.Equal(StreamCoreTlsFailureKind.CertificateInvalid, error.Kind);
                Assert.NotNull(serverException);
                Assert.Equal(0, authenticatorCalls);
                Assert.Equal(1, clientCarrier.DisposeCalls);
                Assert.Equal(1, serverCarrier.DisposeCalls);
            }
        }
    }

    [Fact]
    public async Task TLS13_server_that_does_not_offer_required_ALPN_is_rejected_as_AlpnMismatch()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        string token = CanonicalUnissuedToken;
        (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
        Task<Exception?> rawServer = CaptureFailureAsync(async () =>
        {
            using Stream ssl = await PortableTls13.AcceptAsync(serverCarrier.Stream, new PortableTls13ServerOptions
            {
                ServerCertificate = bundle.Leaf,
                AlpnProtocol = "other/1",
                HandshakeTimeout = TimeSpan.FromSeconds(20),
            });
        });
        Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, ClientOptions(bundle, token));
        Exception? clientException = await CaptureSessionFailureAsync(() => clientTask);
        StreamCoreTlsException error = Assert.IsType<StreamCoreTlsException>(clientException);
        Assert.Equal(StreamCoreTlsFailureKind.AlpnMismatch, error.Kind);
        await serverCarrier.DisposeAsync();
        Assert.NotNull(await rawServer);
        Assert.Equal(1, clientCarrier.DisposeCalls);
    }

    [Fact]
    public async Task Strict_client_rejects_TLS12_only_server_without_downgrade_or_plaintext_admission()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        string token = CanonicalUnissuedToken;
        (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
        using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        Task<Exception?> rawServer = CaptureFailureAsync(async () =>
        {
            using var ssl = new SslStream(serverCarrier.Stream, leaveInnerStreamOpen: true);
            var serverOptions = new SslServerAuthenticationOptions
            {
                ServerCertificate = bundle.Leaf,
                EnabledSslProtocols = SslProtocols.Tls12,
                ApplicationProtocols = [StreamCoreTlsProtocol.Alpn],
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            };
            await ssl.AuthenticateAsServerAsync(serverOptions, serverCts.Token);
        });
        Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, ClientOptions(bundle, token));
        Exception? clientException = await CaptureSessionFailureAsync(() => clientTask);
        StreamCoreTlsException error = Assert.IsType<StreamCoreTlsException>(clientException);
        Assert.True(
            error.Kind is StreamCoreTlsFailureKind.Tls13Unavailable or StreamCoreTlsFailureKind.TlsHandshakeFailed,
            $"Unexpected failure kind {error.Kind}: {error.Message}");
        Assert.Equal(1, clientCarrier.DisposeCalls);

        // Abort the raw TLS 1.2 peer. On Windows 10 the portable TLS 1.3-only client sends a TLS 1.3 ClientHello;
        // the TLS 1.2-only peer rejects it (alert) or answers with TLS 1.2, and the client fails before admission.
        await serverCarrier.DisposeAsync();
        Assert.NotNull(await rawServer);
    }

    [Fact]
    public async Task Client_TLS_handshake_times_out_against_a_silent_peer_and_disposes_the_carrier_once()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
        var options = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost",
            TrustRoots = bundle.Roots(),
            BearerToken = CanonicalUnissuedToken,
            HandshakeTimeout = TimeSpan.FromMilliseconds(150),
        };
        var stopwatch = Stopwatch.StartNew();
        Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, options);
        StreamCoreTlsException error = await Assert.ThrowsAsync<StreamCoreTlsException>(() => clientTask.WaitAsync(TimeSpan.FromSeconds(10)));
        stopwatch.Stop();
        Assert.Equal(StreamCoreTlsFailureKind.Timeout, error.Kind);
        Assert.Contains("handshake timed out", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(error.InnerException is OperationCanceledException or TimeoutException,
            $"Unexpected inner timeout exception {error.InnerException?.GetType().Name}.");
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(5), $"Timeout took {stopwatch.Elapsed}.");
        Assert.Equal(1, clientCarrier.DisposeCalls);
        await serverCarrier.DisposeAsync();
    }

    [Fact]
    public async Task Server_TLS_handshake_times_out_against_a_silent_peer_and_disposes_the_carrier_once()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (BearerTokenService service, _) = TestTokens.CreateService();
        (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
        var options = new StreamCoreTlsServerOptions
        {
            ServerCertificate = bundle.Leaf,
            Authenticator = service,
            HandshakeTimeout = TimeSpan.FromMilliseconds(150),
        };
        var stopwatch = Stopwatch.StartNew();
        Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, options);
        StreamCoreTlsException error = await Assert.ThrowsAsync<StreamCoreTlsException>(() => serverTask.WaitAsync(TimeSpan.FromSeconds(10)));
        stopwatch.Stop();
        Assert.Equal(StreamCoreTlsFailureKind.Timeout, error.Kind);
        Assert.Contains("handshake timed out", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(5), $"Timeout took {stopwatch.Elapsed}.");
        Assert.Equal(1, serverCarrier.DisposeCalls);
        await clientCarrier.DisposeAsync();
    }

    [Fact]
    public async Task Caller_cancellation_during_client_handshake_propagates_OperationCanceledException_and_cleans_up()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier clientPeer) = TlsTestPair.Create();
        using (var clientCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(150)))
        {
            Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, ClientOptions(bundle, CanonicalUnissuedToken), clientCts.Token);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => clientTask.WaitAsync(TimeSpan.FromSeconds(10)));
        }
        Assert.Equal(1, clientCarrier.DisposeCalls);
        await clientPeer.DisposeAsync();
    }

    [Fact]
    public async Task Caller_cancellation_during_server_handshake_propagates_OperationCanceledException_and_cleans_up()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (BearerTokenService service, _) = TestTokens.CreateService();
        (InMemoryTlsCarrier serverCarrier, InMemoryTlsCarrier serverPeer) = TlsTestPair.Create();
        using (var serverCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(150)))
        {
            Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, ServerOptions(bundle, service), serverCts.Token);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => serverTask.WaitAsync(TimeSpan.FromSeconds(10)));
        }
        Assert.Equal(1, serverCarrier.DisposeCalls);
        await serverPeer.DisposeAsync();
    }

    [Windows10SchannelFact]
    public async Task Windows10_Schannel_client_fails_closed_as_Tls13Unavailable_with_clear_platform_reason()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
        StreamCoreTlsClientOptions platformOnly = ClientOptions(bundle, CanonicalUnissuedToken);
        platformOnly = new StreamCoreTlsClientOptions
        {
            TargetHost = platformOnly.TargetHost,
            TrustRoots = platformOnly.TrustRoots,
            BearerToken = platformOnly.BearerToken,
            TlsBackend = StreamCoreTlsBackend.Platform,
        };
        Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, platformOnly);
        StreamCoreTlsException error = await Assert.ThrowsAsync<StreamCoreTlsException>(() => clientTask.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal(StreamCoreTlsFailureKind.Tls13Unavailable, error.Kind);
        Assert.Contains("Windows 10 Schannel", error.Message, StringComparison.Ordinal);
        Assert.NotNull(error.InnerException);
        Assert.True(Tls13Platform.IsAlgorithmMismatch(error.InnerException!));
        Assert.Equal(1, clientCarrier.DisposeCalls);
        Assert.Equal(0, serverCarrier.DisposeCalls);
        await serverCarrier.DisposeAsync();
    }

    [Fact]
    public async Task Already_cancelled_or_invalid_requests_fail_without_opening_a_TLS_session()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, ClientOptions(bundle, CanonicalUnissuedToken), cts.Token));
        Assert.Equal(1, clientCarrier.DisposeCalls);
        await serverCarrier.DisposeAsync();

        (clientCarrier, serverCarrier) = TlsTestPair.Create();
        await Assert.ThrowsAsync<ArgumentException>(() => StreamCoreTlsSecurity.AuthenticateAsClientAsync(
            clientCarrier,
            new StreamCoreTlsClientOptions { TargetHost = "", TrustRoots = bundle.Roots(), BearerToken = CanonicalUnissuedToken }));
        Assert.Equal(1, clientCarrier.DisposeCalls);
        await serverCarrier.DisposeAsync();
    }

    [Fact]
    public async Task TLS13_in_TLS_TS1Q_admission_rejects_wrong_expired_and_revoked_tokens()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();

        (BearerTokenService wrongService, _) = TestTokens.CreateService();
        await AssertRejectedAsync(bundle, wrongService, CanonicalUnissuedToken, BearerTokenFailureReason.NotFound);

        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 7, 1, 8, 0, 0, TimeSpan.Zero));
        (BearerTokenService expiringService, _) = TestTokens.CreateService(clock);
        var (expiringToken, expiringIssued) = await TestTokens.IssueAsync(expiringService, "expiring", TimeSpan.FromMinutes(1));
        string expiringSecret = expiringToken;
        expiringIssued.Dispose();
        clock.Advance(TimeSpan.FromMinutes(1));
        await AssertRejectedAsync(bundle, expiringService, expiringSecret, BearerTokenFailureReason.Expired);

        (BearerTokenService revokingService, _) = TestTokens.CreateService();
        var (revokedToken, revokedIssued) = await TestTokens.IssueAsync(revokingService, "revoked");
        using (revokedIssued)
        {
            Assert.True(await revokingService.RevokeAsync(revokedIssued.TokenId));
            await AssertRejectedAsync(bundle, revokingService, revokedToken, BearerTokenFailureReason.Revoked);
        }
    }

    private static async Task AssertRejectedAsync(TlsCertificateBundle bundle, BearerTokenService service, string token, BearerTokenFailureReason expectedReason)
    {
        (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
        Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, ClientOptions(bundle, token));
        Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, ServerOptions(bundle, service));
        Exception? clientException = await CaptureSessionFailureAsync(() => clientTask);
        Exception? serverException = await CaptureSessionFailureAsync(() => serverTask);
        StreamCoreTlsException clientError = Assert.IsType<StreamCoreTlsException>(clientException);
        StreamCoreTlsException serverError = Assert.IsType<StreamCoreTlsException>(serverException);
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionRejected, clientError.Kind);
        Assert.Null(clientError.AdmissionFailureReason);
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionRejected, serverError.Kind);
        Assert.Equal(expectedReason, serverError.AdmissionFailureReason);
        Assert.DoesNotContain(token, clientError.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(token, serverError.Message, StringComparison.Ordinal);
        Assert.Equal(1, clientCarrier.DisposeCalls);
        Assert.Equal(1, serverCarrier.DisposeCalls);
    }

    [Fact]
    public async Task TLS13_admission_times_out_when_the_TLS_peer_never_answers_TS1Q()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
        using var serverStop = new CancellationTokenSource();
        Task<Exception?> rawServer = CaptureFailureAsync(async () =>
        {
            using Stream ssl = await PortableTls13.AcceptAsync(serverCarrier.Stream, new PortableTls13ServerOptions
            {
                ServerCertificate = bundle.Leaf,
                AlpnProtocol = StreamCoreTlsProtocol.AlpnText,
                HandshakeTimeout = TimeSpan.FromSeconds(20),
            }, serverStop.Token);
            await Task.Delay(Timeout.InfiniteTimeSpan, serverStop.Token);
        });
        var options = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost",
            TrustRoots = bundle.Roots(),
            BearerToken = CanonicalUnissuedToken,
            AdmissionTimeout = TimeSpan.FromMilliseconds(200),
        };
        Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, options);
        Exception? clientException = await CaptureSessionFailureAsync(() => clientTask);
        StreamCoreTlsException error = Assert.IsType<StreamCoreTlsException>(clientException);
        Assert.Equal(StreamCoreTlsFailureKind.Timeout, error.Kind);
        Assert.Contains("admission", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, clientCarrier.DisposeCalls);
        serverStop.Cancel();
        await rawServer;
        await serverCarrier.DisposeAsync();
    }

    [Fact]
    public async Task TLS13_server_admission_times_out_when_client_never_sends_TS1Q()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (BearerTokenService service, _) = TestTokens.CreateService();
        (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
        using var clientStop = new CancellationTokenSource();
        Task<Exception?> rawClient = CaptureFailureAsync(async () =>
        {
            using Stream ssl = await PortableTls13.ConnectAsync(clientCarrier.Stream, new PortableTls13ClientOptions
            {
                TargetHost = bundle.Hostname,
                TrustRoots = [bundle.Root],
                AlpnProtocol = StreamCoreTlsProtocol.AlpnText,
                HandshakeTimeout = TimeSpan.FromSeconds(20),
            }, clientStop.Token);
            await Task.Delay(Timeout.InfiniteTimeSpan, clientStop.Token);
        });
        var options = new StreamCoreTlsServerOptions
        {
            ServerCertificate = bundle.Leaf,
            Authenticator = service,
            AdmissionTimeout = TimeSpan.FromMilliseconds(200),
        };
        Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, options);
        Exception? serverException = await CaptureSessionFailureAsync(() => serverTask);
        StreamCoreTlsException error = Assert.IsType<StreamCoreTlsException>(serverException);
        Assert.Equal(StreamCoreTlsFailureKind.Timeout, error.Kind);
        Assert.Contains("admission", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, serverCarrier.DisposeCalls);
        clientStop.Cancel();
        await rawClient;
        await clientCarrier.DisposeAsync();
    }

    [Fact]
    public async Task TLS13_truncated_forged_and_malformed_admission_prefixes_fail_closed_inside_TLS()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (BearerTokenService service, _) = TestTokens.CreateService();
        byte[][] payloads =
        [
            [0x54, 0x53, 0x31],
            [0x42, 0x53, 0x31, 0x51, 0x01, 0x00, 0x00, 0x01, 0x41],
            [0x54, 0x53, 0x31, 0x51, 0x01, 0x00, 0x00, 0x00],
        ];
        StreamCoreTlsFailureKind[] expected =
        [
            StreamCoreTlsFailureKind.AdmissionTruncated,
            StreamCoreTlsFailureKind.AdmissionMalformed,
            StreamCoreTlsFailureKind.AdmissionMissingToken,
        ];

        for (int index = 0; index < payloads.Length; index++)
        {
            byte[] payload = payloads[index];
            (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
            Task<Exception?> rawClient = CaptureFailureAsync(async () =>
            {
                using Stream ssl = await PortableTls13.ConnectAsync(clientCarrier.Stream, new PortableTls13ClientOptions
                {
                    TargetHost = bundle.Hostname,
                    TrustRoots = [bundle.Root],
                    AlpnProtocol = StreamCoreTlsProtocol.AlpnText,
                    HandshakeTimeout = TimeSpan.FromSeconds(20),
                });
                await ssl.WriteAsync(payload);
                await ssl.FlushAsync();
                await ((PortableTls13Stream)ssl).ShutdownAsync();
            });
            Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, ServerOptions(bundle, service));
            Exception? serverException = await CaptureSessionFailureAsync(() => serverTask);
            await rawClient;
            StreamCoreTlsException error = Assert.IsType<StreamCoreTlsException>(serverException);
            Assert.Equal(expected[index], error.Kind);
            Assert.Equal(1, serverCarrier.DisposeCalls);
            await clientCarrier.DisposeAsync();
        }
    }

    [Fact]
    public async Task Portable_client_ClientHello_offers_only_standard_h3_alpn_without_ts1_tokens()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (BearerTokenService service, _) = TestTokens.CreateService();
        var (token, issued) = await TestTokens.IssueAsync(service, "alpn-client");
        using (issued)
        {
            InMemoryDuplexStreamPair pair = InMemoryDuplexStreamPair.Create();
            var recording = new RecordingClientStream(pair.Left);
            var clientCarrier = new InMemoryTlsCarrier(pair.Left, recording);
            var serverCarrier = new InMemoryTlsCarrier(pair.Right);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var clientOptions = new StreamCoreTlsClientOptions
            {
                TargetHost = "localhost",
                TrustRoots = bundle.Roots(),
                BearerToken = token,
                TlsBackend = StreamCoreTlsBackend.Portable,
            };
            Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientCarrier, clientOptions, timeout.Token);
            Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, ServerOptions(bundle, service), timeout.Token);
            StreamCoreTlsSession client = await clientTask.WaitAsync(timeout.Token);
            StreamCoreTlsSession server = await serverTask.WaitAsync(timeout.Token);
            try
            {
                string[] offered = ClientHelloAlpnReader.Read(recording.RecordedBytes);
                Assert.Equal(new[] { "h3" }, offered);
                Assert.DoesNotContain(offered, static protocol => protocol.StartsWith("ts1-", StringComparison.Ordinal));
                Assert.Equal("h3", client.NegotiatedApplicationProtocol.ToString());
                Assert.Equal("h3", server.NegotiatedApplicationProtocol.ToString());
            }
            finally
            {
                await client.DisposeAsync();
                await server.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task StreamCore_server_rejects_clients_offering_legacy_ts1_or_other_alpn()
    {
        using TlsCertificateBundle bundle = TlsCertificateBundle.Create();
        (BearerTokenService service, _) = TestTokens.CreateService();
        foreach (string offeredAlpn in new[] { "ts1-streamcore/1", "h2" })
        {
            (InMemoryTlsCarrier clientCarrier, InMemoryTlsCarrier serverCarrier) = TlsTestPair.Create();
            Task<Exception?> rawClient = CaptureFailureAsync(async () =>
            {
                using Stream ssl = await PortableTls13.ConnectAsync(clientCarrier.Stream, new PortableTls13ClientOptions
                {
                    TargetHost = bundle.Hostname,
                    TrustRoots = [bundle.Root],
                    AlpnProtocol = offeredAlpn,
                    HandshakeTimeout = TimeSpan.FromSeconds(20),
                });
            });
            Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverCarrier, ServerOptions(bundle, service));
            Exception? serverException = await CaptureSessionFailureAsync(() => serverTask);
            StreamCoreTlsException error = Assert.IsType<StreamCoreTlsException>(serverException);
            Assert.Equal(StreamCoreTlsFailureKind.AlpnMismatch, error.Kind);
            Assert.Contains("h3", error.Message, StringComparison.Ordinal);
            Assert.NotNull(await rawClient);
            Assert.Equal(1, serverCarrier.DisposeCalls);
            await clientCarrier.DisposeAsync();
        }
    }
}
