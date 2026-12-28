using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.ClientHost.H3;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.H3Client.Tests;

/// <summary>
/// Hermetic loopback tests. Each fact launches the built Go helper, the real Go edge, the .NET H3Bridge
/// and the test-only integration host against a synthetic certificate and synthetic bearer.
/// </summary>
public sealed class H3ClientLoopbackIntegrationTests
{
    [H3IntegrationFact]
    public async Task Composed_runtime_carries_reliable_flow_echo_reset_and_clean_close()
    {
        await using H3Loopback loop = await H3Loopback.StartAsync("ts1");
        ClientHostPlan plan = H3ClientTestSupport.Plan(loop.BaseEndpoint);
        using ClientHostSecrets secrets = await H3ClientTestSupport.ResolveSecretsAsync(plan, loop.Bearer);
        IReadOnlyList<H3ClientNodeBinding> bindings = H3ClientHostComposer.Bind(
            plan, secrets, H3ClientTestSupport.HostOptions(loop));
        H3ClientNodeBinding binding = Assert.Single(bindings);
        Assert.Equal(H3ClientTestSupport.NodeId, binding.NodeId);
        Assert.Equal(loop.Edge.Endpoint.AbsoluteUri, binding.Endpoint.AbsoluteUri);
        Assert.Equal(loop.Edge.Endpoint.IdnHost, binding.ServerName);
        Assert.Equal(1200, binding.MaxPacketSize);
        Assert.Equal(1280, binding.QuicInitialPacketSize);
        Assert.Equal(1240, binding.DatagramPayloadCapability);
        Assert.Same(binding.CarrierFactory, Assert.Single(binding.Exit.CarrierFactories));
        Assert.Same(binding.AuthenticationGate, binding.Exit.AuthenticationGate);
        Assert.DoesNotContain(loop.Bearer, binding.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(loop.Bearer, binding.CarrierFactory.ToString(), StringComparison.Ordinal);

        await using Ts1SessionRuntime runtime = H3ClientTestSupport.CreateRuntime(binding);
        await runtime.StartAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.CurrentCarrier);
        Assert.Equal(1, runtime.Status.Generation);
        Ts1Session session = Assert.IsType<Ts1Session>(runtime.CurrentSession);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, session.CarrierKind);
        Assert.Equal(1200, session.Mps);

        Ts1Flow flow = await runtime.OpenReliableBytesAsync().WaitAsync(TimeSpan.FromSeconds(10));
        await flow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(10));
        byte[] payload = Pattern(37_123, 19);
        Task write = WriteAllAsync(flow, payload);
        byte[] echo = await ReadAllAsync(flow, payload.Length);
        await write;
        Assert.Equal(payload, echo);

        await flow.FinishAsync();
        await flow.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.True(flow.ClosedNormally);
        Assert.False(session.IsClosed);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);

        Ts1Flow reset = await runtime.OpenReliableBytesAsync().WaitAsync(TimeSpan.FromSeconds(10));
        await reset.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(10));
        byte[] beforeReset = "synthetic bytes echoed before a clean reset"u8.ToArray();
        await WriteAllAsync(reset, beforeReset);
        Assert.Equal(beforeReset, await ReadAllAsync(reset, beforeReset.Length));
        await reset.ResetAsync(Ts1ErrorCode.Cancelled);
        await reset.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.False(reset.ClosedNormally);
        Assert.False(session.IsClosed);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);

        await runtime.CloseAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(Ts1RuntimeState.Closed, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.True(session.IsClosed);
    }

    [H3IntegrationFact]
    public async Task Raw_carrier_enforces_exact_datagram_boundary_without_truncation_or_silent_drop()
    {
        await using H3Loopback loop = await H3Loopback.StartAsync("raw", maxDatagramPayload: 1241);
        H3ClientCarrierFactory factory = loop.Factory(maxPacketSize: 1240, initialPacketSize: 1280);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        H3ClientCarrierConnection connection = Assert.IsType<H3ClientCarrierConnection>(
            await factory.ConnectAsync(new Ts1CarrierConnectContext(1, 1), cts.Token));
        int helperProcessId = connection.HelperProcessId;
        Assert.True(H3ClientTestSupport.IsProcessAlive(helperProcessId));
        try
        {
            var observer = new H3RecordingCarrierObserver();
            connection.Attach(observer);
            Assert.Equal(Ts1CarrierKind.QuicHttp3, connection.Kind);
            Assert.Equal(1240, connection.Mps);
            Assert.Equal(1240, connection.GetTxAllowanceBytes());

            byte[] boundary = Pattern(1240, 7);
            Assert.Equal(Ts1CarrierSendResult.Accepted, await connection.SendPacketAsync(boundary, cts.Token));
            // Allowance may already be restored when the helper pump has accepted the frame.
            await connection.WaitForTxAllowanceAsync(cts.Token);
            Assert.Equal(1240, connection.GetTxAllowanceBytes());
            Assert.Equal(boundary, await observer.ReadPacketAsync(cts.Token));

            Assert.Throws<ArgumentOutOfRangeException>(() =>
                connection.SendPacketAsync(new byte[1241], cts.Token).AsTask().GetAwaiter().GetResult());
            Assert.Equal(1240, connection.GetTxAllowanceBytes());

            byte[] small = Pattern(64, 11);
            Assert.Equal(Ts1CarrierSendResult.Accepted, await connection.SendPacketAsync(small, cts.Token));
            await connection.WaitForTxAllowanceAsync(cts.Token);
            Assert.Equal(1240, connection.GetTxAllowanceBytes());
            Assert.Equal(small, await observer.ReadPacketAsync(cts.Token));

            Assert.True(await loop.Host.InjectAsync(1241, cts.Token));
            Ts1CarrierClosure closure = await observer.Closed.WaitAsync(TimeSpan.FromSeconds(15), cts.Token);
            Assert.Equal(Ts1CarrierCloseReason.ProtocolError, closure.Reason);
            Assert.Contains("1241", closure.Detail ?? string.Empty, StringComparison.Ordinal);
            Assert.Equal(0, connection.GetTxAllowanceBytes());
            await Assert.ThrowsAnyAsync<ChannelClosedException>(async () =>
            {
                _ = await observer.ReadPacketAsync(cts.Token);
            });
        }
        finally
        {
            await connection.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(15));
        }

        await H3ClientTestSupport.WaitUntilAsync(
            () => !H3ClientTestSupport.IsProcessAlive(helperProcessId), TimeSpan.FromSeconds(10));
    }

    [H3IntegrationFact]
    public async Task Wrong_expired_and_revoked_bearers_fail_admission_as_fatal_authentication_failures()
    {
        await using H3Loopback loop = await H3Loopback.StartAsync("ts1");
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));

        H3ClientConfigurationException missing =
            Assert.Throws<H3ClientConfigurationException>(() => loop.Factory(bearer: string.Empty));
        Assert.Equal("bearer_invalid", missing.Code);

        string wrong = H3ClientTestSupport.NewSyntheticToken();
        Ts1CarrierConnectException wrongError = await ExpectConnectFailureAsync(loop.Factory(bearer: wrong), cts.Token);
        Assert.Equal(Ts1CarrierConnectFailure.AuthenticationFailed, wrongError.Failure);
        Assert.True(wrongError.IsFatal);
        Assert.DoesNotContain(wrong, wrongError.Message, StringComparison.Ordinal);

        string expired = await loop.Host.IssueAsync(200, cts.Token);
        await Task.Delay(TimeSpan.FromMilliseconds(400), cts.Token);
        Ts1CarrierConnectException expiredError =
            await ExpectConnectFailureAsync(loop.Factory(bearer: expired), cts.Token);
        Assert.Equal(Ts1CarrierConnectFailure.AuthenticationFailed, expiredError.Failure);
        Assert.True(expiredError.IsFatal);

        string revoked = await loop.Host.IssueAsync(60_000, cts.Token);
        H3ClientCarrierFactory revokedFactory = loop.Factory(bearer: revoked);
        await using (H3ClientCarrierConnection live = Assert.IsType<H3ClientCarrierConnection>(
            await revokedFactory.ConnectAsync(new Ts1CarrierConnectContext(1, 1), cts.Token)))
        {
            Assert.Equal(Ts1CarrierKind.QuicHttp3, live.Kind);
        }

        Assert.True(await loop.Host.RevokeAsync(cts.Token));
        Ts1CarrierConnectException revokedError = await ExpectConnectFailureAsync(revokedFactory, cts.Token);
        Assert.Equal(Ts1CarrierConnectFailure.AuthenticationFailed, revokedError.Failure);
        Assert.True(revokedError.IsFatal);
    }

    [H3IntegrationFact]
    public async Task Revoking_bearer_closes_established_lane_and_runtime_faults_without_reconnect()
    {
        await using H3Loopback loop = await H3Loopback.StartAsync("ts1", revalidateIntervalMs: 200);
        ClientHostPlan plan = H3ClientTestSupport.Plan(loop.BaseEndpoint);
        using ClientHostSecrets secrets = await H3ClientTestSupport.ResolveSecretsAsync(plan, loop.Bearer);
        H3ClientNodeBinding binding = Assert.Single(H3ClientHostComposer.Bind(
            plan, secrets, H3ClientTestSupport.HostOptions(loop)));
        await using Ts1SessionRuntime runtime = H3ClientTestSupport.CreateRuntime(binding, maxConnectRounds: 3);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await runtime.StartAsync().WaitAsync(TimeSpan.FromSeconds(15), cts.Token);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Ts1Flow flow = await runtime.OpenReliableBytesAsync().WaitAsync(TimeSpan.FromSeconds(10), cts.Token);
        await flow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(10), cts.Token);
        byte[] before = "synthetic traffic before revocation"u8.ToArray();
        await WriteAllAsync(flow, before);
        Assert.Equal(before, await ReadAllAsync(flow, before.Length));

        Assert.True(await loop.Host.RevokeAsync(cts.Token));
        await H3ClientTestSupport.WaitUntilAsync(
            () => runtime.Status.State == Ts1RuntimeState.Faulted, TimeSpan.FromSeconds(20));
        Assert.Null(runtime.CurrentSession);
        // Fatal refusal goes directly to Faulted; retry-only fields remain unset.
        Assert.Null(runtime.Status.LastFailedCarrier);
        Assert.Equal(0, runtime.Status.FailedConnectRounds);
        Assert.NotNull(runtime.Status.LastError);
        Assert.Contains("authentication", runtime.Status.LastError, StringComparison.OrdinalIgnoreCase);

        await Task.Delay(300, cts.Token);
        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        await runtime.CloseAsync().WaitAsync(TimeSpan.FromSeconds(10), cts.Token);
        Assert.Equal(Ts1RuntimeState.Closed, runtime.Status.State);
    }

    [H3IntegrationFact]
    public async Task Untrusted_root_and_wrong_hostname_fail_as_fatal_security_errors_without_retry_or_fallback()
    {
        await using H3Loopback loop = await H3Loopback.StartAsync("ts1");
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        using H3TestCertificate wrongRoot = H3TestCertificate.Create();
        {
            ClientHostPlan plan = H3ClientTestSupport.Plan(loop.BaseEndpoint);
            using ClientHostSecrets secrets = await H3ClientTestSupport.ResolveSecretsAsync(plan, loop.Bearer);
            H3ClientNodeBinding binding = Assert.Single(H3ClientHostComposer.Bind(
                plan, secrets, H3ClientTestSupport.HostOptions(loop, trustRoot: wrongRoot.TrustRoot)));
            await using Ts1SessionRuntime runtime = H3ClientTestSupport.CreateRuntime(binding, maxConnectRounds: 3);
            await runtime.StartAsync().WaitAsync(TimeSpan.FromSeconds(20), cts.Token);
            Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
            Assert.Null(runtime.CurrentSession);
            Assert.Null(runtime.Status.LastFailedCarrier);
            Assert.Equal(0, runtime.Status.FailedConnectRounds);
            Assert.NotNull(runtime.Status.LastError);
            Assert.Contains("security", runtime.Status.LastError, StringComparison.OrdinalIgnoreCase);

            await Task.Delay(300, cts.Token);
            Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
            Assert.Null(runtime.CurrentSession);
        }

        H3ClientCarrierFactory hostnameFactory = loop.Factory(serverName: "wrong.example.test");
        Ts1CarrierConnectException hostnameError = await ExpectConnectFailureAsync(hostnameFactory, cts.Token);
        Assert.Equal(Ts1CarrierConnectFailure.SecurityPolicy, hostnameError.Failure);
        Assert.True(hostnameError.IsFatal);
    }

    [H3IntegrationFact]
    public async Task Helper_processes_exit_and_edge_lane_slot_and_udp_port_are_released()
    {
        await using H3Loopback loop = await H3Loopback.StartAsync("ts1", maxLanes: 1);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        H3ClientCarrierFactory factory = loop.Factory();

        int firstProcessId;
        await using (H3ClientCarrierConnection first = Assert.IsType<H3ClientCarrierConnection>(
            await factory.ConnectAsync(new Ts1CarrierConnectContext(1, 1), cts.Token)))
        {
            firstProcessId = first.HelperProcessId;
            Assert.True(H3ClientTestSupport.IsProcessAlive(firstProcessId));
        }

        await H3ClientTestSupport.WaitUntilAsync(
            () => !H3ClientTestSupport.IsProcessAlive(firstProcessId), TimeSpan.FromSeconds(10));

        H3ClientCarrierConnection second = await ConnectEventuallyAsync(factory, cts.Token);
        int secondProcessId = second.HelperProcessId;
        Assert.NotEqual(firstProcessId, secondProcessId);
        await second.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(15), cts.Token);
        await H3ClientTestSupport.WaitUntilAsync(
            () => !H3ClientTestSupport.IsProcessAlive(secondProcessId), TimeSpan.FromSeconds(10));

        await loop.RestartEdgeOnSamePortAsync(maxLanes: 1, cts.Token);
        H3ClientCarrierConnection third = await ConnectEventuallyAsync(factory, cts.Token);
        int thirdProcessId = third.HelperProcessId;
        try
        {
            Assert.NotEqual(secondProcessId, thirdProcessId);
        }
        finally
        {
            await third.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(15), cts.Token);
        }

        await H3ClientTestSupport.WaitUntilAsync(
            () => !H3ClientTestSupport.IsProcessAlive(thirdProcessId), TimeSpan.FromSeconds(10));
    }

    [H3IntegrationFact]
    public async Task Startup_timeout_and_premature_helper_exit_fail_promptly_without_retry_or_fallback()
    {
        await using H3Loopback loop = await H3Loopback.StartAsync("ts1");
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));

        // A bound UDP socket that never answers is a deterministic handshake black hole on loopback.
        using var blackhole = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int blackholePort = ((IPEndPoint)blackhole.Client.LocalEndPoint!).Port;
        var stalledOptions = new H3ClientOptions
        {
            Endpoint = new Uri("https://127.0.0.1:" + blackholePort.ToString(System.Globalization.CultureInfo.InvariantCulture) + "/api/stream"),
            BearerToken = loop.Bearer,
            TrustRoots = [loop.Certificate.TrustRoot],
            MaxPacketSize = 1200,
            QuicInitialPacketSize = 1280,
            HelperExecutablePath = H3IntegrationEnvironment.Required(H3IntegrationEnvironment.HelperVariable),
            StartupTimeoutMs = 500,
            HandshakeTimeoutMs = 5_000,
        };
        var stalledFactory = new H3ClientCarrierFactory(stalledOptions);
        var watch = Stopwatch.StartNew();
        Ts1CarrierConnectException timeout = await ExpectConnectFailureAsync(stalledFactory, cts.Token);
        watch.Stop();
        Assert.Equal(Ts1CarrierConnectFailure.Unavailable, timeout.Failure);
        Assert.False(timeout.IsFatal);
        Assert.Contains("startup", timeout.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("timeout", timeout.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(8), "The startup timeout did not fail promptly.");

        H3ClientCarrierFactory earlyExitFactory = loop.Factory(
            helperPath: H3IntegrationEnvironment.Required(H3IntegrationEnvironment.DotnetVariable));
        Ts1CarrierConnectException earlyExit = await ExpectConnectFailureAsync(earlyExitFactory, cts.Token);
        Assert.Equal(Ts1CarrierConnectFailure.Unavailable, earlyExit.Failure);
        Assert.False(earlyExit.IsFatal);
        Assert.Contains("startup", earlyExit.Message, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<Ts1CarrierConnectException> ExpectConnectFailureAsync(
        H3ClientCarrierFactory factory,
        CancellationToken cancellationToken)
    {
        return await Assert.ThrowsAsync<Ts1CarrierConnectException>(async () =>
        {
            _ = await factory.ConnectAsync(new Ts1CarrierConnectContext(1, 1), cancellationToken);
        });
    }

    private static async Task<H3ClientCarrierConnection> ConnectEventuallyAsync(
        H3ClientCarrierFactory factory,
        CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        while (true)
        {
            try
            {
                return Assert.IsType<H3ClientCarrierConnection>(
                    await factory.ConnectAsync(new Ts1CarrierConnectContext(1, 1), timeout.Token));
            }
            catch (Ts1CarrierConnectException) when (!timeout.IsCancellationRequested)
            {
                // The edge releases a lane slot asynchronously after the prior helper connection leaves.
                await Task.Delay(100, timeout.Token);
            }
        }
    }

    private static byte[] Pattern(int length, int salt)
    {
        var bytes = new byte[length];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = (byte)((i * 31) + salt);
        return bytes;
    }

    private static async Task WriteAllAsync(Ts1Flow flow, byte[] data)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        int written = 0;
        while (written < data.Length)
        {
            int count = await flow.WriteAsync(data.AsMemory(written), timeout.Token);
            if (count == 0)
            {
                await Task.Delay(5, timeout.Token);
                continue;
            }

            Assert.InRange(count, 1, data.Length - written);
            written += count;
        }
    }

    private static async Task<byte[]> ReadAllAsync(Ts1Flow flow, int count)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var data = new byte[count];
        int read = 0;
        while (read < count)
        {
            int n = await flow.ReadAsync(data.AsMemory(read), timeout.Token);
            if (n == 0)
            {
                await Task.Delay(5, timeout.Token);
                continue;
            }

            Assert.InRange(n, 1, count - read);
            read += n;
        }

        return data;
    }
}
