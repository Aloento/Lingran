using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover.Certificates;
using TsubasaSharp.V1.Exit;
using TsubasaSharp.V1.HttpLane;
using TsubasaSharp.V1.HttpLane.Hosting;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.ServerHost.Tests;

/// <summary>
/// Configuration-driven, real-socket TLS 1.3 HTTP/2 authentication, TS1 flows, and TCP exit evidence.
/// These tests require TLS 1.3 and are skipped only on platforms that cannot negotiate it.
/// </summary>
public sealed class ServerHostHttpLaneTcpExitEndToEndTests
{
    private const string LanePath = "/api/stream";
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(25);

    [Tls13PlatformFact]
    public async Task Configured_http_lane_tls13_authenticated_ts1_flow_echoes_only_through_allowlisted_tcp_exit()
    {
        using var workspace = new TestDirectory();
        string storeDirectory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(storeDirectory);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(storeDirectory));
        using var issued = await tokens.IssueAsync("synthetic-lane-client", TimeSpan.FromMinutes(5));
        string secret = issued.RevealSecret();

        using var allowedListener = new TcpListener(IPAddress.Loopback, 0);
        allowedListener.Start();
        int allowedPort = ((IPEndPoint)allowedListener.LocalEndpoint).Port;
        using var deniedListener = new TcpListener(IPAddress.Loopback, 0);
        deniedListener.Start();
        int deniedPort = ((IPEndPoint)deniedListener.LocalEndpoint).Port;
        Assert.NotEqual(allowedPort, deniedPort);

        using var echoCancel = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        Task echoTask = EchoOneConnectionAsync(allowedListener, echoCancel.Token);

        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostConfigJson.Domain, "127.0.0.1"]);
        using var trustRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
        var source = new ScriptedCertificateSource(
            CertificateSourceKind.SelfSigned,
            CertificateLoadResult.Success(leaf.Certificate, new X509Certificate2Collection { authority.Certificate }));
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var document = WithHttpLane(HostConfigJson.SelfSigned(), storeDirectory, allowedPort);

        var created = await ServerHost.CreateAsync(HostConfigJson.Parse(document), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        });
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        Assert.NotNull(created.Host);
        Assert.True(created.Host!.HttpLaneEnabled);
        await using var host = created.Host;
        await host.StartAsync();

        HttpLaneClientOptions laneOptions = LaneOptions(host.BoundPort, secret, trustRoot);
        await using var runtime = CreateRuntime(laneOptions);
        await runtime.StartAsync().WaitAsync(TestTimeout);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.IsType<Ts1Session>(runtime.CurrentSession);

        Ts1Flow allowedFlow = await runtime.OpenReliableBytesAsync().WaitAsync(TestTimeout);
        await allowedFlow.WaitUntilEstablishedAsync().WaitAsync(TestTimeout);
        await WriteAllAsync(allowedFlow, TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, allowedPort)));
        Assert.Equal(TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), await ReadExactAsync(allowedFlow, 2));

        byte[] payload = "authenticated TLS 1.3 TS1 loopback echo"u8.ToArray();
        await WriteAllAsync(allowedFlow, payload);
        Assert.Equal(payload, await ReadExactAsync(allowedFlow, payload.Length));
        await allowedFlow.FinishAsync();
        await allowedFlow.WaitUntilClosedAsync().WaitAsync(TestTimeout);
        await echoTask.WaitAsync(TestTimeout);

        Assert.False(deniedListener.Pending(), "An unauthorized TCP exit target received a connection.");
        Ts1Flow deniedFlow = await runtime.OpenReliableBytesAsync().WaitAsync(TestTimeout);
        await deniedFlow.WaitUntilEstablishedAsync().WaitAsync(TestTimeout);
        await WriteAllAsync(deniedFlow, TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, deniedPort)));
        Assert.Equal(TcpExitProtocol.EncodeResponse(TcpExitStatus.Denied), await ReadExactAsync(deniedFlow, 2));
        await deniedFlow.FinishAsync();
        await deniedFlow.WaitUntilClosedAsync().WaitAsync(TestTimeout);
        await Task.Delay(100);
        Assert.False(deniedListener.Pending(), "The TCP exit connector opened a socket for an unauthorized destination.");

        await runtime.CloseAsync().WaitAsync(TestTimeout);
        await host.StopAsync();
    }

    [Tls13PlatformFact]
    public async Task Configured_http_lane_rejects_revoked_rotated_expired_and_unknown_tokens_without_tcp_exit_sockets()
    {
        using var workspace = new TestDirectory();
        string storeDirectory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(storeDirectory);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(storeDirectory));

        using var targetListener = new TcpListener(IPAddress.Loopback, 0);
        targetListener.Start();
        int targetPort = ((IPEndPoint)targetListener.LocalEndpoint).Port;

        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostConfigJson.Domain, "127.0.0.1"]);
        using var trustRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
        var source = new ScriptedCertificateSource(
            CertificateSourceKind.SelfSigned,
            CertificateLoadResult.Success(leaf.Certificate, new X509Certificate2Collection { authority.Certificate }));
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var document = WithHttpLane(HostConfigJson.SelfSigned(), storeDirectory, targetPort);

        var created = await ServerHost.CreateAsync(HostConfigJson.Parse(document), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        });
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var host = created.Host!;
        await host.StartAsync();

        using var revoked = await tokens.IssueAsync("synthetic-revoked-client", TimeSpan.FromMinutes(5));
        Assert.True(await tokens.RevokeAsync(revoked.TokenId));
        await AssertLaneRejectedAsync(host.BoundPort, revoked.RevealSecret(), trustRoot);
        Assert.False(targetListener.Pending());

        using var rotating = await tokens.IssueAsync("synthetic-rotated-client", TimeSpan.FromMinutes(5));
        BearerTokenRotationResult rotation = await tokens.RotateAsync(rotating.TokenId, TimeSpan.FromMinutes(5));
        Assert.True(rotation.Succeeded);
        using var successor = rotation.Issued!;
        await AssertLaneRejectedAsync(host.BoundPort, rotating.RevealSecret(), trustRoot);
        Assert.False(targetListener.Pending());
        await AssertLaneAcceptedAsync(host.BoundPort, successor.RevealSecret(), trustRoot);
        Assert.False(targetListener.Pending());

        using var expiring = await tokens.IssueAsync("synthetic-expired-client", TimeSpan.FromMilliseconds(150));
        string expiringSecret = expiring.RevealSecret();
        while (DateTimeOffset.UtcNow < expiring.ExpiresAt)
            await Task.Delay(20);
        Assert.False((await tokens.AuthenticateAsync(expiringSecret)).Succeeded);
        await AssertLaneRejectedAsync(host.BoundPort, expiringSecret, trustRoot);
        Assert.False(targetListener.Pending());

        await AssertLaneRejectedAsync(host.BoundPort, new string('A', 43), trustRoot);
        Assert.False(targetListener.Pending());
        await host.StopAsync();
    }

    private static JsonObject WithHttpLane(JsonObject document, string storeDirectory, int allowedPort)
    {
        document["httpLane"] = new JsonObject
        {
            ["path"] = LanePath,
            ["tokenStoreDirectory"] = storeDirectory,
            ["allow"] = new JsonArray
            {
                new JsonObject
                {
                    ["cidr"] = "127.0.0.1/32",
                    ["ports"] = new JsonArray { allowedPort },
                },
            },
        };
        return document;
    }

    private static HttpLaneClientOptions LaneOptions(int port, string secret, X509Certificate2 trustRoot)
        => new()
        {
            Endpoint = new Uri("https://127.0.0.1:" + port.ToString(System.Globalization.CultureInfo.InvariantCulture) + LanePath),
            BearerToken = secret,
            TrustRoots = [trustRoot],
        };

    private static Ts1SessionRuntime CreateRuntime(HttpLaneClientOptions laneOptions)
        => new(
            new ITs1CarrierFactory[] { new HttpLaneCarrierFactory(laneOptions) },
            new NoopAuthenticationGate(),
            new Ts1SessionRuntimeOptions
            {
                PreferredCarrier = Ts1CarrierKind.T1TlsHttp2,
                SessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 },
                TickIntervalMs = 25,
                NoProgressTimeoutMs = 30_000,
                MaxConnectRounds = 1,
                ConnectTimeoutMs = 5_000,
                InitialBackoffMs = 100,
                MaxBackoffMs = 1_000,
            });

    private sealed class NoopAuthenticationGate : ITs1AuthenticationGate
    {
        public ValueTask AuthorizeAsync(Ts1AuthenticationContext context, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.CompletedTask;
        }
    }

    private static async Task AssertLaneRejectedAsync(int port, string token, X509Certificate2 trustRoot)
    {
        HttpLaneClient? unexpected = null;
        try
        {
            unexpected = await HttpLaneClient.ConnectAsync(LaneOptions(port, token, trustRoot)).AsTask().WaitAsync(TestTimeout);
            throw new InvalidOperationException("The server admitted an HTTP lane for a refused credential.");
        }
        catch (HttpLaneRejectedException exception)
        {
            Assert.Equal(401, exception.StatusCode);
        }
        finally
        {
            if (unexpected is not null) await unexpected.DisposeAsync();
        }
    }

    private static async Task AssertLaneAcceptedAsync(int port, string token, X509Certificate2 trustRoot)
    {
        await using HttpLaneClient lane = await HttpLaneClient.ConnectAsync(LaneOptions(port, token, trustRoot))
            .AsTask().WaitAsync(TestTimeout);
        Assert.NotNull(lane);
    }

    private static async Task EchoOneConnectionAsync(TcpListener listener, CancellationToken cancellationToken)
    {
        try
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(cancellationToken);
            await using NetworkStream stream = client.GetStream();
            byte[] buffer = new byte[4096];
            while (true)
            {
                int read = await stream.ReadAsync(buffer, cancellationToken);
                if (read == 0) return;
                await stream.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private static async Task WriteAllAsync(Ts1Flow flow, byte[] data)
    {
        using var timeout = new CancellationTokenSource(TestTimeout);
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

    private static async Task<byte[]> ReadExactAsync(Ts1Flow flow, int count)
    {
        using var timeout = new CancellationTokenSource(TestTimeout);
        byte[] data = new byte[count];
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
