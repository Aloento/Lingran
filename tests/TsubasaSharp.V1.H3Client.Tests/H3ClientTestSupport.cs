using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.ClientHost.H3;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Nodes;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.H3Client.Tests;

internal static class H3ClientTestSupport
{
    public const string NodeId = "h3-edge-local";
    public const string PoolId = "primary";

    public static ClientHostPlan Plan(Uri baseEndpoint)
    {
        var node = new ClientHostNode(
            NodeId,
            "Synthetic HTTP/3 node",
            baseEndpoint,
            serverName: null,
            new SecretReference(SecretReferenceKind.Environment, new SecretValue("synthetic_h3_client_test")));
        var pool = new ClientHostPool(PoolId, [NodeId], ExitSelectorKind.Auto, null);
        return new ClientHostPlan(
            new IPEndPoint(IPAddress.Loopback, 1080), [node], [pool], PoolId, []);
    }

    public static async Task<ClientHostSecrets> ResolveSecretsAsync(ClientHostPlan plan, string token)
    {
        ClientHostSecretResult result = await ClientHostSecretLoader.ResolveAsync(plan, new ConstantSecretResolver(token));
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics));
        return result.GetSecretsOrThrow();
    }

    public static H3ClientHostOptions HostOptions(
        H3Loopback loopback,
        int? maxPacketSize = null,
        int initialPacketSize = H3ClientOptions.DefaultQuicInitialPacketSize,
        X509Certificate2? trustRoot = null,
        string? helperPath = null,
        int startupTimeoutMs = 10_000,
        int handshakeTimeoutMs = 5_000,
        int shutdownTimeoutMs = 2_000)
    {
        return new H3ClientHostOptions
        {
            HelperExecutablePath = helperPath ?? H3IntegrationEnvironment.Required(H3IntegrationEnvironment.HelperVariable),
            MaxPacketSize = maxPacketSize ?? loopback.MaxDatagramPayload,
            QuicInitialPacketSize = initialPacketSize,
            TrustRoots = [trustRoot ?? loopback.Certificate.TrustRoot],
            StartupTimeoutMs = startupTimeoutMs,
            ShutdownTimeoutMs = shutdownTimeoutMs,
            HandshakeTimeoutMs = handshakeTimeoutMs,
        };
    }

    public static Ts1SessionRuntime CreateRuntime(
        H3ClientNodeBinding binding,
        int? maxConnectRounds = 1,
        int connectTimeoutMs = 10_000)
    {
        return new Ts1SessionRuntime(
            binding.Exit.CarrierFactories,
            binding.Exit.AuthenticationGate,
            new Ts1SessionRuntimeOptions
            {
                PreferredCarrier = Ts1CarrierKind.QuicHttp3,
                SessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 },
                TickIntervalMs = 25,
                NoProgressTimeoutMs = 30_000,
                MaxConnectRounds = maxConnectRounds ?? 1,
                ConnectTimeoutMs = connectTimeoutMs,
                InitialBackoffMs = 100,
                MaxBackoffMs = 1_000,
                StableConnectionMs = 30_000,
            });
    }

    public static string NewSyntheticToken() =>
        Ts1TokenFormat.Encode(RandomNumberGenerator.GetBytes(32));

    public static bool IsProcessAlive(int processId)
    {
        try
        {
            using Process? process = Process.GetProcessById(processId);
            return !process.HasExited;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    public static async Task WaitUntilAsync(Func<bool> condition, TimeSpan? timeout = null)
    {
        using var cancellation = new CancellationTokenSource(timeout ?? TimeSpan.FromSeconds(15));
        while (!condition())
        {
            cancellation.Token.ThrowIfCancellationRequested();
            await Task.Delay(20, cancellation.Token);
        }
    }

    private sealed class ConstantSecretResolver(string token) : IClientSecretResolver
    {
        public ValueTask<Secret?> ResolveAsync(
            SecretReference reference,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<Secret?>(Secret.FromString(token));
        }
    }
}
