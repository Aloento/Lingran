using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.ServerHost;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.ServerHost.H3Probe;

/// <summary>Synthetic loopback probe driving the real ServerHost and its real h3-edge child.</summary>
internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        string mode = args.Length == 0 ? "normal" : args[0];
        string edge = Environment.GetEnvironmentVariable("H3_SERVERHOST_PROBE_EDGE") ?? "";
        try
        {
            if (mode == "udp-collision")
            {
                int tcpPort = ParsePort("H3_PROBE_TCP_PORT");
                int udpPort = ParsePort("H3_PROBE_UDP_PORT");
                return await RunCollisionAsync(tcpPort, udpPort, edge).ConfigureAwait(false);
            }
            if (mode == "config")
            {
                if (args.Length != 2) throw new ArgumentException("config probe requires one file path");
                return await RunConfigAsync(args[1]).ConfigureAwait(false);
            }
            if (mode != "normal") throw new ArgumentException("unknown probe mode");
            return await RunNormalAsync(edge).ConfigureAwait(false);
        }
        catch (ServerHostStartException exception)
        {
            Console.Error.WriteLine("probe start failed: " + exception.Diagnostic.Code + ": " + exception.Diagnostic.Message);
            return 1;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("probe failed: " + exception.GetType().Name + ": " + exception.Message);
            return 1;
        }
    }

    private static int ParsePort(string name)
    {
        if (!int.TryParse(Environment.GetEnvironmentVariable(name), out int value) || value is < 1 or > 65535)
            throw new ArgumentException("missing or invalid probe port");
        return value;
    }

    private static ServerConfig ParseConfig(int tcpPort)
    {
        var document = new JsonObject
        {
            ["version"] = 1,
            ["domains"] = new JsonArray("cover.example"),
            ["listeners"] = new JsonArray { new JsonObject { ["id"] = "primary", ["bind"] = "127.0.0.1", ["port"] = tcpPort } },
            ["certificate"] = new JsonObject { ["kind"] = "selfSigned", ["acknowledgeRisk"] = true },
            ["cover"] = new JsonObject { ["mode"] = "welcome", ["welcome"] = new JsonObject { ["brandName"] = "H3 Sidecar Probe" } },
        };
        var parsed = ConfigCodec.ParseServer(document.ToJsonString());
        if (!parsed.IsValid) throw new InvalidOperationException("synthetic probe configuration is invalid");
        return parsed.GetDocumentOrThrow();
    }

    private static async Task<int> RunNormalAsync(string edge)
    {
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        IssuedBearerToken? issued = null;
        ServerHost? host = null;
        try
        {
            issued = await tokens.IssueAsync("synthetic-h3-wire-server-probe").ConfigureAwait(false);
            var handler = new ProbeHandler();
            var options = new ServerHostOptions
            {
                UseEphemeralPortsForTesting = true,
                H3 = new ServerHostH3Options
                {
                    EdgeExecutablePath = edge,
                    ListenerId = "primary",
                    Handler = handler.HandleAsync,
                    BearerTokenStore = store,
                    RevalidateInterval = TimeSpan.FromMilliseconds(100),
                },
            };
            ServerHostCreateResult created = await ServerHost.CreateAsync(ParseConfig(443), options).ConfigureAwait(false);
            if (!created.Succeeded || created.Host is null) throw new InvalidOperationException("probe host planning failed");
            host = created.Host;
            await host.StartAsync().ConfigureAwait(false);
            if (!host.H3Enabled || host.BoundPort is <= 0 || host.BoundH3Port is not > 0)
                throw new InvalidOperationException("probe host did not report its listeners");
            // Private pipe only: all values are ephemeral loopback synthetic fixtures.
            WriteLine(new Dictionary<string, object?>
            {
                ["port"] = host.BoundPort,
                ["h3Port"] = host.BoundH3Port,
                ["sha256"] = host.CertificateStatus.Sha256Fingerprint ?? throw new InvalidOperationException("probe certificate fingerprint is unavailable"),
                ["bearer"] = issued.RevealSecret(),
                ["subject"] = issued.DeviceId.ToString("D"),
                ["tokenId"] = issued.TokenId.ToString("D"),
            });
            while (true)
            {
                string? line = await Console.In.ReadLineAsync().ConfigureAwait(false);
                if (line is null || string.Equals(line, "stop", StringComparison.Ordinal)) break;
                if (string.Equals(line, "revoke", StringComparison.Ordinal))
                {
                    bool revoked = await tokens.RevokeAsync(issued.TokenId).ConfigureAwait(false);
                    WriteLine(new Dictionary<string, object?> { ["command"] = "revoke", ["ok"] = revoked });
                }
                else if (string.Equals(line, "rotate", StringComparison.Ordinal))
                {
                    BearerTokenRotationResult rotation = await tokens.RotateAsync(issued.TokenId).ConfigureAwait(false);
                    if (rotation.Succeeded && rotation.Issued is { } successor)
                    {
                        IssuedBearerToken previous = issued;
                        issued = successor;
                        previous.Dispose();
                        WriteLine(new Dictionary<string, object?>
                        {
                            ["command"] = "rotate", ["ok"] = true,
                            ["bearer"] = successor.RevealSecret(),
                            ["subject"] = successor.DeviceId.ToString("D"),
                            ["tokenId"] = successor.TokenId.ToString("D"),
                        });
                    }
                    else WriteLine(new Dictionary<string, object?> { ["command"] = "rotate", ["ok"] = false });
                }
                else if (line.StartsWith("issue ", StringComparison.Ordinal))
                {
                    if (int.TryParse(line.AsSpan("issue ".Length), out int lifetimeMs) && lifetimeMs is >= 200 and <= 600000)
                    {
                        IssuedBearerToken fresh = await tokens.IssueAsync("synthetic-h3-wire-server-dynamic", TimeSpan.FromMilliseconds(lifetimeMs)).ConfigureAwait(false);
                        IssuedBearerToken previous = issued;
                        issued = fresh;
                        previous.Dispose();
                        WriteLine(new Dictionary<string, object?>
                        {
                            ["command"] = "issue", ["ok"] = true,
                            ["bearer"] = fresh.RevealSecret(),
                            ["subject"] = fresh.DeviceId.ToString("D"),
                            ["tokenId"] = fresh.TokenId.ToString("D"),
                            ["lifetimeMs"] = lifetimeMs,
                        });
                    }
                    else WriteLine(new Dictionary<string, object?> { ["command"] = "issue", ["ok"] = false });
                }
                else if (string.Equals(line, "stats", StringComparison.Ordinal))
                {
                    WriteLine(new Dictionary<string, object?>
                    {
                        ["command"] = "stats", ["ok"] = true,
                        ["started"] = handler.Started, ["active"] = handler.Active, ["closed"] = handler.Closed,
                        ["port"] = host.BoundPort, ["h3Port"] = host.BoundH3Port,
                    });
                }
                else WriteLine(new Dictionary<string, object?> { ["command"] = "unknown", ["ok"] = false });
            }
            return 0;
        }
        finally
        {
            if (host is not null) await host.DisposeAsync().ConfigureAwait(false);
            issued?.Dispose();
        }
    }

    private static async Task<int> RunConfigAsync(string configPath)
    {
        string json = await File.ReadAllTextAsync(configPath).ConfigureAwait(false);
        ServerConfig config = ConfigCodec.ParseServer(json).GetDocumentOrThrow();
        if (config.H3 is null) throw new InvalidOperationException("probe configuration has no h3 section");
        var store = new JsonFileBearerTokenStore(config.H3.TokenStoreDirectory);
        var tokens = new BearerTokenService(store);
        IssuedBearerToken? issued = null;
        ServerHost? host = null;
        try
        {
            issued = await tokens.IssueAsync("synthetic-h3-config-probe").ConfigureAwait(false);
            ServerHostCreateResult created = await ServerHost.CreateAsync(config, new ServerHostOptions
            {
                UseEphemeralPortsForTesting = true,
            }).ConfigureAwait(false);
            if (!created.Succeeded || created.Host is null)
            {
                throw new InvalidOperationException("probe config host planning failed: " + string.Join(";", created.Diagnostics.Select(d => d.ToString())));
            }
            host = created.Host;
            await host.StartAsync().ConfigureAwait(false);
            if (!host.H3Enabled || host.BoundPort is <= 0 || host.BoundH3Port is not > 0)
                throw new InvalidOperationException("probe config host did not report its listeners");
            // Private pipe only: all values are ephemeral loopback synthetic fixtures.
            WriteLine(new Dictionary<string, object?>
            {
                ["port"] = host.BoundPort,
                ["h3Port"] = host.BoundH3Port,
                ["sha256"] = host.CertificateStatus.Sha256Fingerprint ?? throw new InvalidOperationException("probe certificate fingerprint is unavailable"),
                ["bearer"] = issued.RevealSecret(),
                ["subject"] = issued.DeviceId.ToString("D"),
                ["tokenId"] = issued.TokenId.ToString("D"),
            });
            while (true)
            {
                string? line = await Console.In.ReadLineAsync().ConfigureAwait(false);
                if (line is null || string.Equals(line, "stop", StringComparison.Ordinal)) break;
                if (string.Equals(line, "revoke", StringComparison.Ordinal))
                {
                    bool revoked = await tokens.RevokeAsync(issued.TokenId).ConfigureAwait(false);
                    WriteLine(new Dictionary<string, object?> { ["command"] = "revoke", ["ok"] = revoked });
                }
                else if (string.Equals(line, "stats", StringComparison.Ordinal))
                {
                    WriteLine(new Dictionary<string, object?>
                    {
                        ["command"] = "stats", ["ok"] = true, ["started"] = 0, ["active"] = 0, ["closed"] = 0,
                        ["port"] = host.BoundPort, ["h3Port"] = host.BoundH3Port,
                    });
                }
                else WriteLine(new Dictionary<string, object?> { ["command"] = "unknown", ["ok"] = false });
            }
            return 0;
        }
        finally
        {
            if (host is not null) await host.DisposeAsync().ConfigureAwait(false);
            issued?.Dispose();
        }
    }

    private static async Task<int> RunCollisionAsync(int tcpPort, int udpPort, string edge)
    {
        var store = new InMemoryBearerTokenStore();
        ServerHost? host = null;
        try
        {
            var options = new ServerHostOptions
            {
                H3 = new ServerHostH3Options
                {
                    EdgeExecutablePath = edge,
                    ListenerId = "primary",
                    Port = udpPort,
                    Handler = static (_, _, _) => ValueTask.CompletedTask,
                    BearerTokenStore = store,
                    RevalidateInterval = TimeSpan.FromMilliseconds(100),
                },
            };
            ServerHostCreateResult created = await ServerHost.CreateAsync(ParseConfig(tcpPort), options).ConfigureAwait(false);
            if (!created.Succeeded || created.Host is null) throw new InvalidOperationException("collision host planning failed");
            host = created.Host;
            try
            {
                await host.StartAsync().ConfigureAwait(false);
                WriteLine(new Dictionary<string, object?> { ["failed"] = false, ["tcpPort"] = tcpPort, ["udpPort"] = udpPort });
                return 1;
            }
            catch (ServerHostStartException exception) when (exception.Diagnostic.Code == HostErrorCodes.H3StartupFailed)
            {
                bool tcpReleased = CanBindTcp(tcpPort);
                WriteLine(new Dictionary<string, object?> { ["failed"] = true, ["errorCode"] = exception.Diagnostic.Code, ["tcpReleased"] = tcpReleased });
                return tcpReleased ? 0 : 1;
            }
        }
        finally
        {
            if (host is not null) await host.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static bool CanBindTcp(int port)
    {
        try
        {
            var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch (SocketException) { return false; }
    }

    private static void WriteLine(Dictionary<string, object?> value)
    {
        Console.Out.WriteLine(JsonSerializer.Serialize(value));
        Console.Out.Flush();
    }

    private sealed class ProbeHandler
    {
        private int _started;
        private int _active;
        private int _closed;
        public int Started => Volatile.Read(ref _started);
        public int Active => Volatile.Read(ref _active);
        public int Closed => Volatile.Read(ref _closed);

        public async ValueTask HandleAsync(Ts1Session session, ServerHostH3LaneContext lane, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _started);
            Interlocked.Increment(ref _active);
            try
            {
                while (!cancellationToken.IsCancellationRequested && !session.IsClosed)
                {
                    try { await Task.Delay(25, cancellationToken).ConfigureAwait(false); }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { break; }
                }
            }
            finally
            {
                Interlocked.Decrement(ref _active);
                Interlocked.Increment(ref _closed);
            }
        }
    }
}
