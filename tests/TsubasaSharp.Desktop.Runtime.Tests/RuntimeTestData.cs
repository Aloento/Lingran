using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using TsubasaSharp.Desktop.Runtime;
using TsubasaSharp.Nodes;

namespace TsubasaSharp.Desktop.Runtime.Tests;

/// <summary>Test-only configuration documents. Credential values are synthetic canaries, never real secrets.</summary>
internal static class RuntimeTestData
{
    internal const string SecretName = "TSUBASA_DESKTOP_RUNTIME_TEST_TOKEN";
    internal static readonly string SecretCanary = CreateSyntheticToken(1);
    internal const string SecondSecretName = "TSUBASA_DESKTOP_RUNTIME_TEST_TOKEN_B";
    internal static readonly string SecondCanary = CreateSyntheticToken(41);

    private static string CreateSyntheticToken(int offset)
    {
        byte[] bytes = new byte[32];
        for (int index = 0; index < bytes.Length; index++)
            bytes[index] = (byte)(offset + index);
        return Ts1TokenFormat.Encode(bytes);
    }

    internal static int ReserveLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }
        finally
        {
            listener.Stop();
        }
    }

    internal static bool IsLoopbackPortBindable(int port)
    {
        var listener = new TcpListener(IPAddress.Loopback, port);
        try
        {
            listener.Start();
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
        finally
        {
            listener.Stop();
        }
    }

    internal static JsonObject SingleNode(int? port = null, string environmentName = SecretName, string bind = "127.0.0.1")
    {
        return new JsonObject
        {
            ["version"] = 1,
            ["localProxy"] = new JsonObject { ["bind"] = bind, ["port"] = port ?? ReserveLoopbackPort() },
            ["nodes"] = new JsonArray(Node("edge-a", "Edge A", environmentName)),
            ["pools"] = new JsonArray(new JsonObject
            {
                ["id"] = "primary",
                ["members"] = new JsonArray("edge-a"),
                ["selector"] = "failover",
            }),
            ["policy"] = new JsonObject { ["defaultPool"] = "primary" },
        };
    }

    internal static JsonObject TwoNodes(int? port = null)
    {
        JsonObject document = SingleNode(port);
        document["nodes"] = new JsonArray(
            Node("edge-a", "Edge A", SecretName),
            Node("edge-b", "Edge B", SecondSecretName));
        document["pools"]![0]!["members"] = new JsonArray("edge-a", "edge-b");
        return document;
    }

    private static JsonObject Node(string id, string name, string environmentName) => new()
    {
        ["id"] = id,
        ["name"] = name,
        ["endpoint"] = "https://" + id + ".example.com:8443/ts1",
        ["serverName"] = id + ".example.com",
        ["credential"] = new JsonObject { ["kind"] = "environment", ["name"] = environmentName },
    };

    internal static DesktopRuntimeLoadOptions ExplicitSecrets() => new()
    {
        SecretEnvironment = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            [SecretName] = SecretCanary,
            [SecondSecretName] = SecondCanary,
        },
    };
}

/// <summary>Minimal deterministic time source for controller and ready-state assertions.</summary>
internal sealed class ReturnTimeProvider : TimeProvider
{
    private DateTimeOffset _now;

    internal ReturnTimeProvider(DateTimeOffset start) => _now = start;

    internal void Advance(TimeSpan delta) => _now += delta;

    public override DateTimeOffset GetUtcNow() => _now;
}
