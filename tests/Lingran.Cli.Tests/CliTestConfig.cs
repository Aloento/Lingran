using System.Text.Json.Nodes;

namespace Lingran.Cli.Tests;

internal static class CliTestConfig
{
    internal const string EnvironmentNameA = "LINGRAN_V1_CLI_TEST_TOKEN_A";
    internal const string EnvironmentNameB = "LINGRAN_V1_CLI_TEST_TOKEN_B";
    internal const int LocalPort = 18080;

    internal static JsonObject SingleNode(string selector = "failover", int port = LocalPort)
    {
        var pool = new JsonObject
        {
            ["id"] = "primary",
            ["members"] = new JsonArray("edge-a"),
            ["selector"] = selector,
        };
        if (selector == "manual")
            pool["manualNodeId"] = "edge-a";

        return new JsonObject
        {
            ["version"] = 1,
            ["localProxy"] = new JsonObject { ["bind"] = "127.0.0.1", ["port"] = port },
            ["nodes"] = new JsonArray(Node(
                "edge-a", "Edge A", "https://edge-a.example.com:8443/lingran", "edge-a.example.com",
                "environment", EnvironmentNameA)),
            ["pools"] = new JsonArray(pool),
            ["policy"] = new JsonObject { ["defaultPool"] = "primary" },
        };
    }

    internal static JsonObject TwoNodes()
    {
        return new JsonObject
        {
            ["version"] = 1,
            ["localProxy"] = new JsonObject { ["bind"] = "127.0.0.1", ["port"] = LocalPort },
            ["nodes"] = new JsonArray(
                Node("edge-a", "Edge A", "https://edge-a.example.com:8443/lingran", "edge-a.example.com",
                    "environment", EnvironmentNameA),
                Node("edge-b", "Edge B", "https://edge-b.example.com:8443/lingran", "edge-b.example.com",
                    "environment", EnvironmentNameB)),
            ["pools"] = new JsonArray(
                new JsonObject
                {
                    ["id"] = "primary",
                    ["members"] = new JsonArray("edge-a", "edge-b"),
                    ["selector"] = "failover",
                },
                new JsonObject
                {
                    ["id"] = "secondary",
                    ["members"] = new JsonArray("edge-b"),
                    ["selector"] = "failover",
                }),
            ["policy"] = new JsonObject { ["defaultPool"] = "primary" },
        };
    }

    internal static JsonObject WithUnwiredFeatures(JsonObject document)
    {
        document["tun"] = JsonNode.Parse("""
            { "mode": "split", "includeIpv6": true, "routes": ["10.0.0.0/8", "fd00::/8"] }
            """);
        document["systemProxy"] = JsonNode.Parse("""
            { "enabled": true }
            """);
        document["lanShare"] = JsonNode.Parse("""
            {
              "enabled": true,
              "bind": "0.0.0.0",
              "port": 17890,
              "authentication": "required",
              "acknowledgeUnauthenticatedRisk": false,
              "allowedSources": ["192.168.0.0/16", "fd00::/8"],
              "maxConnections": 128,
              "maxBytesPerSecond": 5000000
            }
            """);
        return document;
    }

    /// <summary>Attaches an explicit custom DNS pool with a loopback UDP upstream.</summary>
    internal static JsonObject WithLoopbackUdpDns(JsonObject document, int port, bool fakeIp = false)
    {
        document["dns"] = new JsonObject
        {
            ["mode"] = "custom",
            ["pools"] = new JsonArray(new JsonObject
            {
                ["id"] = "loopback-dns",
                ["upstreams"] = new JsonArray(new JsonObject
                {
                    ["type"] = "udp",
                    ["address"] = "127.0.0.1",
                    ["port"] = port,
                }),
            }),
            ["defaultPool"] = "loopback-dns",
        };
        if (fakeIp)
        {
            document["dns"]!["fakeIp"] = new JsonObject
            {
                ["enabled"] = true,
                ["prefixes"] = new JsonArray("198.18.0.0/15"),
            };
        }
        return document;
    }

    /// <summary>Attaches one explicit custom DNS pool whose upstreams use the supplied JSON.</summary>
    internal static JsonObject WithCustomDnsUpstreams(JsonObject document, string upstreamsJson)
    {
        document["dns"] = new JsonObject
        {
            ["mode"] = "custom",
            ["pools"] = new JsonArray(new JsonObject
            {
                ["id"] = "explicit-dns",
                ["upstreams"] = JsonNode.Parse(upstreamsJson),
            }),
            ["defaultPool"] = "explicit-dns",
        };
        return document;
    }

    private static JsonObject Node(
        string id, string name, string endpoint, string serverName, string credentialKind, string credentialName)
    {
        return new JsonObject
        {
            ["id"] = id,
            ["name"] = name,
            ["endpoint"] = endpoint,
            ["serverName"] = serverName,
            ["credential"] = new JsonObject { ["kind"] = credentialKind, ["name"] = credentialName },
        };
    }
}
