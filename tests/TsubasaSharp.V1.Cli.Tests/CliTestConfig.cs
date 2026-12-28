using System.Text.Json.Nodes;

namespace TsubasaSharp.V1.Cli.Tests;

internal static class CliTestConfig
{
    internal const string EnvironmentNameA = "TSUBASA_V1_CLI_TEST_TOKEN_A";
    internal const string EnvironmentNameB = "TSUBASA_V1_CLI_TEST_TOKEN_B";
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
                "edge-a", "Edge A", "https://edge-a.example.com:8443/ts1", "edge-a.example.com",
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
                Node("edge-a", "Edge A", "https://edge-a.example.com:8443/ts1", "edge-a.example.com",
                    "environment", EnvironmentNameA),
                Node("edge-b", "Edge B", "https://edge-b.example.com:8443/ts1", "edge-b.example.com",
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
        document["dns"] = JsonNode.Parse("""
            {
              "mode": "custom",
              "pools": [
                {
                  "id": "secure",
                  "upstreams": [
                    { "type": "doh", "url": "https://dns.example.com/dns-query" },
                    { "type": "dot", "host": "dns.example.net", "port": 8853 },
                    { "type": "udp", "address": "192.0.2.53" },
                    { "type": "tcp", "address": "192.0.2.54", "port": 5353 }
                  ]
                }
              ],
              "defaultPool": "secure",
              "fakeIp": { "enabled": true, "prefixes": ["198.18.0.0/15", "fd00:198:18::/48"] }
            }
            """);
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
