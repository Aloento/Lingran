using System.Text.Json.Nodes;

namespace Lingran.ServerHost.Tests;

internal static class ServerHostCarrierTestSupport
{
    internal static JsonObject WithQuicStream(
        JsonObject document, string storeDirectory, string bind = "127.0.0.1", int port = 4443, params int[] ports)
    {
        var allow = new JsonArray();
        foreach (var allowedPort in ports.Length == 0 ? [443] : ports)
            allow.Add(new JsonObject { ["cidr"] = "127.0.0.1/32", ["ports"] = new JsonArray { allowedPort } });
        document["quicStream"] = new JsonObject
        {
            ["bind"] = bind,
            ["port"] = port,
            ["tokenStoreDirectory"] = storeDirectory,
            ["allow"] = allow,
        };
        return document;
    }
}
