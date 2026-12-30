using System.Text.Json.Nodes;
using TsubasaSharp.Config;

namespace TsubasaSharp.ServerHost.Tests;

public sealed class ServerHostH3RemovalTests
{
    [Fact]
    public async Task LoadAsync_removed_h3_section_fails_closed_as_unknown_field()
    {
        using var directory = new TestDirectory();
        JsonObject document = HostConfigJson.SelfSigned();
        document["h3"] = new JsonObject
        {
            ["edgeExecutablePath"] = "/opt/tsubasa/bin/retired-h3-helper",
            ["listenerId"] = "primary",
            ["tokenStoreDirectory"] = directory.PathOf("tokens"),
            ["allow"] = new JsonArray(new JsonObject
            {
                ["cidr"] = "127.0.0.1/32",
                ["ports"] = new JsonArray(18443),
            }),
        };
        string path = HostConfigJson.Write(directory, document);

        var result = await ServerHostConfigurationLoader.LoadAsync(path);

        Assert.False(result.IsValid);
        Assert.Null(result.Configuration);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(ConfigErrorCodes.UnknownField, diagnostic.Code);
        Assert.Equal("$.h3", diagnostic.Path);
    }

    [Fact]
    public void Server_host_surface_no_longer_exposes_h3_members()
    {
        Assert.Null(typeof(ServerHostOptions).GetProperty("H3"));
        Assert.Null(typeof(ServerHost).GetProperty("H3Enabled"));
        Assert.Null(typeof(ServerHost).GetProperty("BoundH3Port"));
        Assert.Null(typeof(ServerHost).GetProperty("H3Sidecar"));
        Assert.Null(typeof(HostErrorCodes).GetField("H3StartupFailed"));
    }
}
