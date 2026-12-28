using TsubasaSharp.Config;

namespace TsubasaSharp.Config.Tests;

public sealed class ServerH3RemovalTests
{
    [Fact]
    public void Removed_h3_server_section_fails_closed_as_an_unknown_field()
    {
        var document = Fixtures.WithServerField(Fixtures.ServerJson, """
          "h3": {
            "edgeExecutablePath": "/opt/tsubasa/bin/retired-h3-helper",
            "listenerId": "tls",
            "tokenStoreDirectory": "/var/lib/tsubasa/example-h3-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [18443] }]
          }
          """);

        var result = ConfigCodec.ParseServer(document);

        Fixtures.AssertParseError(result, ConfigErrorCodes.UnknownField, "$.h3");
        Assert.Null(result.Document);
    }

    [Fact]
    public void Server_configuration_no_longer_exposes_or_writes_an_h3_member()
    {
        Assert.Null(typeof(ServerConfig).GetProperty("H3"));
        Assert.Null(typeof(ServerConfig).GetProperty("h3"));
        Assert.DoesNotContain("h3", ConfigCodec.Serialize(Fixtures.Server()), StringComparison.OrdinalIgnoreCase);
    }
}
