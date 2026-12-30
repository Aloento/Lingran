using System.Collections.Immutable;
using TsubasaSharp.Config;

namespace TsubasaSharp.Config.Tests;

public sealed class QuicStreamDatagramConfigTests
{
    private const string ServerWithUdp = """
        "quicStream": {
          "bind": "0.0.0.0",
          "port": 4433,
          "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
          "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
          "udpExit": { "allow": [{ "cidr": "127.0.0.1/32", "ports": [53, 5353] }] }
        }
        """;

    private static ServerConfig ParseServer(string quicJson)
    {
        ConfigResult<ServerConfig> parsed = ConfigCodec.ParseServer(Fixtures.WithServerField(Fixtures.ServerJson, quicJson));
        return Fixtures.Parse(parsed);
    }

    [Fact]
    public void Server_udp_exit_allowlist_parses_roundtrips_and_validates()
    {
        ServerConfig server = ParseServer(ServerWithUdp);
        Fixtures.AssertValid(server);
        ServerQuicStreamConfig quic = Assert.IsType<ServerQuicStreamConfig>(server.QuicStream);
        ServerQuicStreamUdpExitConfig udp = Assert.IsType<ServerQuicStreamUdpExitConfig>(quic.UdpExit);
        ExitAllowRuleConfig rule = Assert.Single(udp.Allow);
        Assert.Equal("127.0.0.1/32", rule.Cidr);
        Assert.Equal([53, 5353], rule.Ports.ToArray());
        Assert.Equal(ConfigDefaults.UdpExitSocketReceiveBufferBytes, udp.SocketReceiveBufferBytes);
        Assert.Equal([443], Assert.Single(quic.Allow).Ports.ToArray());

        string json = ConfigCodec.Serialize(server);
        Assert.Contains("\"udpExit\"", json, StringComparison.Ordinal);
        Assert.Contains("\"socketReceiveBufferBytes\": 4194304", json, StringComparison.Ordinal);
        ServerConfig reparsed = Fixtures.Parse(ConfigCodec.ParseServer(json));
        Assert.Equal(server, reparsed);
        Assert.Equal(server.GetHashCode(), reparsed.GetHashCode());
        Assert.Equal(quic, reparsed.QuicStream);
        Assert.Equal(quic.UdpExit, reparsed.QuicStream!.UdpExit);
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));

        var changed = new ServerQuicStreamUdpExitConfig
        {
            Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [54] }],
        };
        Assert.NotEqual(quic.UdpExit, changed);
        Assert.NotEqual(quic.UdpExit, quic.UdpExit with { SocketReceiveBufferBytes = 1024 * 1024 });
        Assert.NotEqual(server, server with
        {
            QuicStream = quic with { UdpExit = changed },
        });
        Assert.NotEqual(server, server with
        {
            QuicStream = quic with { UdpExit = null },
        });
        Assert.NotEqual(server, server with
        {
            QuicStream = quic with { Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [53] }] },
        });
    }

    [Fact]
    public void Server_udp_exit_socket_receive_buffer_roundtrips_and_enforces_bounds()
    {
        string explicitBuffer = Fixtures.WithServerField(Fixtures.ServerJson, """
          "quicStream": {
            "bind": "0.0.0.0", "port": 4433, "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
            "udpExit": { "allow": [{ "cidr": "127.0.0.1/32", "ports": [53] }], "socketReceiveBufferBytes": 1048576 }
          }
          """);
        ServerConfig parsed = Fixtures.Parse(ConfigCodec.ParseServer(explicitBuffer));
        ServerQuicStreamConfig quic = Assert.IsType<ServerQuicStreamConfig>(parsed.QuicStream);
        Assert.Equal(1024 * 1024, Assert.IsType<ServerQuicStreamUdpExitConfig>(quic.UdpExit).SocketReceiveBufferBytes);
        string json = ConfigCodec.Serialize(parsed);
        Assert.Contains("\"socketReceiveBufferBytes\": 1048576", json, StringComparison.Ordinal);
        ServerConfig reparsed = Fixtures.Parse(ConfigCodec.ParseServer(json));
        Assert.Equal(parsed, reparsed);
        Assert.Equal(parsed.GetHashCode(), reparsed.GetHashCode());

        string tooSmall = Fixtures.WithServerField(Fixtures.ServerJson, """
          "quicStream": {
            "bind": "0.0.0.0", "port": 4433, "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
            "udpExit": { "allow": [{ "cidr": "127.0.0.1/32", "ports": [53] }], "socketReceiveBufferBytes": 65535 }
          }
          """);
        AssertDiagnostic(ConfigCodec.ParseServer(tooSmall), ConfigErrorCodes.OutOfRange, "$.quicStream.udpExit.socketReceiveBufferBytes");

        string tooLarge = Fixtures.WithServerField(Fixtures.ServerJson, """
          "quicStream": {
            "bind": "0.0.0.0", "port": 4433, "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
            "udpExit": { "allow": [{ "cidr": "127.0.0.1/32", "ports": [53] }], "socketReceiveBufferBytes": 16777217 }
          }
          """);
        AssertDiagnostic(ConfigCodec.ParseServer(tooLarge), ConfigErrorCodes.OutOfRange, "$.quicStream.udpExit.socketReceiveBufferBytes");

        string wrongType = Fixtures.WithServerField(Fixtures.ServerJson, """
          "quicStream": {
            "bind": "0.0.0.0", "port": 4433, "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
            "udpExit": { "allow": [{ "cidr": "127.0.0.1/32", "ports": [53] }], "socketReceiveBufferBytes": "1048576" }
          }
          """);
        AssertDiagnostic(ConfigCodec.ParseServer(wrongType), ConfigErrorCodes.InvalidType, "$.quicStream.udpExit.socketReceiveBufferBytes");
    }

    [Fact]
    public void Server_udp_exit_rejects_unknown_fields_missing_allow_and_invalid_rules_at_their_own_paths()
    {
        string unknown = Fixtures.WithServerField(Fixtures.ServerJson, """
          "quicStream": {
            "bind": "0.0.0.0", "port": 4433, "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
            "udpExit": { "allow": [{ "cidr": "127.0.0.1/32", "ports": [53] }], "extra": 1 }
          }
          """);
        AssertDiagnostic(ConfigCodec.ParseServer(unknown), ConfigErrorCodes.UnknownField, "$.quicStream.udpExit.extra");

        string missing = Fixtures.WithServerField(Fixtures.ServerJson, """
          "quicStream": {
            "bind": "0.0.0.0", "port": 4433, "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
            "udpExit": {}
          }
          """);
        AssertDiagnostic(ConfigCodec.ParseServer(missing), ConfigErrorCodes.MissingField, "$.quicStream.udpExit.allow");

        string empty = Fixtures.WithServerField(Fixtures.ServerJson, """
          "quicStream": {
            "bind": "0.0.0.0", "port": 4433, "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
            "udpExit": { "allow": [] }
          }
          """);
        AssertDiagnostic(ConfigCodec.ParseServer(empty), ConfigErrorCodes.ListTooShort, "$.quicStream.udpExit.allow");

        string badRule = Fixtures.WithServerField(Fixtures.ServerJson, """
          "quicStream": {
            "bind": "0.0.0.0", "port": 4433, "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
            "udpExit": { "allow": [{ "cidr": "127.0.0.1/32", "ports": [443, 0] }] }
          }
          """);
        AssertDiagnostic(ConfigCodec.ParseServer(badRule), ConfigErrorCodes.InvalidPort, "$.quicStream.udpExit.allow[0].ports[1]");

        string wrongType = Fixtures.WithServerField(Fixtures.ServerJson, """
          "quicStream": {
            "bind": "0.0.0.0", "port": 4433, "tokenStoreDirectory": "/var/lib/tsubasa/example-tokens",
            "allow": [{ "cidr": "127.0.0.1/32", "ports": [443] }],
            "udpExit": []
          }
          """);
        AssertDiagnostic(ConfigCodec.ParseServer(wrongType), ConfigErrorCodes.InvalidType, "$.quicStream.udpExit");
    }

    [Fact]
    public void Client_enable_datagrams_defaults_false_roundtrips_and_rejects_wrong_types()
    {
        ClientConfig minimal = Fixtures.Parse(ConfigCodec.ParseClient(Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": {}")));
        Fixtures.AssertValid(minimal);
        Assert.False(Assert.IsType<ClientQuicStreamConfig>(minimal.QuicStream).EnableDatagrams);
        Assert.DoesNotContain("\"enableDatagrams\": true", ConfigCodec.Serialize(minimal), StringComparison.Ordinal);

        ClientConfig enabled = Fixtures.Parse(ConfigCodec.ParseClient(
            Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": { \"enableDatagrams\": true }")));
        Fixtures.AssertValid(enabled);
        ClientQuicStreamConfig quic = Assert.IsType<ClientQuicStreamConfig>(enabled.QuicStream);
        Assert.True(quic.EnableDatagrams);
        string json = ConfigCodec.Serialize(enabled);
        Assert.Contains("\"enableDatagrams\": true", json, StringComparison.Ordinal);
        ClientConfig reparsed = Fixtures.Parse(ConfigCodec.ParseClient(json));
        Assert.Equal(enabled, reparsed);
        Assert.Equal(enabled.GetHashCode(), reparsed.GetHashCode());
        Assert.Equal(json, ConfigCodec.Serialize(reparsed));
        Assert.NotEqual(enabled, minimal);
        Assert.NotEqual(quic, quic with { EnableDatagrams = false });

        string wrongType = Fixtures.WithClientField(Fixtures.ClientJson, "\"quicStream\": { \"enableDatagrams\": \"yes\" }");
        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(wrongType);
        Assert.False(parsed.IsValid);
        Assert.Contains(parsed.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidType && d.Path == "$.quicStream.enableDatagrams");
    }

    private static void AssertDiagnostic<T>(ConfigResult<T> result, string code, string path) where T : class
    {
        Assert.False(result.IsValid, "Expected configuration failure " + code + " at " + path + ".");
        Assert.Contains(result.Diagnostics, d => d.Code == code && d.Path == path);
    }
}
