using System.Net.Sockets;
using System.Text.Json;

namespace TsubasaSharp.V1.Gateway.Tests;

public sealed class ListenerManifestTests
{
    private static Dictionary<string, object?> Listener(
        string id = "edge-tls",
        int port = 443,
        string network = "tcp",
        string[]? protocols = null,
        string? bind = "192.0.2.10",
        string? interfaceName = null,
        string[]? hostnames = null,
        string reachability = "public",
        bool enabled = true)
    {
        string[] hosts = hostnames ?? ["vpn.example.test"];
        string[] wireProtocols = protocols ?? (network == "tcp" ? ["h1", "h2"] : ["h3"]);
        var listener = new Dictionary<string, object?>
        {
            ["id"] = id,
            ["port"] = port,
            ["network"] = network,
            ["protocols"] = wireProtocols,
            ["carriers"] = new[] { network },
            ["public_hostnames"] = hosts,
            ["tls"] = new Dictionary<string, object?>
            {
                ["certificate"] = "leaf-2026",
                ["server_names"] = hosts,
            },
            ["reachability"] = reachability,
            ["enabled"] = enabled,
        };
        if (bind is not null) listener["bind"] = bind;
        if (interfaceName is not null) listener["interface"] = interfaceName;
        return listener;
    }

    private static string Manifest(params Dictionary<string, object?>[] listeners) =>
        JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["public_endpoint"] = "https://vpn.example.test/",
            ["listeners"] = listeners,
        });

    private static GatewayListenerManifest Parse(params Dictionary<string, object?>[] listeners) =>
        GatewayListenerManifest.Parse(Manifest(listeners));

    [Fact]
    public void Parse_AcceptsTcpUdpIpv4Ipv6AndLoopbackAndNormalizesHostnames()
    {
        Dictionary<string, object?> tcp = Listener("edge-tls", 8443, "tcp", ["h1", "h2", "fasttcp"], "0.0.0.0",
            hostnames: ["VPN.Example.Test"]);
        Dictionary<string, object?> udp = Listener("edge-h3", 8443, "udp", ["h3", "ts1-quic"], "::");
        Dictionary<string, object?> local = Listener("management", 8081, "tcp", ["h1"], "127.0.0.1",
            hostnames: ["localhost"], reachability: "loopback");

        GatewayListenerManifest manifest = Parse(tcp, udp, local);

        Assert.NotNull(manifest.PublicEndpoint);
        Assert.Equal("https://vpn.example.test/", manifest.PublicEndpoint!.AbsoluteUri);
        Assert.Equal(3, manifest.Listeners.Count);
        GatewayListenerSpec tls = manifest.Listeners[0];
        Assert.Equal(GatewayListenerNetwork.Tcp, tls.Network);
        Assert.Equal(AddressFamily.InterNetwork, tls.BindAddress!.AddressFamily);
        Assert.Equal(IPAddress.Any, tls.BindAddress);
        Assert.Equal(new[] { "h1", "h2", "fasttcp" }, tls.Protocols.Select(ToWire).ToArray());
        Assert.Equal(new[] { "vpn.example.test" }, tls.PublicHostNames);
        Assert.Equal(new[] { "vpn.example.test" }, tls.Tls.ServerNames);
        Assert.Equal(GatewayListenerReachability.Public, tls.Reachability);

        GatewayListenerSpec h3 = manifest.Listeners[1];
        Assert.Equal(GatewayListenerNetwork.Udp, h3.Network);
        Assert.Equal(IPAddress.IPv6Any, h3.BindAddress);
        Assert.Equal(new[] { "h3", "ts1-quic" }, h3.Protocols.Select(ToWire).ToArray());

        GatewayListenerSpec loopback = manifest.Listeners[2];
        Assert.Equal(GatewayListenerReachability.Loopback, loopback.Reachability);
        Assert.True(IPAddress.IsLoopback(loopback.BindAddress!));
    }

    private static string ToWire(GatewayListenerProtocol protocol) => protocol switch
    {
        GatewayListenerProtocol.Http1 => "h1",
        GatewayListenerProtocol.Http2 => "h2",
        GatewayListenerProtocol.Http3 => "h3",
        GatewayListenerProtocol.Ts1Quic => "ts1-quic",
        GatewayListenerProtocol.FastTcp => "fasttcp",
        _ => "unknown",
    };

    [Fact]
    public void Parse_AcceptsInterfaceOnlyAndIpv6SpecificBindings()
    {
        Dictionary<string, object?> interfaceOnly = Listener("if-edge", 9443, "tcp", ["h1"], bind: null, interfaceName: "veth0");
        Dictionary<string, object?> v6 = Listener("v6-edge", 9444, "udp", ["ts1-quic"], "2001:db8::10");
        GatewayListenerManifest manifest = Parse(interfaceOnly, v6);

        Assert.Null(manifest.Listeners[0].BindAddress);
        Assert.Equal("veth0", manifest.Listeners[0].InterfaceName);
        Assert.Equal(AddressFamily.InterNetworkV6, manifest.Listeners[1].BindAddress!.AddressFamily);
        Assert.Equal("public", manifest.Listeners[1].Reachability.ToString().ToLowerInvariant());
    }

    [Fact]
    public void Parse_RejectsUnknownFieldsAndUnknownProtocols()
    {
        Dictionary<string, object?> unknownField = Listener();
        unknownField["backdoor"] = true;
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(unknownField));

        Dictionary<string, object?> unknownProtocol = Listener(protocols: ["h1", "quic"]);
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(unknownProtocol));

        Dictionary<string, object?> wrongTransport = Listener(protocols: ["h3"]);
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(wrongTransport));

        Dictionary<string, object?> wrongUdp = Listener(network: "udp", protocols: ["h1"]);
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(wrongUdp));

        string rootExtra = Manifest(Listener()).TrimEnd('}') + ",\"hidden\":1}";
        Assert.Throws<GatewayListenerSchemaException>(() => GatewayListenerManifest.Parse(rootExtra));
    }

    [Fact]
    public void Parse_RejectsInvalidAddressesInterfacesPortsHostsAndTls()
    {
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener(bind: "::ffff:192.0.2.1")));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener(bind: "fe80::1%eth0")));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener(bind: "224.0.0.1")));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener(bind: null)));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener(bind: null, interfaceName: "bad/name")));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener(bind: null, interfaceName: "bad\nname")));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener(port: 0)));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener(port: 65536)));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener(hostnames: ["192.0.2.1"])));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener(hostnames: ["bad host"])));

        Dictionary<string, object?> mismatch = Listener();
        mismatch["tls"] = new Dictionary<string, object?>
        {
            ["certificate"] = "leaf-2026",
            ["server_names"] = new[] { "other.example.test" },
        };
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(mismatch));

        Dictionary<string, object?> missingProtocol = Listener(protocols: []);
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(missingProtocol));
        Dictionary<string, object?> duplicateProtocol = Listener(protocols: ["h1", "h1"]);
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(duplicateProtocol));
        Dictionary<string, object?> missingEnabled = Listener();
        missingEnabled.Remove("enabled");
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(missingEnabled));
    }

    [Fact]
    public void Validate_RejectsOverlappingListeners()
    {
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener("same", 443), Listener("same", 8443)));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener("any", 443, bind: null, interfaceName: "eth0"),
            Listener("specific", 443, bind: "192.0.2.10")));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener("zero", 443, bind: "0.0.0.0"),
            Listener("specific", 443, bind: "192.0.2.10")));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener("v6any", 443, bind: "::"),
            Listener("v6specific", 443, bind: "2001:db8::10")));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(Listener("a", 443, bind: null, interfaceName: "eth0"),
            Listener("b", 443, bind: null, interfaceName: "eth0")));
        Assert.Throws<GatewayListenerSchemaException>(() => Parse(
            Listener("public", 443, bind: null, interfaceName: "eth0"),
            Listener("local", 443, bind: "127.0.0.1", reachability: "loopback", hostnames: ["localhost"])));
    }

    [Fact]
    public void Validate_AllowsTcpAndUdpSamePortAndDistinctAddressesOrInterfaces()
    {
        GatewayListenerManifest transports = Parse(Listener("tcp", 443), Listener("udp", 443, "udp"));
        transports.Validate();

        GatewayListenerManifest addresses = Parse(Listener("v4a", 443, bind: "192.0.2.10"),
            Listener("v4b", 443, bind: "192.0.2.11"), Listener("v6", 443, bind: "2001:db8::10"));
        addresses.Validate();

        GatewayListenerManifest interfaces = Parse(Listener("a", 443, bind: null, interfaceName: "eth0"),
            Listener("b", 443, bind: null, interfaceName: "eth1"));
        interfaces.Validate();
    }

    [Fact]
    public void Parse_RejectsMalformedJsonAndDuplicateFields()
    {
        Assert.Throws<GatewayListenerSchemaException>(() => GatewayListenerManifest.Parse("{not json"));
        Assert.Throws<GatewayListenerSchemaException>(() => GatewayListenerManifest.Parse("{\"listeners\":[{\"id\":\"a\",\"id\":\"b\"}]}"));
        Assert.Throws<GatewayListenerSchemaException>(() => GatewayListenerManifest.Parse("{\"listeners\":[],\"public_endpoint\":\"http://x.test\"}"));
        Assert.Throws<GatewayListenerSchemaException>(() => GatewayListenerManifest.Parse("{\"listeners\":[],\"public_endpoint\":\"https://user:pass@x.test\"}"));
        Assert.Throws<GatewayListenerSchemaException>(() => GatewayListenerManifest.Parse("{\"listeners\":[] } // trailing"));
    }
}
