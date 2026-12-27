using System.Net;
using System.Text.Json.Nodes;
using TsubasaSharp.Cli;
using TsubasaSharp.KernelGateway;
using Xunit;

namespace TsubasaSharp.Protocol.Tests;

public sealed class ServerGatewayKernelConfigTests
{
    private const string TestPassword = "latest-cli-test-password-0123456789-abcdef";

    private static ServerConfigFile Config(ServerGatewayConfigFile? gateway = null) =>
        ServerConfigFile.Create("kernel-gateway-config-test", TestPassword, "127.0.0.1", 443,
            new IPEndPoint(IPAddress.Loopback, 443), gateway ?? ServerGatewayConfigFile.CreateDefault());

    private static void WithTemporaryFile(ServerConfigFile config, Action<string> test)
    {
        string path = Path.Combine(Path.GetTempPath(), "tsubasa-gw-config-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            config.Save(path, overwrite: false);
            test(path);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    private static void AssertInvalid(ServerConfigFile config, Action<JsonObject> mutate)
    {
        JsonObject root = JsonNode.Parse(config.Serialize())!.AsObject();
        mutate(root);
        string path = Path.Combine(Path.GetTempPath(), "tsubasa-gw-config-bad-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, root.ToJsonString());
            CliOperationException error = Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path));
            Assert.Equal("E_SERVER_CONFIG_INVALID", error.Code);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    public void Config_Default_UsesUserspaceModeAndDocumentedKernelDefaults()
    {
        ServerConfigFile config = Config();
        JsonObject root = JsonNode.Parse(config.Serialize())!.AsObject();
        JsonObject gateway = root["gateway"]!.AsObject();
        Assert.Equal("userspace", gateway["mode"]!.GetValue<string>());
        JsonObject kernel = gateway["kernel"]!.AsObject();
        Assert.Equal(KernelGatewaySettings.DefaultInterfaceName, kernel["interfaceName"]!.GetValue<string>());
        Assert.Equal(KernelGatewaySettings.DefaultRouteTable, kernel["routeTable"]!.GetValue<int>());
        Assert.Equal(KernelGatewaySettings.DefaultRulePriority, kernel["rulePriority"]!.GetValue<int>());
        Assert.Equal(KernelGatewaySettings.DefaultJournalPath, kernel["journalPath"]!.GetValue<string>());
        Assert.False(kernel["udpFullCone"]!.GetValue<bool>());

        WithTemporaryFile(config, path =>
        {
            ServerConfigFile loaded = ServerConfigFile.Load(path);
            Assert.Equal(KernelGatewayMode.Userspace, loaded.Gateway.GatewayMode);
            Assert.Equal(new KernelGatewaySettings(), loaded.Gateway.Kernel);
            Assert.Equal(config.Serialize(), loaded.Serialize());
        });
    }

    [Fact]
    public void Config_CustomKernelSettings_RoundTripAndAreValidated()
    {
        var gateway = ServerGatewayConfigFile.CreateDefault() with
        {
            GatewayMode = KernelGatewayMode.Auto,
            Kernel = new KernelGatewaySettings
            {
                InterfaceName = "tsgw7",
                RouteTable = 4242,
                RulePriority = 777,
                JournalPath = "/var/tmp/tsubasa-gw.json",
                UdpFullCone = true,
            },
        };
        ServerConfigFile config = Config(gateway);
        WithTemporaryFile(config, path =>
        {
            ServerConfigFile loaded = ServerConfigFile.Load(path);
            Assert.Equal(KernelGatewayMode.Auto, loaded.Gateway.GatewayMode);
            Assert.Equal(gateway.Kernel, loaded.Gateway.Kernel);
            Assert.True(loaded.Gateway.Kernel.UdpFullCone);
            Assert.Equal(config.Serialize(), loaded.Serialize());
            JsonObject root = JsonNode.Parse(File.ReadAllText(path))!.AsObject();
            Assert.Equal("tsgw7", root["gateway"]!["kernel"]!["interfaceName"]!.GetValue<string>());
        });
    }

    [Fact]
    public void Config_OptionalModeAndKernelFields_DefaultIndependently()
    {
        ServerConfigFile config = Config();
        JsonObject root = JsonNode.Parse(config.Serialize())!.AsObject();
        JsonObject gateway = root["gateway"]!.AsObject();
        gateway.Remove("mode");
        gateway.Remove("kernel");
        string path = Path.Combine(Path.GetTempPath(), "tsubasa-gw-config-partial-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, root.ToJsonString());
            ServerConfigFile loaded = ServerConfigFile.Load(path);
            Assert.Equal(KernelGatewayMode.Userspace, loaded.Gateway.GatewayMode);
            Assert.Equal(new KernelGatewaySettings(), loaded.Gateway.Kernel);

            gateway["mode"] = " AUTO ";
            gateway["kernel"] = new JsonObject { ["interfaceName"] = "tsgw9" };
            File.WriteAllText(path, root.ToJsonString());
            ServerConfigFile partial = ServerConfigFile.Load(path);
            Assert.Equal(KernelGatewayMode.Auto, partial.Gateway.GatewayMode);
            Assert.Equal("tsgw9", partial.Gateway.Kernel.InterfaceName);
            Assert.Equal(KernelGatewaySettings.DefaultRouteTable, partial.Gateway.Kernel.RouteTable);
            Assert.Equal(KernelGatewaySettings.DefaultRulePriority, partial.Gateway.Kernel.RulePriority);
            Assert.Equal(KernelGatewaySettings.DefaultJournalPath, partial.Gateway.Kernel.JournalPath);
            Assert.False(partial.Gateway.Kernel.UdpFullCone);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    public void Config_RejectsInvalidModeKernelShapeAndSettings()
    {
        ServerConfigFile config = Config();
        AssertInvalid(config, root => root["gateway"]!["mode"] = "tun");
        AssertInvalid(config, root => root["gateway"]!["mode"] = 1);
        AssertInvalid(config, root => root["gateway"]!["mode"] = "");
        AssertInvalid(config, root => root["gateway"]!["kernel"] = "tun");
        AssertInvalid(config, root => root["gateway"]!["kernel"] = new JsonObject { ["unknown"] = true });
        AssertInvalid(config, root => root["gateway"]!["kernel"]!["interfaceName"] = "-bad");
        AssertInvalid(config, root => root["gateway"]!["kernel"]!["interfaceName"] = "sixteen-char-name");
        AssertInvalid(config, root => root["gateway"]!["kernel"]!["interfaceName"] = "tun0:1");
        AssertInvalid(config, root => root["gateway"]!["kernel"]!["routeTable"] = 253);
        AssertInvalid(config, root => root["gateway"]!["kernel"]!["routeTable"] = 0);
        AssertInvalid(config, root => root["gateway"]!["kernel"]!["rulePriority"] = 0);
        AssertInvalid(config, root => root["gateway"]!["kernel"]!["rulePriority"] = 32766);
        AssertInvalid(config, root => root["gateway"]!["kernel"]!["journalPath"] = " ");
        AssertInvalid(config, root => root["gateway"]!["kernel"]!["udpFullCone"] = "yes");
        AssertInvalid(config, root => root["gateway"]!["extra"] = true);
        AssertInvalid(config, root => root["gateway"]!["kernel"]!["routeTable"] = "65000");
    }

    [Fact]
    public void Config_CreateRejectsInvalidKernelSettingsAndWrongRuntimeType()
    {
        var bad = ServerGatewayConfigFile.CreateDefault() with { Kernel = new KernelGatewaySettings { RouteTable = 255 } };
        CliOperationException error = Assert.Throws<CliOperationException>(() => Config(bad));
        Assert.Equal("E_SERVER_CONFIG_INVALID", error.Code);
        Assert.Throws<CliOperationException>(() => Config(ServerGatewayConfigFile.CreateDefault() with { Kernel = null! }));
        Assert.Throws<CliOperationException>(() => Config(ServerGatewayConfigFile.CreateDefault() with { GatewayMode = (KernelGatewayMode)42 }));
    }
}
