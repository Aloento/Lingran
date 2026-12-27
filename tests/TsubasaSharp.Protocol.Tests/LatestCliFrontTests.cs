using System.Net;
using System.Security.Cryptography;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Crypto;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Protocol.Tests;

public sealed partial class CliServerProductTests
{
    [Theory]
    [InlineData(false, "random")]
    [InlineData(true, "random")]
    [InlineData(true, "tls")]
    public async Task TunClient_ObfuscatedUdp_InteroperatesWithUnifiedGateway(bool named, string style)
    {
        using var dir = new TempDir();
        ServerConfigFile config = named
            ? LatestTestConfig(peers: NamedPeerFixtures(), password: null)
            : LatestTestConfig();
        string password = named ? AlicePeerPassword : LatestTestPassword;
        IPAddress source = IPAddress.Parse(named ? "10.111.222.5" : "10.111.222.1");
        IPAddress gatewayAddress = IPAddress.Parse("10.111.222.2");
        const string environmentName = "TSUBASA_TUN_FRONT_OBFS_PASSWORD";
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
        await gateway.StartAsync(timeout.Token);
        string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName);
        var arguments = new List<string>
        {
            "--profile", profilePath, "--transport", "udp", "--ipv6", "off", "--obfs-prefix", style,
        };
        if (named) arguments.AddRange(["--address", source.ToString()]);
        using TunPreparedOptions prepared = await TunCommand.PrepareAsync(
            TunCommand.Parse(arguments.ToArray()), timeout.Token,
            _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
            name => name == environmentName ? password : null);
        await using TunCarrierSession carried = await TunCarrierSession.ConnectAsync(prepared, timeout.Token);
        Assert.Equal("udp", carried.Transport);
        Assert.Equal(style == "tls" ? "obfs-tls" : "obfs-random", carried.Front);
        Assert.Single(carried.Client.GetActivePaths());
        await AssertEchoRoundTripAsync(carried.Client, source, gatewayAddress, "obfs-" + style, timeout.Token);
        await carried.AddAdditionalUdpPathsAsync(3, timeout.Token);
        Assert.True(carried.Client.GetActivePaths().Count >= 3);
        await AssertEchoRoundTripAsync(carried.Client, source, gatewayAddress, "obfs-paths", timeout.Token);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TunClient_QuicLook_InteroperatesWithUnifiedGatewayAndNamedKeyring(bool named)
    {
        using var dir = new TempDir();
        ServerConfigFile config = named
            ? LatestTestConfig(peers: NamedPeerFixtures(), password: null)
            : LatestTestConfig();
        string password = named ? AlicePeerPassword : LatestTestPassword;
        IPAddress source = IPAddress.Parse(named ? "10.111.222.5" : "10.111.222.1");
        IPAddress gatewayAddress = IPAddress.Parse("10.111.222.2");
        const string environmentName = "TSUBASA_TUN_FRONT_LOOK_PASSWORD";
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
        await gateway.StartAsync(timeout.Token);
        string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName);
        var arguments = new List<string>
        {
            "--profile", profilePath, "--transport", "udp", "--ipv6", "off", "--look-name", "example.test",
        };
        if (named) arguments.AddRange(["--address", source.ToString()]);
        using TunPreparedOptions prepared = await TunCommand.PrepareAsync(
            TunCommand.Parse(arguments.ToArray()), timeout.Token,
            _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
            name => name == environmentName ? password : null);
        await using TunCarrierSession carried = await TunCarrierSession.ConnectAsync(prepared, timeout.Token);
        Assert.Equal("udp", carried.Transport);
        Assert.Equal("look-quic", carried.Front);
        await AssertEchoRoundTripAsync(carried.Client, source, gatewayAddress, "look-" + named, timeout.Token);
        TunCliOptions invalidPaths = TunCommand.Parse(new[]
        {
            "--profile", profilePath, "--transport", "udp", "--look-name", "example.test", "--paths", "2",
        });
        CommandLineException error = await Assert.ThrowsAsync<CommandLineException>(async () =>
        {
            using TunPreparedOptions _ = await TunCommand.PrepareAsync(invalidPaths, timeout.Token,
                _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
                name => name == environmentName ? password : null);
        });
        Assert.Contains("Look uses one look path", error.Message);
    }
}
