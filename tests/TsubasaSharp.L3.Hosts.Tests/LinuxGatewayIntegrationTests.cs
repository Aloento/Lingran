using System.Net;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// Real-kernel gate. Runs only on Linux as root when TSUBASHARP_L3_LINUX_GATEWAY_TEST=1 is explicitly set.
/// It requires iproute2, nftables with the inet/masquerade/MSS-clamp features, the nf_conntrack module and a real
/// non-loopback egress interface (default eth0; override with TSUBASHARP_L3_GATEWAY_TEST_EGRESS). It never skips
/// silently once the environment variable is set: missing privileges or tools fail the test.
/// </summary>
public sealed class LinuxGatewayIntegrationTests
{
    [Fact]
    [Trait("Category", "LinuxRootIntegration")]
    public async Task Real_linux_backend_applies_verifies_and_rolls_back_owned_state()
    {
        if (!OperatingSystem.IsLinux()) return;
        if (Environment.GetEnvironmentVariable("TSUBASHARP_L3_LINUX_GATEWAY_TEST") != "1") return;
        Assert.True(Environment.IsPrivilegedProcess, "TSUBASHARP_L3_LINUX_GATEWAY_TEST=1 requires root/CAP_NET_ADMIN.");
        Assert.True(File.Exists("/usr/sbin/ip") || File.Exists("/sbin/ip"), "iproute2 is required.");
        Assert.True(File.Exists("/usr/sbin/nft") || File.Exists("/sbin/nft"), "nftables is required.");
        string ipPath = File.Exists("/usr/sbin/ip") ? "/usr/sbin/ip" : "/sbin/ip";
        string nftPath = File.Exists("/usr/sbin/nft") ? "/usr/sbin/nft" : "/sbin/nft";
        string egress = Environment.GetEnvironmentVariable("TSUBASHARP_L3_GATEWAY_TEST_EGRESS") ?? "eth0";
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-real-" + Guid.NewGuid().ToString("N"));
        L3PolicyTable policy = L3PolicyTable.Create([
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("1.1.1.1"), 32), L3TransportProtocols.Icmp | L3TransportProtocols.Tcp, L3PortRange.Any),
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2606:4700:4700::1111"), 128), L3TransportProtocols.Icmpv6),
        ]);
        var options = new L3LinuxGatewayOptions
        {
            StateDirectory = dir,
            EgressInterface = egress,
            TunName = "tsl3it0",
            NftTableName = "tsl3it",
            RouteTable = 4250,
            RulePriority = 4250,
            LeaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.All),
            Policy = policy,
            IpCommandPath = ipPath,
            NftCommandPath = nftPath,
        };
        try
        {
            var backend = new L3LinuxGatewayBackend(options);
            await backend.StartAsync();
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            Assert.Equal("tsl3it0", backend.TunDevice.Name);
            Assert.True(await backend.RollbackAsync());
            Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
            Assert.False(File.Exists(Path.Combine(dir, options.JournalFileName)));
            await backend.DisposeAsync();
            // A fresh start after clean rollback proves every owned object was released (table/rule/TUN/sysctls).
            var second = new L3LinuxGatewayBackend(options);
            await second.StartAsync();
            Assert.Equal(L3GatewayBackendState.Running, second.State);
            Assert.True(await second.RollbackAsync());
            await second.DisposeAsync();
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}