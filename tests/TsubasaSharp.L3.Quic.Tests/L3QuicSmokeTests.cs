using System.Net;

namespace TsubasaSharp.L3.Quic.Tests;

[Collection(L3QuicCollection.Name)]
public sealed class L3QuicSmokeTests
{
    [L3QuicFact]
    public async Task Ipv4_icmp_echo_roundtrips_through_memory_tuns()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using L3ServerHarness harness = await L3ServerHarness.StartAsync(cancellationToken: timeout.Token);
        var (session, tun) = await harness.ConnectAsync(cancellationToken: timeout.Token);
        await using (session)
        await using (tun)
        {
            Assert.Equal(L3QuicClientState.Active, session.State);
            L3LeaseSnapshot lease = session.Lease!.Value;
            Assert.Equal(IPAddress.Parse("100.64.10.2"), lease.Ipv4Address);
            Assert.Equal(IPAddress.Parse("fd00:10::2"), lease.Ipv6Address);

            byte[] request = L3TestPackets.Ipv4IcmpEcho(lease.Ipv4Address.ToString(), L3TestPackets.PublicV4, 56);
            Assert.True(tun.EnqueueInbound(request));
            byte[] atServer = await L3TestPackets.ReadWithTimeoutAsync(harness.Server.Tun, TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal(request, atServer);

            byte[] reply = L3TestPackets.Ipv4IcmpEcho(L3TestPackets.PublicV4, lease.Ipv4Address.ToString(), 56, reply: true);
            Assert.True(harness.Server.Tun.EnqueueInbound(reply));
            byte[] atClient = await L3TestPackets.ReadWithTimeoutAsync(tun, TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal(reply, atClient);
            await session.CloseAsync(timeout.Token);
        }
    }
}
