using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.SplitTun.Addressing;
using TsubasaSharp.V1.SplitTun.Platform;
using TsubasaSharp.V1.SplitTun.Protection;
using TsubasaSharp.V1.SplitTun.Routing;
using TsubasaSharp.V1.Tun.Linux;
using TsubasaSharp.V1.Tun.Packets;
using TsubasaSharp.V1.Tun.Platform;

namespace TsubasaSharp.V1.Tun.Tests;

/// <summary>
/// Real Linux kernel round-trip tests. These are skipped on Windows and unless explicitly enabled inside a disposable
/// user and network namespace. Ordinary tests never open /dev/net/tun, execute ip, or create sockets.
/// </summary>
public sealed class LinuxTunIntegrationTests
{
    [LinuxIntegrationFact]
    public async Task LinuxTunRoundTrip_ExplicitSplitRoute_ReadsKernelPacketAndDeliversInjectedReply()
    {
        // Both checks happen before any host-facing operation. The second check is deliberately fail-closed.
        Assert.Null(LinuxIntegrationGuard.GetSkipReason());
        LinuxIntegrationGuard.EnsureIsolatedUserAndNetworkNamespace();
        string ipExecutable = LinuxIntegrationGuard.ResolveIpExecutable();

        const string interfaceName = "ts-tun0";
        const int mtu = 1500;
        IPAddress localAddress = IPAddress.Parse("10.77.0.1");
        IPAddress remoteAddress = IPAddress.Parse("203.0.113.9");
        const int remotePort = 54321;
        byte[] probePayload = [0x54, 0x53, 0x31, 0x00, 0x11, 0x22, 0x33];
        byte[] replyPayload = [0x54, 0x53, 0x31, 0x01, 0xA5, 0x5A, 0x7E];

        await using LinuxTunDevice device = LinuxTunDevice.Open(new LinuxTunOpenOptions
        {
            InterfaceName = interfaceName,
            Mtu = mtu,
        });
        Assert.Equal(interfaceName, device.Name);
        Assert.Equal(mtu, device.Mtu);

        CapturePlan capture = CapturePlan.Create(CaptureConfiguration.Split(IpPrefix.Create(remoteAddress, 32)), ProtectionPolicy.Create());
        PlatformTunPlan platformPlan = PlatformTunPlan.Create(capture, new TunInterfaceRequest(device.Name, localAddress, null, mtu));
        LinuxTunPlatformBackend backend = new(ipExecutable);
        PlatformTunTransactionManager transactions = new(backend, new InMemoryPlatformJournalStore());
        PlatformTunTransaction prepared = await transactions.PrepareAsync(platformPlan);
        PlatformTransactionJournal applied = await transactions.ApplyAsync(prepared);
        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);

        try
        {
            using Socket socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(localAddress, 0));
            IPEndPoint bound = Assert.IsType<IPEndPoint>(socket.LocalEndPoint);
            Assert.InRange(bound.Port, 1, ushort.MaxValue);
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));

            int sent = socket.SendTo(probePayload, new IPEndPoint(remoteAddress, remotePort));
            Assert.Equal(probePayload.Length, sent);

            // The kernel selected the explicit split route, emitted an IPv4/UDP packet, and queued it on TUN.
            ParsedIpPacket observed = await device.ReadPacketAsync(timeout.Token);
            Assert.Equal(IpVersion.IPv4, observed.Version);
            Assert.Equal(17, observed.Protocol);
            Assert.Equal("10.77.0.1", observed.Source.ToString());
            Assert.Equal("203.0.113.9", observed.Destination.ToString());
            Assert.True(observed.IsFirstFragment);
            Assert.True(observed.CanInspectTransportHeader);
            ReadOnlySpan<byte> observedBytes = observed.Bytes.Span;
            Assert.True(observedBytes.Length <= device.MaxPacketBytes);
            int transport = observed.TransportHeaderOffset;
            ushort sourcePort = BinaryPrimitives.ReadUInt16BigEndian(observedBytes.Slice(transport, 2));
            ushort destinationPort = BinaryPrimitives.ReadUInt16BigEndian(observedBytes.Slice(transport + 2, 2));
            int udpLength = BinaryPrimitives.ReadUInt16BigEndian(observedBytes.Slice(transport + 4, 2));
            Assert.Equal((ushort)bound.Port, sourcePort);
            Assert.Equal((ushort)remotePort, destinationPort);
            Assert.Equal(8 + probePayload.Length, udpLength);
            Assert.Equal(probePayload, observedBytes.Slice(transport + 8, probePayload.Length).ToArray());

            // Inject a synthetic reply as a new inbound kernel packet. The kernel must deliver it to the bound socket.
            byte[] replyUdp = PacketBuilder.Udp(sourcePort: (ushort)remotePort, destinationPort: (ushort)bound.Port, data: replyPayload, zeroChecksum: true);
            byte[] replyPacket = PacketBuilder.Ipv4(17, replyUdp, source: remoteAddress.ToString(), destination: localAddress.ToString());
            await device.WritePacketAsync(replyPacket, timeout.Token);

            byte[] received = new byte[256];
            int receivedLength = await socket.ReceiveAsync(received, SocketFlags.None, timeout.Token);
            Assert.Equal(replyPayload.Length, receivedLength);
            Assert.Equal(replyPayload, received[..receivedLength]);
        }
        finally
        {
            PlatformTransactionJournal rolledBack = await transactions.RollbackAsync(applied);
            Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        }
    }
}
