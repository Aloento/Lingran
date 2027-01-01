using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Lingran.StreamCore.Tests;

public sealed class LinuxUdpOffloadTests
{
    [Fact]
    public void Offload_is_opt_in_while_existing_batch_io_stays_default()
    {
        var config = new ProtocolConfig();
        Assert.True(config.EnableLinuxBatchIo);
        Assert.False(config.EnableLinuxUdpOffload);
        var enabled = new ProtocolConfig { EnableLinuxUdpOffload = true };
        Assert.True(enabled.EnableLinuxUdpOffload);
    }

    [Fact]
    public void Linux_UDP_control_message_ABI_matches_supported_64_bit_layout()
    {
        Assert.True(LinuxUdp.CmsgAbiSupported);
        Assert.Equal(16, Marshal.SizeOf<LinuxUdp.Cmsghdr>());
        Assert.Equal(103, LinuxUdp.UDP_SEGMENT);
        Assert.Equal(104, LinuxUdp.UDP_GRO);
        Assert.Equal(65535, LinuxUdp.MaxGsoPayloadBytes);
    }

    [Fact]
    public void Equal_length_run_planner_groups_only_contiguous_equal_lengths()
    {
        int[] lengths = [44, 1444, 1444, 1444, 60, 44, 44, 1444];
        Assert.Equal(1, LinuxGsoGrouping.EqualLengthRunLength(lengths, 0, lengths.Length));
        Assert.Equal(3, LinuxGsoGrouping.EqualLengthRunLength(lengths, 1, lengths.Length));
        Assert.Equal(1, LinuxGsoGrouping.EqualLengthRunLength(lengths, 4, lengths.Length));
        Assert.Equal(2, LinuxGsoGrouping.EqualLengthRunLength(lengths, 5, lengths.Length));
        Assert.Equal(1, LinuxGsoGrouping.EqualLengthRunLength(lengths, 7, lengths.Length));
        Assert.Equal(3, LinuxGsoGrouping.EqualLengthRunLength(lengths, 1, 4));
        Assert.Equal(0, LinuxGsoGrouping.EqualLengthRunLength(lengths, 4, 4));
    }

    [Fact]
    public void Equal_length_run_planner_rejects_invalid_ranges()
    {
        int[] lengths = [1, 2, 3];
        Assert.Throws<ArgumentNullException>(() => LinuxGsoGrouping.EqualLengthRunLength(null!, 0, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxGsoGrouping.EqualLengthRunLength(lengths, -1, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxGsoGrouping.EqualLengthRunLength(lengths, 4, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxGsoGrouping.EqualLengthRunLength(lengths, 3, 2));
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxGsoGrouping.EqualLengthRunLength(lengths, 0, 4));
    }

    [Fact]
    public void Owned_connected_batch_socket_probe_falls_back_safely_off_linux()
    {
        if (OperatingSystem.IsLinux()) return;
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        socket.Connect(socket.LocalEndPoint!);
        Assert.Null(LinuxUdpBatchSocket.TryCreate(socket, 32, 1500, 1500, enableUdpOffload: true));
        Assert.Null(LinuxUdpBatchSocket.TryCreate(socket, 32, 1500, 1500, enableUdpOffload: false));
    }
}
