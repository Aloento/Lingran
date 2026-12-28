using TsubasaSharp.V1.Tun.Linux;
using TsubasaSharp.V1.Tun.Packets;

namespace TsubasaSharp.V1.Tun.Tests;

public sealed class LinuxTunDeviceTests
{
    private const string DevicePath = "/dev/net/tun";

    private static LinuxTunDevice Open(ScriptedLinuxTunNative native, int mtu = 1500, string name = "ts-tun0")
    {
        native.ConfiguredActualName = name;
        return LinuxTunDevice.OpenCore(new LinuxTunOpenOptions { InterfaceName = name, Mtu = mtu }, native, DevicePath);
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(5);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline) throw new TimeoutException("The simulated native operation did not reach the expected point.");
            await Task.Delay(2);
        }
    }

    [Fact]
    public async Task OpenCore_UsesTunNoPiFlagsAndReportsInterfaceBounds()
    {
        ScriptedLinuxTunNative native = new() { OpenResult = 23, ConfiguredActualName = "actual7" };
        await using LinuxTunDevice device = LinuxTunDevice.OpenCore(new LinuxTunOpenOptions { InterfaceName = "requested7", Mtu = 1400 }, native, DevicePath);
        Assert.Equal("actual7", device.Name);
        Assert.Equal(1400, device.Mtu);
        Assert.Equal(1440, device.MaxPacketBytes);
        Assert.Equal(DevicePath, native.OpenedPath);
        Assert.Equal(0x80802, native.OpenedFlags);
        Assert.Equal(23, native.ConfiguredFd);
        Assert.Equal("requested7", native.RequestedName);
        Assert.Equal((short)0x1001, native.RequestedFlags);
        Assert.Equal(0, native.CloseCalls);
        await device.DisposeAsync();
        Assert.Equal([23], native.ClosedFds);
        Assert.Equal(1, native.CloseCalls);
        await device.DisposeAsync();
        device.Dispose();
        Assert.Equal(1, native.CloseCalls);
    }

    [Fact]
    public async Task OpenCore_BlankActualName_FallsBackToRequestedName()
    {
        ScriptedLinuxTunNative native = new() { OpenResult = 5, ConfiguredActualName = "" };
        await using LinuxTunDevice device = LinuxTunDevice.OpenCore(new LinuxTunOpenOptions { InterfaceName = "fallback0" }, native, DevicePath);
        Assert.Equal("fallback0", device.Name);
    }

    [Fact]
    public void OpenCore_OpenFailure_ReportsErrnoWithoutConfiguringOrClosing()
    {
        ScriptedLinuxTunNative native = new() { OpenResult = -1, OpenErrno = 13 };
        TunDeviceException exception = Assert.Throws<TunDeviceException>(() => LinuxTunDevice.OpenCore(new LinuxTunOpenOptions(), native, DevicePath));
        Assert.Equal("open", exception.Operation);
        Assert.Equal(13, exception.Errno);
        Assert.Equal(1, native.OpenCalls);
        Assert.Equal(0, native.ConfigureCalls);
        Assert.Equal(0, native.CloseCalls);
    }

    [Fact]
    public void OpenCore_ConfigureFailure_ReportsErrnoAndClosesDescriptor()
    {
        ScriptedLinuxTunNative native = new() { OpenResult = 17, ConfigureResult = -1, ConfigureErrno = 19 };
        TunDeviceException exception = Assert.Throws<TunDeviceException>(() => LinuxTunDevice.OpenCore(new LinuxTunOpenOptions(), native, DevicePath));
        Assert.Equal("ioctl", exception.Operation);
        Assert.Equal(19, exception.Errno);
        Assert.Equal(1, native.ConfigureCalls);
        Assert.Equal(1, native.CloseCalls);
        Assert.Equal([17], native.ClosedFds);
    }

    [Fact]
    public void OpenCore_InvalidKernelReturnedName_ClosesDescriptor()
    {
        ScriptedLinuxTunNative native = new() { ConfiguredActualName = "bad name" };
        Assert.Throws<ArgumentException>(() => LinuxTunDevice.OpenCore(new LinuxTunOpenOptions(), native, DevicePath));
        Assert.Equal(1, native.CloseCalls);
    }

    [Fact]
    public void PublicOpen_OnNonLinux_IsExplicitlyUnsupportedWithoutTouchingNativeState()
    {
        if (OperatingSystem.IsLinux()) return;
        Assert.Throws<PlatformNotSupportedException>(() => LinuxTunDevice.Open());
    }

    [Theory]
    [InlineData("")]
    [InlineData("a234567890123456")]
    [InlineData("-leading")]
    [InlineData("has space")]
    [InlineData("has/slash")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("café")]
    public void Options_InvalidInterfaceName_RejectedBeforeOpen(string name)
    {
        ScriptedLinuxTunNative native = new();
        Assert.Throws<ArgumentException>(() => LinuxTunDevice.OpenCore(new LinuxTunOpenOptions { InterfaceName = name }, native, DevicePath));
        Assert.Equal(0, native.OpenCalls);
    }

    [Theory]
    [InlineData("ts-tun0")]
    [InlineData("a.b_c-1")]
    [InlineData("fifteen-char017")]
    public void Options_ValidInterfaceName_Accepted(string name)
    {
        new LinuxTunOpenOptions { InterfaceName = name }.Validate();
    }

    [Theory]
    [InlineData(575)]
    [InlineData(65536)]
    public void Options_MtuOutsideRange_RejectedBeforeOpen(int mtu)
    {
        ScriptedLinuxTunNative native = new();
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxTunDevice.OpenCore(new LinuxTunOpenOptions { Mtu = mtu }, native, DevicePath));
        Assert.Equal(0, native.OpenCalls);
    }

    [Theory]
    [InlineData(576)]
    [InlineData(65535)]
    public void Options_MtuBoundary_Accepted(int mtu)
    {
        new LinuxTunOpenOptions { Mtu = mtu }.Validate();
    }

    [Theory]
    [InlineData(LinuxTunFeatureFlags.MultiQueue)]
    [InlineData(LinuxTunFeatureFlags.VirtioNetHeader)]
    [InlineData(LinuxTunFeatureFlags.MultiQueue | LinuxTunFeatureFlags.VirtioNetHeader)]
    public void Options_UnsupportedPacketFramingFeatures_RejectedBeforeOpen(LinuxTunFeatureFlags features)
    {
        ScriptedLinuxTunNative native = new();
        Assert.Throws<NotSupportedException>(() => LinuxTunDevice.OpenCore(new LinuxTunOpenOptions { Features = features }, native, DevicePath));
        Assert.Equal(0, native.OpenCalls);
    }

    [Fact]
    public void Options_UnknownFeatureBits_AreRejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new LinuxTunOpenOptions { Features = (LinuxTunFeatureFlags)0x0200 }.Validate());
    }

    [Fact]
    public async Task ReadPacketAsync_RetriesWouldBlockAndInterruptedCalls_ThenPreservesSinglePacket()
    {
        ScriptedLinuxTunNative native = new();
        byte[] packet = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        native.EnqueueReadError(11);
        native.EnqueuePollReturn(0);
        native.EnqueuePollReturn(1);
        native.EnqueueReadError(4);
        native.EnqueueReadPacket(packet);
        await using LinuxTunDevice device = Open(native);
        ParsedIpPacket parsed = await device.ReadPacketAsync();
        Assert.Equal(packet, parsed.Bytes.ToArray());
        Assert.Equal(3, native.ReadCalls);
        Assert.Equal(2, native.PollCalls);
        Assert.All(native.PollEventRequests, events => Assert.Equal(1, events));
        Assert.All(native.PollTimeouts, timeout => Assert.Equal(50, timeout));
        Assert.Equal(0, native.CloseCalls);
    }

    [Fact]
    public async Task ReadPacketAsync_EndOfFileAndReadErrors_AreDistinctFatalOperations()
    {
        ScriptedLinuxTunNative eofNative = new();
        eofNative.EnqueueReadEndOfFile();
        await using (LinuxTunDevice device = Open(eofNative))
        {
            TunDeviceException eof = await Assert.ThrowsAsync<TunDeviceException>(async () => await device.ReadPacketAsync());
            Assert.Equal("read", eof.Operation);
            Assert.Null(eof.Errno);
        }

        ScriptedLinuxTunNative errorNative = new();
        errorNative.EnqueueReadError(5);
        await using (LinuxTunDevice device = Open(errorNative))
        {
            TunDeviceException error = await Assert.ThrowsAsync<TunDeviceException>(async () => await device.ReadPacketAsync());
            Assert.Equal("read", error.Operation);
            Assert.Equal(5, error.Errno);
        }
    }

    [Fact]
    public async Task ReadPacketAsync_PollRetriesInterruptedAndRejectsErrorRevents()
    {
        ScriptedLinuxTunNative native = new();
        native.EnqueueReadError(11);
        native.EnqueuePollError(4);
        native.EnqueuePollReturn(8);
        await using LinuxTunDevice device = Open(native);
        TunDeviceException exception = await Assert.ThrowsAsync<TunDeviceException>(async () => await device.ReadPacketAsync());
        Assert.Equal("poll", exception.Operation);
        Assert.Null(exception.Errno);
        Assert.Equal(2, native.PollCalls);
        Assert.Equal(1, native.ReadCalls);
    }

    [Fact]
    public async Task ReadPacketAsync_PollFatalErrno_IsSurfaced()
    {
        ScriptedLinuxTunNative native = new();
        native.EnqueueReadError(11);
        native.EnqueuePollError(9);
        await using LinuxTunDevice device = Open(native);
        TunDeviceException exception = await Assert.ThrowsAsync<TunDeviceException>(async () => await device.ReadPacketAsync());
        Assert.Equal("poll", exception.Operation);
        Assert.Equal(9, exception.Errno);
        Assert.Equal(1, native.ReadCalls);
    }

    [Fact]
    public async Task ReadPacketAsync_RejectsTruncatedOrMultiplePacketsAndCanContinue()
    {
        ScriptedLinuxTunNative native = new();
        byte[] packet = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        byte[] truncated = packet[..10];
        byte[] multiple = PacketBuilder.Concat(packet, packet);
        native.EnqueueReadPacket(truncated);
        native.EnqueueReadPacket(multiple);
        native.EnqueueReadPacket(packet);
        await using LinuxTunDevice device = Open(native);
        TunPacketFormatException first = await Assert.ThrowsAsync<TunPacketFormatException>(async () => await device.ReadPacketAsync());
        Assert.Equal(PacketBoundaryError.Truncated, first.Error);
        TunPacketFormatException second = await Assert.ThrowsAsync<TunPacketFormatException>(async () => await device.ReadPacketAsync());
        Assert.Equal(PacketBoundaryError.TrailingBytes, second.Error);
        ParsedIpPacket valid = await device.ReadPacketAsync();
        Assert.Equal(packet, valid.Bytes.ToArray());
        Assert.Equal(3, native.ReadCalls);
    }

    [Fact]
    public async Task WritePacketAsync_HandlesPartialWouldBlockInterruptedAndEmptyWrites()
    {
        ScriptedLinuxTunNative native = new();
        byte[] packet = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        native.EnqueueWriteCount(10);
        native.EnqueueWriteError(11);
        native.EnqueuePollReturn(0);
        native.EnqueuePollReturn(4);
        native.EnqueueWriteCount(5);
        native.EnqueueWriteError(4);
        native.EnqueueWriteCount(packet.Length - 15);
        await using LinuxTunDevice device = Open(native);
        await device.WritePacketAsync(packet);
        Assert.Equal(5, native.WriteCalls);
        Assert.Equal(2, native.PollCalls);
        Assert.All(native.PollEventRequests, events => Assert.Equal(4, events));
        Assert.Equal(packet, native.WrittenPackets.SelectMany(bytes => bytes).ToArray());
        Assert.Equal([10, 5, packet.Length - 15], native.WrittenPackets.Select(bytes => bytes.Length).ToArray());
    }

    [Fact]
    public async Task WritePacketAsync_ValidatesWholePacketBeforeAnyNativeWrite()
    {
        ScriptedLinuxTunNative native = new();
        byte[] packet = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        byte[] multi = PacketBuilder.Concat(packet, packet);
        await using LinuxTunDevice device = Open(native);
        await Assert.ThrowsAsync<TunPacketFormatException>(async () => await device.WritePacketAsync(ReadOnlyMemory<byte>.Empty));
        await Assert.ThrowsAsync<TunPacketFormatException>(async () => await device.WritePacketAsync(new byte[] { 0, 1, 2, 3 }));
        await Assert.ThrowsAsync<TunPacketFormatException>(async () => await device.WritePacketAsync(packet[..10]));
        TunPacketFormatException trailing = await Assert.ThrowsAsync<TunPacketFormatException>(async () => await device.WritePacketAsync(multi));
        Assert.Equal(PacketBoundaryError.TrailingBytes, trailing.Error);
        byte[] badChecksum = packet.ToArray();
        badChecksum[10] ^= 1;
        await Assert.ThrowsAsync<TunPacketFormatException>(async () => await device.WritePacketAsync(badChecksum));
        Assert.Equal(0, native.WriteCalls);
    }

    [Fact]
    public async Task WritePacketAsync_RejectsPacketLargerThanMtuPlusHeaderAllowance()
    {
        ScriptedLinuxTunNative native = new();
        byte[] oversize = PacketBuilder.Ipv4(17, new byte[600]);
        await using LinuxTunDevice device = Open(native, mtu: 576);
        Assert.Equal(616, device.MaxPacketBytes);
        Assert.Equal(620, oversize.Length);
        ArgumentException exception = await Assert.ThrowsAsync<ArgumentException>(async () => await device.WritePacketAsync(oversize));
        Assert.Equal("packet", exception.ParamName);
        Assert.Equal(0, native.WriteCalls);
    }

    [Fact]
    public async Task WritePacketAsync_ZeroProgressOrFatalErrno_ReportsOperationAndOffset()
    {
        ScriptedLinuxTunNative native = new();
        byte[] packet = PacketBuilder.Ipv6(17, PacketBuilder.Udp());
        native.EnqueueWriteCount(0);
        native.EnqueueWriteCount(5);
        native.EnqueueWriteError(5);
        await using LinuxTunDevice device = Open(native);
        TunDeviceException noProgress = await Assert.ThrowsAsync<TunDeviceException>(async () => await device.WritePacketAsync(packet));
        Assert.Equal("write", noProgress.Operation);
        Assert.Null(noProgress.Errno);
        TunDeviceException fatal = await Assert.ThrowsAsync<TunDeviceException>(async () => await device.WritePacketAsync(packet));
        Assert.Equal("write", fatal.Operation);
        Assert.Equal(5, fatal.Errno);
        Assert.Contains("after 5 bytes", fatal.Message);
        Assert.Equal(3, native.WriteCalls);
    }

    [Fact]
    public async Task ReadPacketAsync_PreCancelled_DoesNotCallNative()
    {
        ScriptedLinuxTunNative native = new();
        await using LinuxTunDevice device = Open(native);
        using CancellationTokenSource source = new();
        source.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await device.ReadPacketAsync(source.Token));
        Assert.Equal(0, native.ReadCalls);
        Assert.Equal(0, native.PollCalls);
    }

    [Fact]
    public async Task ReadPacketAsync_CancellationDuringPoll_PropagatesCallerCancellation()
    {
        ScriptedLinuxTunNative native = new();
        native.EnqueueReadError(11);
        using CancellationTokenSource source = new();
        native.AfterPoll = source.Cancel;
        await using LinuxTunDevice device = Open(native);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await device.ReadPacketAsync(source.Token));
        Assert.Equal(1, native.ReadCalls);
        Assert.Equal(1, native.PollCalls);
        Assert.Equal(0, native.CloseCalls);
    }

    [Fact]
    public async Task WritePacketAsync_CancellationDuringPoll_PropagatesCallerCancellationAfterPartialWrite()
    {
        ScriptedLinuxTunNative native = new();
        byte[] packet = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        native.EnqueueWriteCount(5);
        native.EnqueueWriteError(11);
        using CancellationTokenSource source = new();
        native.AfterPoll = source.Cancel;
        await using LinuxTunDevice device = Open(native);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await device.WritePacketAsync(packet, source.Token));
        Assert.Equal(1, native.PollCalls);
        Assert.Equal(5, native.WrittenPackets.Sum(bytes => bytes.Length));
        Assert.Equal(0, native.CloseCalls);
    }

    [Fact]
    public async Task DisposeAsync_CancelsBlockedRead_ClosesOnceAndRejectsLaterOperations()
    {
        ScriptedLinuxTunNative native = new();
        native.EnqueueReadError(11);
        byte[] packet = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        LinuxTunDevice device = Open(native);
        ValueTask<ParsedIpPacket> pending = device.ReadPacketAsync();
        await WaitUntilAsync(() => native.PollCalls > 0);
        ValueTask dispose1 = device.DisposeAsync();
        ValueTask dispose2 = device.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await pending);
        await dispose1;
        await dispose2;
        Assert.Equal(1, native.CloseCalls);
        Assert.Equal([17], native.ClosedFds);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await device.ReadPacketAsync());
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await device.WritePacketAsync(packet));
        await device.DisposeAsync();
        device.Dispose();
        Assert.Equal(1, native.CloseCalls);
    }

    [Fact]
    public async Task DisposeAsync_CancelsBlockedWrite_AndWaitsForGateBeforeClosing()
    {
        ScriptedLinuxTunNative native = new();
        byte[] packet = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        native.EnqueueWriteError(11);
        await using LinuxTunDevice device = Open(native);
        ValueTask pending = device.WritePacketAsync(packet);
        await WaitUntilAsync(() => native.PollCalls > 0);
        await device.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await pending);
        Assert.Equal(1, native.CloseCalls);
        Assert.Empty(native.WrittenPackets);
    }
}
