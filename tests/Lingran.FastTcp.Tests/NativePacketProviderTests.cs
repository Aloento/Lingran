using Lingran.FastTcp.NativeIo;

namespace Lingran.FastTcp.Tests;

public sealed class NativePacketProviderTests
{
    [Fact]
    public void MetadataFromPacket_DetectsIpv4AndIpv6()
    {
        byte[] ipv4 = new byte[20];
        ipv4[0] = 0x45;
        NativePacketMetadata v4 = NativePacketMetadata.FromPacket(ipv4, loopback: true);
        Assert.True(v4.Loopback);
        Assert.False(v4.IsIpv6);
        Assert.Equal(20, v4.OriginalLength);

        byte[] ipv6 = new byte[40];
        ipv6[0] = 0x60;
        NativePacketMetadata v6 = NativePacketMetadata.FromPacket(ipv6);
        Assert.False(v6.Loopback);
        Assert.True(v6.IsIpv6);
    }

    [Fact]
    public void NativePacketBuffer_LengthMustFitStorage()
    {
        byte[] storage = new byte[8];
        NativePacketBuffer buffer = new(storage);
        Assert.Equal(0, buffer.Length);
        Assert.True(buffer.Packet.IsEmpty);
        buffer.Length = 3;
        storage[0] = 0x45;
        Assert.Equal(3, buffer.Packet.Length);
        Assert.Equal(0x45, buffer.Packet.Span[0]);
        buffer.Length = 9;
        Assert.Throws<InvalidOperationException>(() => _ = buffer.Packet);
    }

    [Fact]
    public void NativePacketView_CarriesDataAndMetadata()
    {
        byte[] data = [1, 2, 3];
        NativePacketView view = new(data, NativePacketMetadata.FromPacket(data, loopback: true));
        Assert.Equal(3, view.Data.Length);
        Assert.True(view.Metadata.Loopback);
        Assert.Equal(3, view.Metadata.OriginalLength);
    }

    [Fact]
    public void LinuxTunProvider_FailsClosedWithoutLinux()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Throws<PlatformNotSupportedException>(() => new LinuxTunPacketProvider("lr0"));
        }
        else
        {
            Assert.Throws<ArgumentException>(() => new LinuxTunPacketProvider("bad/name"));
        }
    }

    [Fact]
    public void WinDivertProvider_FailsClosedWithoutWindowsAndRejectsBadOptions()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Throws<PlatformNotSupportedException>(() => new WinDivertPacketProvider(new WinDivertPacketProviderOptions()));
            return;
        }

        Assert.Throws<ArgumentNullException>(() => new WinDivertPacketProvider(null!));
        Assert.Throws<ArgumentException>(() => new WinDivertPacketProvider(new WinDivertPacketProviderOptions { Filter = "ip", DllPath = "" }));
        Assert.Throws<ArgumentException>(() => new WinDivertPacketProvider(new WinDivertPacketProviderOptions { Filter = "ip", DllPath = "x", Layer = 1 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WinDivertPacketProvider(new WinDivertPacketProviderOptions { Filter = "ip", DllPath = "x", QueueCapacity = 0 }));
        Assert.Throws<FileNotFoundException>(() => new WinDivertPacketProvider(new WinDivertPacketProviderOptions { Filter = "ip", DllPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "WinDivert.dll") }));
        Assert.Throws<DirectoryNotFoundException>(() => new WinDivertPacketProvider(new WinDivertPacketProviderOptions { Filter = "ip", DllPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")) }));
    }

    [Fact]
    public void WinDivertResolveDllDirectory_AcceptsDirectoryOrExplicitDllPath()
    {
        string directory = Path.Combine(Path.GetTempPath(), "lingran-native-io-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string dll = Path.Combine(directory, "WinDivert.dll");
            File.WriteAllBytes(dll, []);
            Assert.Equal(Path.GetFullPath(directory), WinDivertPacketProvider.ResolveDllDirectory(directory));
            Assert.Equal(Path.GetFullPath(directory), WinDivertPacketProvider.ResolveDllDirectory(dll));
            Assert.Throws<FileNotFoundException>(() => WinDivertPacketProvider.ResolveDllDirectory(Path.Combine(directory, "missing.dll")));
            Assert.Throws<DirectoryNotFoundException>(() => WinDivertPacketProvider.ResolveDllDirectory(Path.Combine(directory, "missing-dir")));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void NativePacketProviderCapabilities_AreFlagCombination()
    {
        NativePacketProviderCapabilities combined = NativePacketProviderCapabilities.Layer3 | NativePacketProviderCapabilities.Ipv4 | NativePacketProviderCapabilities.Ipv6;
        Assert.True(combined.HasFlag(NativePacketProviderCapabilities.Layer3));
        Assert.False(combined.HasFlag(NativePacketProviderCapabilities.Layer2));
    }
}
