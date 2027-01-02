using Lingran.FastTcp.NativeIo;
using Lingran.FastTcp.Raw;
using Xunit;

namespace Lingran.FastTcp.Tests;

public sealed class FastTcpRawDeviceFactoryTests
{
    private sealed class NullProvider : INativePacketProvider
    {
        public string Name => "test";
        public NativePacketProviderCapabilities Capabilities => NativePacketProviderCapabilities.Layer3;
        public int MaxPacketBytes => 2048;
        public bool Disposed { get; private set; }
        public int ReceiveBatch(Span<NativePacketBuffer> destination, int timeoutMilliseconds, CancellationToken cancellationToken = default) => 0;
        public int SendBatch(ReadOnlySpan<NativePacketView> packets, CancellationToken cancellationToken = default) => packets.Length;
        public void Dispose() => Disposed = true;
    }

    [Fact]
    public void LinuxValidation_RequiresExplicitInterfaceName_WithoutTouchingNativeIo()
    {
        var missing = new FastTcpRawDeviceOptions();
        FastTcpRawDeviceException error = Assert.Throws<FastTcpRawDeviceException>(() => missing.Validate(FastTcpRawPlatform.Linux));
        Assert.Equal(FastTcpRawDeviceErrorCodes.LinuxTunInterfaceRequired, error.Code);
        Assert.Contains("nothing was opened", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => new FastTcpRawDeviceOptions { LinuxTunInterface = "tun/evil" }.Validate(FastTcpRawPlatform.Linux));
        Assert.Throws<ArgumentOutOfRangeException>(() => new FastTcpRawDeviceOptions { LinuxTunInterface = "tun0", ReceiveBatchSize = 0 }.Validate(FastTcpRawPlatform.Linux));
        var valid = new FastTcpRawDeviceOptions { LinuxTunInterface = "tun0" };
        valid.Validate(FastTcpRawPlatform.Linux);
    }

    [Fact]
    public void WindowsValidation_AllowsBundledDefaults_AndUnsupportedPlatformFailsClosed()
    {
        // Windows composition may omit both the explicit supply and filter: the bundled WinDivert directory and a
        // derived filter are resolved at Open time, so validation stays I/O-free and cross-platform configs stay valid.
        new FastTcpRawDeviceOptions().Validate(FastTcpRawPlatform.Windows);
        new FastTcpRawDeviceOptions { WinDivertDllPath = "C:\\windivert", WinDivertFilter = "tcp and tcp.DstPort == 18443" }
            .Validate(FastTcpRawPlatform.Windows);
        FastTcpRawDeviceException unsupported = Assert.Throws<FastTcpRawDeviceException>(() =>
            new FastTcpRawDeviceOptions().Validate(FastTcpRawPlatform.Unsupported));
        Assert.Equal(FastTcpRawDeviceErrorCodes.PlatformUnsupported, unsupported.Code);
        FastTcpRawDeviceException providerUnsupported = Assert.Throws<FastTcpRawDeviceException>(() =>
            new FastTcpRawDeviceOptions { NativeProviderFactory = () => throw new PlatformNotSupportedException("no native") }.Open());
        Assert.Equal(FastTcpRawDeviceErrorCodes.PlatformUnsupported, providerUnsupported.Code);
    }

    [Fact]
    public void Open_WindowsWithoutFilter_FailsClosedWithFilterRequired()
    {
        if (!OperatingSystem.IsWindows()) return;
        var options = new FastTcpRawDeviceOptions();
        FastTcpRawDeviceException error = Assert.Throws<FastTcpRawDeviceException>(() => options.Open());
        Assert.Equal(FastTcpRawDeviceErrorCodes.WinDivertFilterRequired, error.Code);
    }

    [Fact]
    public async Task Open_UsesInjectedProvider_ReturnsRawDeviceAndDisposesProvider()
    {
        var provider = new NullProvider();
        var options = new FastTcpRawDeviceOptions { NativeProviderFactory = () => provider };
        await using (IFastTcpPacketDevice device = options.Open())
        {
            Assert.IsType<NativePacketProviderFastTcpDevice>(device);
            Assert.False(provider.Disposed);
        }
        Assert.True(provider.Disposed);
    }

    [Fact]
    public void Open_MissingWinDivertDirectory_OnWindows_MapsToSupplyUnavailable()
    {
        if (!OperatingSystem.IsWindows()) return;
        string missing = Path.Combine(Path.GetTempPath(), "lingran-missing-windivert-" + Guid.NewGuid().ToString("N"));
        var options = new FastTcpRawDeviceOptions { WinDivertDllPath = missing, WinDivertFilter = "tcp" };
        FastTcpRawDeviceException error = Assert.Throws<FastTcpRawDeviceException>(() => options.Open());
        Assert.Equal(FastTcpRawDeviceErrorCodes.SupplyUnavailable, error.Code);
    }
}
