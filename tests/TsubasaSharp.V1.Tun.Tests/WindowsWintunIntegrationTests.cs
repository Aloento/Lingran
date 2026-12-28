using TsubasaSharp.V1.Tun.Windows;
using System.Security.Principal;

namespace TsubasaSharp.V1.Tun.Tests;

/// <summary>Unprivileged probes of the real official DLL. Opening a nonexistent adapter never creates or configures one.</summary>
public sealed class WindowsWintunNativeProbeTests
{
    [WindowsNativeFact]
    public void OfficialDll_LoadsAndOpeningAMissingAdapterIsATranslatedOpenFailure()
    {
        string dllPath = WindowsTunIntegrationGuard.ResolveWintunDllPath()!;
        string missingName = "ts-v1-absent-" + Guid.NewGuid().ToString("N")[..12];

        TunDeviceException exception = Assert.Throws<TunDeviceException>(() => WindowsTunDevice.Open(new WindowsTunOpenOptions
        {
            InterfaceName = missingName,
            Mode = WindowsTunAdapterMode.OpenExisting,
            WintunDllPath = dllPath,
        }));

        Assert.Equal("open", exception.Operation);
        // Depending on the host Wintun reports "file not found", "access denied", or Windows' "element not found" (1168).
        Assert.True(exception.Errno is 2 or 5 or 1168, $"Expected a Wintun missing-adapter error code, observed {exception.Errno}: {exception.Message}");
        Assert.NotNull(exception.InnerException);
    }

    [Fact]
    public void ExplicitMissingDllPath_IsReportedAsAFileNotFoundBeforeTouchingWintun()
    {
        if (!OperatingSystem.IsWindows()) return;
        string path = Path.Combine(Path.GetTempPath(), "ts-v1-absent-" + Guid.NewGuid().ToString("N") + ".dll");
        FileNotFoundException exception = Assert.Throws<FileNotFoundException>(() => WindowsTunDevice.Open(new WindowsTunOpenOptions
        {
            InterfaceName = "ts-v1-unused",
            WintunDllPath = path,
        }));
        Assert.Equal(path, exception.FileName);
    }

    [Fact]
    public void OptionsValidation_FailsOnWindowsBeforeLoadingTheDll()
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.ThrowsAny<ArgumentException>(() => WindowsTunDevice.Open(new WindowsTunOpenOptions
        {
            InterfaceName = "bad\nname",
            WintunDllPath = Path.Combine(Path.GetTempPath(), "does-not-matter.dll"),
        }));
    }
}

/// <summary>
/// Opt-in Windows Wintun adapter integration test. It is skipped unless enabled, running elevated and able to locate the
/// official DLL. It creates one uniquely named adapter, writes one synthetic documentation-address packet and disposes it.
/// </summary>
public sealed class WindowsWintunIntegrationTests
{
    [WindowsWintunIntegrationFact]
    public async Task CreateAdapter_WriteSinglePacket_DisposeRemovesTheCreatedAdapter()
    {
        Assert.Null(WindowsTunIntegrationGuard.GetSkipReason());
        Assert.True(WindowsTunIntegrationGuard.IsAdministrator());
        string dllPath = WindowsTunIntegrationGuard.ResolveWintunDllPath()!;
        string interfaceName = "ts-v1-" + Guid.NewGuid().ToString("N")[..12];
        byte[] packet = PacketBuilder.Ipv4(17, PacketBuilder.Udp());

        WindowsTunOpenOptions create = new()
        {
            InterfaceName = interfaceName,
            Mode = WindowsTunAdapterMode.Create,
            Mtu = 1500,
            WintunDllPath = dllPath,
            RingCapacity = WindowsTunOpenOptions.MinimumRingCapacity,
            WriteBackpressureTimeout = TimeSpan.FromSeconds(2),
        };

        WindowsTunDevice device = WindowsTunDevice.Open(create);
        try
        {
            Assert.Equal(interfaceName, device.Name);
            Assert.Equal(1500, device.Mtu);
            await device.WritePacketAsync(packet);
        }
        finally
        {
            await device.DisposeAsync();
        }

        // WintunCreateAdapter adapters disappear with their final handle. A subsequent open must therefore fail.
        WindowsTunOpenOptions reopen = create with { Mode = WindowsTunAdapterMode.OpenExisting };
        TunDeviceException gone = Assert.Throws<TunDeviceException>(() => WindowsTunDevice.Open(reopen));
        Assert.Equal("open", gone.Operation);
        // The same host-dependent missing-adapter codes apply after the last handle removes the adapter.
        Assert.True(gone.Errno is 2 or 5 or 1168, $"Expected Wintun's missing-adapter error after disposal, observed {gone.Errno}: {gone.Message}");
    }
}
