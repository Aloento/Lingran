using Lingran.FastTcp.WinDivert;
using Xunit;

namespace Lingran.FastTcp.Tests;

public sealed class WinDivertBundledSupplyTests
{
    private static string? FindRepositoryRoot()
    {
        for (DirectoryInfo? directory = new(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "global.json"))) return directory.FullName;
        }
        return null;
    }

    [Fact]
    public void ResolveDirectory_PrefersApplicationDirectory_ThenSubdirectory_AndHonorsExplicitOverride()
    {
        string temp = Path.Combine(Path.GetTempPath(), "lingran-windivert-discovery-" + Guid.NewGuid().ToString("N"));
        string app = Path.Combine(temp, "app");
        string sub = Path.Combine(app, WinDivertBundledSupply.SubdirectoryName);
        try
        {
            Directory.CreateDirectory(sub);
            Assert.Equal(new[] { app, sub }, WinDivertBundledSupply.GetSearchDirectories(app));
            Assert.Null(WinDivertBundledSupply.TryFindBundledDirectory(app));
            Assert.Throws<WinDivertSupplyException>(() => WinDivertBundledSupply.ResolveDirectory(null, app));

            File.WriteAllBytes(Path.Combine(sub, WinDivertBundledSupply.DllFileName), [1]);
            File.WriteAllBytes(Path.Combine(sub, WinDivertBundledSupply.DriverFileName), [2]);
            Assert.Equal(sub, WinDivertBundledSupply.TryFindBundledDirectory(app));
            Assert.Equal(sub, WinDivertBundledSupply.ResolveDirectory(null, app));

            File.WriteAllBytes(Path.Combine(app, WinDivertBundledSupply.DllFileName), [3]);
            File.WriteAllBytes(Path.Combine(app, WinDivertBundledSupply.DriverFileName), [4]);
            Assert.Equal(app, WinDivertBundledSupply.ResolveDirectory(null, app));

            Assert.Equal(sub, WinDivertBundledSupply.ResolveDirectory(sub, app));
            Assert.Equal(sub, WinDivertBundledSupply.ResolveDirectory(Path.Combine(sub, WinDivertBundledSupply.DllFileName), app));
            Assert.Throws<FileNotFoundException>(() => WinDivertBundledSupply.ResolveDirectory(Path.Combine(temp, "missing.dll"), app));
            Assert.Throws<DirectoryNotFoundException>(() => WinDivertBundledSupply.ResolveDirectory(Path.Combine(temp, "missing"), app));
        }
        finally
        {
            if (Directory.Exists(temp)) Directory.Delete(temp, recursive: true);
        }
    }

    [Fact]
    public void BundledVendoredSupply_MatchesPins_AndValidatesDriverSignature()
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
        {
            Assert.Throws<PlatformNotSupportedException>(() => WinDivertSupply.ValidateDirectory("unused"));
            return;
        }

        string? repository = FindRepositoryRoot();
        Assert.NotNull(repository);
        string directory = Path.Combine(repository!, "native", "win-x64", "windivert");
        Assert.Equal(Path.GetFullPath(directory), WinDivertBundledSupply.ResolveDirectory(directory, Path.GetTempPath()));
        WinDivertSupply.ValidateDirectory(directory);
        Assert.Equal(Path.GetFullPath(directory), WinDivertBundledSupply.ValidateBundledDirectory(directory));
    }
}
