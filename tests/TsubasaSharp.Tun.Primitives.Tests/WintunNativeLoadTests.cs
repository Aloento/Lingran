using System.Runtime.InteropServices;

namespace TsubasaSharp.Tun.Primitives.Tests;

internal static class WintunNativeLoadCollection
{
    public const string Name = "Wintun native load";

    public static string? ResolveOfficialRepositoryDll()
    {
        if (!OperatingSystem.IsWindows()) return null;

        string? rid = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => "win-x64",
            Architecture.Arm64 => "win-arm64",
            _ => null,
        };
        if (rid is null) return null;

        for (DirectoryInfo? directory = new(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            string candidate = Path.Combine(directory.FullName, "native", rid, "wintun", "wintun.dll");
            if (File.Exists(candidate)) return candidate;
        }

        return null;
    }
}

[CollectionDefinition(WintunNativeLoadCollection.Name, DisableParallelization = true)]
public sealed class WintunNativeLoadCollectionDefinition
{
}

/// <summary>
/// Exercises only loading and export binding against the provenance-preserved official DLL. These tests do
/// not call a Wintun export, open or create an adapter, or change network configuration.
/// </summary>
[Collection(WintunNativeLoadCollection.Name)]
public sealed class WintunNativeLoadTests
{
    private const string MarkerSuffix = ".tsubasa-load-test";

    [WindowsWintunLibraryFact]
    public void DefaultLoad_DoesNotSearchCurrentDirectoryOrPath()
    {
        Assert.Null(WintunNative.FindBundledLibrary());
        string officialDll = WintunNativeLoadCollection.ResolveOfficialRepositoryDll()!;
        string probeDirectory = CreateTempDirectory();
        string originalDirectory = Directory.GetCurrentDirectory();
        string? originalPath = Environment.GetEnvironmentVariable("PATH");
        try
        {
            File.Copy(officialDll, Path.Combine(probeDirectory, WintunNative.DefaultLibraryName));
            Directory.SetCurrentDirectory(probeDirectory);
            Environment.SetEnvironmentVariable(
                "PATH",
                originalPath is null ? probeDirectory : probeDirectory + Path.PathSeparator + originalPath);

            Exception? exception = Record.Exception(() =>
            {
                using WintunNative native = WintunNative.Load(null);
            });

            DllNotFoundException notFound = Assert.IsType<DllNotFoundException>(exception);
            Assert.Contains("Only the application directory is searched", notFound.Message, StringComparison.Ordinal);
        }
        finally
        {
            Directory.SetCurrentDirectory(originalDirectory);
            Environment.SetEnvironmentVariable("PATH", originalPath);
            Directory.Delete(probeDirectory, recursive: true);
        }
    }

    [WindowsWintunLibraryFact]
    public void DefaultLoad_UsesTheOfficialLibraryNextToTheApplication()
    {
        string bundledDll = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, WintunNative.DefaultLibraryName));
        string marker = bundledDll + MarkerSuffix;

        // Recover only the copy this test creates if a previous run was interrupted after copying it.
        if (File.Exists(marker))
        {
            if (File.Exists(bundledDll)) File.Delete(bundledDll);
            File.Delete(marker);
        }

        Assert.False(File.Exists(bundledDll), $"Unexpected pre-existing file: {bundledDll}");
        string officialDll = WintunNativeLoadCollection.ResolveOfficialRepositoryDll()!;
        bool ownsCopy = false;
        try
        {
            File.WriteAllText(marker, "WintunNativeLoadTests");
            File.Copy(officialDll, bundledDll);
            ownsCopy = true;

            using (WintunNative native = WintunNative.Load(null))
            {
                Assert.NotNull(native);
            }

            Assert.NotNull(WintunNative.FindBundledLibrary());
            File.Delete(bundledDll);
            Assert.Null(WintunNative.FindBundledLibrary());
        }
        finally
        {
            if (ownsCopy && File.Exists(bundledDll)) File.Delete(bundledDll);
            if (File.Exists(marker)) File.Delete(marker);
        }
    }

    [WindowsWintunLibraryFact]
    public void ExplicitAbsolutePath_StillLoadsTheOfficialLibrary()
    {
        using WintunNative native = WintunNative.Load(WintunNativeLoadCollection.ResolveOfficialRepositoryDll()!);
        Assert.NotNull(native);
    }

    private static string CreateTempDirectory()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-wintun-load-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        return directory;
    }

}

[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class WindowsWintunLibraryFactAttribute : FactAttribute
{
    public WindowsWintunLibraryFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Windows-only native Wintun load test; skipped on non-Windows operating systems.";
        }
        else if (WintunNativeLoadCollection.ResolveOfficialRepositoryDll() is null)
        {
            Skip = "The official repository wintun.dll for this process architecture was not found.";
        }
    }
}
