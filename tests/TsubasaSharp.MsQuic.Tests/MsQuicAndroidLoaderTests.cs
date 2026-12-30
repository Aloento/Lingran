using System.Runtime.InteropServices;
using Meziantou.Framework.MsQuic.Interop;

namespace TsubasaSharp.MsQuic.Tests;

public sealed class MsQuicAndroidLoaderTests
{
    [Fact]
    public void Android_candidates_only_probe_the_unversioned_soname_through_the_app_native_library_directory()
    {
        (string Name, DllImportSearchPath? SearchPath)[] candidates = MsQuicApi
            .GetLibraryCandidates(isWindows: false, isMacOS: false, isAndroid: true, runtimeDirectory: "unused-runtime", applicationDirectory: "unused-app")
            .ToArray();

        (string Name, DllImportSearchPath? SearchPath) candidate = Assert.Single(candidates);
        Assert.Equal("libmsquic.so", candidate.Name);
        Assert.Null(candidate.SearchPath);
    }

    [Fact]
    public void Linux_candidates_still_probe_versioned_and_unversioned_library_with_safe_search_paths()
    {
        (string Name, DllImportSearchPath? SearchPath)[] candidates = MsQuicApi
            .GetLibraryCandidates(isWindows: false, isMacOS: false, isAndroid: false, runtimeDirectory: "unused-runtime", applicationDirectory: "unused-app")
            .ToArray();

        const DllImportSearchPath LinuxSearchPath = DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories;
        Assert.Equal([("libmsquic.so.2", LinuxSearchPath), ("libmsquic.so", LinuxSearchPath)], candidates);
    }
}
