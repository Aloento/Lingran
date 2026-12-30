using System.Diagnostics;
using System.Security.Cryptography;

namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>
/// Runtime gate for the HTTP/3 profile. .NET's <c>System.Net.Quic</c> is pinned to the
/// application-local MsQuic library with the <c>System.Net.Quic.AppLocalMsQuic</c> switch before
/// first use, then the shared 2.6.5 OpenSSL gate runs and the loaded Windows module path/hash is
/// checked against the app-local <c>msquic.dll</c>. Failure is closed; no framework runtime or
/// legacy carrier is substituted.
/// </summary>
public static class Http3NativeRuntime
{
    /// <summary>AppContext switch that makes System.Net.Quic load the application-local native library.</summary>
    public const string AppLocalSwitchName = "System.Net.Quic.AppLocalMsQuic";

    /// <summary>Stable diagnostic code for an unavailable or unpinned HTTP/3 runtime.</summary>
    public const string UnavailableCode = "http3.runtime_unavailable";

    /// <summary>Pins System.Net.Quic to the app-local runtime and verifies it is supported.</summary>
    public static void EnsureSupported()
    {
        AppContext.SetSwitch(AppLocalSwitchName, true);
        bool systemQuicSupported;
        try
        {
            systemQuicSupported = System.Net.Quic.QuicConnection.IsSupported && System.Net.Quic.QuicListener.IsSupported;
        }
        catch (Exception exception) when (exception is DllNotFoundException or BadImageFormatException
            or FileLoadException or EntryPointNotFoundException or TypeInitializationException)
        {
            throw new MsQuicHostRuntimeException(
                UnavailableCode,
                "The System.Net.Quic HTTP/3 runtime could not load the application-local MsQuic library.",
                exception);
        }

        MsQuicHostRuntime.EnsureSupported();
        if (!systemQuicSupported)
        {
            throw new MsQuicHostRuntimeException(
                UnavailableCode,
                "System.Net.Quic HTTP/3 is not supported with the loaded MsQuic runtime.");
        }
        VerifyLoadedModule();
    }

    /// <summary>
    /// Returns the loaded Windows msquic.dll path and SHA-256 (lowercase hex). Throws when the
    /// loaded module is not the application-local file. On non-Windows returns the app-local path
    /// and its digest without OS module enumeration. Linux accepts the staged SONAME filename
    /// (libmsquic.so.2) and macOS accepts the staged versioned/SONAME filenames
    /// (libmsquic.2.dylib and libmsquic.2.6.5.dylib) because the shared native staging target
    /// preserves the source file name beside the test/CLI assembly.
    /// </summary>
    public static (string Path, string Sha256) DescribeLoadedModule()
    {
        string[] candidates = OperatingSystem.IsWindows() ? ["msquic.dll"]
            : OperatingSystem.IsMacOS() ? ["libmsquic.2.dylib", "libmsquic.dylib", "libmsquic.2.6.5.dylib"]
            : ["libmsquic.so.2", "libmsquic.so", "libmsquic.so.2.6.5"];
        string? expected = null;
        foreach (string candidate in candidates)
        {
            string path = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, candidate));
            if (File.Exists(path)) { expected = path; break; }
        }
        if (expected is null)
            throw new MsQuicHostRuntimeException(
                UnavailableCode, "The application-local " + string.Join(" or ", candidates) + " was not found.");
        if (OperatingSystem.IsWindows())
        {
            List<string> loaded = [];
            foreach (ProcessModule module in Process.GetCurrentProcess().Modules)
            {
                if (!string.Equals(module.ModuleName, "msquic.dll", StringComparison.OrdinalIgnoreCase)) continue;
                loaded.Add(Path.GetFullPath(module.FileName));
            }
            if (loaded.Count == 0)
                throw new MsQuicHostRuntimeException(UnavailableCode, "No application-local msquic.dll is loaded in this process.");
            foreach (string path in loaded)
            {
                if (!string.Equals(path, expected, StringComparison.OrdinalIgnoreCase))
                    throw new MsQuicHostRuntimeException(
                        UnavailableCode,
                        "System.Net.Quic loaded msquic.dll from outside the application directory; the operator-supplied runtime must be app-local.");
            }
        }
        using FileStream stream = File.OpenRead(expected);
        string hash = Convert.ToHexStringLower(SHA256.HashData(stream));
        return (expected, hash);
    }

    private static void VerifyLoadedModule() => _ = DescribeLoadedModule();
}
