using System.Reflection;
using System.Runtime.InteropServices;
using Meziantou.Framework.MsQuic;

namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>
/// Requests the native silent-shutdown escalation for a connection whose wrapper-initiated close
/// would otherwise wait for a peer acknowledgement (or the native PTO fallback timer).
/// </summary>
/// <remarks>
/// Meziantou.Framework.MsQuic 1.0.4 exposes no public connection abort API or native connection
/// handle, and its private Shutdown method always passes shutdown flag 0 (NONE). Its pinned
/// MsQuicConnection type and the pinned MsQuic 2.6.5 ABI are therefore the only bridge used here:
/// the private SafeHandle reference is read without mutating wrapper state, a SafeHandle
/// DangerousAddRef pins the native handle for the call, and the connection's API-table
/// ConnectionShutdown entry is invoked with the documented SILENT flag. If that bridge is not
/// available, TryEscalate returns false and only the normal bounded close path is used.
/// </remarks>
internal static class MsQuicSilentShutdown
{
    private const int ConnectionShutdownTableIndex = 17;
    private const int SilentFlag = 1;
    private static readonly FieldInfo? HandleField =
        typeof(MsQuicConnection).GetField("_handle", BindingFlags.Instance | BindingFlags.NonPublic);
    private static readonly object ApiGate = new();
    private static bool _apiAttempted;
    private static ConnectionShutdownDelegate? _connectionShutdown;

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int OpenVersionDelegate(uint version, out nint table);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void MsQuicCloseDelegate(nint table);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void ConnectionShutdownDelegate(nint connectionHandle, int flags, ulong errorCode);

    /// <summary>Attempts the silent native shutdown escalation after the wrapper has initiated a close.</summary>
    internal static bool TryEscalate(MsQuicConnection connection, long errorCode)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (HandleField is null) return false;
        try
        {
            EnsureShutdownEntrypoint();
            ConnectionShutdownDelegate? shutdown = Volatile.Read(ref _connectionShutdown);
            if (shutdown is null) return false;
            if (HandleField.GetValue(connection) is not SafeHandle nativeHandle) return false;
            bool added = false;
            try
            {
                nativeHandle.DangerousAddRef(ref added);
                if (nativeHandle.IsClosed || nativeHandle.IsInvalid) return false;
                shutdown(nativeHandle.DangerousGetHandle(), SilentFlag, unchecked((ulong)errorCode));
                return true;
            }
            finally
            {
                if (added) nativeHandle.DangerousRelease();
            }
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static void EnsureShutdownEntrypoint()
    {
        if (Volatile.Read(ref _connectionShutdown) is not null || _apiAttempted) return;
        lock (ApiGate)
        {
            if (_connectionShutdown is not null || _apiAttempted) return;
            _apiAttempted = true;
            nint library = 0;
            foreach (string candidate in GetLibraryCandidates())
            {
                if (NativeLibrary.TryLoad(candidate, out library)) break;
            }
            if (library == 0) return;
            if (!NativeLibrary.TryGetExport(library, "MsQuicOpenVersion", out nint openVersion) ||
                !NativeLibrary.TryGetExport(library, "MsQuicClose", out nint closeVersion)) return;
            var open = Marshal.GetDelegateForFunctionPointer<OpenVersionDelegate>(openVersion);
            var close = Marshal.GetDelegateForFunctionPointer<MsQuicCloseDelegate>(closeVersion);
            int status = open(2, out nint table);
            if (status != 0 || table == 0) return;
            try
            {
                nint shutdownPointer = Marshal.ReadIntPtr(table, ConnectionShutdownTableIndex * IntPtr.Size);
                if (shutdownPointer == 0) return;
                _connectionShutdown = Marshal.GetDelegateForFunctionPointer<ConnectionShutdownDelegate>(shutdownPointer);
            }
            finally
            {
                close(table);
            }
        }
    }

    private static IEnumerable<string> GetLibraryCandidates()
    {
        if (OperatingSystem.IsWindows())
        {
            // Same resolution order as the pinned wrapper: runtime directory, application
            // directory, then the default loader. The host runtime gate runs before this call
            // and rejects any version other than the official 2.6.5 OpenSSL build.
            string runtime = Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "msquic.dll");
            string application = Path.Combine(AppContext.BaseDirectory, "msquic.dll");
            yield return runtime;
            if (!string.Equals(runtime, application, StringComparison.OrdinalIgnoreCase)) yield return application;
            yield return "msquic.dll";
            yield break;
        }
        if (OperatingSystem.IsMacOS())
        {
            yield return Path.Combine(AppContext.BaseDirectory, "libmsquic.2.dylib");
            yield return Path.Combine(AppContext.BaseDirectory, "libmsquic.dylib");
            yield return "libmsquic.2.dylib";
            yield return "libmsquic.dylib";
            yield break;
        }
        yield return "libmsquic.so.2";
        yield return "libmsquic.so";
    }
}
