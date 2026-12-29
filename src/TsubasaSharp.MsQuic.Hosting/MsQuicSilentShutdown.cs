using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.InteropServices;
using Meziantou.Framework.MsQuic;

namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>
/// Requests the native silent-shutdown escalation for a connection whose wrapper-initiated close
/// would otherwise wait for a peer acknowledgement (or the native PTO fallback timer).
/// </summary>
/// <remarks>
/// Meziantou.Framework.MsQuic 1.0.4 exposes no public connection abort API or native connection
/// handle, and its private Shutdown method always passes shutdown flag 0 (NONE). This bridge reads
/// the pinned private MsQuicConnection fields without mutating wrapper state: the SafeHandle is
/// pinned with DangerousAddRef, and ConnectionShutdown is read from the API table of the same
/// connection's private _api object. That table belongs to the exact wrapper-owned native module;
/// this class performs no independent native library lookup or export resolution. The pinned
/// MsQuic 2.6.5 ABI supplies ConnectionShutdown and the documented SILENT flag. If any pinned
/// reflection shape is unavailable, TryEscalate returns false and only the normal close path is used.
/// One <see cref="MsQuicSharedInitialization{TState, TValue}"/> operation resolves the entrypoint,
/// so concurrent first callers wait for the same final result instead of racing half-published state.
/// </remarks>
internal static class MsQuicSilentShutdown
{
    private const int ConnectionShutdownTableIndex = 17;
    private const int SilentFlag = 1;
    private static readonly FieldInfo? HandleField =
        typeof(MsQuicConnection).GetField("_handle", BindingFlags.Instance | BindingFlags.NonPublic);
    private static readonly FieldInfo? ApiField =
        typeof(MsQuicConnection).GetField("_api", BindingFlags.Instance | BindingFlags.NonPublic);
    private static readonly MsQuicSharedInitialization<MsQuicConnection, ConnectionShutdownDelegate> Entrypoint =
        new(ResolveShutdownEntrypoint);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void ConnectionShutdownDelegate(nint connectionHandle, int flags, ulong errorCode);

    /// <summary>Attempts the silent native shutdown escalation after the wrapper has initiated a close.</summary>
    internal static bool TryEscalate(MsQuicConnection connection, long errorCode)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (HandleField is null) return false;
        try
        {
            ConnectionShutdownDelegate? shutdown = Entrypoint.GetValue(connection);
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

    private static ConnectionShutdownDelegate? ResolveShutdownEntrypoint(MsQuicConnection connection)
    {
        try
        {
            if (ApiField is null) return null;
            object? api = ApiField.GetValue(connection);
            if (api is null || !TryReadApiTablePointer(api, out nint tablePointer)) return null;
            nint shutdownPointer = Marshal.ReadIntPtr(tablePointer, ConnectionShutdownTableIndex * IntPtr.Size);
            if (shutdownPointer == 0) return null;
            return Marshal.GetDelegateForFunctionPointer<ConnectionShutdownDelegate>(shutdownPointer);
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>Reads the API-table pointer exposed by an object with the pinned wrapper API shape.</summary>
    internal static bool TryReadApiTablePointer(object? api, out nint tablePointer)
    {
        tablePointer = 0;
        if (api is null) return false;
        try
        {
            Type apiType = api.GetType();
            PropertyInfo? tableProperty = apiType.GetProperty("Table", BindingFlags.Instance | BindingFlags.Public);
            MethodInfo? getter = tableProperty?.GetGetMethod(nonPublic: false);
            if (getter is null || getter.IsStatic || getter.GetParameters().Length != 0) return false;
            Type returnType = getter.ReturnType;
            if (!returnType.IsPointer && returnType != typeof(IntPtr)) return false;

            // The wrapper exposes Table as a pointer property. Reflection cannot box a pointer,
            // so a tiny dynamic method reads that getter and converts it to a native integer.
            var method = new DynamicMethod(
                "ReadMsQuicApiTable",
                typeof(IntPtr),
                [typeof(object)],
                typeof(MsQuicSilentShutdown),
                skipVisibility: true);
            ILGenerator il = method.GetILGenerator();
            il.Emit(OpCodes.Ldarg_0);
            il.Emit(OpCodes.Castclass, apiType);
            il.Emit(OpCodes.Callvirt, getter);
            il.Emit(OpCodes.Conv_I);
            il.Emit(OpCodes.Ret);
            var read = (Func<object, IntPtr>)method.CreateDelegate(typeof(Func<object, IntPtr>));
            IntPtr resolved = read(api);
            if (resolved == IntPtr.Zero) return false;
            tablePointer = resolved;
            return true;
        }
        catch (Exception)
        {
            tablePointer = 0;
            return false;
        }
    }
}
