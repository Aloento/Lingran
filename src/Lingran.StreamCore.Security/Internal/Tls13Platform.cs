using System.ComponentModel;
using System.Net.Security;
using System.Security.Authentication;

namespace Lingran.StreamCore.Security;

internal static class Tls13Platform
{
    // SEC_E_ALGORITHM_MISMATCH returned by Schannel when no common protocol/ALPN exists.
    internal const int SecEAlgorithmMismatch = unchecked((int)0x80090331);

    /// <summary>Windows 10 and older Schannel builds have no TLS 1.3 implementation (TLS 1.3 starts at build 22000 / Windows 11).</summary>
    internal static bool IsWindowsWithoutTls13 => OperatingSystem.IsWindows() && Environment.OSVersion.Version.Build < 22000;

    internal static bool IsAlgorithmMismatch(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is Win32Exception win32 && win32.NativeErrorCode == SecEAlgorithmMismatch)
                return true;
        }
        return false;
    }

    internal static bool Contains<TException>(Exception exception)
        where TException : Exception
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is TException)
                return true;
        }
        return false;
    }

    internal static StreamCoreTlsException Unavailable(string context, Exception? innerException)
    {
        string detail = IsWindowsWithoutTls13
            ? "TLS 1.3 is unavailable in the Windows 10 Schannel provider; this OS build has no TLS 1.3 implementation."
            : "TLS 1.3 is unavailable or was not negotiated by the platform TLS provider or peer.";
        return new StreamCoreTlsException(StreamCoreTlsFailureKind.Tls13Unavailable, context + " " + detail, innerException);
    }
}