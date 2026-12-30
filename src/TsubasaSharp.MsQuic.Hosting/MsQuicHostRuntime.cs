using Meziantou.Framework.MsQuic;

namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>Thrown when the loaded native MsQuic runtime is missing, unsupported, or not the approved release.</summary>
public sealed class MsQuicHostRuntimeException : Exception
{
    /// <summary>Creates the exception with a stable diagnostic code.</summary>
    public MsQuicHostRuntimeException(string code, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        Code = code;
    }

    /// <summary>Stable diagnostic code.</summary>
    public string Code { get; }
}

/// <summary>
/// Explicit runtime gate for the direct MsQuic carrier. The carrier requires the official
/// MsQuic 2.6.5 OpenSSL runtime placed app-local by the operator. It never loads, downloads,
/// substitutes, or silently accepts another MsQuic version, the Schannel build, or another carrier.
/// </summary>
public static class MsQuicHostRuntime
{
    /// <summary>The only MsQuic runtime version accepted by this carrier.</summary>
    public const string RequiredVersion = "2.6.5";

    /// <summary>Stable diagnostic code for a missing or unusable native library.</summary>
    public const string UnavailableCode = "msquic_host.runtime_unavailable";

    /// <summary>Stable diagnostic code for an unsupported MsQuic build/version.</summary>
    public const string UnsupportedCode = "msquic_host.runtime_unsupported";

    /// <summary>
    /// Throws <see cref="MsQuicHostRuntimeException"/> unless the already-loaded native MsQuic reports
    /// supported, version 2.6.5, and the OpenSSL build. The app-local DLL is supplied outside the
    /// repository and is never part of the product build.
    /// </summary>
    public static void EnsureSupported()
    {
        bool isSupported;
        Version? version;
        bool usesSchannel;
        string? reason;
        try
        {
            isSupported = MsQuicLibrary.IsSupported;
            reason = MsQuicLibrary.NotSupportedReason;
            version = MsQuicLibrary.Version;
            usesSchannel = MsQuicLibrary.UsesSchannel;
        }
        catch (Exception exception) when (exception is DllNotFoundException or BadImageFormatException
            or FileLoadException or EntryPointNotFoundException or TypeInitializationException)
        {
            throw new MsQuicHostRuntimeException(
                UnavailableCode,
                "The native MsQuic runtime could not be loaded. Place the official MsQuic 2.6.5 OpenSSL native library app-local (msquic.dll on Windows, libmsquic.so.2 or libmsquic.so on Linux, or libmsquic.dylib on macOS); no other runtime or carrier will be substituted.",
                exception);
        }

        RuntimeEvaluation evaluation = Evaluate(isSupported, version?.ToString(), usesSchannel, reason);
        if (!evaluation.Supported)
        {
            throw new MsQuicHostRuntimeException(evaluation.Code!, evaluation.Message!);
        }
    }

    internal readonly record struct RuntimeEvaluation(bool Supported, string? Code, string? Message);

    internal static RuntimeEvaluation Evaluate(bool isSupported, string? version, bool usesSchannel, string? notSupportedReason)
    {
        if (!isSupported)
        {
            string detail = string.IsNullOrWhiteSpace(notSupportedReason) ? "no reason was reported" : notSupportedReason.Trim();
            return new(false, UnsupportedCode, "The loaded MsQuic runtime is not supported: " + detail + ". This carrier requires the official 2.6.5 OpenSSL native runtime placed app-local.");
        }

        if (usesSchannel)
        {
            return new(false, UnsupportedCode, "The loaded MsQuic runtime uses Schannel. This carrier requires the official 2.6.5 OpenSSL native runtime placed app-local.");
        }

        if (!string.Equals(version, RequiredVersion, StringComparison.Ordinal))
        {
            return new(false, UnsupportedCode, "The loaded MsQuic runtime version is " + (version ?? "unknown") + "; only the approved 2.6.5 OpenSSL runtime is accepted. Place the official 2.6.5 OpenSSL native library app-local (msquic.dll on Windows, libmsquic.so.2 or libmsquic.so on Linux, or libmsquic.dylib on macOS).");
        }

        return new(true, null, null);
    }
}
