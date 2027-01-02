namespace Lingran.ServerHost.Tests;

/// <summary>Native-runtime gate for server tests.</summary>
internal static class NativeRuntimeTestSupport
{
    internal const string EnableEnvironmentVariable = "LINGRAN_MSQUIC_INTEGRATION";

    internal static bool NativeRuntimeEnabled =>
        string.Equals(Environment.GetEnvironmentVariable(EnableEnvironmentVariable), "1", StringComparison.Ordinal);
}

/// <summary>Native QUIC server test; runs only with LINGRAN_MSQUIC_INTEGRATION=1 and an app-local MsQuic 2.6.5 OpenSSL library.</summary>
[AttributeUsage(AttributeTargets.Method)]
internal sealed class NativeRuntimeFactAttribute : FactAttribute
{
    public NativeRuntimeFactAttribute()
    {
        if (!NativeRuntimeTestSupport.NativeRuntimeEnabled)
        {
            Skip = "Native QUIC server test. Set " + NativeRuntimeTestSupport.EnableEnvironmentVariable +
                   "=1 and build with -p:MsQuicNativeDll=<path-to-MsQuic-2.6.5-library> to run.";
        }
    }
}

[CollectionDefinition("Native QUIC ServerHost", DisableParallelization = true)]
public sealed class NativeServerHostCollection
{
    public const string Name = "Native QUIC ServerHost";
}
