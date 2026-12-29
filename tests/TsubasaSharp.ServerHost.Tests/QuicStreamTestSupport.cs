namespace TsubasaSharp.ServerHost.Tests;

/// <summary>Native-runtime gate for thin QUIC-STREAM/1 server configuration tests.</summary>
internal static class QuicStreamTestSupport
{
    internal const string EnableEnvironmentVariable = "TSUBASHARP_MSQUIC_INTEGRATION";

    internal static bool NativeRuntimeEnabled =>
        string.Equals(Environment.GetEnvironmentVariable(EnableEnvironmentVariable), "1", StringComparison.Ordinal);
}

/// <summary>Native QUIC-STREAM/1 server test; runs only with TSUBASHARP_MSQUIC_INTEGRATION=1 and an app-local MsQuic 2.6.5 OpenSSL library.</summary>
[AttributeUsage(AttributeTargets.Method)]
internal sealed class ThinQuicFactAttribute : FactAttribute
{
    public ThinQuicFactAttribute()
    {
        if (!QuicStreamTestSupport.NativeRuntimeEnabled)
        {
            Skip = "Native QUIC-STREAM/1 server test. Set " + QuicStreamTestSupport.EnableEnvironmentVariable +
                   "=1 and build with -p:MsQuicNativeDll=<path-to-MsQuic-2.6.5-library> to run.";
        }
    }
}

[CollectionDefinition("Thin QUIC ServerHost native", DisableParallelization = true)]
public sealed class ThinQuicServerHostNativeCollection
{
    public const string Name = "Thin QUIC ServerHost native";
}
