namespace TsubasaSharp.V1.MsQuic.Tests;

/// <summary>
/// Native MsQuic integration tests need a 64-bit Windows host with the MsQuic 2.6.5 OpenSSL runtime. They are skipped
/// unless TSUBASHARP_MSQUIC_INTEGRATION=1 is set, and the test build must place that msquic.dll in its output.
/// </summary>
[AttributeUsage(AttributeTargets.Method)]
internal sealed class MsQuicFactAttribute : FactAttribute
{
    public const string EnableEnvironmentVariable = "TSUBASHARP_MSQUIC_INTEGRATION";

    public MsQuicFactAttribute()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable(EnableEnvironmentVariable), "1", StringComparison.Ordinal))
        {
            Skip = "Native MsQuic integration test. Set " + EnableEnvironmentVariable +
                   "=1 and build with -p:MsQuicNativeDll=<path-to-MsQuic-2.6.5-msquic.dll> to run.";
        }
    }
}

[CollectionDefinition("MsQuic native loopback", DisableParallelization = true)]
public sealed class MsQuicNativeCollection
{
    public const string Name = "MsQuic native loopback";
}
