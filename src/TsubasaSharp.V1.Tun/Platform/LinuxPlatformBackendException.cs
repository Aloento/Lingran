namespace TsubasaSharp.V1.Tun.Platform;

/// <summary>A deterministic refusal or failed Linux routing command. The message includes the operation and captured diagnostics.</summary>
public sealed class LinuxPlatformBackendException : InvalidOperationException
{
    public string Operation { get; }
    public int? ExitCode { get; }

    public LinuxPlatformBackendException(string operation, string message, int? exitCode = null, Exception? innerException = null)
        : base(message, innerException)
    {
        Operation = operation;
        ExitCode = exitCode;
    }
}
