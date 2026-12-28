namespace TsubasaSharp.Tun.Windows;

/// <summary>
/// A deterministic refusal or failed Windows NetTCPIP script. Operation names the refused invariant or command step.
/// The adapter never falls back from a refused Windows route or address plan to a different mechanism.
/// </summary>
public sealed class WindowsPlatformBackendException : InvalidOperationException
{
    public string Operation { get; }
    public int? ExitCode { get; }

    public WindowsPlatformBackendException(string operation, string message, int? exitCode = null, Exception? innerException = null)
        : base(message, innerException)
    {
        Operation = operation;
        ExitCode = exitCode;
    }
}
