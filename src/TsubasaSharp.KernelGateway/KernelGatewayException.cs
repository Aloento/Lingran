namespace TsubasaSharp.KernelGateway;

/// <summary>A kernel gateway setup, capability, validation, or cleanup failure with a user-facing message.</summary>
public sealed class KernelGatewayException : Exception
{
    public KernelGatewayException(string message) : base(message) { }
    public KernelGatewayException(string message, Exception innerException) : base(message, innerException) { }
}
