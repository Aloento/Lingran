namespace TsubasaSharp.V1.H3Client;

/// <summary>Typed rejection of an HTTP/3 client configuration or datagram capability mismatch.</summary>
public sealed class H3ClientConfigurationException : ArgumentException
{
    /// <summary>Creates a configuration failure with a fixed machine-readable code.</summary>
    public H3ClientConfigurationException(string code, string message)
        : base(message)
    {
        Code = code;
    }

    /// <summary>A stable code for the rejected option or capability condition; it never contains credential material.</summary>
    public string Code { get; }
}
