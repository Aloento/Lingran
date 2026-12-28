namespace TsubasaSharp.V1.ClientHost.H3;

/// <summary>
/// Raised when an HTTP/3 carrier cannot be bound safely to a client host plan or its credential.
/// Messages are fixed text and never include credential material.
/// </summary>
public sealed class H3ClientBindingException : Exception
{
    /// <summary>Creates a binding failure with a stable, token-free error code and message.</summary>
    /// <param name="code">One of the values in <see cref="H3ClientBindingErrorCodes"/>.</param>
    /// <param name="message">A fixed, safe description of the binding failure.</param>
    public H3ClientBindingException(string code, string message) : base(message)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        Code = code;
    }

    /// <summary>The stable error code identifying the failed binding precondition.</summary>
    public string Code { get; }
}
