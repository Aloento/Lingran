namespace TsubasaSharp.V1.Identity;

/// <summary>Thrown when encoded identity data is malformed, truncated, or violates its canonical shape.</summary>
public sealed class IdentityFormatException : FormatException
{
    /// <summary>Creates an exception with a diagnostic message.</summary>
    /// <param name="message">A description of the malformed data.</param>
    public IdentityFormatException(string message) : base(message) { }

    /// <summary>Creates an exception with a diagnostic message and underlying cause.</summary>
    /// <param name="message">A description of the malformed data.</param>
    /// <param name="innerException">The underlying parsing or cryptographic failure.</param>
    public IdentityFormatException(string message, Exception innerException) : base(message, innerException) { }
}

/// <summary>Thrown when a structurally valid identity object fails a signature, genesis, or membership binding check.</summary>
public sealed class IdentityValidationException : Exception
{
    /// <summary>Creates an exception with a diagnostic message.</summary>
    /// <param name="message">A description of the failed validation.</param>
    public IdentityValidationException(string message) : base(message) { }

    /// <summary>Creates an exception with a diagnostic message and underlying cause.</summary>
    /// <param name="message">A description of the failed validation.</param>
    /// <param name="innerException">The underlying failure.</param>
    public IdentityValidationException(string message, Exception innerException) : base(message, innerException) { }
}
