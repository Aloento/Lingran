namespace TsubasaSharp.V1.Auth;

/// <summary>
/// Thrown when a persisted bearer-token snapshot is unreadable, malformed, has an unsupported schema version,
/// or violates the store invariants. The file store never repairs or clears a corrupt snapshot automatically;
/// an operator must inspect or restore it before token operations can succeed again.
/// </summary>
public sealed class BearerTokenStoreCorruptException : Exception
{
    /// <summary>Creates an exception describing why the persisted snapshot cannot be trusted.</summary>
    public BearerTokenStoreCorruptException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception describing why the persisted snapshot cannot be trusted, with an inner cause.</summary>
    public BearerTokenStoreCorruptException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
