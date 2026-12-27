namespace TsubasaSharp.V1.Auth;

/// <summary>Options for <see cref="JsonFileBearerTokenStore"/>.</summary>
public sealed class JsonFileBearerTokenStoreOptions
{
    /// <summary>
    /// Maximum time an operation waits for the store's exclusive lock when another thread or process on the same
    /// host is using it. Defaults to 10 seconds. Must be greater than zero.
    /// </summary>
    public TimeSpan LockTimeout { get; init; } = TimeSpan.FromSeconds(10);
}
