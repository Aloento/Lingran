namespace TsubasaSharp.V1.Auth;

/// <summary>Deterministic fault-injection seam used only by the test project through InternalsVisibleTo.</summary>
internal sealed class JsonFileBearerTokenStoreTestHooks
{
    /// <summary>Invoked after the durable temporary file is complete and before the atomic rename.</summary>
    public Action<string>? BeforeAtomicReplace { get; init; }
}
