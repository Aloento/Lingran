namespace TsubasaSharp.V1.Auth;

/// <summary>Why a committed bearer-token mutation invalidated an existing credential.</summary>
public enum BearerTokenInvalidationReason
{
    /// <summary>The token was revoked directly by its identifier.</summary>
    Revoked,

    /// <summary>The token was rotated and now has a replacement identifier.</summary>
    Rotated,

    /// <summary>The token was revoked as part of revoking every active token for its device.</summary>
    DeviceRevoked,
}

/// <summary>A committed credential invalidation delivered after the store mutation returned.</summary>
/// <param name="TokenId">The invalidated token identifier. No token secret or digest is included.</param>
/// <param name="DeviceId">The device owning the invalidated token.</param>
/// <param name="Reason">Whether the credential was revoked or rotated.</param>
/// <param name="OccurredAt">The store's recorded revocation/rotation timestamp.</param>
public readonly record struct BearerTokenInvalidation(Guid TokenId, Guid DeviceId, BearerTokenInvalidationReason Reason, DateTimeOffset OccurredAt);

/// <summary>
/// Optional fast-path notification implemented by bearer stores that can announce successful mutations in the
/// current process. The event is raised synchronously after the commit, outside the store lock/file lease. A
/// subscriber runs on the mutating caller's thread and must return promptly without throwing or blocking. Handler
/// exceptions are isolated so a subscriber cannot change a store operation's result or skip other subscribers.
/// Cross-process/file changes are not observable through this event; callers needing a hard guarantee for stores
/// without this interface or for out-of-process changes must also revalidate the credential on a bounded interval.
/// </summary>
public interface IBearerTokenInvalidationSource
{
    /// <summary>Raised after a successful revoke, device revoke or rotation commits.</summary>
    event Action<BearerTokenInvalidation>? Invalidated;
}

internal static class BearerTokenInvalidationPublisher
{
    public static void Publish(Action<BearerTokenInvalidation>? handlers, in BearerTokenInvalidation invalidation)
    {
        if (handlers is null)
        {
            return;
        }

        foreach (Delegate subscriber in handlers.GetInvocationList())
        {
            try
            {
                ((Action<BearerTokenInvalidation>)subscriber)(invalidation);
            }
            catch
            {
                // Invalidating a credential is already committed. A faulty observer must not break the store
                // operation, suppress other observers, or turn a successful revoke into a reported failure.
            }
        }
    }

    public static void Publish(Action<BearerTokenInvalidation>? handlers, IReadOnlyList<BearerTokenInvalidation> invalidations)
    {
        if (handlers is null)
        {
            return;
        }

        foreach (BearerTokenInvalidation invalidation in invalidations)
        {
            Publish(handlers, in invalidation);
        }
    }
}
