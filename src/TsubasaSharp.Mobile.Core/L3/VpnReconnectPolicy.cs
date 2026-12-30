namespace TsubasaSharp.Mobile.Core.L3;

/// <summary>
/// Bounded automatic reconnect policy used after a Running L3 tunnel reports a runtime fault.
/// The policy never reconnects on user Stop, revoke or destroy; retries use exponential backoff
/// and are cancelled synchronously by the controller's start token. Disabled by default so
/// existing fail-closed controller behavior is unchanged unless a platform opts in.
/// </summary>
public sealed record VpnReconnectPolicy
{
    public const int MaximumAttempts = 10;
    public int MaxAttempts { get; init; }
    public TimeSpan InitialDelay { get; init; } = TimeSpan.FromSeconds(1);
    public TimeSpan MaxDelay { get; init; } = TimeSpan.FromSeconds(15);

    public static VpnReconnectPolicy Disabled { get; } = new() { MaxAttempts = 0 };

    /// <summary>Android default: three attempts with 1s, 2s, 4s backoff (capped at 15s).</summary>
    public static VpnReconnectPolicy AndroidDefault { get; } = new()
    {
        MaxAttempts = 3,
        InitialDelay = TimeSpan.FromSeconds(1),
        MaxDelay = TimeSpan.FromSeconds(15),
    };

    public TimeSpan DelayForAttempt(int attempt)
    {
        if (attempt < 1 || attempt > MaxAttempts) throw new ArgumentOutOfRangeException(nameof(attempt));
        double delayMs = InitialDelay.TotalMilliseconds * Math.Pow(2, attempt - 1);
        return TimeSpan.FromMilliseconds(Math.Min(MaxDelay.TotalMilliseconds, delayMs));
    }

    public VpnReconnectPolicy Validate()
    {
        if (MaxAttempts is < 0 or > MaximumAttempts)
            throw new ArgumentOutOfRangeException(nameof(MaxAttempts), "Reconnect attempts must be 0..10.");
        if (InitialDelay <= TimeSpan.Zero || InitialDelay > TimeSpan.FromMinutes(1))
            throw new ArgumentOutOfRangeException(nameof(InitialDelay));
        if (MaxDelay < InitialDelay || MaxDelay > TimeSpan.FromMinutes(10))
            throw new ArgumentOutOfRangeException(nameof(MaxDelay));
        return this;
    }
}
