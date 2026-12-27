namespace TsubasaSharp.V1.Auth;

/// <summary>Lifetime bounds enforced by <see cref="BearerTokenService"/>.</summary>
public sealed class BearerTokenServiceOptions
{
    /// <summary>Lifetime used when an issue or rotation request does not specify one. Defaults to 30 days.</summary>
    public TimeSpan DefaultLifetime { get; init; } = TimeSpan.FromDays(30);

    /// <summary>Longest permitted lifetime. Defaults to 90 days and may not exceed 3650 days.</summary>
    public TimeSpan MaximumLifetime { get; init; } = TimeSpan.FromDays(90);
}
