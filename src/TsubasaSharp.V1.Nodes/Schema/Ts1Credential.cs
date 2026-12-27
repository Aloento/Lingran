using System.Globalization;
using System.Text.Json.Serialization;

namespace TsubasaSharp.V1.Nodes;

/// <summary>One named TS1 access credential. The token is owned, never printed and zeroed on disposal.</summary>
public sealed class Ts1Credential : IDisposable
{
    private Secret? _token;

    /// <summary>Creates a credential, taking ownership of <paramref name="token"/>.</summary>
    public Ts1Credential(string id, Secret token, string? label = null, DateTimeOffset? expiresAt = null)
    {
        ArgumentNullException.ThrowIfNull(token);
        Id = Ts1Validation.NormalizeId(id, "$.credential.id");
        Label = label is null
            ? null
            : Ts1Validation.NormalizeOptionalShortText(label, Ts1Limits.MaxCredentialLabelLength, "$.credential.label");
        ExpiresAt = expiresAt?.ToUniversalTime();
        if (!Ts1TokenFormat.IsValidUtf8(token.RevealUtf8()))
        {
            throw new Ts1FormatException("invalid_token", "$.credential.token");
        }

        _token = token;
    }

    /// <summary>Creates a credential from a canonical Base64url token string. The input string cannot be zeroed by .NET.</summary>
    public static Ts1Credential FromToken(string id, string token, string? label = null, DateTimeOffset? expiresAt = null)
    {
        ArgumentNullException.ThrowIfNull(token);
        _ = Ts1Validation.NormalizeId(id, "$.credential.id");
        if (label is not null)
        {
            _ = Ts1Validation.NormalizeOptionalShortText(label, Ts1Limits.MaxCredentialLabelLength, "$.credential.label");
        }

        if (!Ts1TokenFormat.IsValid(token))
        {
            throw new Ts1FormatException("invalid_token", "$.credential.token");
        }

        // Credentials store the canonical token text; decoding is only a validation step here.
        Secret secret = Secret.FromString(token);
        try
        {
            return new Ts1Credential(id, secret, label, expiresAt);
        }
        catch
        {
            secret.Dispose();
            throw;
        }
    }

    /// <summary>The credential identifier referenced by nodes.</summary>
    public string Id { get; }

    /// <summary>Optional user-facing label (never a token).</summary>
    public string? Label { get; }

    /// <summary>Optional UTC expiry time; expired credentials are never silently substituted.</summary>
    public DateTimeOffset? ExpiresAt { get; }

    /// <summary>Whether this credential has been disposed and its token zeroed.</summary>
    [JsonIgnore]
    public bool IsDisposed => _token is null;

    internal Secret TokenSecret => _token ?? throw new ObjectDisposedException(nameof(Ts1Credential));

    /// <summary>Reveals the token as a string for the caller's immediate use. The resulting string cannot be zeroed by this library.</summary>
    public string RevealToken() => TokenSecret.RevealString();

    /// <summary>Returns an owned clone of the token that the caller must dispose.</summary>
    public Secret CloneToken() => TokenSecret.Clone();

    /// <summary>Whether the credential is expired at <paramref name="at"/> (expiry is inclusive).</summary>
    public bool IsExpired(DateTimeOffset at) => ExpiresAt is { } expiry && at.ToUniversalTime() >= expiry;

    /// <summary>Zeroes the owned token. Safe to call more than once.</summary>
    public void Dispose()
    {
        Secret? token = Interlocked.Exchange(ref _token, null);
        token?.Dispose();
    }

    /// <inheritdoc />
    public override string ToString()
    {
        string expiry = ExpiresAt is null
            ? "none"
            : ExpiresAt.Value.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
        return $"Ts1Credential {{ Id = {Id}, Label = {Label ?? "(none)"}, ExpiresAt = {expiry}, Token = [redacted] }}";
    }
}
