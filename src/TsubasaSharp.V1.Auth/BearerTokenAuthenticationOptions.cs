using Microsoft.AspNetCore.Authentication;

namespace TsubasaSharp.V1.Auth;

/// <summary>Options for <see cref="BearerTokenAuthenticationHandler"/>.</summary>
public sealed class BearerTokenAuthenticationOptions : AuthenticationSchemeOptions
{
    /// <summary>
    /// Optional RFC 6750 realm included in the challenge, for example <c>example</c>. When null the challenge
    /// is exactly <c>Bearer</c>. Printable ASCII without quotes or backslashes, at most 128 characters.
    /// </summary>
    public string? Realm { get; set; }

    /// <summary>
    /// When true, an unexpected token-store exception escapes the authentication handler instead of being
    /// mapped to the same generic 401 challenge as invalid credentials. Keep false for public front doors;
    /// enable only for a local introspection endpoint that explicitly maps the exception to 503.
    /// </summary>
    public bool PropagateStoreFailures { get; set; }

    /// <inheritdoc />
    public override void Validate()
    {
        base.Validate();
        ValidateRealm();
    }

    /// <inheritdoc />
    public override void Validate(string scheme)
    {
        base.Validate(scheme);
        ValidateRealm();
    }

    private void ValidateRealm()
    {
        if (Realm is null)
        {
            return;
        }

        if (Realm.Length is 0 or > 128)
        {
            throw new ArgumentException("Realm must contain 1-128 characters when set.", nameof(Realm));
        }

        foreach (char value in Realm)
        {
            if (value < 0x20 || value > 0x7E || value == '"' || value == '\\')
            {
                throw new ArgumentException("Realm must contain printable ASCII characters without quotes or backslashes.", nameof(Realm));
            }
        }
    }
}
