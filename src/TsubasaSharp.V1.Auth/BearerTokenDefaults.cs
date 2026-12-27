namespace TsubasaSharp.V1.Auth;

/// <summary>Constants for the ASP.NET Core bearer authentication scheme.</summary>
public static class BearerTokenDefaults
{
    /// <summary>The scheme name and the HTTP authentication scheme used in the Authorization header and WWW-Authenticate challenge.</summary>
    public const string AuthenticationScheme = "Bearer";
}

/// <summary>Claim types added to the <see cref="System.Security.Claims.ClaimsPrincipal"/> for an authenticated token.</summary>
public static class BearerTokenClaimTypes
{
    /// <summary>Identifier of the presented token. A rotation replaces this value.</summary>
    public const string TokenId = "bearer_token_id";

    /// <summary>Stable identifier of the device.</summary>
    public const string DeviceId = "bearer_device_id";

    /// <summary>Human-readable device label.</summary>
    public const string DeviceLabel = "bearer_device_label";
}
