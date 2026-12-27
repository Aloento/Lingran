using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace TsubasaSharp.V1.Auth;

/// <summary>Dependency-injection helpers for opaque bearer authentication.</summary>
public static class BearerTokenAuthenticationExtensions
{
    /// <summary>
    /// Adds the opaque bearer authentication scheme to an existing <see cref="AuthenticationBuilder"/> under
    /// <see cref="BearerTokenDefaults.AuthenticationScheme"/>. The application must already have registered a
    /// <see cref="BearerTokenService"/> (and its store). It does not change the default scheme or add
    /// authorization policies.
    /// </summary>
    /// <remarks>
    /// The host MUST disable or reject TLS/QUIC 0-RTT early data on every listener that reaches authenticated
    /// routes. This library neither enables nor can detect early data in the server stack.
    /// </remarks>
    public static AuthenticationBuilder AddOpaqueBearerToken(
        this AuthenticationBuilder builder,
        Action<BearerTokenAuthenticationOptions>? configureOptions = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.AddScheme<BearerTokenAuthenticationOptions, BearerTokenAuthenticationHandler>(
            BearerTokenDefaults.AuthenticationScheme,
            configureOptions ?? (_ => { }));
    }

    /// <summary>
    /// Registers the default in-memory store, <see cref="BearerTokenService"/>, and the opaque bearer
    /// authentication scheme as the default authentication scheme. Existing registrations for the store,
    /// <see cref="TimeProvider"/>, <see cref="BearerTokenService"/>, or <see cref="BearerTokenServiceOptions"/>
    /// are preserved. For a durable store, register <see cref="IBearerTokenStore"/> before calling this method;
    /// the in-memory store is only suitable for single-process prototypes and tests.
    /// </summary>
    /// <remarks>
    /// The host MUST disable or reject TLS/QUIC 0-RTT early data on every listener that reaches authenticated
    /// routes. This library neither enables nor can detect early data in the server stack. Call
    /// <c>AddAuthorization()</c>, <c>UseAuthentication()</c>, <c>UseAuthorization()</c>, and require authorization
    /// on protected endpoints (or use an authorization policy) to obtain 401 challenges for unauthenticated requests.
    /// </remarks>
    public static IServiceCollection AddOpaqueBearerToken(
        this IServiceCollection services,
        Action<BearerTokenAuthenticationOptions>? configureOptions = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<TimeProvider>(TimeProvider.System);
        services.TryAddSingleton<IBearerTokenStore, InMemoryBearerTokenStore>();
        services.TryAddSingleton(sp => new BearerTokenService(
            sp.GetRequiredService<IBearerTokenStore>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<BearerTokenServiceOptions>()));
        services.AddAuthentication(BearerTokenDefaults.AuthenticationScheme).AddOpaqueBearerToken(configureOptions);
        return services;
    }
}
