using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Lingran.Auth;

/// <summary>
/// A pre-authentication adapter for host dispatch loops that do not use endpoint routing, such as the Cover
/// server. It guards only the exact paths and methods registered in its immutable route table. For a matched
/// path it requires TLS 1.3 and no Early-Data indication, authenticates the single bearer header using the
/// standard ASP.NET Core <see cref="BearerTokenDefaults.AuthenticationScheme"/> scheme, challenges with the same
/// empty 401 on every credential failure (or, when configured for hidden routes, leaves the response untouched and
/// returns false so the caller's cover path handles the request), assigns <see cref="HttpContext.User"/>, and invokes
/// the route handler. Unregistered paths return false without changing the response. The method matches the
/// <c>CoverRequestPreprocessor</c> delegate: assign <c>HandleAsync</c> to the preprocessor option.
/// </summary>
public sealed class BearerTokenFrontDoor
{
    private readonly IReadOnlyDictionary<string, Route> _routes;
    private readonly bool _fallThroughWhenUnauthenticated;

    internal BearerTokenFrontDoor(IReadOnlyDictionary<string, Route> routes, bool fallThroughWhenUnauthenticated = false)
    {
        _routes = routes;
        _fallThroughWhenUnauthenticated = fallThroughWhenUnauthenticated;
    }

    /// <summary>Creates a front door with an immutable table of protected exact paths.</summary>
    /// <param name="services">Application services containing opaque bearer authentication.</param>
    /// <param name="configure">Registers protected paths; must add at least one route.</param>
    /// <param name="fallThroughWhenUnauthenticated">When true, missing/invalid bearer credentials return false without
    /// writing a 401 challenge, allowing the caller (for example the real cover site) to handle the request unchanged.</param>
    public static BearerTokenFrontDoor Create(IServiceProvider services, Action<BearerTokenFrontDoorBuilder> configure,
        bool fallThroughWhenUnauthenticated = false)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        BearerTokenFrontDoorBuilder builder = new();
        configure(builder);
        return builder.Build(services, fallThroughWhenUnauthenticated);
    }

    /// <summary>Returns true when the exact request path is protected by this front door.</summary>
    public bool Handles(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return _routes.ContainsKey(context.Request.Path.Value ?? string.Empty);
    }

    /// <summary>
    /// Authenticates and handles a protected request. Returns false only for an unregistered path and leaves
    /// the response untouched in that case; every registered path returns true after a response is produced
    /// (including 403/425 transport rejections, 401 challenges and 405 method rejections).
    /// </summary>
    public async ValueTask<bool> HandleAsync(HttpContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();

        string path = context.Request.Path.Value ?? string.Empty;
        if (!_routes.TryGetValue(path, out Route? route))
        {
            return false;
        }

        if (BearerTokenTransportPolicy.Reject(context))
        {
            return true;
        }

        // Authenticate before method or body processing so every unauthenticated probe sees the same challenge.
        AuthenticateResult result = await context.AuthenticateAsync(BearerTokenDefaults.AuthenticationScheme).ConfigureAwait(false);
        if (!result.Succeeded || result.Principal is null)
        {
            if (_fallThroughWhenUnauthenticated) return false;
            await context.ChallengeAsync(BearerTokenDefaults.AuthenticationScheme).ConfigureAwait(false);
            return true;
        }

        context.User = result.Principal;
        if (!route.Handlers.TryGetValue(context.Request.Method, out RequestDelegate? handler))
        {
            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            context.Response.Headers.Allow = string.Join(", ", route.Handlers.Keys.Order(StringComparer.Ordinal));
            context.Response.Headers.CacheControl = "no-store";
            context.Response.ContentLength = 0;
            return true;
        }

        await handler(context).ConfigureAwait(false);
        return true;
    }

    internal sealed class Route
    {
        internal Route(IReadOnlyDictionary<string, RequestDelegate> handlers) => Handlers = handlers;

        internal IReadOnlyDictionary<string, RequestDelegate> Handlers { get; }
    }

    internal static Route CreateRoute(IReadOnlyDictionary<string, RequestDelegate> handlers) => new(handlers);
}

/// <summary>Mutable builder used only during <see cref="BearerTokenFrontDoor.Create"/>.</summary>
public sealed class BearerTokenFrontDoorBuilder
{
    private const int MaximumPathLength = 1024;
    private readonly Dictionary<string, SortedDictionary<string, RequestDelegate>> _routes = new(StringComparer.Ordinal);

    internal BearerTokenFrontDoorBuilder()
    {
    }

    /// <summary>Registers an exact path and uppercase HTTP method token.</summary>
    public BearerTokenFrontDoorBuilder Add(string method, string path, RequestDelegate handler)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(handler);

        if (method.Length is 0 or > 32 || method.Any(static value => !char.IsAsciiLetterUpper(value) && !char.IsAsciiDigit(value) && value != '-'))
        {
            throw new ArgumentException("HTTP method must be an uppercase ASCII token of at most 32 characters.", nameof(method));
        }

        if (path.Length is 0 or > MaximumPathLength || path[0] != '/' || path.Any(static value => value < 0x20 || value == 0x7F || value is '?' or '#' or '\\'))
        {
            throw new ArgumentException("Route path must be an exact absolute path of at most 1024 characters without a query, fragment or control character.", nameof(path));
        }

        if (!_routes.TryGetValue(path, out SortedDictionary<string, RequestDelegate>? methods))
        {
            methods = new SortedDictionary<string, RequestDelegate>(StringComparer.Ordinal);
            _routes.Add(path, methods);
        }

        if (!methods.TryAdd(method, handler))
        {
            throw new InvalidOperationException("The same path and method are already registered.");
        }

        return this;
    }

    /// <summary>Registers a GET handler for an exact path.</summary>
    public BearerTokenFrontDoorBuilder AddGet(string path, RequestDelegate handler) => Add(HttpMethods.Get, path, handler);

    /// <summary>Registers a POST handler for an exact path.</summary>
    public BearerTokenFrontDoorBuilder AddPost(string path, RequestDelegate handler) => Add(HttpMethods.Post, path, handler);

    /// <summary>Registers a DELETE handler for an exact path.</summary>
    public BearerTokenFrontDoorBuilder AddDelete(string path, RequestDelegate handler) => Add(HttpMethods.Delete, path, handler);

    internal BearerTokenFrontDoor Build(IServiceProvider services, bool fallThroughWhenUnauthenticated = false)
    {
        if (_routes.Count == 0)
        {
            throw new InvalidOperationException("At least one protected route must be registered.");
        }

        if (services.GetService<IAuthenticationSchemeProvider>() is null)
        {
            throw new InvalidOperationException("ASP.NET Core authentication must be registered before building the front door.");
        }

        Dictionary<string, BearerTokenFrontDoor.Route> routes = new(_routes.Count, StringComparer.Ordinal);
        foreach ((string path, SortedDictionary<string, RequestDelegate> methods) in _routes)
        {
            Dictionary<string, RequestDelegate> handlers = new(methods, StringComparer.Ordinal);
            routes.Add(path, BearerTokenFrontDoor.CreateRoute(handlers));
        }

        return new BearerTokenFrontDoor(routes, fallThroughWhenUnauthenticated);
    }
}
